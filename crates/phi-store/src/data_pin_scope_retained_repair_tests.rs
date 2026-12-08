//! Returning to an established target scope preserves its original associations.
use super::*;

#[test]
fn recorded_round_trip_repair_retains_the_original_claimed_target_pair_and_only_changes_extras() {
    for (source, forward_scope) in [
        (0, Scope::Profile),
        (0, Scope::Space),
        (1, Scope::App),
        (1, Scope::Space),
        (2, Scope::App),
        (2, Scope::Profile),
    ] {
        for keep in [false, true] {
            let original_scope = [Scope::App, Scope::Profile, Scope::Space][source as usize];
            let f = wire_scope::closed_fixture(source, true);
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let original = images(&store);
            let cursors = wire_scope::saved_cursors(&store.db);
            let (forward, chosen) = choose(&mut store, forward_scope, 201);
            assert!(matches!(
                store
                    .execute_at(store.token(), &application(&forward, &chosen, 202), date())
                    .unwrap(),
                Outcome::Changed(_)
            ));
            let before = images(&store);
            let (back, chosen) = choose(&mut store, original_scope, 203);
            let record = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .expect("a claimed target must have an explicit retained repair case");
            assert_eq!(record.contributions.len(), 2);
            let request = decide(&record, 210, keep);
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            let applied = store
                .execute_at(store.token(), &application(&back, &chosen, 212), date())
                .unwrap();
            assert!(matches!(applied, Outcome::Changed(_)), "{applied:?}");
            let after = images(&store);
            for (id, image) in &before {
                assert_eq!(&after[id], image);
            }
            assert_eq!(after.len(), before.len() + if keep { 2 } else { 0 });
            assert_eq!(wire_scope::saved_cursors(&store.db), cursors);
            for (id, image) in &original {
                assert_eq!(&after[id], image);
            }
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(state.actual, original_scope);
            assert_eq!(state.actual, state.desired);
            assert!(state.pending.is_none());
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(images(&store), after);
            assert_eq!(wire_scope::saved_cursors(&store.db), cursors);
        }
    }
}

pub(in crate::data::tests) fn forward_fixture() -> Fixture {
    let f = wire_scope::closed_fixture(0, true);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, chosen) = choose(&mut store, Scope::Profile, 201);
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&choice, &chosen, 202), date())
            .unwrap(),
        Outcome::Changed(_)
    ));
    drop(store);
    drop(control);
    drop(lock);
    f
}

#[test]
fn target_retention_includes_unclaimed_split_peers_and_requires_confirmation_without_extras() {
    for empty in [false, true] {
        let f = forward_fixture();
        let db = f.connection();
        db.execute(
            "DELETE FROM entity_cursors WHERE kind=4 AND local_claim='pin-b'",
            [],
        )
        .unwrap();
        if empty {
            // Synthetic already-empty source, without introducing deletion history.
            db.execute("DELETE FROM tab_assets WHERE tab_id IN(SELECT local_id FROM tab_rows WHERE pin_owner_kind=1)",[]).unwrap();
            db.execute(
                "DELETE FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1",
                [],
            )
            .unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = images(&store);
        let cursors = wire_scope::saved_cursors(&store.db);
        let (choice, chosen) = choose(&mut store, Scope::App, 203);
        let record = capture(&mut store);
        assert_eq!(
            record
                .retained_targets
                .iter()
                .map(LocalTabId::as_str)
                .collect::<Vec<_>>(),
            vec!["pin-a", "pin-b"]
        );
        assert_eq!(record.contributions.is_empty(), empty);
        // Slice 4b (kind-31 v23): with staged copies the undecided return is
        // no longer blocked: the merged copies take over the claimed backup
        // (witnessed in `closed_wire_scope_keeps_claimed_target_backups_and_partner_waits_fenced`).
        // This witness records its decision first, which Apply honors; the
        // empty source still blocks, since no candidate names the backup.
        if empty {
            assert!(matches!(
                store
                    .execute_at(store.token(), &application(&choice, &chosen, 211), date())
                    .unwrap(),
                Outcome::Rejected {
                    reason: Rejection::ScopeApplicationBlocked,
                    ..
                }
            ));
        }
        assert!(matches!(
            store
                .execute_at(store.token(), &decide(&record, 210, false), date())
                .unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let high = store.control.state().unwrap().high_water;
        assert!(matches!(
            store
                .execute_at(store.token(), &application(&choice, &chosen, 212), date())
                .unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(images(&store), before);
        assert_eq!(wire_scope::saved_cursors(&store.db), cursors);
        assert_eq!(store.control.state().unwrap().high_water, high);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(images(&store), before);
        assert!(
            store
                .inspect_pin_scope_repair(store.token(), record.case)
                .unwrap()
                .unwrap()
                .completion
                .is_some()
        );
    }
}

#[test]
fn retained_target_application_and_terminal_proof_rollback_or_recover_together() {
    for failure in [
        Failure::PinScope(0),
        Failure::PinScope(5),
        Failure::Row,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeRepairCompletion,
        Failure::PinScopeJournal,
        Failure::Commit,
    ] {
        let f = forward_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 203);
        let record = capture(&mut store);
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap();
        let before = f.scan();
        let apply = application(&choice, &chosen, 212);
        store.failure = Some(failure);
        let result = store.execute_at(store.token(), &apply, date());
        if failure == Failure::Commit {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        } else {
            assert!(
                matches!(result, Err(Error::Storage(_))),
                "{failure:?}: {result:?}"
            );
            assert_eq!(f.scan(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_pin_scope_repair(store.token(), record.case)
                .unwrap()
                .unwrap()
                .completion
                .is_some(),
            failure == Failure::Commit
        );
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        // A v11 body applying a source-v7 case, in the A27 order wrapper.
        let (format, evidence): (i64, Vec<u8>) = store.db.query_row("SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",[apply.operation.as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(format, 22);
        assert!(
            crate::data::tests::v22_body(&evidence).starts_with(b"phi-pin-scope-conversion-v11\0")
        );
        assert_eq!(
            store
                .inspect_pin_scope_repair(store.token(), record.case)
                .unwrap()
                .unwrap()
                .retained_targets
                .len(),
            2
        );
    }
}

#[test]
fn retained_target_source_decision_and_completion_versions_cannot_be_downgraded_or_detached() {
    downgrades();
}
/// The same for a legacy-order case (source v2, bare v11).
#[test]
fn retained_target_legacy_order_versions_cannot_be_downgraded_or_detached() {
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    downgrades();
}
fn downgrades() {
    // The Apply is v11 around the v22 order wrapper unless the legacy writer
    // is active; select it by its body version either way.
    let apply = "kind=31 AND (format_version=11 OR (format_version=22 AND substr(evidence,38,29)=CAST('phi-pin-scope-conversion-v11'||char(0) AS BLOB)))";
    for sql in [
        "UPDATE lifecycle_journals SET format_version=1 WHERE kind=35 AND stage=1".to_owned(),
        "UPDATE lifecycle_journals SET format_version=1 WHERE kind=36".to_owned(),
        format!("DELETE FROM lifecycle_journals WHERE {apply}"),
        "DELETE FROM lifecycle_journals WHERE kind=36".to_owned(),
        format!("UPDATE lifecycle_journals SET format_version=10 WHERE {apply}"),
    ] {
        let sql = sql.as_str();
        let f = forward_fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 203);
        let record = capture(&mut store);
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap();
        if !sql.contains("stage=1") {
            assert!(matches!(
                store
                    .execute_at(store.token(), &application(&choice, &chosen, 212), date())
                    .unwrap(),
                Outcome::Changed(_)
            ));
        }
        assert!(store.db.execute(sql, []).unwrap() > 0, "{sql}");
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
    }
}

#[test]
fn retained_target_process_exit_preserves_claims_and_one_complete_scope_receipt() {
    for phase in ["uncommitted", "committed"] {
        let f = forward_fixture();
        let (record, apply, before, cursors) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (choice, chosen) = choose(&mut store, Scope::App, 203);
            let record = capture(&mut store);
            assert!(matches!(
                store
                    .execute_at(store.token(), &decide(&record, 210, true), date())
                    .unwrap(),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            (
                record,
                application(&choice, &chosen, 212),
                f.scan(),
                wire_scope::saved_cursors(&store.db),
            )
        };
        let child=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","data::tests::pins::scope::conversion::scope_repairs::application_tests::scope_apply_crash_child","--nocapture"])
            .env("PHI_SCOPE_APPLY_CRASH_DIR",&f.dir).env("PHI_SCOPE_APPLY_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 78 } else { 77 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan(), before);
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(wire_scope::saved_cursors(&store.db), cursors);
        assert_eq!(
            store
                .inspect_pin_scope_repair(store.token(), record.case)
                .unwrap()
                .unwrap()
                .completion
                .is_some(),
            phase == "committed"
        );
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        let committed = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), committed);
        assert_eq!(wire_scope::saved_cursors(&store.db), cursors);
    }
}

#[test]
fn legacy_source_rules_remain_historical_and_require_a_new_case_for_target_retention() {
    use sha2::{Digest, Sha256};
    // Relabels a v2 capture as a pre-v2 (v1) source: both predate source v7,
    // so the legacy writer order (A27, 2026-11-03) produces them.
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    let f = forward_fixture();
    let db = f.connection();
    db.execute(
        "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    copy(&db, "other-pin", "Legacy-ǅ", 0, Some("Other"));
    copy(&db, "other-peer", "Other-ǅ", 1, Some("Other"));
    db.execute("UPDATE tab_rows SET split_partner='other-peer',override_title='distinct legacy local data' WHERE local_id='other-pin'",[]).unwrap();
    db.execute(
        "UPDATE tab_rows SET split_partner='other-pin' WHERE local_id='other-peer'",
        [],
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, chosen) = choose(&mut store, Scope::App, 203);
    let record = capture(&mut store);
    // Build the previous source framing from the same complete synthetic input.
    // V1 diagnoses the local differences but grants no target-retention authority.
    let raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=35",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let body = raw
        .strip_prefix(b"phi-pin-scope-repair-source-v2\0")
        .unwrap();
    let mut legacy = b"phi-pin-scope-repair-source-v1\0".to_vec();
    legacy.extend(body);
    let digest: [u8; 32] = Sha256::digest(&legacy).into();
    let mut h = Sha256::new();
    h.update(b"phi-pin-scope-repair-case-id-v1\0");
    h.update(digest);
    let bytes: [u8; 32] = h.finalize().into();
    let old = OperationId::from_bytes(bytes[..16].try_into().unwrap());
    store.db.execute("UPDATE lifecycle_journals SET operation_uuid=?,format_version=1,evidence=?,decision_digest=? WHERE kind=35 AND operation_uuid=?",params![old.as_bytes().as_slice(),legacy,digest.as_slice(),record.case.as_bytes().as_slice()]).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let legacy = store
        .inspect_pin_scope_repair(store.token(), old)
        .unwrap()
        .unwrap();
    assert!(!legacy.current);
    assert!(!legacy.contributions.is_empty());
    assert!(legacy.retained_targets.is_empty());
    assert!(matches!(
        store
            .execute_at(store.token(), &decide(&legacy, 208, true), date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::StaleRepairEvidence,
            ..
        }
    ));
    let fresh = capture(&mut store);
    assert_ne!(fresh.case, old);
    assert_eq!(fresh.retained_targets.len(), 2);
    assert_eq!(count(&store), 2);
    store
        .execute_at(store.token(), &decide(&fresh, 210, false), date())
        .unwrap();
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&choice, &chosen, 212), date())
            .unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(
        store
            .inspect_pin_scope_repair(store.token(), old)
            .unwrap()
            .unwrap(),
        legacy
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_pin_scope_repair(store.token(), old)
            .unwrap()
            .unwrap(),
        legacy
    );
    assert!(
        store
            .inspect_pin_scope_repair(store.token(), fresh.case)
            .unwrap()
            .unwrap()
            .completion
            .is_some()
    );
}

/// v22 around v11 (A27 order) binds a retained-target source-v7 case:
/// stripping the wrapper names a legacy v2 case that does not exist and
/// refuses mount; the original mounts and replays.
#[test]
fn retained_target_v22_around_v11_refuses_a_stripped_order() {
    use sha2::{Digest, Sha256};
    let f = forward_fixture();
    let (apply, done) = {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 203);
        let record = capture(&mut store);
        let (format, raw): (i64, Vec<u8>) = store
            .db
            .query_row(
                "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=35",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(format, 8);
        let magic = b"phi-pin-scope-repair-source-v7\0";
        assert!(raw.starts_with(magic));
        assert_eq!(raw[magic.len()], 1, "retained-target rules");
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap();
        let apply = application(&choice, &chosen, 212);
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
        (apply, done)
    };
    let target = apply.operation.as_bytes().to_vec();
    let original: Vec<u8> = f
        .connection()
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31 AND target_identity=?",
            [target.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    let body = crate::data::tests::v22_body(&original).to_vec();
    assert!(body.starts_with(b"phi-pin-scope-conversion-v11\0"));
    let rewrite = |raw: &[u8], format: i64| {
        let db = f.connection();
        let digest: [u8; 32] = Sha256::digest(raw).into();
        db.execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=?,format_version=? WHERE kind=31 AND target_identity=?",
            params![raw, digest.as_slice(), format, target.as_slice()],
        )
        .unwrap();
        let mut case: Vec<u8> = db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=35 AND stage=2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let n = case.len();
        case[n - 32..].copy_from_slice(&digest);
        let case_digest: [u8; 32] = Sha256::digest(&case).into();
        db.execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=35 AND stage=2",
            params![case, case_digest.as_slice()],
        )
        .unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
    };
    rewrite(&body, 11);
    {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        assert!(Store::open(&mut control, &f.path).is_err(), "stripped v22");
    }
    rewrite(&original, 22);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
}
