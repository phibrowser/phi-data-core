//! Actual newer page input replaces an immutable case without claiming it applied.
use super::*;

#[test]
fn newer_pin_page_refreshes_the_case_preserves_old_decision_and_requires_new_choices() {
    // Keeps the settle pass off: it witnesses the replacement of an open case by a newer page (M4).
    crate::data::tests::keep_pin_repair_cases();
    for decided in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (rows, original) = stage(&mut store, &private, &proof, false);
        let choice = decision(&original, true);
        let old_outcome =
            decided.then(|| store.execute_at(store.token(), &choice, date()).unwrap());
        let before = store
            .inspect_pin_repair(store.token(), original.case())
            .unwrap()
            .unwrap();
        let key = identity(&store, &rows[0]);
        // Server versions, not a newer field timestamp, authorize revalidation.
        // The old input's larger clock remains retained historical evidence.
        let input = arrival(2, &pin(key.lineage(), "", "W", 800_000_000));
        drain(&mut store, &private, &proof, std::slice::from_ref(&input));
        let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        assert_eq!(
            cases.len(),
            2,
            "new actual evidence needs a fresh, separately decidable case"
        );
        let next = cases
            .iter()
            .find(|c| c.record.case() != original.case())
            .unwrap()
            .record
            .clone();
        let archived = store
            .inspect_pin_repair(store.token(), original.case())
            .unwrap()
            .unwrap();
        assert_eq!(archived.record, original);
        assert_eq!(archived.decision, before.decision);
        assert!(
            archived.resolved.is_none(),
            "superseded evidence was never applied"
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT status FROM pin_identity_repairs WHERE operation_uuid=?",
                    [original.case().as_bytes().as_slice()],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            3
        );
        assert!(
            store
                .preview_pin_repair_arrivals(store.token(), original.case())
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .inspect_pin_repair(store.token(), next.case())
                .unwrap()
                .unwrap()
                .decision
                .is_none()
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM entity_cursors WHERE kind=4",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        if let Some(outcome) = old_outcome {
            let scan = f.scan();
            assert_eq!(
                store.execute_at(store.token(), &choice, date()).unwrap(),
                outcome
            );
            assert_eq!(f.scan(), scan);
        }
        assert!(
            matches!(store.execute_at(store.token(), &application(&original), date()).unwrap(), Outcome::Rejected { reason: Rejection::PinIdentityRepairRequired(case), .. } if case==next.case())
        );
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(&mut store, &private, &proof, &[input]);
        assert_eq!(
            crate::pin_repairs::pending_in_view(&store.db)
                .unwrap()
                .len(),
            2,
            "identical replay cannot mint another case"
        );
        let mut choice = decision(&next, true);
        choice.operation = OperationId::from_bytes([242; 16]);
        assert!(matches!(
            store.execute_at(store.token(), &choice, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let mut apply = application(&next);
        apply.operation = OperationId::from_bytes([243; 16]);
        let Command::ApplyPinRepair(command) = &mut apply.command else {
            unreachable!()
        };
        command.decision = choice.operation;
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
        let completed = store
            .inspect_pin_repair(store.token(), next.case())
            .unwrap()
            .unwrap();
        assert!(completed.resolved.as_ref().unwrap().stamp.unwrap() > 1_000_000_000);
        assert_eq!(
            store
                .inspect_pin_repair(store.token(), original.case())
                .unwrap()
                .unwrap(),
            archived
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::PinRepairResolved { .. }
        ));
    }
}

#[test]
fn pin_case_refresh_commits_all_links_new_cases_and_marker_or_none() {
    // Keeps the settle pass off: it witnesses the replacement of an open case by a newer page (M4).
    crate::data::tests::keep_pin_repair_cases();
    for failure in [
        Some(Failure::SyncPinRepair(0)),
        Some(Failure::SyncPinRepair(1)),
        Some(Failure::SyncPinRepairRefresh(0)),
        Some(Failure::SyncPinRepairRefresh(1)),
        Some(Failure::SyncPage(0)),
        Some(Failure::SyncPage(1)),
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let rows = claim_tests::create(&mut store, 2, false, 230);
        let keys: Vec<_> = rows.iter().map(|r| identity(&store, r)).collect();
        let first: Vec<_> = keys
            .iter()
            .map(|k| arrival(1, &pin(k.lineage(), "", "V", 500)))
            .collect();
        drain(&mut store, &private, &proof, &first);
        let original = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        assert_eq!(original.len(), 2);
        let choice = decision(&original[0].record, true);
        store.execute_at(store.token(), &choice, date()).unwrap();
        let original = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        let input: Vec<_> = keys
            .iter()
            .map(|k| arrival(2, &pin(k.lineage(), "", "W", 400)))
            .collect();
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        let (revision, sequence) = header(&store.db).unwrap();
        store.failure = failure;
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(b"refreshed-pin-cases", false, &input),
        );
        assert_eq!(result.is_err(), failure.is_some(), "{failure:?}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        if failure.is_none() || failure == Some(Failure::Commit) {
            assert_eq!(header(&store.db).unwrap(), (revision + 1, sequence + 1));
            assert_eq!(cases.len(), 4);
            assert_eq!(cases.iter().filter(|p| p.is_pending()).count(), 2);
            for old in &original {
                let saved = cases
                    .iter()
                    .find(|p| p.record.case() == old.record.case())
                    .unwrap();
                assert_eq!(saved.record, old.record);
                assert_eq!(saved.decision, old.decision);
                let link = saved.superseded.as_ref().unwrap();
                assert_eq!(link.sequence.get(), sequence + 1);
                assert_eq!(link.revision.get(), revision + 1);
                assert_eq!(
                    cases
                        .iter()
                        .find(|p| p.record.case() == link.successor)
                        .unwrap()
                        .created_sequence,
                    link.sequence
                );
            }
            assert_eq!(
                store
                    .sync_state(store.token())
                    .unwrap()
                    .unwrap()
                    .marker
                    .as_deref(),
                Some(b"refreshed-pin-cases".as_slice())
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
            assert_eq!(cases, original);
        }
    }
}

#[test]
fn pin_case_refresh_keeps_whole_split_and_a_forward_chain_without_churning_on_replay() {
    // Keeps the settle pass off: it witnesses the replacement of an open case by a newer page (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    let rows = claim_tests::create(&mut store, 2, true, 230);
    // Creating at index zero reranks its neighbours, so set up all rows before
    // their repair gate begins protecting the original physical source images.
    let other = claim_tests::create(&mut store, 1, false, 233).remove(0);
    let other_key = identity(&store, &other);
    let keys: Vec<_> = rows.iter().map(|r| identity(&store, r)).collect();
    let input: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            arrival(
                1,
                &pin(
                    k.lineage(),
                    keys[1 - i].lineage(),
                    "original",
                    1_000_000_000,
                ),
            )
        })
        .collect();
    drain(&mut store, &private, &proof, &input);
    let first = crate::pin_repairs::pending_in_view(&store.db)
        .unwrap()
        .remove(0)
        .record;
    let mut latest = first.clone();
    for version in 2..=5 {
        let input: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                arrival(
                    version,
                    &pin(k.lineage(), keys[1 - i].lineage(), "updated", 500),
                )
            })
            .collect();
        let h = drain(&mut store, &private, &proof, &input);
        let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
        assert_eq!(cases.len(), version as usize);
        let active: Vec<_> = cases.iter().filter(|c| c.is_pending()).collect();
        assert_eq!(active.len(), 1);
        assert_eq!(
            active[0].record.component().sources,
            first.component().sources
        );
        assert_eq!(active[0].record.component().pins.len(), 2);
        latest = active[0].record.clone();
        let old = store
            .inspect_pin_repair(store.token(), first.case())
            .unwrap()
            .unwrap();
        assert!(old.superseded.is_some());
        if version == 2 {
            let (attempt, j) = issue(&mut store, &h, &private, 210);
            assert_eq!(j.artifact.record().entries.len(), 1);
            assert_eq!(
                j.artifact.record().entries[0].snapshot.key.identity,
                other_key.encode()
            );
            complete(&mut store, attempt, &j, 1, 1).unwrap();
        }
        // A duplicate, an older field value and unrelated revision changes are
        // not new server-version evidence and cannot create another case.
        drain(&mut store, &private, &proof, &input);
        let older: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                arrival(
                    version - 1,
                    &pin(k.lineage(), keys[1 - i].lineage(), "older", 200),
                )
            })
            .collect();
        drain(&mut store, &private, &proof, &older);
        assert_eq!(
            crate::pin_repairs::pending_in_view(&store.db)
                .unwrap()
                .len(),
            version as usize
        );
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(store.token(), &decision(&latest, true), date())
        .unwrap();
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&latest), date())
            .unwrap(),
        Outcome::PinRepairResolved { .. }
    ));
    assert!(!crate::pin_repairs::has_pending_in_view(&store.db).unwrap());
    assert!(
        crate::data::repairs::load(&store.db, header(&store.db).unwrap().0)
            .unwrap()
            .high_water
            >= 1_000_000_000
    );
    assert_eq!(
        store
            .inspect_pin_repair(store.token(), first.case())
            .unwrap()
            .unwrap()
            .record,
        first
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_case_refresh_rejects_broken_links_rehashed_false_evidence_and_missing_receipts() {
    // Keeps the settle pass off: it witnesses the replacement of an open case by a newer page (M4).
    crate::data::tests::keep_pin_repair_cases();
    use crate::pin_repairs::{self, Record, Superseded};
    use sha2::{Digest, Sha256};
    for corruption in 0..10 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (rows, original) = stage(&mut store, &private, &proof, false);
        let choice = decision(&original, true);
        store.execute_at(store.token(), &choice, date()).unwrap();
        let key = identity(&store, &rows[0]);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(2, &pin(key.lineage(), "", "W", 500))],
        );
        let old = store
            .inspect_pin_repair(store.token(), original.case())
            .unwrap()
            .unwrap();
        let mut link = old.superseded.clone().unwrap();
        let next = store
            .inspect_pin_repair(store.token(), link.successor)
            .unwrap()
            .unwrap();
        let bytes = link.encode(&old.record, old.decision.as_ref());
        assert_eq!(
            Superseded::decode(&bytes).unwrap(),
            (old.record.clone(), old.decision.clone(), link.clone())
        );
        for length in [0, 5, bytes.len() - 1] {
            assert!(Superseded::decode(&bytes[..length]).is_err());
        }
        drop(store);
        drop(control);
        let db = f.connection();
        match corruption {
            0 => {
                db.execute(
                    "DELETE FROM pin_identity_repairs WHERE operation_uuid=?",
                    [link.successor.as_bytes().as_slice()],
                )
                .unwrap();
            }
            1 => {
                link.successor_digest = [0; 32];
            }
            2 => {
                link.sequence =
                    phi_core::ids::StorageSequence::new(link.sequence.get() - 1).unwrap();
            }
            3 => {
                link.revision = StoreRevision::new(link.revision.get() - 1).unwrap();
            }
            4 => {
                link.successor = original.case();
            }
            5 => {
                // Both digests are correct, but the successor has no newer arrival.
                let false_next = Record::new(
                    next.record.store(),
                    next.record.case(),
                    next.record.view(),
                    original.component().clone(),
                    original.evidence().to_vec(),
                )
                .unwrap();
                link.successor_digest = false_next.digest();
                db.execute("UPDATE pin_identity_repairs SET case_record=?,evidence_digest=? WHERE operation_uuid=?", params![false_next.encode(),false_next.digest().as_slice(),link.successor.as_bytes().as_slice()]).unwrap();
            }
            6 => {
                db.execute(
                    "DELETE FROM command_receipts WHERE operation_uuid=?",
                    [choice.operation.as_bytes().as_slice()],
                )
                .unwrap();
            }
            7 => {
                db.execute("UPDATE pin_identity_repairs SET resolution_operation=zeroblob(16) WHERE operation_uuid=?", [original.case().as_bytes().as_slice()]).unwrap();
            }
            8 => {}
            _ => {
                db.execute("UPDATE pin_identity_repairs SET created_sequence=created_sequence-1 WHERE operation_uuid=?", [link.successor.as_bytes().as_slice()]).unwrap();
            }
        }
        let mut bytes = link.encode(&old.record, old.decision.as_ref());
        if corruption == 8 {
            bytes.push(0);
        }
        db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?", params![bytes,Sha256::digest(&bytes).as_slice(),original.case().as_bytes().as_slice()]).unwrap();
        // Exercise the semantic reader directly: a checkpoint digest mismatch
        // alone must not make this corruption coverage pass.
        assert!(
            pin_repairs::pending_in_view(&db).is_err(),
            "corruption {corruption}"
        );
        assert!(
            pin_repairs::read(&db, original.case()).is_err(),
            "corruption {corruption}"
        );
        assert!(
            pin_repairs::has_pending_in_view(&db).is_err(),
            "corruption {corruption}"
        );
        let before = f.scan();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let control_before = control.state().unwrap();
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "corruption {corruption}"
        );
        assert_eq!(control.state().unwrap(), control_before);
        assert_eq!(f.scan(), before);
    }
}

/// Slice S3 (the coordinator's ruling D2, 2026-11-25; was
/// `pin_case_refresh_cleanup_waits_for_current_case_and_keeps_history_after_application`):
/// the retirement no longer waits for the current case of a refreshed chain.
/// It ends it (status 6) and keeps the superseded original with its decision,
/// every row and the clock's high water; the mount after it opens and the
/// original decision's receipt still replays.
#[test]
fn pin_case_refresh_cleanup_ends_the_current_case_and_keeps_history() {
    // Keeps the settle pass off: it witnesses the replacement of an open case by a newer page (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (rows, original) = stage(&mut store, &private, &proof, false);
    let old_choice = decision(&original, true);
    let old_outcome = store
        .execute_at(store.token(), &old_choice, date())
        .unwrap();
    let key = identity(&store, &rows[0]);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &pin(key.lineage(), "", "W", 800_000_000))],
    );
    let cases = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    let current = &cases.iter().find(|p| p.is_pending()).unwrap().record;
    let mut stale_choice = old_choice.clone();
    stale_choice.operation = OperationId::from_bytes([244; 16]);
    assert!(
        matches!(store.execute_at(store.token(), &stale_choice, date()).unwrap(), Outcome::Rejected {reason: Rejection::PinIdentityRepairRequired(id), ..} if id==current.case())
    );
    let cleanup = OperationId::from_bytes([245; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            crate::data::cleanup::Mode::Reconfigure,
        )
        .unwrap();
    crate::data::tests::cleanup_tests::quiesce(&mut store, cleanup);
    let rows_before: Vec<(String, String)> = store
        .db
        .prepare("SELECT local_id,title FROM tab_rows WHERE row_kind=3 ORDER BY local_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    let history = crate::pin_repairs::pending_in_view(&store.db).unwrap();
    assert!(!crate::pin_repairs::has_pending_in_view(&store.db).unwrap());
    let ended = history
        .iter()
        .find(|p| p.record.case() == current.case())
        .unwrap();
    assert!(ended.ended.is_some() && ended.decision.is_none());
    let original_now = history
        .iter()
        .find(|p| p.record.case() == original.case())
        .unwrap();
    assert!(original_now.superseded.is_some() && original_now.decision.is_some());
    let rows_after: Vec<(String, String)> = store
        .db
        .prepare("SELECT local_id,title FROM tab_rows WHERE row_kind=3 ORDER BY local_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows_after, rows_before, "every row kept");
    assert!(
        crate::data::repairs::load(&store.db, header(&store.db).unwrap().0)
            .unwrap()
            .high_water
            >= 1_000_000_000
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .execute_at(store.token(), &old_choice, date())
            .unwrap(),
        old_outcome
    );
    assert_eq!(
        crate::pin_repairs::pending_in_view(&store.db).unwrap(),
        history
    );
}
