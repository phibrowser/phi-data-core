//! Whole-conversion acceptance for recorded local scope choices.
use super::*;

#[test]
fn recorded_scope_choices_apply_all_rows_and_actual_scope_once_with_unchanged_sources() {
    for keep in [false, true] {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 201);
        let original = images(&store);
        let record = capture(&mut store);
        let decision_request = decide(&record, 210, keep);
        let receipt = store
            .execute_at(store.token(), &decision_request, date())
            .unwrap();
        let saved = store
            .inspect_pin_scope_repair(store.token(), record.case)
            .unwrap()
            .unwrap()
            .decision
            .unwrap();
        let apply = application(&choice, &chosen, 212);
        let before_high = store.control.state().unwrap().high_water;
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(
            (state.actual, state.desired, state.generation.get()),
            (
                Scope::App,
                Scope::App,
                record.pending.intent.generation.get() + 1
            )
        );
        assert!(state.pending.is_none());
        let after = images(&store);
        for (id, old) in &original {
            assert_eq!(after[id], *old);
        }
        assert_eq!(after.len(), original.len() + saved.plan.created().len());
        for pin in saved.plan.created() {
            let row = store.db.query_row("SELECT pin_owner_kind,pin_owner_id,pin_lineage,content_stamp,content_edited_at,created_at FROM tab_rows WHERE local_id=?",[pin.row.as_str()],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,i64>(3)?,r.get::<_,Vec<u8>>(4)?,r.get::<_,Vec<u8>>(5)?))).unwrap();
            assert_eq!((row.0, row.1.as_str()), (0, ""));
            assert_eq!(row.2, pin.identity.lineage.as_str().as_bytes());
            assert!(row.3 > before_high);
            let old =
                pin_evidence::decode_original(&original[pin.contribution.source.as_str()].original)
                    .unwrap();
            let new = pin_evidence::decode_original(&after[pin.row.as_str()].original).unwrap();
            // Physical asset IDs follow the clone; both panes' payloads survive.
            assert_eq!(new.assets().len(), old.assets().len());
            for (a, b) in old.assets().iter().zip(new.assets()) {
                assert_eq!(
                    a.iter()
                        .skip(1)
                        .map(|c| (c.id(), c.value()))
                        .collect::<Vec<_>>(),
                    b.iter()
                        .skip(1)
                        .map(|c| (c.id(), c.value()))
                        .collect::<Vec<_>>()
                );
            }
        }
        let committed = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), committed);
        assert_eq!(
            store
                .receipt(store.token(), decision_request.operation)
                .unwrap(),
            Some(receipt.clone())
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(
            store
                .execute_at(store.token(), &decision_request, date())
                .unwrap(),
            receipt
        );
        assert!(
            !store
                .inspect_pin_scope_repair(store.token(), record.case)
                .unwrap()
                .unwrap()
                .current
        );
        assert_eq!(images(&store), after);
    }
}

#[test]
fn scope_application_uses_only_the_latest_complete_case_decision() {
    let f = ambiguous_compared();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, chosen) = choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    store
        .execute_at(store.token(), &decide(&record, 210, true), date())
        .unwrap();
    let tx = store.db.transaction().unwrap();
    tx.execute("UPDATE store_meta SET view_revision=view_revision+1,storage_commit_sequence=storage_commit_sequence+1",[]).unwrap();
    tx.execute("UPDATE tab_rows SET override_title='new physical evidence',revision=(SELECT view_revision FROM store_meta) WHERE local_id='other-pin'",[]).unwrap();
    tx.commit().unwrap();
    let before = physical(&store.db);
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&choice, &chosen, 212), date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::ScopeApplicationBlocked,
            ..
        }
    ));
    assert_eq!(physical(&store.db), before);
    let fresh = capture(&mut store);
    assert_ne!(fresh.case, record.case);
    assert!(fresh.decision.is_none());
    store
        .execute_at(store.token(), &decide(&fresh, 214, false), date())
        .unwrap();
    assert!(matches!(
        store
            .execute_at(store.token(), &application(&choice, &chosen, 215), date())
            .unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(images(&store).len(), 2);
}

#[test]
fn scope_repair_keeps_unaffected_native_candidates_and_preserves_local_unknown_fields() {
    let f = ambiguous();
    copy(
        &f.connection(),
        "unaffected",
        "unaffected",
        1,
        Some("Default"),
    );
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, chosen) = choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    assert_eq!(record.contributions.len(), 2);
    assert_eq!(record.staging.candidates.len(), 2);
    let candidate = record
        .staging
        .candidates
        .iter()
        .position(|c| c.lineage.as_str() == "unaffected")
        .unwrap();
    let native =
        phi_core::ids::generate_local_tab_id(store.token.store, choice.operation, candidate as u64);
    store
        .execute_at(store.token(), &decide(&record, 210, true), date())
        .unwrap();
    let saved = store
        .inspect_pin_scope_repair(store.token(), record.case)
        .unwrap()
        .unwrap()
        .decision
        .unwrap();
    store
        .execute_at(store.token(), &application(&choice, &chosen, 212), date())
        .unwrap();
    let after = images(&store);
    assert_eq!(after.len(), 6);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                [native.as_str()],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        b"unaffected"
    );
    assert!(
        crate::data::scope_conversion::origins(&store.db)
            .unwrap()
            .is_empty()
    );
    for pin in saved.plan.created() {
        let intent = store
            .db
            .query_row(
                "SELECT content_intent FROM tab_rows WHERE local_id=?",
                [pin.row.as_str()],
                |r| r.get::<_, crate::values::ContentIntentValue>(0),
            )
            .unwrap()
            .0;
        assert_eq!(
            intent
                .get(phi_core::local_intent::Field::Title)
                .unwrap()
                .unknown,
            vec![0x78, 9]
        );
        assert_eq!(
            intent
                .get(phi_core::local_intent::Field::Url)
                .unwrap()
                .unknown,
            vec![0x78, 8]
        );
    }
    let inspected = store
        .inspect_pin_scope_repair(store.token(), record.case)
        .unwrap()
        .unwrap();
    assert!(!inspected.current);
    let completion = inspected.completion.unwrap();
    assert_eq!(completion.operation, OperationId::from_bytes([212; 16]));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT format_version FROM lifecycle_journals WHERE kind=35",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    // A v10 body applying a source-v7 case, in the A27 order wrapper.
    assert_eq!(crate::data::tests::scope_formats(&store.db), (22, 10));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn completed_scope_case_requires_exact_source_decision_completion_and_receipts_in_both_directions()
{
    for sql in [
        "DELETE FROM lifecycle_journals WHERE kind=31",
        "DELETE FROM lifecycle_journals WHERE kind=35",
        "DELETE FROM lifecycle_journals WHERE kind=36",
        "UPDATE lifecycle_journals SET stage=1 WHERE kind=35",
        "UPDATE lifecycle_journals SET format_version=1 WHERE kind=35",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence || x'00' AS BLOB) WHERE kind=35",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=35",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence || x'00' AS BLOB) WHERE kind=31",
        "UPDATE lifecycle_journals SET target_identity=zeroblob(16) WHERE kind=31",
        "DELETE FROM command_receipts WHERE operation_uuid=x'c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9'",
        "DELETE FROM command_receipts WHERE operation_uuid=x'd2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2'",
        "DELETE FROM command_receipts WHERE operation_uuid=x'd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4'",
    ] {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 201);
        let record = capture(&mut store);
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap();
        assert!(matches!(
            store
                .execute_at(store.token(), &application(&choice, &chosen, 212), date())
                .unwrap(),
            Outcome::Changed(_)
        ));
        assert!(store.db.execute(sql, []).unwrap() > 0, "{sql}");
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
    }
}

#[test]
fn whole_scope_repair_failure_rolls_back_rows_assets_scope_case_history_and_apply_receipt() {
    let mut tested = 0;
    for failure in [
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::PinScopeRepairCompletion,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..20).map(Failure::PinScope))
    {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 201);
        let record = capture(&mut store);
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap();
        let apply = application(&choice, &chosen, 212);
        let before = f.scan();
        let old = store
            .inspect_pin_scope_repair(store.token(), record.case)
            .unwrap();
        store.failure = Some(failure);
        let result = store.execute_at(store.token(), &apply, date());
        let finished = matches!(failure, Failure::PinScope(_)) && result.is_ok();
        if failure == Failure::Commit {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        } else if !finished {
            assert!(
                matches!(result, Err(Error::Storage(_))),
                "{failure:?}: {result:?}"
            );
            assert_eq!(f.scan(), before, "{failure:?}");
            assert_eq!(
                store
                    .inspect_pin_scope_repair(store.token(), record.case)
                    .unwrap(),
                old
            );
            assert_eq!(store.receipt(store.token(), apply.operation).unwrap(), None);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert!(
            store
                .inspect_pin_scope_repair(store.token(), record.case)
                .unwrap()
                .unwrap()
                .completion
                .is_some()
        );
        tested += 1;
        if finished {
            break;
        }
    }
    assert!(tested >= 17);
}

#[test]
fn scope_repair_explicit_pairs_and_unpairing_preserve_all_original_split_components() {
    use phi_core::pins::scope::repair::Action;
    for mode in 0..3 {
        let f = ambiguous();
        let db = f.connection();
        copy(&db, "peer-a", "peer", 1, Some("Default"));
        copy(&db, "peer-b", "peer", 1, Some("Other"));
        db.execute("UPDATE tab_rows SET split_partner=CASE local_id WHEN 'pin-a' THEN 'peer-a' WHEN 'peer-a' THEN 'pin-a' WHEN 'other-pin' THEN 'peer-b' ELSE 'other-pin' END WHERE row_kind=3", []).unwrap();
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 201);
        let record = capture(&mut store);
        assert_eq!(record.contributions.len(), 4);
        let original = images(&store);
        let mut request = decide(&record, 210, true);
        let Command::RecordPinRepairDecision(decision) = &mut request.command else {
            panic!()
        };
        for choice in &mut decision.choices {
            let name = choice.contribution.source.as_str();
            let peer = match name {
                "pin-a" => "peer-a",
                "peer-a" => "pin-a",
                "other-pin" => "peer-b",
                "peer-b" => "other-pin",
                _ => panic!(),
            };
            choice.action = if mode == 2 && matches!(name, "other-pin" | "peer-b") {
                Action::Archive
            } else {
                Action::KeepNew {
                    partner: (mode != 1).then(|| {
                        record
                            .contributions
                            .iter()
                            .find(|c| c.source.as_str() == peer)
                            .unwrap()
                            .clone()
                    }),
                }
            };
        }
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
        let saved = store
            .inspect_pin_scope_repair(store.token(), record.case)
            .unwrap()
            .unwrap()
            .decision
            .unwrap();
        let apply = application(&choice, &chosen, 212);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let after = images(&store);
        assert_eq!(saved.plan.created().len(), if mode == 2 { 2 } else { 4 });
        for (id, old) in &original {
            assert_eq!(&after[id], old);
        }
        for pin in saved.plan.created() {
            let partner: Option<String> = store
                .db
                .query_row(
                    "SELECT split_partner FROM tab_rows WHERE local_id=?",
                    [pin.row.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                partner.as_deref(),
                pin.partner.as_ref().map(LocalTabId::as_str)
            );
            if let Some(partner) = partner {
                assert!(!original.contains_key(&partner));
                let reverse: String = store
                    .db
                    .query_row(
                        "SELECT split_partner FROM tab_rows WHERE local_id=?",
                        [partner],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(reverse, pin.row.as_str());
            }
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(images(&store), after);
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
fn scope_apply_crash_child() {
    let Ok(dir) = std::env::var("PHI_SCOPE_APPLY_CRASH_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_SCOPE_APPLY_CRASH_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &dir.join("data.sqlite")).unwrap();
    let record = capture(&mut store);
    let apply = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([212; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: record.pending.operation,
            desired_revision: record.pending.revision,
        }),
    };
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(77) }))
            .unwrap();
    }
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    std::process::exit(78);
}

#[test]
fn scope_apply_process_exit_commits_rows_claims_case_completion_history_and_receipt_together() {
    for phase in ["uncommitted", "committed"] {
        let f = ambiguous();
        let (record, apply, before) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (choice, chosen) = choose(&mut store, Scope::App, 201);
            let record = capture(&mut store);
            assert!(matches!(
                store
                    .execute_at(store.token(), &decide(&record, 210, true), date())
                    .unwrap(),
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            (record, application(&choice, &chosen, 212), f.scan())
        };
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "data::tests::pins::scope::conversion::scope_repairs::application_tests::scope_apply_crash_child", "--nocapture"])
            .env("PHI_SCOPE_APPLY_CRASH_DIR", &f.dir).env("PHI_SCOPE_APPLY_CRASH_PHASE", phase).output().unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 78 } else { 77 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan().digest(), before.digest());
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let inspection = store
            .inspect_pin_scope_repair(store.token(), record.case)
            .unwrap()
            .unwrap();
        assert_eq!(inspection.completion.is_some(), phase == "committed");
        assert_eq!(
            store
                .receipt(store.token(), apply.operation)
                .unwrap()
                .is_some(),
            phase == "committed"
        );
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(outcome, Outcome::Changed(_)));
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
        assert_eq!(f.scan(), after);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=31",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        // A source-v7 case applied as v22 around v10 (A27 order).
        assert_eq!(
            crate::data::tests::scope_formats(&store.db),
            (22, 10),
            "{phase}"
        );
    }
}

#[test]
fn follower_discovers_deduplicates_and_completes_the_current_whole_scope_case_after_restart() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let f = ambiguous_compared();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::App, 201);
    let before = physical(&store.db);
    let high = store.control.state().unwrap().high_water;
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::RepairRequired {
        case,
        evidence_digest,
    } = progress
    else {
        panic!("{progress:?}")
    };
    let snapshot = f.scan();
    assert_eq!(physical(&store.db), before);
    assert_eq!(store.control.state().unwrap().high_water, high);
    // Review G2-F4: later Wakes wait on the reported case without a prompt.
    for time in [0, 10, 5000] {
        let wait = store
            .follow_pin_scope_at(store.token(), time, Trigger::Wake, Some(date()))
            .unwrap();
        assert!(
            matches!(&wait, Progress::Waiting(w) if w.dependencies.contains(&crate::data::pin_scope::follower::Dependency::IdentityRepair { case: Some(case) })),
            "{wait:?}"
        );
        assert_eq!(f.scan(), snapshot);
    }
    let record = store
        .inspect_pin_scope_repair(store.token(), case)
        .unwrap()
        .unwrap();
    assert_eq!(record.digest, evidence_digest);
    assert!(matches!(
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Progress::Applied {
        operation,
        revision,
    } = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        store.receipt(store.token(), operation).unwrap(),
        Some(Outcome::Changed(revision))
    );
    assert_eq!(
        store
            .inspect_pin_scope_repair(store.token(), case)
            .unwrap()
            .unwrap()
            .completion
            .unwrap()
            .operation,
        operation
    );
    let snapshot = f.scan();
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Stable
    );
    assert_eq!(f.scan(), snapshot);
}

#[test]
fn scope_repair_preserves_closed_source_claim_and_original_projection_unknowns() {
    let f = wire_scope::closed_fixture(1, false);
    let db = f.connection();
    db.execute(
        "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    copy(&db, "other-pin", "Legacy-ǅ", 0, Some("Other"));
    db.execute(
        "UPDATE tab_rows SET override_title='local alternate' WHERE local_id='other-pin'",
        [],
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, chosen) = choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    let before = images(&store);
    let cursors = wire_scope::saved_cursors(&store.db);
    let payload: Vec<u8> = store
        .db
        .query_row(
            "SELECT reconciled_payload FROM entity_cursors WHERE kind=4 AND local_claim='pin-a'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(matches!(
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let saved = store
        .inspect_pin_scope_repair(store.token(), record.case)
        .unwrap()
        .unwrap()
        .decision
        .unwrap();
    let apply = application(&choice, &chosen, 212);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(wire_scope::saved_cursors(&store.db), cursors);
    let after = images(&store);
    for (id, old) in &before {
        assert_eq!(&after[id], old);
    }
    let pin = saved
        .plan
        .created()
        .iter()
        .find(|p| p.contribution.source.as_str() == "pin-a")
        .unwrap();
    let mut expected = wire::PhiEntity::decode(&payload).unwrap();
    let Some(wire::EntityKind::PinTab(p)) = &mut expected.kind else {
        panic!()
    };
    p.pin_uuid = pin.identity.lineage.as_str().into();
    let seed: crate::values::PinSeedValue = store
        .db
        .query_row(
            "SELECT pin_projection_seed FROM tab_rows WHERE local_id=?",
            [pin.row.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(seed.0.entity().encode(), expected.encode());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=4 AND local_claim=?",
                [pin.row.as_str()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(wire_scope::saved_cursors(&store.db), cursors);
    assert_eq!(images(&store), after);
}

#[test]
fn scope_repair_retains_only_genuine_positive_native_allocation_origins() {
    let f = ambiguous();
    let db = f.connection();
    copy(&db, "native-a", "unaffected", 1, Some("Default"));
    copy(&db, "native-b", "unaffected", 1, Some("Other"));
    let mut value = intents(&db);
    value
        .edit(Field::Title, "second native variant".into(), 81, None)
        .unwrap();
    db.execute("UPDATE tab_rows SET title='second native variant',content_stamp=81,content_intent=? WHERE local_id='native-b'",[ContentIntentValue(value)]).unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, chosen) = choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    assert_eq!(record.contributions.len(), 2);
    assert!(matches!(
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let saved = store
        .inspect_pin_scope_repair(store.token(), record.case)
        .unwrap()
        .unwrap()
        .decision
        .unwrap();
    let apply = application(&choice, &chosen, 212);
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let origins = crate::data::scope_conversion::origins(&store.db).unwrap();
    assert_eq!(origins.len(), 1);
    assert_eq!(origins[0].base.as_str(), "unaffected");
    assert_eq!(origins[0].ordinal, 1);
    assert_eq!(origins[0].source.as_str(), "native-b");
    assert!(saved.plan.created().iter().all(|p| p.row != origins[0].row));
    let physical: Vec<u8> = store
        .db
        .query_row(
            "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
            [origins[0].row.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(physical, origins[0].target.as_str().as_bytes());
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        crate::data::scope_conversion::origins(&store.db).unwrap(),
        origins
    );
}

#[test]
fn follower_case_capture_failure_retries_or_fences_unknown_commit_without_partial_rows() {
    use crate::data::pin_scope::follower::{Failure as FollowFailure, Progress, Trigger};
    for failure in [
        Failure::PinScopeRepairJournal,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = ambiguous_compared();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        choose(&mut store, Scope::App, 201);
        let before = f.scan();
        let rows = physical(&store.db);
        store.failure = Some(failure);
        let result = store.follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()));
        if failure == Failure::Commit {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
            assert_eq!(
                store.follow_pin_scope_at(store.token(), 5000, Trigger::Wake, Some(date())),
                Err(Error::Fenced)
            );
        } else {
            assert!(
                matches!(result,Ok(Progress::Waiting(w)) if w.failure == FollowFailure::Storage(None) && w.attempts == 1)
            );
            assert_eq!(f.scan(), before);
        }
        assert_eq!(physical(&store.db), rows);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        if failure == Failure::Commit {
            // Review G2-F4: the case committed before the unknown outcome, so a
            // Wake waits on it; mount recovery asks with ExplicitRetry.
            assert!(
                matches!(&progress, Progress::Waiting(w) if w.dependencies.iter().any(|d| matches!(d, crate::data::pin_scope::follower::Dependency::IdentityRepair { case: Some(_) }))),
                "{progress:?}"
            );
            assert!(matches!(
                store
                    .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
                    .unwrap(),
                Progress::RepairRequired { .. }
            ));
        } else {
            assert!(
                matches!(progress, Progress::RepairRequired { .. }),
                "{progress:?}"
            );
        }
        assert_eq!(count(&store), 1);
        assert_eq!(physical(&store.db), rows);
    }
}

#[test]
fn oversized_recorded_scope_choices_wait_without_another_decision_prompt_or_clock_reservation() {
    use crate::data::pin_scope::follower::{Failure as FollowFailure, Progress, Trigger};
    let f = ambiguous();
    f.connection()
        .execute("UPDATE tab_assets SET bytes=zeroblob(3145728)", [])
        .unwrap();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    assert!(matches!(
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let before = f.scan();
    let high = store.control.state().unwrap().high_water;
    for now in [0, 5000] {
        let progress = store
            .follow_pin_scope_at(store.token(), now, Trigger::Wake, Some(date()))
            .unwrap();
        // A size refusal is classified as `RequestSize` before any coarse
        // mapping observation (owner decision 2026-10-31, review G2-F3).
        assert!(
            matches!(&progress,Progress::Waiting(w) if w.failure == FollowFailure::Blocked(Rejection::ScopeApplicationBlocked) && w.dependencies == [crate::data::pin_scope::follower::Dependency::RequestSize]),
            "{progress:?}"
        );
        assert_eq!(f.scan(), before);
        assert_eq!(store.control.state().unwrap().high_water, high);
        assert_eq!(count(&store), 1);
    }
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    let retained = store
        .inspect_pin_scope_repair(store.token(), record.case)
        .unwrap()
        .unwrap();
    assert!(retained.current && retained.decision.is_some() && retained.completion.is_none());
}

/// R-g5-1 (acceptor's ruling 2026-11-04): a size refusal anywhere in scope
/// planning, including the source capture itself, is classified as
/// `RequestSize` first. Two Pin assets of N MiB each, a recorded choice to App,
/// no decision. At 3 MiB the source fits and the recorded case waits with its
/// coarse observation; at 6 MiB the staged expansion is refused for size; at 9
/// and 17 MiB the source capture itself is over the 16 MiB budget and no case
/// can be recorded (before this fix the follower reported `OwnerMapping`).
/// After the capture nothing is written, no clock is reserved, `ExplicitRetry`
/// and a reopen report the same category, and Cancel exits.
#[test]
fn an_over_budget_scope_source_waits_on_request_size_first_and_cancel_exits() {
    use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};
    for mib in [3usize, 6, 9, 17] {
        let f = ambiguous_compared();
        f.connection()
            .execute(
                &format!("UPDATE tab_assets SET bytes=zeroblob({})", mib << 20),
                [],
            )
            .unwrap();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (choice, chosen) = choose(&mut store, Scope::App, 201);
        let cases = |store: &Store<'_, '_>| count(store);
        let over_source = mib >= 9;
        // As in the reviewer's table: the case capture records an undecided
        // case when the source fits and nothing when the source is over budget.
        let captured = store.capture_pin_scope_repair(store.token()).unwrap();
        assert_eq!(captured.is_some(), !over_source, "{mib} MiB");
        assert_eq!(cases(&store), i64::from(!over_source), "{mib} MiB");
        let expected = |deps: &[Dependency]| match mib {
            3 => matches!(
                deps,
                [
                    Dependency::IdentityRepair { case: Some(_) },
                    Dependency::OwnerMapping
                ]
            ),
            _ => deps == [Dependency::RequestSize],
        };
        let observed = |store: &mut Store<'_, '_>, now: u64, trigger: Trigger| {
            let progress = store
                .follow_pin_scope_at(store.token(), now, trigger, Some(date()))
                .unwrap();
            assert!(
                matches!(&progress, Progress::Waiting(w) if expected(&w.dependencies)),
                "{mib} MiB {trigger:?}: {progress:?}"
            );
        };
        let before = f.scan();
        let high = store.control.state().unwrap().high_water;
        observed(&mut store, 0, Trigger::Wake);
        observed(&mut store, 5000, Trigger::Wake);
        // ExplicitRetry reports an undecided case again (RepairRequired); an
        // over-budget source has no case and reports the same category.
        if over_source {
            observed(&mut store, 10_000, Trigger::ExplicitRetry);
        }
        assert_eq!(f.scan(), before, "{mib} MiB: nothing is written");
        assert_eq!(store.control.state().unwrap().high_water, high, "{mib} MiB");
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        observed(&mut store, 0, Trigger::Wake);
        if over_source {
            observed(&mut store, 5000, Trigger::ExplicitRetry);
        }
        assert_eq!(
            f.scan(),
            before,
            "{mib} MiB: nothing is written after reopen"
        );
        assert_eq!(store.control.state().unwrap().high_water, high, "{mib} MiB");
        let cancel = Request {
            operation: OperationId::from_bytes([0xcc; 16]),
            store: store.token.store,
            expected_revision: None,
            command: Command::CancelPinScope(phi_core::pins::scope::CancelScope {
                transition: choice.operation,
                desired_revision: chosen.revision(),
            }),
        };
        store.execute_at(store.token(), &cancel, date()).unwrap();
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert!(state.pending.is_none(), "{mib} MiB: Cancel exits");
    }
}
