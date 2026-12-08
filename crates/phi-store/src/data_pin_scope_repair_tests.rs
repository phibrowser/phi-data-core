#[path = "data_pin_scope_repair_application_tests.rs"]
mod application_tests;
#[path = "data_pin_scope_choice_history_tests.rs"]
pub(in crate::data::tests) mod choice_history_tests;
#[path = "data_pin_scope_order_repair_tests.rs"]
mod order_tests;
#[path = "data_pin_scope_retained_repair_tests.rs"]
pub(in crate::data::tests) mod retained_tests;
use super::*;
pub(in crate::data::tests) fn ambiguous() -> Fixture {
    let f = fixture(1);
    let db = f.connection();
    db.execute(
        "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    copy(
        &db,
        "other-pin",
        "00000000-0000-0000-0000-000000000000",
        0,
        Some("Other"),
    );
    db.execute(
        "UPDATE tab_rows SET override_title='distinct local data' WHERE local_id='other-pin'",
        [],
    )
    .unwrap();
    f
}
/// [`ambiguous`] with a difference that the merge rule of kind-31 v23 still
/// compares (slice 4b): the bookmark-only secondary title. Since v23 merges
/// an override title as device data, a witness that applies or follows
/// without a decision needs this trigger to reach its case. The frozen proof
/// bytes keep [`ambiguous`].
pub(in crate::data::tests) fn ambiguous_compared() -> Fixture {
    let f = ambiguous();
    let db = f.connection();
    db.execute(
        "UPDATE tab_rows SET override_title=(SELECT override_title FROM tab_rows WHERE local_id='pin-a'),secondary_title='distinct local data' WHERE local_id='other-pin'",
        [],
    )
    .unwrap();
    f
}
pub(in crate::data::tests) fn capture(
    store: &mut Store<'_, '_>,
) -> crate::data::pin_scope::RepairInspection {
    store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap()
}
fn count(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM lifecycle_journals WHERE kind=35",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
#[test]
fn scope_repair_source_is_durable_without_converting_rows_claims_or_reserving_a_clock() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::App, 201);
    let before = physical(&store.db);
    let scope = store.inspect_pin_scope(store.token()).unwrap();
    let high = store.control.state().unwrap().high_water;
    let head = header(&store.db).unwrap();
    let record = capture(&mut store);
    assert!(record.current);
    assert_eq!(record.sources.len(), 2);
    assert_eq!(
        record.originals,
        images(&store)
            .into_values()
            .map(|i| i.original)
            .collect::<Vec<_>>()
    );
    assert_eq!(record.contributions.len(), 2);
    assert_eq!(record.members, vec![0]);
    assert_eq!(record.staging.candidates[0].owner, Owner::App);
    assert!(
        record
            .rows
            .iter()
            .all(|r| matches!(r.row.owner, Owner::Profile(_)))
    );
    assert_eq!(header(&store.db).unwrap(), (head.0 + 1, head.1 + 1));
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
    assert_eq!(physical(&store.db), before);
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert_eq!(store.receipt(store.token(), record.case).unwrap(), None);
    let captured = f.scan();
    for _ in 0..3 {
        assert_eq!(capture(&mut store), record);
    }
    assert_eq!(f.scan(), captured);
    let old = store.token();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.inspect_pin_scope_repair(old, record.case),
        Err(Error::StaleSession)
    );
    assert_eq!(
        store
            .inspect_pin_scope_repair(store.token(), record.case)
            .unwrap(),
        Some(record.clone())
    );
    assert_eq!(capture(&mut store), record);
    assert_eq!(f.scan(), captured);
}
#[test]
fn unrelated_command_does_not_replace_a_scope_case_and_cancellation_keeps_it_historical() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    let mut rename = request(202, "unrelated bookmark");
    rename.expected_revision = None;
    assert!(matches!(
        store.execute_at(store.token(), &rename, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let head = header(&store.db).unwrap();
    assert_eq!(capture(&mut store), record);
    assert_eq!(header(&store.db).unwrap(), head);
    assert_eq!(count(&store), 1);
    let cancel = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([203; 16]),
        expected_revision: None,
        command: Command::CancelPinScope(CancelScope {
            transition: record.pending.operation,
            desired_revision: record.pending.revision,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &cancel, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert!(
        store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .is_none()
    );
    let history = store
        .inspect_pin_scope_repair(store.token(), record.case)
        .unwrap()
        .unwrap();
    assert!(!history.current);
    assert_eq!(history.digest, record.digest);
    choose(&mut store, Scope::App, 204);
    let next = capture(&mut store);
    assert_ne!(next.case, record.case);
    assert!(next.current);
    assert_eq!(count(&store), 2);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        !store
            .inspect_pin_scope_repair(store.token(), record.case)
            .unwrap()
            .unwrap()
            .current
    );
    assert!(
        store
            .inspect_pin_scope_repair(store.token(), next.case)
            .unwrap()
            .unwrap()
            .current
    );
}
#[test]
fn changed_source_supersedes_the_whole_case_and_never_reactivates_older_choices() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::App, 201);
    let old = capture(&mut store);
    // Simulate a later serialized physical materializer using synthetic rows.
    // Original command paths remain blocked while scope is pending.
    for title in ["new retained source", "distinct local data"] {
        let tx = store.db.transaction().unwrap();
        tx.execute("UPDATE store_meta SET view_revision=view_revision+1,storage_commit_sequence=storage_commit_sequence+1",[]).unwrap();
        tx.execute("UPDATE tab_rows SET override_title=?,revision=(SELECT view_revision FROM store_meta) WHERE local_id='other-pin'",[title]).unwrap();
        tx.commit().unwrap();
        assert!(
            !store
                .inspect_pin_scope_repair(store.token(), old.case)
                .unwrap()
                .unwrap()
                .current
        );
        let next = capture(&mut store);
        assert_ne!(next.case, old.case);
        assert_ne!(next.digest, old.digest);
        assert!(next.current);
    }
    assert_eq!(count(&store), 3);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        !store
            .inspect_pin_scope_repair(store.token(), old.case)
            .unwrap()
            .unwrap()
            .current
    );
}
#[test]
fn scope_case_write_failure_rolls_back_and_unknown_commit_recovers_one_immutable_record() {
    for failure in [
        Failure::PinScopeRepairJournal,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        choose(&mut store, Scope::App, 201);
        let before = f.scan();
        store.failure = Some(failure);
        let result = store.capture_pin_scope_repair(store.token());
        if failure == Failure::Commit {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
            assert_eq!(
                store.capture_pin_scope_repair(store.token()),
                Err(Error::Fenced)
            );
        } else {
            assert!(matches!(result, Err(Error::Storage(_))), "{result:?}");
            assert_eq!(f.scan(), before);
            assert_eq!(count(&store), 0);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let record = capture(&mut store);
        assert_eq!(count(&store), 1);
        assert_eq!(capture(&mut store), record);
    }
}
#[test]
fn malformed_scope_case_or_missing_choice_evidence_is_refused_on_reopen() {
    for sql in [
        "UPDATE lifecycle_journals SET evidence=CAST(evidence || x'00' AS BLOB) WHERE kind=35",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=35",
        "UPDATE lifecycle_journals SET expected_revision=expected_revision+1 WHERE kind=35",
        "UPDATE lifecycle_journals SET target_identity=zeroblob(16) WHERE kind=35",
        "UPDATE lifecycle_journals SET format_version=2 WHERE kind=35",
        "DELETE FROM command_receipts",
    ] {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        choose(&mut store, Scope::App, 201);
        capture(&mut store);
        store.db.execute(sql, []).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
    }
}
#[test]
fn healthy_scope_has_no_repair_case_or_write() {
    let f = fixture(0);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::Profile, 201);
    let before = f.scan();
    assert!(
        store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .is_none()
    );
    assert_eq!(f.scan(), before);
    assert_eq!(count(&store), 0);
}

#[test]
fn scope_case_protects_unmapped_owners_but_allows_replacing_the_pending_choice() {
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    let gates = crate::data::repairs::load(&store.db, header(&store.db).unwrap().0).unwrap();
    assert_eq!(gates.local_profile_owner("Other"), Some(record.case));
    assert_eq!(gates.local_profile_owner("Default"), Some(record.case));
    assert_eq!(gates.local_profile_owner("unrelated"), None);
    // Replacing a desired choice supersedes the case. It is not a physical
    // conversion and must not become trapped behind its own source gates.
    choose(&mut store, Scope::Space, 202);
    assert!(
        !store
            .inspect_pin_scope_repair(store.token(), record.case)
            .unwrap()
            .unwrap()
            .current
    );
    let gates = crate::data::repairs::load(&store.db, header(&store.db).unwrap().0).unwrap();
    assert_eq!(gates.local_profile_owner("Other"), None);
}

pub(in crate::data::tests) fn decide(
    record: &crate::data::pin_scope::RepairInspection,
    operation: u8,
    keep: bool,
) -> Request {
    use phi_core::pins::scope::repair::{Action, Choice, Decision};
    Request {
        store: StoreId::from_bytes([2; 16]),
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(Decision {
            case: record.case,
            evidence_digest: record.digest,
            generation: record.pending.intent.generation,
            sources: record.sources.clone(),
            choices: record
                .contributions
                .iter()
                .cloned()
                .map(|contribution| Choice {
                    contribution,
                    action: if keep {
                        Action::KeepNew { partner: None }
                    } else {
                        Action::Archive
                    },
                })
                .collect(),
        }),
    }
}
#[test]
fn scope_decision_commits_only_choices_with_an_exact_replayable_receipt_and_owner_reservations() {
    for keep in [false, true] {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        choose(&mut store, Scope::App, 201);
        let record = capture(&mut store);
        let before = physical(&store.db);
        let scope = store.inspect_pin_scope(store.token()).unwrap();
        let high = store.control.state().unwrap().high_water;
        let request = decide(&record, 210, keep);
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(
            matches!(result,Outcome::PinRepairDecisionRecorded {case,..} if case==record.case),
            "{result:?}"
        );
        assert_eq!(
            store.receipt(store.token(), request.operation).unwrap(),
            Some(result.clone())
        );
        assert_eq!(physical(&store.db), before);
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), scope);
        assert_eq!(store.control.state().unwrap().high_water, high);
        let inspected = store
            .inspect_pin_scope_repair(store.token(), record.case)
            .unwrap()
            .unwrap();
        assert!(inspected.current);
        let saved = inspected.decision.as_ref().unwrap();
        assert_eq!(saved.plan.operation(), request.operation);
        assert_eq!(saved.plan.created().len(), if keep { 2 } else { 0 });
        let gates = crate::data::repairs::load(&store.db, header(&store.db).unwrap().0).unwrap();
        for pin in saved.plan.created() {
            assert_eq!(pin.identity.owner, Owner::App);
            assert_eq!(
                gates.footprint(std::slice::from_ref(&pin.row), &[]),
                Some(record.case)
            );
        }
        assert_eq!(capture(&mut store), inspected);
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
        let changed = decide(&record, 210, !keep);
        assert_eq!(
            store.execute_at(store.token(), &changed, date()),
            Err(Error::OperationIdConflict)
        );
        assert!(matches!(
            store
                .execute_at(store.token(), &decide(&record, 211, keep), date())
                .unwrap(),
            Outcome::Rejected {
                reason: Rejection::RepairDecisionAlreadyRecorded,
                ..
            }
        ));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(
            store
                .inspect_pin_scope_repair(store.token(), record.case)
                .unwrap(),
            Some(inspected)
        );
        assert_eq!(physical(&store.db), before);
    }
}
#[test]
fn scope_decision_refuses_stale_generation_digest_missing_contribution_and_new_scope_choice() {
    use phi_core::ids::Generation;
    let f = ambiguous();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    for (i, expected) in [
        Rejection::StaleRepairEvidence,
        Rejection::StaleRepairEvidence,
        Rejection::InvalidRepairDecision,
        Rejection::StaleRepairEvidence,
    ]
    .into_iter()
    .enumerate()
    {
        let mut request = decide(&record, 210 + i as u8, true);
        let Command::RecordPinRepairDecision(d) = &mut request.command else {
            panic!()
        };
        match i {
            0 => d.generation = Generation::new(d.generation.get() + 1).unwrap(),
            1 => d.evidence_digest = [0; 32],
            2 => {
                d.choices.pop();
            }
            _ => {
                d.sources[0].1 = StoreRevision::new(1).unwrap();
            }
        }
        assert!(
            matches!(store.execute_at(store.token(),&request,date()).unwrap(),Outcome::Rejected {reason,..} if reason==expected)
        );
    }
    choose(&mut store, Scope::Space, 220);
    assert!(matches!(
        store
            .execute_at(store.token(), &decide(&record, 221, true), date())
            .unwrap(),
        Outcome::Rejected {
            reason: Rejection::StaleRepairEvidence,
            ..
        }
    ));
    assert!(
        store
            .inspect_pin_scope_repair(store.token(), record.case)
            .unwrap()
            .unwrap()
            .decision
            .is_none()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=36",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}
#[test]
fn scope_decision_row_sequence_receipt_failures_rollback_and_unknown_commit_replays_after_restart()
{
    for failure in [
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::Commit,
    ] {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        choose(&mut store, Scope::App, 201);
        let record = capture(&mut store);
        let request = decide(&record, 210, true);
        let before = f.scan();
        store.failure = Some(failure);
        let result = store.execute_at(store.token(), &request, date());
        if failure == Failure::Commit {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        } else {
            assert!(matches!(result, Err(Error::Storage(_))), "{result:?}");
            assert_eq!(f.scan(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(result, Outcome::PinRepairDecisionRecorded { .. }));
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            result
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=36",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
    }
}
#[test]
fn scope_decision_history_requires_its_exact_receipt_and_original_case() {
    for sql in [
        "UPDATE lifecycle_journals SET evidence=CAST(evidence || x'00' AS BLOB) WHERE kind=36",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=36",
        "UPDATE lifecycle_journals SET expected_revision=expected_revision+1 WHERE kind=36",
        "UPDATE lifecycle_journals SET target_identity=zeroblob(16) WHERE kind=36",
        "DELETE FROM lifecycle_journals WHERE kind=35",
        "DELETE FROM command_receipts WHERE result_version=1 AND committed_revision=(SELECT max(committed_revision) FROM command_receipts)",
        "UPDATE command_receipts SET command_digest=zeroblob(32) WHERE committed_revision=(SELECT max(committed_revision) FROM command_receipts)",
    ] {
        let f = ambiguous();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        choose(&mut store, Scope::App, 201);
        let record = capture(&mut store);
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap();
        store.db.execute(sql, []).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
    }
}

#[test]
fn scope_repair_crash_child() {
    let Ok(dir) = std::env::var("PHI_SCOPE_REPAIR_CRASH_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_SCOPE_REPAIR_CRASH_PHASE").unwrap();
    let decision = std::env::var("PHI_SCOPE_REPAIR_CRASH_DECISION").unwrap() == "yes";
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &dir.join("data.sqlite")).unwrap();
    let record = if decision {
        Some(capture(&mut store))
    } else {
        None
    };
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(75) }))
            .unwrap();
    }
    if let Some(record) = record {
        assert!(matches!(
            store
                .execute_at(store.token(), &decide(&record, 210, true), date())
                .unwrap(),
            Outcome::PinRepairDecisionRecorded { .. }
        ));
    } else {
        capture(&mut store);
    }
    std::process::exit(76);
}
#[test]
fn scope_repair_process_exit_never_splits_source_or_decision_from_its_commit_sequence_and_receipt()
{
    for decision in [false, true] {
        for phase in ["uncommitted", "committed"] {
            let f = ambiguous();
            let before = {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                choose(&mut store, Scope::App, 201);
                if decision {
                    capture(&mut store);
                }
                f.scan()
            };
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::pins::scope::conversion::scope_repairs::scope_repair_crash_child",
                    "--nocapture",
                ])
                .env("PHI_SCOPE_REPAIR_CRASH_DIR", &f.dir)
                .env("PHI_SCOPE_REPAIR_CRASH_PHASE", phase)
                .env(
                    "PHI_SCOPE_REPAIR_CRASH_DECISION",
                    if decision { "yes" } else { "no" },
                )
                .output()
                .unwrap();
            assert_eq!(
                child.status.code(),
                Some(if phase == "committed" { 76 } else { 75 }),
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
            assert_eq!(count(&store), i64::from(decision || phase == "committed"));
            let record = capture(&mut store);
            assert_eq!(record.decision.is_some(), decision && phase == "committed");
            if decision {
                let request = decide(&record, 210, true);
                assert!(matches!(
                    store.execute_at(store.token(), &request, date()).unwrap(),
                    Outcome::PinRepairDecisionRecorded { .. }
                ));
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT count(*) FROM lifecycle_journals WHERE kind=36",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    1
                );
            }
            assert_eq!(count(&store), 1);
            assert_eq!(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .actual,
                Scope::Profile
            );
        }
    }
}

/// Wider splits (slice 4): two Profiles hold copies of one unit of three; the
/// anchor copies differ in local data, so automatic widening is blocked and a
/// scope case is captured. Membership closes the case's component over the
/// whole unit (all three candidates, every contribution). A new copy of a
/// member would be a solo (the decision has no member-list choice), so a
/// decision that keeps any member new is refused; archiving the unit is
/// lossless, applies, and leaves both source units whole.
#[test]
fn a_scope_case_closes_over_a_whole_unit_and_refuses_new_copies_of_members() {
    let f = ambiguous();
    let db = f.connection();
    copy(&db, "pin-b", "lineage-b", 1, Some("Default"));
    copy(&db, "pin-c", "lineage-c", 2, Some("Default"));
    copy(&db, "other-b", "lineage-b", 1, Some("Other"));
    copy(&db, "other-c", "lineage-c", 2, Some("Other"));
    db.execute_batch(
        "BEGIN;
         UPDATE tab_rows SET split_anchor='pin-a',split_slot=CASE local_id WHEN 'pin-a' THEN 0 WHEN 'pin-b' THEN 1 ELSE 2 END WHERE local_id IN ('pin-a','pin-b','pin-c');
         UPDATE tab_rows SET split_anchor='other-pin',split_slot=CASE local_id WHEN 'other-pin' THEN 0 WHEN 'other-b' THEN 1 ELSE 2 END WHERE local_id IN ('other-pin','other-b','other-c');
         COMMIT",
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (choice, requested) = choose(&mut store, Scope::App, 201);
    let record = capture(&mut store);
    assert_eq!(record.members, vec![0, 1, 2]);
    assert_eq!(record.contributions.len(), 6);
    let units = |store: &Store<'_, '_>| -> i64 {
        store
            .db
            .query_row(
                "SELECT count(*) FROM tab_rows WHERE split_anchor IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    let before = physical(&store.db);
    assert!(matches!(
        store
            .execute_at(store.token(), &decide(&record, 210, true), date())
            .unwrap(),
        Outcome::Rejected { .. }
    ));
    assert_eq!(physical(&store.db), before);
    assert!(matches!(
        store
            .execute_at(store.token(), &decide(&record, 211, false), date())
            .unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    let applied = store
        .execute_at(
            store.token(),
            &application(&choice, &requested, 212),
            date(),
        )
        .unwrap();
    assert!(matches!(applied, Outcome::Changed(_)), "{applied:?}");
    assert_eq!(units(&store), 6);
    let app: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(app, 0);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
