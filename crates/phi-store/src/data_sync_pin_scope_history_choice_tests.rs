//! Historical collision choices bind complete immutable reservation evidence.
use super::*;
use phi_core::pins::scope::repair::{Action, Choice, Decision};

fn choice(case: &crate::data::pin_scope::RepairInspection, store: StoreId, keep: bool) -> Request {
    Request {
        store,
        operation: OperationId::from_bytes([250; 16]),
        expected_revision: None,
        command: Command::RecordPinRepairDecision(Decision {
            case: case.case,
            evidence_digest: case.digest,
            generation: case.pending.intent.generation,
            sources: case.sources.clone(),
            choices: case
                .contributions
                .iter()
                .cloned()
                .map(|contribution| {
                    let partner = case
                        .rows
                        .iter()
                        .find(|row| row.row.id == contribution.source)
                        .and_then(|row| row.row.split_partner.as_ref())
                        .and_then(|peer| case.contributions.iter().find(|c| &c.source == peer))
                        .cloned();
                    Choice {
                        contribution,
                        action: if keep {
                            Action::KeepNew { partner }
                        } else {
                            Action::Archive
                        },
                    }
                })
                .collect(),
        }),
    }
}
#[test]
fn historical_scope_collision_has_explicit_lossless_repair_and_replay() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    for (split, remove_current) in [(false, false), (true, false), (false, true), (true, true)] {
        for keep in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (old, apply) = historical_collision(&mut store, split, remove_current);
            let saved = store.inspect_pin_repair(store.token(), old.case()).unwrap();
            let case = store
                .capture_pin_scope_repair(store.token())
                .unwrap()
                .expect("historical collision must expose a complete choice");
            assert!(!case.contributions.is_empty());
            let request = choice(&case, store.token().store, keep);
            let decision = store.execute_at(store.token(), &request, date()).unwrap();
            assert!(matches!(
                decision,
                Outcome::PinRepairDecisionRecorded { .. }
            ));
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let result = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(matches!(result, Outcome::Changed(_)), "{result:?}");
            assert_eq!(
                store.inspect_pin_repair(store.token(), old.case()).unwrap(),
                saved
            );
            let done = store
                .inspect_pin_scope_repair(store.token(), case.case)
                .unwrap()
                .unwrap();
            assert!(done.completion.is_some());
            for (row, original) in case.sources.iter().zip(&case.originals) {
                let current = crate::pin_evidence::capture_in_view(
                    &store.db,
                    store.token().store,
                    result.revision(),
                    std::slice::from_ref(&row.0),
                )
                .unwrap();
                assert_eq!(&current[0].original, original);
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let before = f.scan();
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                result
            );
            assert_eq!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                decision
            );
            assert_eq!(f.scan(), before);
            if keep && split && !remove_current {
                let cleanup = OperationId::from_bytes([252; 16]);
                store
                    .stage_sync_cleanup(
                        store.token(),
                        cleanup,
                        OperationId::from_bytes([191; 16]),
                        crate::data::cleanup::Mode::Reconfigure,
                    )
                    .unwrap();
                crate::data::tests::cleanup_tests::quiesce(&mut store, cleanup);
                store
                    .retire_local_sync_metadata(store.token(), cleanup)
                    .unwrap();
                drop(store);
                let mut store = Store::open(&mut control, &f.path).unwrap();
                assert_eq!(
                    store
                        .inspect_pin_scope_repair(store.token(), case.case)
                        .unwrap(),
                    Some(done)
                );
                let before = f.scan();
                assert_eq!(
                    store.execute_at(store.token(), &apply, date()).unwrap(),
                    result
                );
                assert_eq!(
                    store.execute_at(store.token(), &request, date()).unwrap(),
                    decision
                );
                assert_eq!(f.scan(), before);
            }
        }
    }
}

fn recorded(
    store: &mut Store<'_, '_>,
) -> (
    crate::pin_repairs::Record,
    crate::data::pin_scope::RepairInspection,
    Request,
) {
    let (old, apply) = historical_collision(store, true, false);
    let case = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    let request = choice(&case, store.token().store, true);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    (old, case, apply)
}

#[test]
fn historical_scope_collision_capture_failures_keep_one_complete_source() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    for failure in [
        Failure::PinScopeRepairJournal,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        historical_collision(&mut store, false, true);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(store.capture_pin_scope_repair(store.token()).is_err());
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let case = store
            .capture_pin_scope_repair(store.token())
            .unwrap()
            .unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*),min(format_version) FROM lifecycle_journals WHERE kind=35",
                    [],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                )
                .unwrap(),
            (1, crate::data::tests::history_source().1)
        );
        let before = f.scan();
        assert_eq!(
            store.capture_pin_scope_repair(store.token()).unwrap(),
            Some(case)
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn historical_scope_collision_application_is_atomic_through_terminal_source_and_receipt() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    for failure in [
        Failure::PinScope(0),
        Failure::PinScope(5),
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeRepairCompletion,
        Failure::PinScopeJournal,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (old, case, apply) = recorded(&mut store);
        let saved = store.inspect_pin_repair(store.token(), old.case()).unwrap();
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{failure:?}: {result:?}"
        );
        assert!(
            store
                .inspect_pin_scope_repair(store.token(), case.case)
                .unwrap()
                .unwrap()
                .completion
                .is_some()
        );
        assert_eq!(
            store.inspect_pin_repair(store.token(), old.case()).unwrap(),
            saved
        );
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn historical_scope_collision_process_exit_recovers_whole_completion() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    for phase in ["uncommitted", "committed"] {
        let f = Fixture::new();
        let (old, case, apply, saved) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (old, case, apply) = recorded(&mut store);
            let saved = store.inspect_pin_repair(store.token(), old.case()).unwrap();
            (old, case, apply, saved)
        };
        let before = f.scan();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "data::tests::sync_tests::pin_tests::publication_tests::repair_page_tests::application_tests::scope_tests::history_tests::closed_repair_scope_crash_child", "--nocapture"])
            .env("PHI_SCOPE_HISTORY_CRASH_DATA", &f.path)
            .env("PHI_SCOPE_HISTORY_CRASH_PHASE", phase)
            .env("PHI_SCOPE_HISTORY_CRASH_CHOICE", "1").output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan(), before);
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_pin_scope_repair(store.token(), case.case)
                .unwrap()
                .unwrap()
                .completion
                .is_some(),
            phase == "committed"
        );
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        assert_eq!(
            store.inspect_pin_repair(store.token(), old.case()).unwrap(),
            saved
        );
        let after = f.scan();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(f.scan(), after);
    }
}

#[test]
fn historical_scope_collision_refuses_missing_dependencies_and_invalid_source_versions() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    for completed in [false, true] {
        for corruption in 0..3 {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (old, case, apply) = recorded(&mut store);
            if completed {
                assert!(matches!(
                    store.execute_at(store.token(), &apply, date()).unwrap(),
                    Outcome::Changed(_)
                ));
            }
            match corruption {
                0 => {
                    store
                        .db
                        .execute(
                            "DELETE FROM pin_identity_repairs WHERE operation_uuid=?",
                            [old.case().as_bytes().as_slice()],
                        )
                        .unwrap();
                }
                1 => {
                    store
                        .db
                        .execute(
                            "UPDATE lifecycle_journals SET format_version=1 WHERE kind=35",
                            [],
                        )
                        .unwrap();
                }
                2 => {
                    let mut raw: Vec<u8> = store
                        .db
                        .query_row(
                            "SELECT evidence FROM lifecycle_journals WHERE kind=35",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap();
                    // Change the source's local/retained rule discriminator,
                    // including when it is framed by a terminal case wrapper.
                    // Source v7 (A27 order) keeps the v3 layout.
                    let magic = crate::data::tests::history_source().0;
                    let offset =
                        raw.windows(magic.len()).position(|w| w == magic).unwrap() + magic.len();
                    raw[offset] = 7;
                    store.db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=35", params![raw, Sha256::digest(&raw).as_slice()]).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                store
                    .inspect_pin_scope_repair(store.token(), case.case)
                    .is_err(),
                "{completed} {corruption}"
            );
            assert!(store.execute_at(store.token(), &apply, date()).is_err());
            drop(store);
            assert!(Store::open(&mut control, &f.path).is_err());
        }
    }
}

#[test]
fn historical_scope_collision_legacy_source_needs_a_new_history_bound_case() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_, apply) = historical_collision(&mut store, false, false);
    let case = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert!(!case.retained_targets.is_empty());
    let raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=35",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let prefix = b"phi-pin-scope-repair-source-v3\0".len();
    assert_eq!(&raw[prefix..prefix + 2], &[1, 0]);
    let offset = prefix + 2 + b"phi-pin-scope-conversion-v12\0".len();
    let len = u64::from_be_bytes(raw[offset..offset + 8].try_into().unwrap()) as usize;
    // Construct the previous source-v2 format: it has no history snapshot and
    // its original claimed-target diagnosis remains meaningful on its own.
    let mut legacy = b"phi-pin-scope-repair-source-v2\0".to_vec();
    legacy.push(0);
    legacy.extend(&raw[offset + 8..offset + 8 + len]);
    let digest: [u8; 32] = Sha256::digest(&legacy).into();
    let mut hash = Sha256::new();
    hash.update(b"phi-pin-scope-repair-case-id-v1\0");
    hash.update(digest);
    let id = OperationId::from_bytes(hash.finalize()[..16].try_into().unwrap());
    store.db.execute("UPDATE lifecycle_journals SET operation_uuid=?,format_version=3,evidence=?,decision_digest=? WHERE kind=35", params![id.as_bytes().as_slice(),legacy,digest.as_slice()]).unwrap();
    let old = store
        .inspect_pin_scope_repair(store.token(), id)
        .unwrap()
        .unwrap();
    assert!(!old.current);
    let request = choice(&old, store.token().store, true);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::StaleRepairEvidence,
            ..
        }
    ));
    let fresh = store
        .capture_pin_scope_repair(store.token())
        .unwrap()
        .unwrap();
    assert_ne!(fresh.case, id);
    let mut request = choice(&fresh, store.token().store, true);
    request.operation = OperationId::from_bytes([251; 16]);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::PinRepairDecisionRecorded { .. }
    ));
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.inspect_pin_scope_repair(store.token(), id).unwrap(),
        Some(old)
    );
}

#[test]
fn historical_scope_collision_follower_exposes_choices_and_resumes_after_restart() {
    // Keeps the settle pass off: it witnesses the scope history of host-decided cases (M4).
    crate::data::tests::keep_pin_repair_cases();
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    historical_collision(&mut store, true, true);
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
    assert_eq!(store.control.state().unwrap().high_water, high);
    let before = f.scan();
    // Review G2-F4: a later Wake waits on the reported case without a prompt.
    let wait = store
        .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(
        matches!(&wait, Progress::Waiting(w) if w.dependencies.contains(&crate::data::pin_scope::follower::Dependency::IdentityRepair { case: Some(case) })),
        "{wait:?}"
    );
    assert_eq!(f.scan(), before);
    let record = store
        .inspect_pin_scope_repair(store.token(), case)
        .unwrap()
        .unwrap();
    assert_eq!(record.digest, evidence_digest);
    let request = choice(&record, store.token().store, true);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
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
    assert!(
        store
            .inspect_pin_scope_repair(store.token(), case)
            .unwrap()
            .unwrap()
            .completion
            .is_some()
    );
    let after = f.scan();
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Stable
    );
    assert_eq!(f.scan(), after);
}
