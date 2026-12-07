//! Last-device account reset (PHI-1797): cleanup mode 3 over the shared chain.
use super::completion_tests::finish_ready_cleanup;
use super::*;
use crate::data::cleanup::ResetRefusal;
use phi_core::keys::reset::Response;

fn paired(store: &mut Store<'_, '_>) -> DevicePrivateKey {
    let private = pairing_completion_tests::prepared(store);
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    let mut r = request(234, "Kept browsing row");
    r.expected_revision = None;
    store.execute(store.token(), &r).unwrap();
    private
}
pub(in crate::data::tests) fn reset_answer(c: &Cleanup) -> Response {
    Response::Reset {
        operation: c.operation,
        device: c.device.id(),
    }
}
fn answer(store: &mut Store<'_, '_>, response: Response) -> Result<Cleanup, Error> {
    let a = store.issue_cleanup_reset(store.token(), operation())?;
    store.finish_cleanup_reset(a, &response)
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn reset_success_runs_the_removal_chain_with_rotation_and_keeps_browsing_rows() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = paired(&mut store);
    let before = retained(&store.db);
    let staged = stage(&mut store, Mode::ResetAccount);
    assert_eq!(staged.phase, Phase::Prepared);
    assert!(staged.recoverable_revoke);
    assert_eq!(staged.reset_refusal, None);
    assert_eq!(staged.device, private.public_key().unwrap());
    // The journaled operation is the "unfinished reconfiguration" mark: it
    // blocks sync and setup from the moment it is written.
    assert!(store.require_sync_available().is_err());
    // Device status cannot prove a reset; the revoke endpoint is another mode.
    assert!(
        store
            .issue_cleanup_status(store.token(), operation())
            .is_err()
    );
    assert!(
        store
            .issue_cleanup_revoke(store.token(), operation())
            .is_err()
    );
    // A revoke finisher cannot consume a reset dispatch.
    let a = store
        .issue_cleanup_reset(store.token(), operation())
        .unwrap();
    assert_eq!(a.cleanup().operation, operation());
    assert!(
        store
            .finish_cleanup_revoke(a, RevokeResult::Acknowledged)
            .is_err()
    );
    let ready = answer(&mut store, reset_answer(&staged)).unwrap();
    assert_eq!(ready.phase, Phase::Ready);
    // Ready changes no browsing or sync row; quiescence comes first.
    assert_eq!(retained(&store.db), before);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store), ready);
    // Ready never dispatches the reset again.
    assert!(
        store
            .issue_cleanup_reset(store.token(), operation())
            .is_err()
    );
    let outcome = finish_ready_cleanup(&mut store, operation());
    let done = state(&store);
    assert_eq!(done.phase, Phase::Complete);
    assert!(done.rotation.is_some());
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM lifecycle_journals WHERE kind=9 AND outcome=1"
        ),
        1
    );
    assert!(store.require_sync_available().is_ok());
    assert_eq!(title(&store.db), "Kept browsing row");
    for table in ["profile_mappings", "space_mappings", "sync_state"] {
        assert_eq!(
            count(&store.db, &format!("SELECT count(*) FROM {table}")),
            0,
            "{table}"
        );
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let scan = f.scan();
    assert_eq!(
        store
            .complete_sync_cleanup(store.token(), operation())
            .unwrap(),
        outcome
    );
    assert_eq!(stage(&mut store, Mode::ResetAccount), done);
    assert!(matches!(
        store.stage_sync_cleanup(
            store.token(),
            operation(),
            registration(),
            Mode::RemoveDevice
        ),
        Err(Error::OperationIdConflict)
    ));
    assert_eq!(f.scan(), scan);
}

#[test]
fn reset_refusals_are_durable_typed_outcomes_that_keep_local_state() {
    for (response, refusal) in [
        (Response::NotLastDevice, ResetRefusal::NotLastDevice),
        (Response::DeviceNotFound, ResetRefusal::DeviceNotFound),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        paired(&mut store);
        let before = retained(&store.db);
        stage(&mut store, Mode::ResetAccount);
        let rejected = answer(&mut store, response.clone()).unwrap();
        assert_eq!(rejected.phase, Phase::Rejected);
        assert_eq!(rejected.reset_refusal, Some(refusal));
        // Nothing local changed except this journal, and sync stays paired.
        assert_eq!(retained(&store.db), before);
        assert!(store.require_sync_available().is_ok());
        assert!(
            store
                .issue_cleanup_reset(store.token(), operation())
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(state(&store), rejected);
        assert!(store.require_sync_available().is_ok());
        // The journal forgot nothing, and the ordinary removal is available again
        // under a new operation.
        let removal = store
            .stage_sync_cleanup(
                store.token(),
                OperationId::from_bytes([235; 16]),
                registration(),
                Mode::RemoveDevice,
            )
            .unwrap();
        assert_eq!(removal.phase, Phase::Prepared);
        assert_eq!(retained(&store.db), before);
    }
}

#[test]
fn reset_uncertain_answers_retry_the_same_operation_across_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    paired(&mut store);
    let staged = stage(&mut store, Mode::ResetAccount);
    for response in [Response::Unknown, Response::Unauthorized] {
        let c = answer(&mut store, response).unwrap();
        assert_eq!(c.phase, Phase::RevokeUncertain);
        assert_eq!(c.reset_refusal, None);
        assert!(store.require_sync_available().is_err());
    }
    // A success echoing another operation or device proves nothing.
    for wrong in [
        Response::Reset {
            operation: OperationId::from_bytes([1; 16]),
            device: staged.device.id(),
        },
        Response::Reset {
            operation: operation(),
            device: "another-device".into(),
        },
    ] {
        assert!(matches!(answer(&mut store, wrong), Err(Error::InvalidData)));
        assert_eq!(state(&store).phase, Phase::RevokeUncertain);
    }
    // A dispatch is in flight when the process stops.
    let stale = store
        .issue_cleanup_reset(store.token(), operation())
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).phase, Phase::RevokeUncertain);
    assert!(store.require_sync_available().is_err());
    assert!(
        store
            .finish_cleanup_reset(stale, &reset_answer(&staged))
            .is_err()
    );
    let retry = store
        .issue_cleanup_reset(store.token(), operation())
        .unwrap();
    assert_eq!(retry.cleanup().operation, operation());
    assert_eq!(retry.cleanup().device, staged.device);
    // A retry after a lost success: the emptied account answers reset again.
    let ready = store
        .finish_cleanup_reset(retry, &reset_answer(&staged))
        .unwrap();
    assert_eq!(ready.phase, Phase::Ready);
    finish_ready_cleanup(&mut store, operation());
    assert!(store.require_sync_available().is_ok());
}

#[test]
fn reset_write_boundary_faults_roll_back_or_recover_one_result() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        paired(&mut store);
        // Staging fault: nothing persists, the same operation can stage again.
        store.failure = Some(failure);
        assert!(
            store
                .stage_sync_cleanup(
                    store.token(),
                    operation(),
                    registration(),
                    Mode::ResetAccount
                )
                .is_err()
        );
        store.failure = None;
        if failure == Failure::Commit {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(state(&store).phase, Phase::Prepared);
        } else {
            assert!(
                store
                    .inspect_sync_cleanup(store.token(), operation())
                    .unwrap()
                    .is_none()
            );
        }
        let staged = stage(&mut store, Mode::ResetAccount);
        let a = store
            .issue_cleanup_reset(store.token(), operation())
            .unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .finish_cleanup_reset(a, &reset_answer(&staged))
                .is_err()
        );
        store.failure = None;
        if failure == Failure::Commit {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(state(&store).phase, Phase::Ready);
        } else {
            // The remote answer was not recorded; the same operation retries.
            assert_eq!(state(&store).phase, Phase::RevokeUncertain);
            assert!(store.require_sync_available().is_err());
            assert_eq!(
                answer(&mut store, reset_answer(&staged)).unwrap().phase,
                Phase::Ready
            );
        }
        finish_ready_cleanup(&mut store, operation());
        assert!(store.require_sync_available().is_ok());
    }
}

#[test]
fn reset_crash_child() {
    let Ok(path) = std::env::var("PHI_RESET_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let a = store
        .issue_cleanup_reset(store.token(), operation())
        .unwrap();
    let response = reset_answer(a.cleanup());
    if std::env::var("PHI_RESET_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(81) }))
            .unwrap();
    }
    store.finish_cleanup_reset(a, &response).unwrap();
    std::process::exit(82);
}

#[test]
fn reset_process_exit_around_the_answer_commit_recovers_by_exact_retry() {
    for when in ["before_commit", "before_ack"] {
        let f = Fixture::new();
        {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            paired(&mut store);
            stage(&mut store, Mode::ResetAccount);
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::cleanup_tests::reset_tests::reset_crash_child",
                "--nocapture",
            ])
            .env("PHI_RESET_DATA", &f.path)
            .env("PHI_RESET_WHEN", when)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if when == "before_commit" { 81 } else { 82 }),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let c = state(&store);
        if when == "before_commit" {
            // The dispatch committed, the answer did not: retry the same UUID.
            assert_eq!(c.phase, Phase::RevokeUncertain);
            assert!(store.require_sync_available().is_err());
            assert_eq!(
                answer(&mut store, reset_answer(&c)).unwrap().phase,
                Phase::Ready
            );
        } else {
            assert_eq!(c.phase, Phase::Ready);
        }
        finish_ready_cleanup(&mut store, operation());
        assert_eq!(state(&store).phase, Phase::Complete);
    }
}

#[test]
fn reset_contradictory_journals_refuse_mount_without_erasing_history() {
    // (public-field mutation, evidence patch, answer Rejected first). Every
    // forged row carries a recomputed digest, so only the validator can refuse.
    type Case = (fn(&mut Cleanup), fn(&mut Vec<u8>), bool);
    fn keep(_: &mut Vec<u8>) {}
    let cases: [Case; 6] = [
        // Control: an unchanged Rejected reset journal mounts.
        (|_| {}, keep, true),
        // Rejected without its refusal.
        (|c| c.reset_refusal = None, keep, true),
        // A refusal while the operation is still uncertain.
        (
            |c| c.reset_refusal = Some(ResetRefusal::NotLastDevice),
            keep,
            false,
        ),
        // An undefined refusal byte (the byte before the body-format byte).
        (
            |_| {},
            |e| {
                let n = e.len();
                e[n - 2] = 3;
            },
            true,
        ),
        // Mode 3 outside the operation-bound format 5.
        (|c| c.recoverable_revoke = false, keep, true),
        // A refusal byte appended to a self-removal journal.
        (
            |c| c.mode = Mode::RemoveDevice,
            |e| {
                let n = e.len();
                e.insert(n - 1, 1);
            },
            true,
        ),
    ];
    for (index, (mutate, patch, rejected)) in cases.into_iter().enumerate() {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        paired(&mut store);
        stage(&mut store, Mode::ResetAccount);
        answer(
            &mut store,
            if rejected {
                Response::NotLastDevice
            } else {
                Response::Unknown
            },
        )
        .unwrap();
        drop(store);
        let db = f.connection();
        cleanup::forge(&db, operation(), mutate, patch);
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        let opened = Store::open(&mut control, &f.path);
        assert_eq!(opened.is_ok(), index == 0, "case {index}");
        drop(opened);
        if index != 0 {
            assert_eq!(f.scan(), before, "case {index}");
        }
    }
}
