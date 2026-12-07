use super::*;
use crate::data::cleanup::{Cleanup, Mode, Phase, RevokeResult};
use crate::data::registration::StatusResult;
use phi_core::keys::{DevicePrivateKey, DevicePublicKey, devices::Device};
use rusqlite::types::Value;
#[path = "data_cleanup_artifact_tests.rs"]
mod artifact_tests;
#[path = "data_cleanup_completion_tests.rs"]
pub(in crate::data::tests) mod completion_tests;
#[path = "data_cleanup_reenrollment_tests.rs"]
pub(in crate::data::tests) mod reenrollment_tests;
#[path = "data_cleanup_reset_tests.rs"]
pub(in crate::data::tests) mod reset_tests;
#[path = "data_cleanup_retirement_tests.rs"]
mod retirement_tests;

pub(in crate::data::tests) fn quiesce(store: &mut Store<'_, '_>, op: OperationId) {
    let a = store.issue_cleanup_quiescence(store.token(), op).unwrap();
    let reference = a.cleanup().host_reference.clone().unwrap();
    store
        .finish_cleanup_quiescence(a, cleanup::QuiescenceResult::Quiesced { reference })
        .unwrap();
}

pub(super) fn prepare_confirmed(
    store: &mut Store<'_, '_>,
) -> (
    DevicePrivateKey,
    phi_core::keys::bootstrap::Draft,
    phi_core::keys::SecretText,
) {
    let (private, draft, code) = registration_tests::prepare(store);
    store
        .confirm_bootstrap_recovery(
            store.token(),
            registration_tests::bootstrap(),
            code.expose(),
            &private,
        )
        .unwrap();
    registration_tests::authorize(store, &draft, &private);
    (private, draft, code)
}

fn operation() -> OperationId {
    OperationId::from_bytes([233; 16])
}
fn registration() -> OperationId {
    OperationId::from_bytes([191; 16])
}
fn stage(store: &mut Store<'_, '_>, mode: Mode) -> Cleanup {
    store
        .stage_legacy_sync_cleanup(store.token(), operation(), registration(), mode)
        .unwrap()
}
pub(in crate::data::tests) fn device(key: &DevicePublicKey, status: &str) -> Device {
    Device {
        id: key.id(),
        public_key: key.as_bytes().to_vec(),
        status: status.into(),
    }
}
fn state(store: &Store<'_, '_>) -> Cleanup {
    store
        .inspect_sync_cleanup(store.token(), operation())
        .unwrap()
        .unwrap()
}
fn status(store: &mut Store<'_, '_>, result: StatusResult<'_>) -> Cleanup {
    let a = store
        .issue_cleanup_status(store.token(), operation())
        .unwrap();
    store.finish_cleanup_status(a, result).unwrap()
}
fn retained(db: &Connection) -> Vec<(String, Vec<Vec<Value>>)> {
    let mut stmt=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('lifecycle_journals','store_meta') ORDER BY name").unwrap();
    let names = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    names
        .into_iter()
        .map(|name| {
            let mut stmt = db
                .prepare(&format!("SELECT * FROM \"{name}\" ORDER BY 1"))
                .unwrap();
            let n = stmt.column_count();
            let rows = stmt
                .query_map([], |r| {
                    (0..n)
                        .map(|i| r.get::<_, Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            (name, rows)
        })
        .collect()
}

#[test]
fn paired_revoke_admission_preserves_browsing_mappings_receipts_and_clock() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = pairing_completion_tests::prepared(&mut store);
    let paired = OperationId::from_bytes([229; 16]);
    let receipt = store
        .complete_pairing(store.token(), paired, &private)
        .unwrap();
    let before = retained(&store.db);
    let high = store.control.state().unwrap().high_water;
    let initial = stage(&mut store, Mode::RemoveDevice);
    assert_eq!(initial.phase, Phase::Prepared);
    let a = store
        .issue_cleanup_revoke(store.token(), operation())
        .unwrap();
    assert_eq!(a.cleanup().device, private.public_key().unwrap());
    assert_eq!(
        store
            .finish_cleanup_revoke(a, RevokeResult::Acknowledged)
            .unwrap()
            .phase,
        Phase::Ready
    );
    assert_eq!(retained(&store.db), before);
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert!(
        store
            .issue_device_status(store.token(), registration())
            .is_err()
    );
    assert!(
        store
            .issue_cleanup_revoke(store.token(), operation())
            .is_err()
    );
    assert_eq!(
        store
            .complete_pairing(store.token(), paired, &private)
            .unwrap(),
        receipt
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).phase, Phase::Ready);
    assert!(
        store
            .issue_device_status(store.token(), registration())
            .is_err()
    );
    assert!(
        store
            .issue_cleanup_status(store.token(), operation())
            .is_err()
    );
    // Ordinary local commands still work while sync eligibility is withdrawn.
    let mut r = request(234, "Local edit during cleanup");
    r.expected_revision = None;
    store.execute(store.token(), &r).unwrap();
    assert_eq!(title(&store.db), "Local edit during cleanup");
}

#[test]
fn explicit_reconfiguration_is_ready_without_revoke_and_has_no_completion_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    prepare_confirmed(&mut store);
    let before = retained(&store.db);
    let c = stage(&mut store, Mode::Reconfigure);
    assert_eq!(c.phase, Phase::Ready);
    assert_eq!(stage(&mut store, Mode::Reconfigure), c);
    assert!(
        store
            .issue_cleanup_revoke(store.token(), operation())
            .is_err()
    );
    assert!(
        store
            .issue_cleanup_status(store.token(), operation())
            .is_err()
    );
    assert_eq!(retained(&store.db), before);
    assert!(read_receipt(&store.db, operation()).unwrap().is_none());
    drop(store);
    assert_eq!(state(&Store::open(&mut control, &f.path).unwrap()), c);
}

#[test]
fn first_definitive_rejection_retains_data_and_requires_new_device_authorization() {
    for result in [RevokeResult::LastActiveDevice, RevokeResult::Unauthorized] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, _) = prepare_confirmed(&mut store);
        let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
        let before = retained(&store.db);
        stage(&mut store, Mode::RemoveDevice);
        assert!(
            store
                .validate_device_authorization(store.token(), &proof)
                .is_err()
        );
        let a = store
            .issue_cleanup_revoke(store.token(), operation())
            .unwrap();
        assert_eq!(
            store.finish_cleanup_revoke(a, result).unwrap().phase,
            Phase::Rejected
        );
        assert_eq!(retained(&store.db), before);
        assert!(
            store
                .validate_device_authorization(store.token(), &proof)
                .is_err()
        );
        let (fresh, _) = registration_tests::authorize(&mut store, &draft, &private);
        store
            .validate_device_authorization(store.token(), &fresh)
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(state(&store).phase, Phase::Rejected);
        assert!(
            store
                .issue_cleanup_revoke(store.token(), operation())
                .is_err()
        );
        store
            .issue_device_status(store.token(), registration())
            .unwrap();
    }
}

#[test]
fn unknown_revoke_requires_exact_revoked_status_and_active_reads_only_allow_exact_retry() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, _) = prepare_confirmed(&mut store);
    let key = private.public_key().unwrap();
    stage(&mut store, Mode::RemoveDevice);
    let a = store
        .issue_cleanup_revoke(store.token(), operation())
        .unwrap();
    store
        .finish_cleanup_revoke(a, RevokeResult::NotFound)
        .unwrap();
    assert!(
        store
            .issue_cleanup_revoke(store.token(), operation())
            .is_err()
    );
    let mut bad_key = device(&key, "active");
    bad_key.public_key = vec![7; 32];
    let foreign = device(
        &DevicePrivateKey::from_bytes(&[91; 32])
            .unwrap()
            .public_key()
            .unwrap(),
        "revoked",
    );
    for rows in [
        vec![],
        vec![foreign],
        vec![bad_key],
        vec![device(&key, "future")],
        vec![device(&key, "revoked"), device(&key, "active")],
    ] {
        assert_eq!(
            status(&mut store, StatusResult::Devices(&rows)).phase,
            Phase::RevokeUncertain
        );
        assert!(
            store
                .issue_cleanup_revoke(store.token(), operation())
                .is_err()
        );
    }
    for response in [StatusResult::Unavailable, StatusResult::Unauthorized] {
        assert_eq!(status(&mut store, response).phase, Phase::RevokeUncertain);
    }
    assert_eq!(
        status(&mut store, StatusResult::Devices(&[device(&key, "active")])).phase,
        Phase::RevokeUncertain
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .issue_cleanup_revoke(store.token(), operation())
            .is_err()
    );
    status(&mut store, StatusResult::Devices(&[device(&key, "active")]));
    let retry = store
        .issue_cleanup_revoke(store.token(), operation())
        .unwrap();
    assert_eq!(retry.cleanup().device, key);
    assert_eq!(
        store
            .finish_cleanup_revoke(retry, RevokeResult::LastActiveDevice)
            .unwrap()
            .phase,
        Phase::RevokeUncertain
    );
    assert!(
        store
            .issue_device_status(store.token(), registration())
            .is_err()
    );
    // An older queued revoke can still commit after this retry was rejected.
    assert_eq!(
        status(
            &mut store,
            StatusResult::Devices(&[device(&key, "revoked")])
        )
        .phase,
        Phase::Ready
    );
}

#[test]
fn cleanup_retires_late_authorization_and_pairing_effects_before_failed_write() {
    for failure in [Failure::Row, Failure::Sequence] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, _) = prepare_confirmed(&mut store);
        let a = store
            .issue_device_status(store.token(), registration())
            .unwrap();
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .stage_legacy_sync_cleanup(
                    store.token(),
                    operation(),
                    registration(),
                    Mode::RemoveDevice
                )
                .is_err()
        );
        store.failure = None;
        assert_eq!(f.scan(), before);
        assert!(
            store
                .finish_device_status(
                    a,
                    StatusResult::Devices(&[device(draft.device(), "active")])
                )
                .is_err()
        );
        assert!(
            store
                .issue_device_status(store.token(), registration())
                .is_err()
        );
        assert!(
            store
                .stage_device_rotation(
                    store.token(),
                    OperationId::from_bytes([235; 16]),
                    &private.public_key().unwrap()
                )
                .is_err()
        );
        assert!(
            store
                .issue_recovery_account(
                    store.token(),
                    OperationId::from_bytes([236; 16]),
                    draft.device(),
                    "name",
                    "mac"
                )
                .is_err()
        );
        assert!(
            store
                .confirm_bootstrap_recovery(
                    store.token(),
                    registration_tests::bootstrap(),
                    "code",
                    &private
                )
                .is_err()
        );
        stage(&mut store, Mode::RemoveDevice);
    }
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = pairing_completion_tests::prepared(&mut store);
    store.failure = Some(Failure::Row);
    assert!(
        store
            .stage_legacy_sync_cleanup(
                store.token(),
                operation(),
                registration(),
                Mode::Reconfigure
            )
            .is_err()
    );
    store.failure = None;
    assert!(
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
            .is_err()
    );
}

#[test]
fn cleanup_intent_dispatch_and_receipt_failures_reconcile_without_reenabling_sync() {
    for point in 0..5 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, _, _) = prepare_confirmed(&mut store);
            let key = private.public_key().unwrap();
            if point > 0 {
                stage(&mut store, Mode::RemoveDevice);
            }
            let mut revoke = if point >= 2 {
                Some(
                    store
                        .issue_cleanup_revoke(store.token(), operation())
                        .unwrap(),
                )
            } else {
                None
            };
            let lookup = if point == 4 {
                let _ = revoke.take();
                Some(
                    store
                        .issue_cleanup_status(store.token(), operation())
                        .unwrap(),
                )
            } else {
                None
            };
            let before = f.scan();
            store.failure = Some(failure);
            let result = match point {
                0 => store
                    .stage_legacy_sync_cleanup(
                        store.token(),
                        operation(),
                        registration(),
                        Mode::RemoveDevice,
                    )
                    .map(|_| ()),
                1 => store
                    .issue_cleanup_revoke(store.token(), operation())
                    .map(|_| ()),
                2 => store
                    .finish_cleanup_revoke(revoke.unwrap(), RevokeResult::Acknowledged)
                    .map(|_| ()),
                3 => store
                    .issue_cleanup_status(store.token(), operation())
                    .map(|_| ()),
                _ => store
                    .finish_cleanup_status(
                        lookup.unwrap(),
                        StatusResult::Devices(&[device(&key, "revoked")]),
                    )
                    .map(|_| ()),
            };
            assert!(result.is_err(), "point {point}, failure {failure:?}");
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
            }
            store.failure = None;
            assert!(
                store
                    .issue_device_status(store.token(), registration())
                    .is_err()
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if point == 0 && failure != Failure::Commit {
                assert!(
                    store
                        .inspect_sync_cleanup(store.token(), operation())
                        .unwrap()
                        .is_none()
                );
                // No remote request escaped a failed initial intent; fresh checking is safe.
                store
                    .issue_device_status(store.token(), registration())
                    .unwrap();
                stage(&mut store, Mode::RemoveDevice);
            }
            if state(&store).phase != Phase::Ready {
                status(
                    &mut store,
                    StatusResult::Devices(&[device(&key, "revoked")]),
                );
            }
            assert_eq!(state(&store).phase, Phase::Ready);
            assert!(
                store
                    .issue_cleanup_revoke(store.token(), operation())
                    .is_err()
            );
        }
    }
}

#[test]
fn operation_ids_are_reserved_and_conflicting_or_foreign_intents_do_not_replace_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, _) = prepare_confirmed(&mut store);
    let original = stage(&mut store, Mode::RemoveDevice);
    assert_eq!(stage(&mut store, Mode::RemoveDevice), original);
    assert!(matches!(
        store.stage_legacy_sync_cleanup(
            store.token(),
            operation(),
            registration(),
            Mode::Reconfigure
        ),
        Err(Error::OperationIdConflict)
    ));
    assert!(
        store
            .stage_legacy_sync_cleanup(
                store.token(),
                OperationId::from_bytes([234; 16]),
                registration(),
                Mode::RemoveDevice
            )
            .is_err()
    );
    assert!(
        store
            .stage_legacy_sync_cleanup(
                store.token(),
                operation(),
                registration_tests::bootstrap(),
                Mode::RemoveDevice
            )
            .is_err()
    );
    let mut r = request(233, "conflict");
    r.expected_revision = None;
    assert_eq!(
        store.execute(store.token(), &r),
        Err(Error::OperationIdConflict)
    );
    assert!(
        store
            .stage_bootstrap(store.token(), operation(), &draft)
            .is_err()
    );
    assert!(
        store
            .stage_legacy_approval(
                store.token(),
                operation(),
                &private.public_key().unwrap(),
                "n",
                "m"
            )
            .is_err()
    );
    assert_eq!(state(&store), original);
}

#[test]
fn stale_callbacks_and_failed_control_reads_consume_retry_permissions() {
    let f = Fixture::new();
    let other = Fixture::new_named("other");
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, _) = prepare_confirmed(&mut store);
    let key = private.public_key().unwrap();
    stage(&mut store, Mode::RemoveDevice);
    let a = store
        .issue_cleanup_revoke(store.token(), operation())
        .unwrap();
    let b = store
        .issue_cleanup_status(store.token(), operation())
        .unwrap();
    assert!(
        store
            .finish_cleanup_revoke(a, RevokeResult::Acknowledged)
            .is_err()
    );
    store
        .finish_cleanup_status(b, StatusResult::Devices(&[device(&key, "active")]))
        .unwrap();
    let control_db = Connection::open(f.dir.join("control.sqlite")).unwrap();
    control_db
        .execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
        .unwrap();
    assert!(
        store
            .issue_cleanup_status(store.token(), operation())
            .is_err()
    );
    control_db
        .execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
        .unwrap();
    assert!(
        store
            .issue_cleanup_revoke(store.token(), operation())
            .is_err()
    );
    let a = store
        .issue_cleanup_status(store.token(), operation())
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .finish_cleanup_status(a, StatusResult::Devices(&[device(&key, "revoked")]))
            .is_err()
    );
    let a = store
        .issue_cleanup_status(store.token(), operation())
        .unwrap();
    let mut other_lock = locking::AccountLock::acquire(&other.dir).unwrap();
    let mut other_control = ControlStore::open(&mut other_lock, &other.identity).unwrap();
    let mut other_store = Store::open(&mut other_control, &other.path).unwrap();
    prepare_confirmed(&mut other_store);
    stage(&mut other_store, Mode::RemoveDevice);
    assert!(
        other_store
            .finish_cleanup_status(a, StatusResult::Devices(&[device(&key, "revoked")]))
            .is_err()
    );
    assert_eq!(state(&store).phase, Phase::RevokeUncertain);
    assert_eq!(state(&other_store).phase, Phase::Prepared);
}

#[test]
fn malformed_cleanup_history_is_retained_and_refuses_mount() {
    for change in [
        "format_version=2",
        "stage=8",
        "stage=2",
        "enrollment_epoch=2",
        "security_generation=1",
        "target_identity=x'01'",
        "public_key_identity=zeroblob(32)",
        "expected_revision=0",
        "request_id='foreign'",
        "secret_reference='foreign'",
        "decision_digest=zeroblob(32)",
        "attempt_count=2",
        "outcome=1",
        "evidence=cast(evidence||x'00' AS BLOB)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        prepare_confirmed(&mut store);
        stage(&mut store, Mode::RemoveDevice);
        drop(store);
        let db = f.connection();
        db.execute_batch(&format!("UPDATE lifecycle_journals SET {change} WHERE kind=10; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1")).unwrap();
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn pinned_service_reference_requires_status_reconciliation_after_not_found_or_commit_loss() {
    let data: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/device-revocation.json"
    ))
    .unwrap();
    let rows = data["cases"].as_array().unwrap();
    let row = |name: &str| rows.iter().find(|r| r["case"] == name).unwrap();
    assert_eq!(row("last_active")["outcome"], "last_active");
    assert_eq!(row("last_active")["committed"], false);
    assert_eq!(row("already_revoked")["outcome"], row("missing")["outcome"]);
    assert_eq!(row("commit_reply_lost")["outcome"], "error");
    assert_eq!(row("commit_reply_lost")["committed"], true);
    assert_eq!(row("ok")["locks_active_rows"], true);
    assert_eq!(row("ok")["bindings_match"], true);
    assert_eq!(row("ok")["clears_envelope"], true);
}

#[test]
fn rejection_write_failure_never_restores_old_permissions_in_memory() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, _) = prepare_confirmed(&mut store);
        let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
        stage(&mut store, Mode::RemoveDevice);
        let a = store
            .issue_cleanup_revoke(store.token(), operation())
            .unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .finish_cleanup_revoke(a, RevokeResult::LastActiveDevice)
                .is_err()
        );
        store.failure = None;
        assert!(
            store
                .validate_device_authorization(store.token(), &proof)
                .is_err()
        );
        assert!(
            store
                .issue_device_status(store.token(), registration())
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit {
            assert_eq!(state(&store).phase, Phase::Rejected);
            store
                .issue_device_status(store.token(), registration())
                .unwrap();
        } else {
            assert_eq!(state(&store).phase, Phase::RevokeUncertain);
            assert!(
                store
                    .issue_device_status(store.token(), registration())
                    .is_err()
            );
        }
    }
}

#[test]
fn cleanup_crash_child() {
    let Ok(path) = std::env::var("PHI_CLEANUP_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let point = std::env::var("PHI_CLEANUP_POINT").unwrap();
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let a = store
        .issue_cleanup_revoke(store.token(), operation())
        .unwrap();
    if point == "before_remote" {
        std::process::exit(71);
    }
    // A durable synthetic service receipt, not a browser credential or network request.
    let mut file = fs::File::create(path.with_file_name("synthetic-revoke-receipt")).unwrap();
    std::io::Write::write_all(&mut file, a.cleanup().device.id().as_bytes()).unwrap();
    file.sync_all().unwrap();
    if point == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(72) }))
            .unwrap();
    }
    store
        .finish_cleanup_revoke(a, RevokeResult::Acknowledged)
        .unwrap();
    std::process::exit(73);
}

#[test]
fn process_exit_reconciles_remote_commit_before_local_receipt_without_erasing_pairing() {
    for point in ["before_remote", "before_commit", "before_ack"] {
        let f = Fixture::new();
        let (key, before) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let private = pairing_completion_tests::prepared(&mut store);
            store
                .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
                .unwrap();
            stage(&mut store, Mode::RemoveDevice);
            (private.public_key().unwrap(), retained(&store.db))
        };
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::cleanup_tests::cleanup_crash_child",
                "--nocapture",
            ])
            .env("PHI_CLEANUP_DATA", &f.path)
            .env("PHI_CLEANUP_POINT", point)
            .output()
            .unwrap();
        let code = match point {
            "before_remote" => 71,
            "before_commit" => 72,
            _ => 73,
        };
        assert_eq!(
            output.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(retained(&store.db), before);
        assert!(
            store
                .issue_device_status(store.token(), registration())
                .is_err()
        );
        assert!(
            store
                .issue_cleanup_revoke(store.token(), operation())
                .is_err()
        );
        let receipt = f.dir.join("synthetic-revoke-receipt");
        if point == "before_remote" {
            assert!(!receipt.exists());
            status(&mut store, StatusResult::Devices(&[device(&key, "active")]));
            let a = store
                .issue_cleanup_revoke(store.token(), operation())
                .unwrap();
            assert_eq!(a.cleanup().device, key);
            store
                .finish_cleanup_revoke(a, RevokeResult::Acknowledged)
                .unwrap();
        } else {
            assert_eq!(fs::read(&receipt).unwrap(), key.id().as_bytes());
            if point == "before_commit" {
                status(
                    &mut store,
                    StatusResult::Devices(&[device(&key, "revoked")]),
                );
            }
        }
        assert_eq!(state(&store).phase, Phase::Ready);
        assert_eq!(retained(&store.db), before);
    }
}
