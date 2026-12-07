use super::*;

#[test]
fn invalid_registration_labels_are_refused_before_any_durable_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = phi_core::keys::DevicePrivateKey::generate().unwrap();
    let (draft, _) =
        phi_core::keys::bootstrap::Draft::generate(private.public_key().unwrap()).unwrap();
    let parent = OperationId::from_bytes([234; 16]);
    let child = OperationId::from_bytes([235; 16]);
    store
        .stage_bootstrap(store.token(), parent, &draft)
        .unwrap();
    let create = store.issue_bootstrap_create(store.token(), parent).unwrap();
    store
        .finish_bootstrap_create(create, enrollment::CreateResult::Created)
        .unwrap();
    let before = f.scan();
    for (name, platform) in [
        ("bad\0name".to_string(), "mac".to_string()),
        ("é".repeat(2049), "mac".to_string()),
        ("ok".to_string(), "x".repeat(4097)),
    ] {
        assert_eq!(
            store.stage_bootstrap_registration(store.token(), child, parent, &name, &platform),
            Err(Error::InvalidData)
        );
        assert_eq!(
            store.stage_approval_registration(
                store.token(),
                child,
                parent,
                &private,
                &name,
                &platform
            ),
            Err(Error::InvalidData)
        );
        assert!(matches!(
            store.issue_recovery_account(
                store.token(),
                child,
                &private.public_key().unwrap(),
                &name,
                &platform
            ),
            Err(Error::InvalidData)
        ));
        assert_eq!(f.scan(), before);
    }
    store
        .stage_bootstrap_registration(store.token(), child, parent, "", "mac")
        .unwrap();
    let get = store.issue_device_status(store.token(), child).unwrap();
    store
        .finish_device_status(get, registration::StatusResult::Devices(&[]))
        .unwrap();
    let post = store
        .issue_device_registration(store.token(), child)
        .unwrap();
    assert_eq!(
        store
            .finish_device_registration(post, registration::RegisterResult::InvalidRequest)
            .unwrap()
            .stage,
        registration::Stage::JoinRequired
    );
    assert!(
        store
            .issue_device_registration(store.token(), child)
            .is_err()
    );
}

#[test]
fn malformed_header_text_is_confirmed_corruption_without_checkpoint_or_clock_change() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let checkpoint = control.checkpoint().unwrap();
    let state = control.state().unwrap();
    f.connection()
        .execute(
            "UPDATE store_meta SET backend_identity=CAST(x'ff' AS TEXT)",
            [],
        )
        .unwrap();
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
    assert_eq!(control.state().unwrap(), state);
}

#[test]
fn recoverable_revoke_refusal_survives_lost_ack_failed_save_and_remount() {
    for failure in [
        None,
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        cleanup_tests::prepare_confirmed(&mut store);
        let op = OperationId::from_bytes([236; 16]);
        let reg = OperationId::from_bytes([191; 16]);
        let initial = store
            .stage_sync_cleanup(store.token(), op, reg, cleanup::Mode::RemoveDevice)
            .unwrap();
        assert!(initial.recoverable_revoke);
        let a = store.issue_cleanup_revoke(store.token(), op).unwrap();
        store
            .finish_cleanup_revoke(a, cleanup::RevokeResult::Unknown)
            .unwrap();
        // The same service operation has one retained refusal, even if the
        // device list changes before this retry or a later local save fails.
        let a = store.issue_cleanup_revoke(store.token(), op).unwrap();
        store.failure = failure;
        let result = store.finish_cleanup_revoke_receipt(
            a,
            op,
            &initial.device.id(),
            cleanup::RevokeOutcome::LastActiveDevice,
        );
        assert_eq!(result.is_err(), failure.is_some());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if store
            .inspect_sync_cleanup(store.token(), op)
            .unwrap()
            .unwrap()
            .phase
            != cleanup::Phase::Rejected
        {
            let a = store.issue_cleanup_revoke(store.token(), op).unwrap();
            store
                .finish_cleanup_revoke_receipt(
                    a,
                    op,
                    &initial.device.id(),
                    cleanup::RevokeOutcome::LastActiveDevice,
                )
                .unwrap();
        }
        store.issue_device_status(store.token(), reg).unwrap();
        assert!(store.issue_cleanup_revoke(store.token(), op).is_err());
    }
}

#[test]
fn uncertain_key_write_blocks_cleanup_but_exact_reconciliation_remains_available() {
    use key_effects::{Intent, ReadResult};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, _) = cleanup_tests::prepare_confirmed(&mut store);
    let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
    let op = OperationId::from_bytes([237; 16]);
    store
        .stage_key_operation(
            store.token(),
            op,
            &proof,
            &Intent::Register {
                name: "new".into(),
                is_default: false,
            },
            &private,
        )
        .unwrap();
    let a = store.issue_key_read(store.token(), op, &proof).unwrap();
    store
        .finish_key_read(a, ReadResult::Missing, &private)
        .unwrap();
    let write = store.issue_key_write(store.token(), op, &proof).unwrap();
    let bytes = write.envelope().to_vec();
    let cleanup = OperationId::from_bytes([238; 16]);
    let reg = OperationId::from_bytes([191; 16]);
    let before = f.scan();
    assert_eq!(
        store.stage_sync_cleanup(store.token(), cleanup, reg, cleanup::Mode::Reconfigure),
        Err(Error::CleanupPendingKeyOperation(op))
    );
    assert_eq!(f.scan(), before);
    assert!(
        store
            .finish_key_write(write, key_effects::WriteResult::Applied)
            .is_err()
    );
    let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
    let read = store.issue_key_read(store.token(), op, &proof).unwrap();
    store
        .finish_key_read(read, ReadResult::Missing, &private)
        .unwrap();
    assert_eq!(
        store.stage_sync_cleanup(store.token(), cleanup, reg, cleanup::Mode::Reconfigure),
        Err(Error::CleanupPendingKeyOperation(op))
    );
    let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
    let read = store.issue_key_read(store.token(), op, &proof).unwrap();
    store
        .finish_key_read(read, ReadResult::Envelope(&bytes), &private)
        .unwrap();
    store
        .stage_sync_cleanup(store.token(), cleanup, reg, cleanup::Mode::Reconfigure)
        .unwrap();
}

#[test]
fn clean_close_checkpoints_latest_writes_and_detects_an_intermediate_backup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut r = request(232, "first");
    r.expected_revision = None;
    store.execute_at(store.token(), &r, date()).unwrap();
    let middle = f.dir.join("middle.sqlite");
    store
        .db
        .execute("VACUUM INTO ?", [middle.to_str().unwrap()])
        .unwrap();
    let mut r = request(233, "second");
    r.expected_revision = None;
    store.execute_at(store.token(), &r, date()).unwrap();
    let latest = f.scan();
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    assert_eq!(
        control.checkpoint().unwrap().unwrap().compare(&latest),
        Comparison::Equal
    );
    fs::copy(middle, &f.path).unwrap();
    let checkpoint = control.checkpoint().unwrap();
    let state = control.state().unwrap();
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
    assert_eq!(control.state().unwrap(), state);
}

#[test]
fn interrupted_mount_and_close_preserve_checkpoint_and_have_typed_retry_outcomes() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let checkpoint = control.checkpoint().unwrap();
    let state = control.state().unwrap();
    let stop = snapshot::Control::default();
    assert!(matches!(
        Store::open_with_verification(&mut control, &f.path, &stop, |_| stop.cancel()),
        Err(Error::VerificationIncomplete(
            snapshot::Incomplete::Cancelled
        ))
    ));
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
    assert_eq!(control.state().unwrap(), state);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let checkpoint = store.control.checkpoint().unwrap();
    store
        .execute_at(store.token(), &request(234, "committed"), date())
        .unwrap();
    let stop = snapshot::Control::with_deadline(std::time::Instant::now());
    assert_eq!(
        store.close(&stop, |_| {}),
        Err(Error::UncleanClose(Box::new(
            Error::VerificationIncomplete(snapshot::Incomplete::Deadline)
        )))
    );
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(title(&store.db), "committed");
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
}

#[test]
fn completed_pairing_child_cancel_cannot_poison_the_next_mount() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = pairing_completion_tests::prepared(&mut store);
    let parent = OperationId::from_bytes([229; 16]);
    store
        .complete_pairing(store.token(), parent, &private)
        .unwrap();
    let child = store
        .inspect_pairing(store.token(), parent)
        .unwrap()
        .unwrap()
        .profile_step(0)
        .unwrap()
        .key_operation;
    let before = f.scan();
    assert_eq!(
        store.cancel_key_operation(store.token(), child),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(f.scan(), before);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn unconfirmed_bootstrap_cannot_be_erased_by_reconfiguration() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, code) = registration_tests::prepare(&mut store);
    let before = f.scan();
    assert!(
        store
            .stage_sync_cleanup(
                store.token(),
                OperationId::from_bytes([231; 16]),
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure
            )
            .is_err()
    );
    assert_eq!(f.scan(), before);
    store
        .confirm_bootstrap_recovery(
            store.token(),
            registration_tests::bootstrap(),
            code.expose(),
            &private,
        )
        .unwrap();
}

#[test]
fn cancelled_create_exact_retry_survives_two_remounts_and_never_restores_key_use() {
    use key_effects::{Intent, ReadResult, WriteResult};
    for intent in [
        Intent::Register {
            name: "new".into(),
            is_default: false,
        },
        Intent::PhiDomain,
    ] {
        for mode in [cleanup::Mode::Reconfigure, cleanup::Mode::RemoveDevice] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, draft, _) = cleanup_tests::prepare_confirmed(&mut store);
            let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
            let op = OperationId::from_bytes([237; 16]);
            let cleanup = OperationId::from_bytes([238; 16]);
            let reg = proof.operation();
            store
                .stage_key_operation(store.token(), op, &proof, &intent, &private)
                .unwrap();
            let a = store.issue_key_read(store.token(), op, &proof).unwrap();
            store
                .finish_key_read(a, ReadResult::Missing, &private)
                .unwrap();
            assert!(
                store
                    .retry_cancelled_key_create(store.token(), op, &proof)
                    .is_err()
            );
            let write = store.issue_key_write(store.token(), op, &proof).unwrap();
            let bytes = write.envelope().to_vec();
            let target = write.target().clone();
            store.cancel_key_operation(store.token(), op).unwrap();
            assert!(store.finish_key_write(write, WriteResult::Applied).is_err());
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let before = f.scan();
            assert_eq!(
                store.stage_sync_cleanup(store.token(), cleanup, reg, mode),
                Err(Error::CleanupPendingKeyOperation(op))
            );
            assert_eq!(f.scan(), before);
            let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
            assert!(
                store
                    .retry_cancelled_key_create(store.token(), op, &proof)
                    .is_err()
            );
            let read = store.issue_key_read(store.token(), op, &proof).unwrap();
            store
                .finish_key_read(read, ReadResult::Missing, &private)
                .unwrap();
            assert!(store.issue_key_write(store.token(), op, &proof).is_err());
            let retry = store
                .retry_cancelled_key_create(store.token(), op, &proof)
                .unwrap();
            assert_eq!(retry.envelope(), bytes);
            assert_eq!(retry.target(), &target);
            assert!(retry.expected().is_none());
            // Retry may commit remotely before another crash loses its reply.
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert!(store.finish_key_write(retry, WriteResult::Applied).is_err());
            let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
            let read = store.issue_key_read(store.token(), op, &proof).unwrap();
            let done = store
                .finish_key_read(read, ReadResult::Envelope(&bytes), &private)
                .unwrap();
            assert!(done.cancelled);
            assert_eq!(done.phase, key_effects::Phase::Ready);
            assert!(
                store
                    .open_key_payload(store.token(), op, &proof, &private)
                    .is_err()
            );
            store
                .stage_sync_cleanup(store.token(), cleanup, reg, mode)
                .unwrap();
        }
    }
}

#[test]
fn cancelled_create_never_dispatched_cannot_gain_a_first_write() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, _) = cleanup_tests::prepare_confirmed(&mut store);
    let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
    let op = OperationId::from_bytes([237; 16]);
    store
        .stage_key_operation(
            store.token(),
            op,
            &proof,
            &key_effects::Intent::PhiDomain,
            &private,
        )
        .unwrap();
    store.cancel_key_operation(store.token(), op).unwrap();
    let a = store.issue_key_read(store.token(), op, &proof).unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, &private)
        .unwrap();
    assert!(
        store
            .retry_cancelled_key_create(store.token(), op, &proof)
            .is_err()
    );
    assert!(store.issue_key_write(store.token(), op, &proof).is_err());
    store
        .stage_sync_cleanup(
            store.token(),
            OperationId::from_bytes([238; 16]),
            proof.operation(),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
}

#[test]
fn revoke_operation_conflict_is_terminal_but_unclassified_http_failure_is_not() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    cleanup_tests::prepare_confirmed(&mut store);
    let op = OperationId::from_bytes([237; 16]);
    let reg = OperationId::from_bytes([191; 16]);
    store
        .stage_sync_cleanup(store.token(), op, reg, cleanup::Mode::RemoveDevice)
        .unwrap();
    for _ in 0..2 {
        let attempt = store.issue_cleanup_revoke(store.token(), op).unwrap();
        assert_eq!(
            store
                .finish_cleanup_revoke(attempt, cleanup::RevokeResult::Unknown)
                .unwrap()
                .phase,
            cleanup::Phase::RevokeUncertain
        );
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
    }
    let attempt = store.issue_cleanup_revoke(store.token(), op).unwrap();
    assert_eq!(
        store
            .finish_cleanup_revoke(attempt, cleanup::RevokeResult::OperationConflict)
            .unwrap()
            .phase,
        cleanup::Phase::Rejected
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_sync_cleanup(store.token(), op)
            .unwrap()
            .unwrap()
            .phase,
        cleanup::Phase::Rejected
    );
    store
        .stage_sync_cleanup(
            store.token(),
            OperationId::from_bytes([238; 16]),
            reg,
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
}

#[test]
fn verification_does_not_classify_unrecognized_sqlite_failures_as_transient_or_corruption() {
    assert_eq!(
        domain_verification_error(Error::Storage(Some(rusqlite::ffi::SQLITE_ERROR))),
        Error::VerificationUnclassified {
            extended_code: Some(rusqlite::ffi::SQLITE_ERROR)
        }
    );
    assert_eq!(
        domain_verification_error(Error::Storage(None)),
        Error::VerificationUnclassified {
            extended_code: None
        }
    );
    assert_eq!(
        domain_verification_error(Error::Storage(Some(rusqlite::ffi::SQLITE_CORRUPT))),
        Error::RecoveryRequired
    );
    assert_eq!(
        domain_verification_error(Error::Busy),
        Error::VerificationIncomplete(snapshot::Incomplete::Busy)
    );
    assert_eq!(
        domain_verification_error(Error::Storage(Some(rusqlite::ffi::SQLITE_IOERR))),
        Error::VerificationIncomplete(snapshot::Incomplete::Read)
    );
}

#[test]
fn absent_recovery_cancel_on_a_paired_store_preserves_device_authorization() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = pairing_completion_tests::prepared(&mut store);
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    let draft = enrollment::bootstrap(&store.db, registration_tests::bootstrap())
        .unwrap()
        .draft;
    let (proof, _) = registration_tests::authorize(&mut store, &draft, &private);
    let before = f.scan();
    store
        .cancel_recovery_registration(store.token(), OperationId::from_bytes([237; 16]))
        .unwrap();
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    assert_eq!(f.scan(), before);
}

#[test]
fn reconfigure_preserves_uncertain_device_identity_and_fences_its_late_callback() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, code) = registration_tests::prepare(&mut store);
    store
        .confirm_bootstrap_recovery(
            store.token(),
            registration_tests::bootstrap(),
            code.expose(),
            &private,
        )
        .unwrap();
    let reg = OperationId::from_bytes([191; 16]);
    let a = store.issue_device_status(store.token(), reg).unwrap();
    store
        .finish_device_status(a, registration::StatusResult::Devices(&[]))
        .unwrap();
    let post = store.issue_device_registration(store.token(), reg).unwrap();
    let op = OperationId::from_bytes([237; 16]);
    assert!(
        store
            .stage_sync_cleanup(store.token(), op, reg, cleanup::Mode::RemoveDevice)
            .is_err()
    );
    store
        .stage_sync_cleanup(store.token(), op, reg, cleanup::Mode::Reconfigure)
        .unwrap();
    cleanup_tests::quiesce(&mut store, op);
    store.retire_local_sync_metadata(store.token(), op).unwrap();
    // Remote registration may arrive later. Local retirement is not revocation.
    assert!(
        store
            .finish_device_registration(post, registration::RegisterResult::Acknowledged)
            .is_err()
    );
    let history = retirement::read(&store.db, reg).unwrap().unwrap();
    assert_eq!(
        history.device.as_deref(),
        Some(draft.device().as_bytes().as_slice())
    );
    assert_eq!(history.target, draft.device().id().as_bytes());
    assert_eq!(
        history.original_stage,
        registration::Stage::RegistrationUncertain as i64
    );
    assert!(store.issue_device_status(store.token(), reg).is_err());
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(retirement::read(&store.db, reg).unwrap().is_some());
}

#[test]
fn pre_validation_registration_with_nul_label_is_refused_at_mount() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    registration_tests::prepare(&mut store);
    let op = OperationId::from_bytes([191; 16]);
    // Reconstruct a validly digested pre-fix kind-2 record. Only its first name
    // byte changes; its UTF-8 byte length and all lifecycle evidence stay intact.
    let (mut bytes, stage, epoch, security, attempt): (Vec<u8>, i64, i64, i64, i64) = store.db.query_row(
        "SELECT evidence,stage,enrollment_epoch,security_generation,attempt_count FROM lifecycle_journals WHERE operation_uuid=?",
        [op.as_bytes().as_slice()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
    let name_start = b"phi-bootstrap-registration-v1\0".len() + 16 + 32 + 3 + 4;
    assert_eq!(bytes[name_start], b'S');
    bytes[name_start] = 0;
    let mut hash = Sha256::new();
    hash.update(b"phi-device-registration-journal-v1\0");
    hash.update(op.as_bytes());
    for value in [stage, epoch, security, attempt] {
        hash.update(value.to_be_bytes());
    }
    hash.update(&bytes);
    store
        .db
        .execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE operation_uuid=?",
            params![bytes, hash.finalize().as_slice(), op.as_bytes().as_slice()],
        )
        .unwrap();
    assert_eq!(
        registration::validate(&store.db, store.token().security),
        Err(Error::InvalidData)
    );
    let before = f.scan();
    drop(store);
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::InvalidData)
    ));
    assert_eq!(f.scan(), before);
}
