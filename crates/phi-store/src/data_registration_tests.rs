use super::*;
use crate::data::{
    enrollment::CreateResult,
    registration::{
        self, DeviceAuthorization, EnvelopeResult, RegisterResult, Stage, StatusResult,
    },
};
use phi_core::keys::{DevicePrivateKey, SymmetricKey, bootstrap::Draft, devices::Device};

pub(super) fn bootstrap() -> OperationId {
    OperationId::from_bytes([190; 16])
}
fn operation() -> OperationId {
    OperationId::from_bytes([191; 16])
}
pub(super) fn prepare(
    store: &mut Store<'_, '_>,
) -> (DevicePrivateKey, Draft, phi_core::keys::SecretText) {
    prepare_with_key(store, DevicePrivateKey::from_bytes(&[101; 32]).unwrap())
}
pub(super) fn prepare_with_key(
    store: &mut Store<'_, '_>,
    private: DevicePrivateKey,
) -> (DevicePrivateKey, Draft, phi_core::keys::SecretText) {
    let (draft, code) = Draft::generate(private.public_key().unwrap()).unwrap();
    store
        .stage_bootstrap(store.token(), bootstrap(), &draft)
        .unwrap();
    let create = store
        .issue_bootstrap_create(store.token(), bootstrap())
        .unwrap();
    store
        .finish_bootstrap_create(create, CreateResult::Created)
        .unwrap();
    store
        .stage_bootstrap_registration(
            store.token(),
            operation(),
            bootstrap(),
            "Synthetic 设备",
            "mac",
        )
        .unwrap();
    (private, draft, code)
}
fn device(draft: &Draft, status: &str) -> Device {
    Device {
        id: draft.device().id(),
        public_key: draft.device().as_bytes().to_vec(),
        status: status.into(),
    }
}
fn state(store: &Store<'_, '_>) -> registration::Registration {
    store
        .inspect_registration(store.token(), operation())
        .unwrap()
        .unwrap()
}
fn status(store: &mut Store<'_, '_>, devices: &[Device]) {
    let attempt = store
        .issue_device_status(store.token(), operation())
        .unwrap();
    store
        .finish_device_status(attempt, StatusResult::Devices(devices))
        .unwrap();
}
pub(super) fn authorize(
    store: &mut Store<'_, '_>,
    draft: &Draft,
    private: &DevicePrivateKey,
) -> (DeviceAuthorization, SymmetricKey) {
    authorize_at(store, draft, private, operation())
}
/// [`authorize`] through an explicit registration operation, for a store that
/// enrolled again after a last-device reset.
pub(super) fn authorize_at(
    store: &mut Store<'_, '_>,
    draft: &Draft,
    private: &DevicePrivateKey,
    registration: OperationId,
) -> (DeviceAuthorization, SymmetricKey) {
    let attempt = store
        .issue_device_status(store.token(), registration)
        .unwrap();
    store
        .finish_device_status(attempt, StatusResult::Devices(&[device(draft, "active")]))
        .unwrap();
    let get = store
        .issue_device_envelope(store.token(), registration)
        .unwrap();
    store
        .finish_device_envelope(
            get,
            EnvelopeResult::Envelope(draft.device_envelope()),
            private,
        )
        .unwrap()
        .unwrap()
}

#[test]
fn bootstrap_registration_uses_exact_retained_payload_and_never_completes_pairing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    // A bootstrap without a registration has none to find.
    assert_eq!(
        store
            .bootstrap_registration(store.token(), bootstrap())
            .unwrap(),
        None
    );
    let (private, draft, code) = prepare(&mut store);
    let initial = state(&store);
    // The registration of a bootstrap is no join.
    assert_eq!(store.recovery_registration(store.token()).unwrap(), None);
    // The registration is found from its bootstrap, without its own
    // operation ID, and from no other operation.
    assert_eq!(
        store
            .bootstrap_registration(store.token(), bootstrap())
            .unwrap(),
        Some(initial.clone())
    );
    assert_eq!(
        store
            .bootstrap_registration(store.token(), operation())
            .unwrap(),
        None
    );
    assert!(matches!(
        store.stage_bootstrap(store.token(), operation(), &draft),
        Err(Error::OperationIdConflict)
    ));
    assert_eq!(
        store
            .stage_bootstrap_registration(
                store.token(),
                operation(),
                bootstrap(),
                "Synthetic 设备",
                "mac"
            )
            .unwrap(),
        initial
    );
    assert!(matches!(
        store.issue_device_registration(store.token(), operation()),
        Err(Error::RecoveryRequired)
    ));
    status(&mut store, &[]);
    let post = store
        .issue_device_registration(store.token(), operation())
        .unwrap();
    assert_eq!(post.bootstrap_draft(), Some(&draft));
    assert_eq!(post.name(), "Synthetic 设备");
    assert_eq!(post.platform(), "mac");
    store
        .finish_device_registration(post, RegisterResult::Acknowledged)
        .unwrap();
    assert_eq!(state(&store).stage, Stage::NeedsStatus);
    assert!(!state(&store).was_registered);
    let (proof, key) = authorize(&mut store, &draft, &private);
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    assert!(state(&store).was_registered);
    assert!(
        store
            .inspect_bootstrap(store.token(), bootstrap())
            .unwrap()
            .unwrap()
            .requires_recovery_confirmation()
    );
    let confirmed = store
        .confirm_bootstrap_recovery(store.token(), bootstrap(), code.expose(), &private)
        .unwrap();
    assert_eq!(confirmed.expose(), key.expose());
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM sync_state", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(store.control.state().unwrap().high_water, 50);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(state(&store).stage, Stage::Registered);
    // A new mount finds the same registration, and the reading grants
    // nothing.
    assert_eq!(
        store
            .bootstrap_registration(store.token(), bootstrap())
            .unwrap(),
        Some(state(&store))
    );
    assert!(matches!(
        store.validate_device_authorization(store.token(), &proof),
        Err(Error::StaleSession)
    ));
    assert!(matches!(
        store.issue_device_envelope(store.token(), operation()),
        Err(Error::RecoveryRequired)
    ));
    let (fresh, _) = authorize(&mut store, &draft, &private);
    store
        .validate_device_authorization(store.token(), &fresh)
        .unwrap();
}

#[test]
fn lost_registration_ack_restarts_with_status_and_preserves_every_request_byte() {
    for inserted in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, _) = prepare(&mut store);
        status(&mut store, &[]);
        let post = store
            .issue_device_registration(store.token(), operation())
            .unwrap();
        let original = post.bootstrap_draft().unwrap().encode();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.finish_device_registration(post, RegisterResult::Acknowledged),
            Err(Error::StaleSession)
        ));
        assert!(matches!(
            store.issue_device_registration(store.token(), operation()),
            Err(Error::RecoveryRequired)
        ));
        if !inserted {
            status(&mut store, &[]);
            let retry = store
                .issue_device_registration(store.token(), operation())
                .unwrap();
            assert_eq!(retry.bootstrap_draft().unwrap().encode(), original);
            store
                .finish_device_registration(retry, RegisterResult::Unknown)
                .unwrap();
        }
        let (proof, _) = authorize(&mut store, &draft, &private);
        store
            .validate_device_authorization(store.token(), &proof)
            .unwrap();
    }
}

#[test]
fn persisted_absence_or_active_status_never_grants_a_new_mount_a_network_permit() {
    for active in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, draft, _) = prepare(&mut store);
        let devices = if active {
            vec![device(&draft, "active")]
        } else {
            vec![]
        };
        status(&mut store, &devices);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.issue_device_registration(store.token(), operation()),
            Err(Error::RecoveryRequired)
        ));
        assert!(matches!(
            store.issue_device_envelope(store.token(), operation()),
            Err(Error::RecoveryRequired)
        ));
        status(&mut store, &[device(&draft, "revoked")]);
        assert_eq!(state(&store).stage, Stage::Revoked);
        assert!(matches!(
            store.issue_device_registration(store.token(), operation()),
            Err(Error::RecoveryRequired)
        ));
        assert!(matches!(
            store.issue_device_status(store.token(), operation()),
            Err(Error::RecoveryRequired)
        ));
    }
}

#[test]
fn revoked_or_mismatched_registration_never_rotates_or_overwrites_identity() {
    for result in [
        RegisterResult::Revoked,
        RegisterResult::PublicKeyMismatch,
        RegisterResult::Unauthorized,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, draft, _) = prepare(&mut store);
        status(&mut store, &[]);
        let post = store
            .issue_device_registration(store.token(), operation())
            .unwrap();
        store.finish_device_registration(post, result).unwrap();
        assert_eq!(
            state(&store).stage,
            match result {
                RegisterResult::Revoked => Stage::Revoked,
                RegisterResult::PublicKeyMismatch => Stage::JoinRequired,
                _ => Stage::NeedsStatus,
            }
        );
        assert!(matches!(
            store.issue_device_registration(store.token(), operation()),
            Err(Error::RecoveryRequired)
        ));
        assert_eq!(
            store
                .inspect_bootstrap(store.token(), bootstrap())
                .unwrap()
                .unwrap()
                .draft,
            draft
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM host_effects", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[test]
fn missing_envelope_can_finish_initial_registration_but_cannot_reenroll_an_old_device() {
    for completed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, _) = prepare(&mut store);
        if completed {
            authorize(&mut store, &draft, &private);
        } else {
            status(&mut store, &[device(&draft, "active")]);
        }
        if completed {
            status(&mut store, &[device(&draft, "active")]);
        }
        let get = store
            .issue_device_envelope(store.token(), operation())
            .unwrap();
        assert!(
            store
                .finish_device_envelope(get, EnvelopeResult::Missing, &private)
                .unwrap()
                .is_none()
        );
        if completed {
            assert_eq!(state(&store).stage, Stage::JoinRequired);
        } else {
            assert!(matches!(
                store.issue_device_registration(store.token(), operation()),
                Err(Error::RecoveryRequired)
            ));
            status(&mut store, &[device(&draft, "active")]);
            let post = store
                .issue_device_registration(store.token(), operation())
                .unwrap();
            assert_eq!(post.bootstrap_draft(), Some(&draft));
        }
    }
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, _) = prepare(&mut store);
    authorize(&mut store, &draft, &private);
    status(&mut store, &[]);
    assert_eq!(state(&store).stage, Stage::JoinRequired);
}

#[test]
fn invalid_or_other_account_envelopes_never_return_an_authorized_key() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, _) = prepare(&mut store);
    let (other, _) = Draft::generate(draft.device().clone()).unwrap();
    for bytes in [&[][..], other.device_envelope().as_slice()] {
        status(&mut store, &[device(&draft, "active")]);
        let get = store
            .issue_device_envelope(store.token(), operation())
            .unwrap();
        assert!(matches!(
            store.finish_device_envelope(get, EnvelopeResult::Envelope(bytes), &private),
            Err(Error::Key(_))
        ));
        assert!(!state(&store).was_registered);
        assert!(matches!(
            store.issue_device_envelope(store.token(), operation()),
            Err(Error::RecoveryRequired)
        ));
    }
    let (proof, _) = authorize(&mut store, &draft, &private);
    for unavailable in [false, true] {
        status(&mut store, &[device(&draft, "active")]);
        let get = store
            .issue_device_envelope(store.token(), operation())
            .unwrap();
        let result = if unavailable {
            EnvelopeResult::Unavailable
        } else {
            EnvelopeResult::Unauthorized
        };
        assert!(
            store
                .finish_device_envelope(get, result, &private)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            store.validate_device_authorization(store.token(), &proof),
            Err(Error::StaleSession)
        ));
    }
}

#[test]
fn failed_new_request_and_negative_reply_fence_old_proofs_and_callbacks_in_memory() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, draft, _) = prepare(&mut store);
        let (proof, _) = authorize(&mut store, &draft, &private);
        let old = store
            .issue_device_status(store.token(), operation())
            .unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .issue_device_status(store.token(), operation())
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
                .finish_device_status(old, StatusResult::Devices(&[device(&draft, "active")]))
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (fresh, _) = authorize(&mut store, &draft, &private);
        let read = store
            .issue_device_status(store.token(), operation())
            .unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .finish_device_status(read, StatusResult::Devices(&[device(&draft, "revoked")]))
                .is_err()
        );
        assert!(
            store
                .validate_device_authorization(store.token(), &fresh)
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(
            store
                .validate_device_authorization(store.token(), &fresh)
                .is_err()
        );
        if state(&store).stage != Stage::Revoked {
            status(&mut store, &[device(&draft, "revoked")]);
        }
        assert_eq!(state(&store).stage, Stage::Revoked);
    }
}

#[test]
fn every_effect_boundary_is_atomic_and_never_returns_authority_before_commit() {
    for step in 0..7 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, draft, _) = prepare(&mut store);
            let get = if step == 1 {
                Some(
                    store
                        .issue_device_status(store.token(), operation())
                        .unwrap(),
                )
            } else {
                None
            };
            if matches!(step, 2 | 3) {
                status(&mut store, &[]);
            }
            let post = if step == 3 {
                Some(
                    store
                        .issue_device_registration(store.token(), operation())
                        .unwrap(),
                )
            } else {
                None
            };
            if matches!(step, 4..=6) {
                status(&mut store, &[device(&draft, "active")]);
            }
            let envelope = if step >= 5 {
                Some(
                    store
                        .issue_device_envelope(store.token(), operation())
                        .unwrap(),
                )
            } else {
                None
            };
            let before = f.scan().digest();
            store.failure = Some(failure);
            let result = match step {
                0 => store
                    .issue_device_status(store.token(), operation())
                    .map(|_| ()),
                1 => store
                    .finish_device_status(get.unwrap(), StatusResult::Devices(&[]))
                    .map(|_| ()),
                2 => store
                    .issue_device_registration(store.token(), operation())
                    .map(|_| ()),
                3 => store
                    .finish_device_registration(post.unwrap(), RegisterResult::Acknowledged)
                    .map(|_| ()),
                4 => store
                    .issue_device_envelope(store.token(), operation())
                    .map(|_| ()),
                5 => store
                    .finish_device_envelope(
                        envelope.unwrap(),
                        EnvelopeResult::Envelope(draft.device_envelope()),
                        &private,
                    )
                    .map(|_| ()),
                _ => store
                    .finish_device_envelope(
                        envelope.unwrap(),
                        EnvelopeResult::Unauthorized,
                        &private,
                    )
                    .map(|_| ()),
            };
            assert!(result.is_err(), "step {step}");
            if failure != Failure::Commit {
                assert_eq!(f.scan().digest(), before);
            }
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                state(&store).was_registered,
                step == 5 && failure == Failure::Commit
            );
        }
    }
}

#[test]
fn original_account_and_evidence_are_required_before_registration_or_authorization() {
    let f = Fixture::new();
    let other = Fixture::new_named("other");
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .stage_bootstrap_registration(
                store.token(),
                operation(),
                bootstrap(),
                "name",
                "platform"
            )
            .is_err()
    );
    let (_, draft, _) = prepare(&mut store);
    let old = store
        .issue_device_status(store.token(), operation())
        .unwrap();
    let mut other_lock = locking::AccountLock::acquire(&other.dir).unwrap();
    let mut other_control = ControlStore::open(&mut other_lock, &other.identity).unwrap();
    let mut other_store = Store::open(&mut other_control, &other.path).unwrap();
    prepare(&mut other_store);
    assert!(matches!(
        other_store.finish_device_status(old, StatusResult::Devices(&[])),
        Err(Error::StaleSession)
    ));
    for devices in [
        vec![device(&draft, "active"), device(&draft, "active")],
        vec![device(&draft, "future")],
    ] {
        let get = store
            .issue_device_status(store.token(), operation())
            .unwrap();
        assert!(matches!(
            store.finish_device_status(get, StatusResult::Devices(&devices)),
            Err(Error::InvalidData)
        ));
        assert!(matches!(
            store.issue_device_registration(store.token(), operation()),
            Err(Error::RecoveryRequired)
        ));
    }
    drop(store);
    let db = f.connection();
    db.execute(
        "UPDATE lifecycle_journals SET outcome=1,stage=5 WHERE kind=2",
        [],
    )
    .unwrap();
    let before = f.scan().digest();
    assert!(Store::open(&mut control, &f.path).is_err());
    assert_eq!(f.scan().digest(), before);
}

#[test]
fn fresh_ciphertext_for_same_ark_is_accepted_but_real_sqlite_abort_retires_its_proof() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, draft, code) = prepare(&mut store);
    let ark = draft.recover(code.expose(), &private).unwrap();
    let resealed = phi_core::keys::seal_device(ark.expose(), draft.device()).unwrap();
    assert_ne!(resealed, draft.device_envelope());
    status(&mut store, &[device(&draft, "active")]);
    let get = store
        .issue_device_envelope(store.token(), operation())
        .unwrap();
    let (proof, key) = store
        .finish_device_envelope(get, EnvelopeResult::Envelope(&resealed), &private)
        .unwrap()
        .unwrap();
    assert_eq!(ark.expose(), key.expose());
    let before = f.scan().digest();
    store.db.commit_hook(Some(|| true)).unwrap();
    assert!(matches!(
        store.issue_device_status(store.token(), operation()),
        Err(Error::CommitOutcomeUnknown)
    ));
    assert!(
        store
            .validate_device_authorization(store.token(), &proof)
            .is_err()
    );
    drop(store);
    assert_eq!(f.scan().digest(), before);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .validate_device_authorization(store.token(), &proof)
            .is_err()
    );
    status(&mut store, &[device(&draft, "revoked")]);
    assert_eq!(state(&store).stage, Stage::Revoked);
}

#[test]
fn registration_staging_failures_preserve_parent_and_committed_retry_recovers_one_child() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = DevicePrivateKey::from_bytes(&[101; 32]).unwrap();
        let (draft, _) = Draft::generate(private.public_key().unwrap()).unwrap();
        store
            .stage_bootstrap(store.token(), bootstrap(), &draft)
            .unwrap();
        let attempt = store
            .issue_bootstrap_create(store.token(), bootstrap())
            .unwrap();
        store
            .finish_bootstrap_create(attempt, CreateResult::Created)
            .unwrap();
        let before = f.scan().digest();
        store.failure = Some(failure);
        assert!(
            store
                .stage_bootstrap_registration(
                    store.token(),
                    operation(),
                    bootstrap(),
                    "name",
                    "platform"
                )
                .is_err()
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan().digest(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_registration(store.token(), operation())
                .unwrap()
                .is_some(),
            failure == Failure::Commit
        );
        store
            .stage_bootstrap_registration(
                store.token(),
                operation(),
                bootstrap(),
                "name",
                "platform",
            )
            .unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM lifecycle_journals", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}
