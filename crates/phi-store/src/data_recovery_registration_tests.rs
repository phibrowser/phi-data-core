use super::*;
use crate::data::registration::recovery::AccountResult;
use crate::data::registration::{self, EnvelopeResult, RegisterResult, Stage, StatusResult};
use phi_core::keys::{
    DevicePrivateKey, SecretText,
    bootstrap::{AccountEnvelope, Draft, KDF_VERSION},
    devices::Device,
    seal_device,
};

fn op() -> OperationId {
    OperationId::from_bytes([216; 16])
}
fn private() -> DevicePrivateKey {
    DevicePrivateKey::from_bytes(&[19; 32]).unwrap()
}
fn material() -> (AccountEnvelope, SecretText) {
    let (draft, code) = Draft::generate(private().public_key().unwrap()).unwrap();
    (
        AccountEnvelope {
            kdf_version: KDF_VERSION.into(),
            salt: draft.salt().to_vec(),
            recovery_envelope: draft.recovery_envelope().to_vec(),
        },
        code,
    )
}
fn lookup(store: &mut Store<'_, '_>, account: &AccountEnvelope) {
    let get = store
        .issue_recovery_account(
            store.token(),
            op(),
            &private().public_key().unwrap(),
            "device",
            "mac",
        )
        .unwrap();
    assert!(
        store
            .finish_recovery_account(get, AccountResult::Account(account))
            .unwrap()
    );
}
fn stage(
    store: &mut Store<'_, '_>,
    account: &AccountEnvelope,
    code: &str,
) -> registration::Registration {
    lookup(store, account);
    store
        .confirm_recovery_registration(store.token(), op(), code, &private())
        .unwrap()
}
fn status(store: &mut Store<'_, '_>, state: Option<&str>) {
    let devices: Vec<_> = state
        .into_iter()
        .map(|status| {
            let public = private().public_key().unwrap();
            Device {
                id: public.id(),
                public_key: public.as_bytes().to_vec(),
                status: status.into(),
            }
        })
        .collect();
    let get = store.issue_device_status(store.token(), op()).unwrap();
    store
        .finish_device_status(get, StatusResult::Devices(&devices))
        .unwrap();
}
fn count(store: &Store<'_, '_>, table: &str) -> i64 {
    store
        .db
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn the_registration_of_a_join_is_found_without_its_operation_id() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (account, code) = material();
    let found = |store: &Store<'_, '_>| store.recovery_registration(store.token()).unwrap();
    assert_eq!(found(&store), None);
    // The read of the account's keys alone stages nothing to find.
    lookup(&mut store, &account);
    assert_eq!(found(&store), None);
    let staged = store
        .confirm_recovery_registration(store.token(), op(), code.expose(), &private())
        .unwrap();
    assert_eq!(staged.stage, Stage::NeedsStatus);
    let device = private().public_key().unwrap();
    assert_eq!(found(&store), Some((staged.clone(), device.clone())));
    drop(store);
    // A new mount finds it, and the reading writes nothing.
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan().digest();
    assert_eq!(found(&store), Some((staged, device.clone())));
    assert_eq!(f.scan().digest(), before);
    // A cancelled join is still found, as cancelled, and a later one is
    // the latest.
    store
        .cancel_recovery_registration(store.token(), op())
        .unwrap();
    let (cancelled, _) = found(&store).unwrap();
    assert_eq!(
        (cancelled.operation, cancelled.stage),
        (op(), Stage::Cancelled)
    );
    let later = OperationId::from_bytes([217; 16]);
    let get = store
        .issue_recovery_account(store.token(), later, &device, "device", "mac")
        .unwrap();
    assert!(
        store
            .finish_recovery_account(get, AccountResult::Account(&account))
            .unwrap()
    );
    let again = store
        .confirm_recovery_registration(store.token(), later, code.expose(), &private())
        .unwrap();
    assert_eq!(found(&store), Some((again, device)));
}

#[test]
fn cleanup_retires_recovery_ciphertexts_and_keeps_the_operation_identity_reserved() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (account, code) = material();
    stage(&mut store, &account, code.expose());
    let cleanup_id = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(store.token(), cleanup_id, op(), cleanup::Mode::Reconfigure)
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup_id);
    store
        .retire_local_sync_metadata(store.token(), cleanup_id)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .issue_recovery_account(
                store.token(),
                op(),
                &private().public_key().unwrap(),
                "device",
                "mac"
            )
            .is_err()
    );
    let retired = retirement::read(&store.db, op()).unwrap().unwrap();
    assert_eq!(retired.kind, 8);
    assert_eq!(retired.epoch, 1);
}

#[test]
fn recovery_retains_one_envelope_across_unknown_registration_and_restart() {
    let f = Fixture::new();
    let (account, code) = material();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let first = stage(&mut store, &account, code.expose());
    assert_eq!(first.origin, registration::Origin::Recovery);
    assert_eq!(first.enrollment_epoch, 1);
    assert_eq!(stage(&mut store, &account, code.expose()), first);
    status(&mut store, None);
    let post = store
        .issue_device_registration(store.token(), op())
        .unwrap();
    let bytes = post.envelope().to_vec();
    let ark = phi_core::keys::open_device_key(&bytes, &private()).unwrap();
    store
        .finish_device_registration(post, RegisterResult::Unknown)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .issue_device_registration(store.token(), op())
            .is_err()
    );
    status(&mut store, None);
    let post = store
        .issue_device_registration(store.token(), op())
        .unwrap();
    assert_eq!(post.envelope(), bytes);
    store
        .finish_device_registration(post, RegisterResult::Acknowledged)
        .unwrap();
    status(&mut store, Some("active"));
    let get = store.issue_device_envelope(store.token(), op()).unwrap();
    let resealed = seal_device(ark.expose(), &private().public_key().unwrap()).unwrap();
    let (proof, key) = store
        .finish_device_envelope(get, EnvelopeResult::Envelope(&resealed), &private())
        .unwrap()
        .unwrap();
    assert_eq!(key.expose(), ark.expose());
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    assert_eq!(count(&store, "sync_state"), 0);
    assert_eq!(count(&store, "host_effects"), 0);
    assert_eq!(store.control.state().unwrap().high_water, 50);
    for secret in [
        code.expose().as_bytes(),
        ark.expose().as_slice(),
        private().expose().as_slice(),
    ] {
        for path in [&f.path, &f.path.with_file_name("data.sqlite-wal")] {
            if let Ok(bytes) = fs::read(path) {
                assert!(!bytes.windows(secret.len()).any(|w| w == secret));
            }
        }
    }
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .validate_device_authorization(store.token(), &proof)
            .is_err()
    );
}

#[test]
fn fresh_account_and_actual_code_decryption_are_required_before_any_journal() {
    for case in 0..8 {
        let f = Fixture::new();
        let (mut account, code) = material();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan().digest();
        if case == 0 {
            assert!(
                store
                    .confirm_recovery_registration(store.token(), op(), code.expose(), &private())
                    .is_err()
            );
        } else {
            let get = store
                .issue_recovery_account(
                    store.token(),
                    op(),
                    &private().public_key().unwrap(),
                    "device",
                    "mac",
                )
                .unwrap();
            match case {
                1 => assert!(
                    !store
                        .finish_recovery_account(get, AccountResult::Missing)
                        .unwrap()
                ),
                2 => assert!(
                    !store
                        .finish_recovery_account(get, AccountResult::Unauthorized)
                        .unwrap()
                ),
                3 => assert!(
                    !store
                        .finish_recovery_account(get, AccountResult::Unavailable)
                        .unwrap()
                ),
                _ => {
                    if case == 4 {
                        account.kdf_version = "future".into();
                    }
                    if case == 5 {
                        account.recovery_envelope[60] ^= 1;
                    }
                    let _ = store.finish_recovery_account(get, AccountResult::Account(&account));
                    let input = if case == 6 {
                        "invalid-code"
                    } else {
                        code.expose()
                    };
                    let device = if case == 7 {
                        DevicePrivateKey::from_bytes(&[21; 32]).unwrap()
                    } else {
                        private()
                    };
                    assert!(
                        store
                            .confirm_recovery_registration(store.token(), op(), input, &device)
                            .is_err()
                    );
                }
            }
        }
        assert_eq!(count(&store, "lifecycle_journals"), 0);
        assert_eq!(f.scan().digest(), before);
        assert!(store.issue_device_status(store.token(), op()).is_err());
    }
}

#[test]
fn recovery_never_automatically_reregisters_revoked_or_missing_registered_devices() {
    for revoked in [true, false] {
        let f = Fixture::new();
        let (account, code) = material();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store, &account, code.expose());
        if revoked {
            status(&mut store, Some("revoked"));
        } else {
            status(&mut store, None);
            let post = store
                .issue_device_registration(store.token(), op())
                .unwrap();
            let bytes = post.envelope().to_vec();
            store
                .finish_device_registration(post, RegisterResult::Acknowledged)
                .unwrap();
            status(&mut store, Some("active"));
            let get = store.issue_device_envelope(store.token(), op()).unwrap();
            store
                .finish_device_envelope(get, EnvelopeResult::Envelope(&bytes), &private())
                .unwrap()
                .unwrap();
            status(&mut store, None);
        }
        assert_eq!(
            store
                .inspect_registration(store.token(), op())
                .unwrap()
                .unwrap()
                .stage,
            if revoked {
                Stage::Revoked
            } else {
                Stage::JoinRequired
            }
        );
        assert!(
            store
                .issue_device_registration(store.token(), op())
                .is_err()
        );
        assert!(
            store
                .issue_recovery_account(
                    store.token(),
                    op(),
                    &private().public_key().unwrap(),
                    "device",
                    "mac"
                )
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(store.issue_device_status(store.token(), op()).is_err());
        assert_eq!(count(&store, "host_effects"), 0);
    }
}

#[test]
fn cancellation_refresh_and_wrong_mount_fence_read_only_recovery_callbacks() {
    for action in 0..4 {
        let f = Fixture::new();
        let (account, code) = material();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let token = store.token();
        let get = store
            .issue_recovery_account(
                token,
                op(),
                &private().public_key().unwrap(),
                "device",
                "mac",
            )
            .unwrap();
        match action {
            0 => store.cancel_recovery_registration(token, op()).unwrap(),
            1 => {
                let _ = store
                    .issue_recovery_account(
                        token,
                        op(),
                        &private().public_key().unwrap(),
                        "device",
                        "mac",
                    )
                    .unwrap();
            }
            2 => {
                drop(store);
                store = Store::open(&mut control, &f.path).unwrap();
            }
            _ => {
                store.fenced = true;
            }
        }
        assert!(
            store
                .finish_recovery_account(get, AccountResult::Account(&account))
                .is_err()
        );
        assert!(
            store
                .confirm_recovery_registration(token, op(), code.expose(), &private())
                .is_err()
        );
        assert_eq!(count(&store, "lifecycle_journals"), 0);
    }
}

#[test]
fn confirmation_failures_leave_no_authority_and_reuse_committed_ciphertext() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let (account, code) = material();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        lookup(&mut store, &account);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .confirm_recovery_registration(store.token(), op(), code.expose(), &private())
                .is_err()
        );
        store.failure = None;
        assert!(
            store
                .confirm_recovery_registration(store.token(), op(), code.expose(), &private())
                .is_err()
        );
        let retained: Option<Vec<u8>> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=8",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
            assert!(retained.is_none());
        } else {
            assert!(retained.is_some());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store, &account, code.expose());
        if let Some(retained) = retained {
            assert_eq!(
                retained,
                store
                    .db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=8",
                        [],
                        |r| r.get::<_, Vec<u8>>(0)
                    )
                    .unwrap()
            );
        }
        assert_eq!(count(&store, "lifecycle_journals"), 1);
        assert_eq!(count(&store, "sync_state"), 0);
        assert_eq!(store.control.state().unwrap().high_water, 50);
    }
}

#[test]
fn cancellation_failures_retire_dispatched_envelopes_and_terminal_state_survives_reopen() {
    for failure in [
        None,
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
    ] {
        let f = Fixture::new();
        let (account, code) = material();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store, &account, code.expose());
        status(&mut store, None);
        let post = store
            .issue_device_registration(store.token(), op())
            .unwrap();
        let bytes = post.envelope().to_vec();
        store
            .finish_device_registration(post, RegisterResult::Acknowledged)
            .unwrap();
        status(&mut store, Some("active"));
        let get = store.issue_device_envelope(store.token(), op()).unwrap();
        let before = f.scan();
        store.failure = failure;
        assert_eq!(
            store
                .cancel_recovery_registration(store.token(), op())
                .is_ok(),
            failure.is_none()
        );
        store.failure = None;
        assert!(
            store
                .finish_device_envelope(get, EnvelopeResult::Envelope(&bytes), &private())
                .is_err()
        );
        assert!(store.issue_device_envelope(store.token(), op()).is_err());
        assert!(store.issue_device_status(store.token(), op()).is_err());
        assert!(
            store
                .issue_recovery_account(
                    store.token(),
                    op(),
                    &private().public_key().unwrap(),
                    "device",
                    "mac"
                )
                .is_err()
        );
        if matches!(failure, Some(Failure::Row | Failure::Sequence)) {
            assert_eq!(f.scan(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let terminal = matches!(failure, None | Some(Failure::Commit));
        assert_eq!(
            store
                .inspect_registration(store.token(), op())
                .unwrap()
                .unwrap()
                .stage
                == Stage::Cancelled,
            terminal
        );
        if terminal {
            assert!(store.issue_device_status(store.token(), op()).is_err());
            let before = f.scan();
            store
                .cancel_recovery_registration(store.token(), op())
                .unwrap();
            assert_eq!(before, f.scan());
        } else {
            store
                .cancel_recovery_registration(store.token(), op())
                .unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn cancelled_recovery_allows_explicit_new_join_but_never_changes_device_implicitly() {
    let f = Fixture::new();
    let (account, code) = material();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    stage(&mut store, &account, code.expose());
    let approval = OperationId::from_bytes([217; 16]);
    assert!(
        store
            .stage_legacy_approval(
                store.token(),
                approval,
                &private().public_key().unwrap(),
                "device",
                "mac"
            )
            .is_err()
    );
    let next = OperationId::from_bytes([218; 16]);
    assert!(
        store
            .issue_recovery_account(
                store.token(),
                next,
                &private().public_key().unwrap(),
                "device",
                "mac"
            )
            .is_err()
    );
    store
        .cancel_recovery_registration(store.token(), op())
        .unwrap();
    let other = DevicePrivateKey::from_bytes(&[21; 32]).unwrap();
    assert!(
        store
            .issue_recovery_account(
                store.token(),
                next,
                &other.public_key().unwrap(),
                "device",
                "mac"
            )
            .is_err()
    );
    assert!(
        store
            .stage_legacy_approval(
                store.token(),
                approval,
                &other.public_key().unwrap(),
                "device",
                "mac"
            )
            .is_err()
    );
    let parent = store
        .stage_legacy_approval(
            store.token(),
            approval,
            &private().public_key().unwrap(),
            "device",
            "mac",
        )
        .unwrap();
    assert_eq!(parent.enrollment_epoch, 2);
    assert!(
        store
            .issue_recovery_account(
                store.token(),
                next,
                &private().public_key().unwrap(),
                "device",
                "mac"
            )
            .is_err()
    );
    store.cancel_approval(store.token(), approval).unwrap();
    let get = store
        .issue_recovery_account(
            store.token(),
            next,
            &private().public_key().unwrap(),
            "device",
            "mac",
        )
        .unwrap();
    store
        .finish_recovery_account(get, AccountResult::Account(&account))
        .unwrap();
    let recovered = store
        .confirm_recovery_registration(store.token(), next, code.expose(), &private())
        .unwrap();
    assert_eq!(recovered.enrollment_epoch, 3);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn changed_account_or_operation_parameters_do_not_replace_committed_recovery() {
    let f = Fixture::new();
    let (account, code) = material();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let initial = stage(&mut store, &account, code.expose());
    let before = f.scan();
    for (name, platform, device) in [
        ("renamed", "mac", private()),
        ("device", "win", private()),
        (
            "device",
            "mac",
            DevicePrivateKey::from_bytes(&[21; 32]).unwrap(),
        ),
    ] {
        assert!(
            store
                .issue_recovery_account(
                    store.token(),
                    op(),
                    &device.public_key().unwrap(),
                    name,
                    platform
                )
                .is_err()
        );
    }
    let (other_account, other_code) = material();
    lookup(&mut store, &other_account);
    assert!(
        store
            .confirm_recovery_registration(store.token(), op(), other_code.expose(), &private())
            .is_err()
    );
    assert_eq!(
        store
            .inspect_registration(store.token(), op())
            .unwrap()
            .unwrap(),
        initial
    );
    assert_eq!(before, f.scan());
    assert!(
        store
            .issue_device_registration(store.token(), op())
            .is_err()
    );
    lookup(&mut store, &account);
    store
        .confirm_recovery_registration(store.token(), op(), code.expose(), &private())
        .unwrap();
    assert_eq!(before, f.scan());
}

#[test]
fn recovery_refresh_and_cancel_retire_prior_authority_before_control_reads() {
    for cancel in [false, true] {
        let f = Fixture::new();
        let (account, code) = material();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store, &account, code.expose());
        status(&mut store, None);
        let post = store
            .issue_device_registration(store.token(), op())
            .unwrap();
        let bytes = post.envelope().to_vec();
        store
            .finish_device_registration(post, RegisterResult::Acknowledged)
            .unwrap();
        status(&mut store, Some("active"));
        let get = store.issue_device_envelope(store.token(), op()).unwrap();
        let (proof, _) = store
            .finish_device_envelope(get, EnvelopeResult::Envelope(&bytes), &private())
            .unwrap()
            .unwrap();
        let db = Connection::open(f.dir.join("control.sqlite")).unwrap();
        db.execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
            .unwrap();
        if cancel {
            assert!(
                store
                    .cancel_recovery_registration(store.token(), op())
                    .is_err()
            );
        } else {
            assert!(
                store
                    .issue_recovery_account(
                        store.token(),
                        op(),
                        &private().public_key().unwrap(),
                        "device",
                        "mac"
                    )
                    .is_err()
            );
        }
        db.execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
            .unwrap();
        assert!(
            store
                .validate_device_authorization(store.token(), &proof)
                .is_err()
        );
    }
}

#[test]
fn recovered_registration_composes_with_final_pairing_and_receipt_recovery() {
    use phi_core::{
        ids::ProfileUuid,
        keys::{SymmetricKey, profiles},
    };
    let f = Fixture::new();
    let (account, code) = material();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    stage(&mut store, &account, code.expose());
    status(&mut store, None);
    let post = store
        .issue_device_registration(store.token(), op())
        .unwrap();
    let bytes = post.envelope().to_vec();
    store
        .finish_device_registration(post, RegisterResult::Acknowledged)
        .unwrap();
    status(&mut store, Some("active"));
    let get = store.issue_device_envelope(store.token(), op()).unwrap();
    let (proof, ark) = store
        .finish_device_envelope(get, EnvelopeResult::Envelope(&bytes), &private())
        .unwrap()
        .unwrap();
    let domain = OperationId::from_bytes([21; 16]);
    store
        .stage_key_operation(
            store.token(),
            domain,
            &proof,
            &key_effects::Intent::PhiDomain,
            &private(),
        )
        .unwrap();
    let a = store.issue_key_read(store.token(), domain, &proof).unwrap();
    let body = profiles::seal(
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        "phi",
        None,
        &ark,
    )
    .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private())
        .unwrap();
    let body = profiles::seal(
        &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
        "Account",
        Some(true),
        &ark,
    )
    .unwrap();
    let rows = vec![(
        ProfileUuid::new("account-default".into()).unwrap(),
        body.clone(),
    )];
    let native = vec![pairing_review::NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }];
    let c = super::pairing_key_tests::confirm_registry(
        &mut store,
        &proof,
        &private(),
        &rows,
        0,
        &native,
        Default::default(),
    );
    let pairing_op = OperationId::from_bytes([219; 16]);
    let parent = store
        .begin_pairing_keys(store.token(), pairing_op, &c, &private(), 2)
        .unwrap();
    let a = store
        .issue_key_read(
            store.token(),
            parent.profile_step(0).unwrap().key_operation,
            &proof,
        )
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private())
        .unwrap();
    let result = store
        .complete_pairing(store.token(), pairing_op, &private())
        .unwrap();
    assert_eq!(count(&store, "sync_state"), 1);
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    let before = f.scan();
    assert!(
        store
            .cancel_recovery_registration(store.token(), op())
            .is_err()
    );
    assert_eq!(f.scan(), before);
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    assert!(
        store
            .issue_recovery_account(
                store.token(),
                op(),
                &private().public_key().unwrap(),
                "device",
                "mac"
            )
            .is_err()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(
        store
            .complete_pairing(store.token(), pairing_op, &private())
            .unwrap(),
        result
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn corrupt_recovery_journals_are_preserved_and_refuse_writer_admission() {
    for change in [
        "format_version=2",
        "stage=9",
        "stage=5",
        "stage=8",
        "enrollment_epoch=0",
        "security_generation=1",
        "target_identity=x'01'",
        "public_key_identity=zeroblob(32)",
        "expected_revision=0",
        "secret_reference='secret'",
        "request_id='not-a-request'",
        "decision_digest=zeroblob(32)",
        "attempt_count=0,stage=3",
        "outcome=4",
        "evidence=evidence||x'00'",
    ] {
        let f = Fixture::new();
        let (account, code) = material();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        stage(&mut store, &account, code.expose());
        drop(store);
        let db = f.connection();
        // Preserve BLOB storage class for the intentionally appended byte.
        let change = if change == "evidence=evidence||x'00'" {
            "evidence=cast(evidence||x'00' AS BLOB)"
        } else {
            change
        };
        db.execute_batch(&format!("UPDATE lifecycle_journals SET {change} WHERE kind=8; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1")).unwrap();
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn recovery_registration_crash_child() {
    let Ok(path) = std::env::var("PHI_RECOVERY_REGISTRATION_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let step = std::env::var("PHI_RECOVERY_REGISTRATION_STEP").unwrap();
    let (account, code) = material();
    if step == "post" {
        status(&mut store, None);
    } else {
        lookup(&mut store, &account);
    }
    if std::env::var("PHI_RECOVERY_REGISTRATION_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    if step == "post" {
        store
            .issue_device_registration(store.token(), op())
            .unwrap();
    } else {
        store
            .confirm_recovery_registration(store.token(), op(), code.expose(), &private())
            .unwrap();
    }
    std::process::exit(72);
}

#[test]
fn process_exit_never_loses_registration_intent_or_restores_authority() {
    for step in ["stage", "post"] {
        for when in ["before_commit", "before_ack"] {
            let f = Fixture::new();
            if step == "post" {
                let (account, code) = material();
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                stage(&mut store, &account, code.expose());
            }
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::recovery_registration_tests::recovery_registration_crash_child",
                    "--nocapture",
                ])
                .env("PHI_RECOVERY_REGISTRATION_DATA", &f.path)
                .env("PHI_RECOVERY_REGISTRATION_STEP", step)
                .env("PHI_RECOVERY_REGISTRATION_WHEN", when)
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(if when == "before_commit" { 71 } else { 72 }),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let loaded = store.inspect_registration(store.token(), op()).unwrap();
            if step == "stage" && when == "before_commit" {
                assert!(loaded.is_none());
                continue;
            }
            assert_eq!(
                loaded.unwrap().stage,
                if step == "stage" {
                    Stage::NeedsStatus
                } else if when == "before_commit" {
                    Stage::ReadyToRegister
                } else {
                    Stage::RegistrationUncertain
                }
            );
            assert!(
                store
                    .issue_device_registration(store.token(), op())
                    .is_err()
            );
            status(&mut store, None);
            let post = store
                .issue_device_registration(store.token(), op())
                .unwrap();
            let bytes = post.envelope().to_vec();
            store
                .finish_device_registration(post, RegisterResult::Unknown)
                .unwrap();
            status(&mut store, None);
            assert_eq!(
                store
                    .issue_device_registration(store.token(), op())
                    .unwrap()
                    .envelope(),
                bytes
            );
        }
    }
}

#[test]
fn competing_join_between_read_callbacks_and_unknown_cancelled_approval_stay_blocked() {
    let f = Fixture::new();
    let (account, _) = material();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let get = store
        .issue_recovery_account(
            store.token(),
            op(),
            &private().public_key().unwrap(),
            "device",
            "mac",
        )
        .unwrap();
    let approval = OperationId::from_bytes([217; 16]);
    store
        .stage_legacy_approval(
            store.token(),
            approval,
            &private().public_key().unwrap(),
            "device",
            "mac",
        )
        .unwrap();
    assert!(
        store
            .finish_recovery_account(get, AccountResult::Account(&account))
            .is_err()
    );
    let list = store.issue_approval_list(store.token(), approval).unwrap();
    store
        .finish_approval_list(list, approval::ListResult::Pending(&[]))
        .unwrap();
    let post = store
        .issue_approval_create(store.token(), approval)
        .unwrap();
    store
        .finish_approval_create(post, approval::CreateResult::Unknown)
        .unwrap();
    store.cancel_approval(store.token(), approval).unwrap();
    assert!(
        store
            .issue_recovery_account(
                store.token(),
                op(),
                &private().public_key().unwrap(),
                "device",
                "mac"
            )
            .is_err()
    );
    assert_eq!(count(&store, "lifecycle_journals"), 1);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .issue_recovery_account(
                store.token(),
                op(),
                &private().public_key().unwrap(),
                "device",
                "mac"
            )
            .is_err()
    );
}

#[test]
fn pre_journal_cancellation_only_retires_the_matching_account_or_code_context() {
    for code_ready in [false, true] {
        for matching in [false, true] {
            let f = Fixture::new();
            let (account, code) = material();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let get = store
                .issue_recovery_account(
                    store.token(),
                    op(),
                    &private().public_key().unwrap(),
                    "device",
                    "mac",
                )
                .unwrap();
            let get = if code_ready {
                store
                    .finish_recovery_account(get, AccountResult::Account(&account))
                    .unwrap();
                None
            } else {
                Some(get)
            };
            let id = if matching {
                op()
            } else {
                OperationId::from_bytes([253; 16])
            };
            store
                .cancel_recovery_registration(store.token(), id)
                .unwrap();
            if let Some(get) = get {
                assert_eq!(
                    store
                        .finish_recovery_account(get, AccountResult::Account(&account))
                        .is_err(),
                    matching
                );
            }
            assert_eq!(
                store
                    .confirm_recovery_registration(store.token(), op(), code.expose(), &private())
                    .is_err(),
                matching
            );
            assert_eq!(
                count(&store, "lifecycle_journals"),
                if matching { 0 } else { 1 }
            );
        }
    }
}
