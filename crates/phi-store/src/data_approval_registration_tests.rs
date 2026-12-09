use super::*;
use crate::data::{
    approval::{CreateResult, ListResult, PollResult, RequestStatus},
    registration::{self, EnvelopeResult, RegisterResult, Stage, StatusResult},
};
use phi_core::keys::{DevicePrivateKey, approval::PendingRequest, devices::Device, seal_device};

fn approval_op() -> OperationId {
    OperationId::from_bytes([210; 16])
}
fn registration_op() -> OperationId {
    OperationId::from_bytes([211; 16])
}
fn private() -> DevicePrivateKey {
    DevicePrivateKey::from_bytes(&[17; 32]).unwrap()
}
fn request_row() -> PendingRequest {
    PendingRequest {
        request_id: "exact-request".into(),
        public_key: private().public_key().unwrap().as_bytes().to_vec(),
    }
}
fn approved(store: &mut Store<'_, '_>) -> Vec<u8> {
    let device = private().public_key().unwrap();
    store
        .stage_legacy_approval(store.token(), approval_op(), &device, "device", "mac")
        .unwrap();
    let list = store
        .issue_approval_list(store.token(), approval_op())
        .unwrap();
    store
        .finish_approval_list(list, ListResult::Pending(&[]))
        .unwrap();
    let create = store
        .issue_approval_create(store.token(), approval_op())
        .unwrap();
    store
        .finish_approval_create(create, CreateResult::Created("exact-request"))
        .unwrap();
    let grant = seal_device(&[83; 32], &device).unwrap();
    refresh(store, &grant);
    grant
}
fn refresh(store: &mut Store<'_, '_>, grant: &[u8]) {
    let poll = store
        .issue_approval_poll(store.token(), approval_op())
        .unwrap();
    store
        .finish_approval_poll(
            poll,
            PollResult::Request {
                request: &request_row(),
                status: RequestStatus::Approved(grant),
            },
        )
        .unwrap();
}
fn stage(store: &mut Store<'_, '_>) -> registration::Registration {
    store
        .stage_approval_registration(
            store.token(),
            registration_op(),
            approval_op(),
            &private(),
            "device",
            "mac",
        )
        .unwrap()
}
fn device(status: &str) -> Device {
    let public = private().public_key().unwrap();
    Device {
        id: public.id(),
        public_key: public.as_bytes().to_vec(),
        status: status.into(),
    }
}
fn status(store: &mut Store<'_, '_>, devices: &[Device]) {
    let get = store
        .issue_device_status(store.token(), registration_op())
        .unwrap();
    store
        .finish_device_status(get, StatusResult::Devices(devices))
        .unwrap();
}
fn state(store: &Store<'_, '_>) -> registration::Registration {
    store
        .inspect_registration(store.token(), registration_op())
        .unwrap()
        .unwrap()
}

#[test]
fn cleanup_retires_approval_grants_and_registration_without_releasing_key_permissions() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    approved(&mut store);
    stage(&mut store);
    let op = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            op,
            registration_op(),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, op);
    store.retire_local_sync_metadata(store.token(), op).unwrap();
    assert!(
        store
            .open_approval_grant(store.token(), approval_op(), &private())
            .is_err()
    );
    assert!(
        store
            .issue_device_status(store.token(), registration_op())
            .is_err()
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE stage=100",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
}

#[test]
fn approved_key_registers_with_one_retained_ciphertext_and_fresh_server_proof() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let grant = approved(&mut store);
    let initial = stage(&mut store);
    assert_eq!(
        initial.origin,
        registration::Origin::Approval(approval_op())
    );
    assert_eq!(initial.enrollment_epoch, 1);
    assert_eq!(stage(&mut store), initial);
    status(&mut store, &[]);
    let post = store
        .issue_device_registration(store.token(), registration_op())
        .unwrap();
    assert_eq!(post.device(), &private().public_key().unwrap());
    assert!(post.bootstrap_draft().is_none());
    let bytes = post.envelope().to_vec();
    assert_ne!(bytes, grant);
    assert_eq!(
        phi_core::keys::open_device_key(&bytes, &private())
            .unwrap()
            .expose(),
        &[83; 32]
    );
    store
        .finish_device_registration(post, RegisterResult::Unknown)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .issue_device_status(store.token(), registration_op())
            .is_err()
    );
    refresh(&mut store, &grant);
    status(&mut store, &[]);
    let retry = store
        .issue_device_registration(store.token(), registration_op())
        .unwrap();
    assert_eq!(retry.envelope(), bytes);
    store
        .finish_device_registration(retry, RegisterResult::Acknowledged)
        .unwrap();
    status(&mut store, &[device("active")]);
    let get = store
        .issue_device_envelope(store.token(), registration_op())
        .unwrap();
    let resealed = seal_device(&[83; 32], &private().public_key().unwrap()).unwrap();
    let (proof, key) = store
        .finish_device_envelope(get, EnvelopeResult::Envelope(&resealed), &private())
        .unwrap()
        .unwrap();
    assert_eq!(key.expose(), &[83; 32]);
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    assert_eq!(store.control.state().unwrap().high_water, 50);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM sync_state", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .validate_device_authorization(store.token(), &proof)
            .is_err()
    );
}

#[test]
fn parent_cancellation_and_auth_loss_fence_child_callbacks_even_after_rollback() {
    for cancel in [false, true] {
        for failed in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let grant = approved(&mut store);
            stage(&mut store);
            status(&mut store, &[device("active")]);
            let get = store
                .issue_device_envelope(store.token(), registration_op())
                .unwrap();
            if cancel {
                if failed {
                    store.failure = Some(Failure::Row);
                }
                assert_eq!(
                    store.cancel_approval(store.token(), approval_op()).is_ok(),
                    !failed
                );
                store.failure = None;
            } else {
                let poll = store
                    .issue_approval_poll(store.token(), approval_op())
                    .unwrap();
                if failed {
                    store.failure = Some(Failure::Sequence);
                }
                assert_eq!(
                    store
                        .finish_approval_poll(poll, PollResult::Unauthorized)
                        .is_ok(),
                    !failed
                );
                store.failure = None;
            }
            assert!(
                store
                    .finish_device_envelope(get, EnvelopeResult::Envelope(&grant), &private())
                    .is_err()
            );
            assert!(!state(&store).was_registered);
            assert!(
                store
                    .issue_device_registration(store.token(), registration_op())
                    .is_err()
            );
            if !cancel {
                refresh(&mut store, &grant);
                status(&mut store, &[device("active")]);
            }
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}

#[test]
fn a_changed_parent_check_retires_registered_proofs_and_old_status_permits() {
    for registered in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let grant = approved(&mut store);
        stage(&mut store);
        let proof = if registered {
            status(&mut store, &[device("active")]);
            let get = store
                .issue_device_envelope(store.token(), registration_op())
                .unwrap();
            Some(
                store
                    .finish_device_envelope(get, EnvelopeResult::Envelope(&grant), &private())
                    .unwrap()
                    .unwrap()
                    .0,
            )
        } else {
            status(&mut store, &[]);
            None
        };
        refresh(&mut store, &grant);
        if let Some(proof) = proof {
            assert!(
                store
                    .validate_device_authorization(store.token(), &proof)
                    .is_err()
            );
        } else {
            assert!(
                store
                    .issue_device_registration(store.token(), registration_op())
                    .is_err()
            );
        }
        status(&mut store, &[device("revoked")]);
        assert_eq!(state(&store).stage, Stage::Revoked);
        assert!(
            store
                .issue_device_registration(store.token(), registration_op())
                .is_err()
        );
    }
}

#[test]
fn native_grant_refusal_cases_preserve_crypto_gates_without_implicit_rotation() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/approval-registration.json"
    ))
    .unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let scenario = case["case"].as_str().unwrap();
        if ![
            "approved",
            "short_key",
            "malformed",
            "wrong_device",
            "revoked_once",
            "revoked_twice",
            "registration_failed",
            "cancel_after_get",
            "cancel_after_post",
        ]
        .contains(&scenario)
        {
            continue;
        }
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let public = private().public_key().unwrap();
        store
            .stage_legacy_approval(store.token(), approval_op(), &public, "device", "mac")
            .unwrap();
        let list = store
            .issue_approval_list(store.token(), approval_op())
            .unwrap();
        store
            .finish_approval_list(list, ListResult::Pending(&[]))
            .unwrap();
        let create = store
            .issue_approval_create(store.token(), approval_op())
            .unwrap();
        store
            .finish_approval_create(create, CreateResult::Created("exact-request"))
            .unwrap();
        let recipient = if scenario == "wrong_device" {
            DevicePrivateKey::from_bytes(&[29; 32])
                .unwrap()
                .public_key()
                .unwrap()
        } else {
            public.clone()
        };
        let grant = if scenario == "malformed" {
            vec![2, 0, 1]
        } else {
            seal_device(
                &vec![83; if scenario == "short_key" { 31 } else { 32 }],
                &recipient,
            )
            .unwrap()
        };
        refresh(&mut store, &grant);
        if scenario == "cancel_after_get" {
            store.cancel_approval(store.token(), approval_op()).unwrap();
        }
        let staged = store.stage_approval_registration(
            store.token(),
            registration_op(),
            approval_op(),
            &private(),
            "device",
            "mac",
        );
        if ["short_key", "malformed", "wrong_device", "cancel_after_get"].contains(&scenario) {
            assert!(staged.is_err(), "{scenario}");
            assert!(
                store
                    .inspect_registration(store.token(), registration_op())
                    .unwrap()
                    .is_none()
            );
            if scenario == "short_key" {
                assert_eq!(case["cached_key_size"], 31);
            } else {
                assert_eq!(case["cached_key_size"], 0);
            }
            continue;
        }
        staged.unwrap();
        status(&mut store, &[]);
        let post = store
            .issue_device_registration(store.token(), registration_op())
            .unwrap();
        assert_eq!(post.device(), &public);
        let result = if scenario.starts_with("revoked") {
            RegisterResult::Revoked
        } else if scenario == "registration_failed" {
            RegisterResult::Unknown
        } else {
            RegisterResult::Acknowledged
        };
        if scenario == "cancel_after_post" {
            store.cancel_approval(store.token(), approval_op()).unwrap();
            assert!(store.finish_device_registration(post, result).is_err());
            assert_eq!(case["posted_key_sizes"], serde_json::json!([32]));
        } else {
            store.finish_device_registration(post, result).unwrap();
            assert!(!state(&store).was_registered);
            if scenario.starts_with("revoked") {
                assert_eq!(case["rotations"], 1);
                assert_eq!(state(&store).stage, Stage::Revoked);
                assert!(
                    store
                        .issue_device_registration(store.token(), registration_op())
                        .is_err()
                );
            }
        }
    }
}

#[test]
fn all_approved_registration_boundaries_are_atomic_and_lost_acks_retain_one_packet() {
    for step in 0..8 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let grant = approved(&mut store);
            if step > 0 {
                stage(&mut store);
            }
            let get = if step == 2 {
                Some(
                    store
                        .issue_device_status(store.token(), registration_op())
                        .unwrap(),
                )
            } else {
                None
            };
            if matches!(step, 3 | 4) {
                status(&mut store, &[]);
            }
            let post = if step == 4 {
                Some(
                    store
                        .issue_device_registration(store.token(), registration_op())
                        .unwrap(),
                )
            } else {
                None
            };
            if step >= 5 {
                status(&mut store, &[device("active")]);
            }
            let envelope = if step >= 6 {
                Some(
                    store
                        .issue_device_envelope(store.token(), registration_op())
                        .unwrap(),
                )
            } else {
                None
            };
            let before = f.scan().digest();
            store.failure = Some(failure);
            let result = match step {
                0 => store
                    .stage_approval_registration(
                        store.token(),
                        registration_op(),
                        approval_op(),
                        &private(),
                        "device",
                        "mac",
                    )
                    .map(|_| ()),
                1 => store
                    .issue_device_status(store.token(), registration_op())
                    .map(|_| ()),
                2 => store
                    .finish_device_status(get.unwrap(), StatusResult::Devices(&[]))
                    .map(|_| ()),
                3 => store
                    .issue_device_registration(store.token(), registration_op())
                    .map(|_| ()),
                4 => store
                    .finish_device_registration(post.unwrap(), RegisterResult::Unknown)
                    .map(|_| ()),
                5 => store
                    .issue_device_envelope(store.token(), registration_op())
                    .map(|_| ()),
                6 => store
                    .finish_device_envelope(
                        envelope.unwrap(),
                        EnvelopeResult::Envelope(&grant),
                        &private(),
                    )
                    .map(|_| ()),
                _ => store
                    .finish_device_envelope(
                        envelope.unwrap(),
                        EnvelopeResult::Unauthorized,
                        &private(),
                    )
                    .map(|_| ()),
            };
            assert!(result.is_err(), "step {step}, {failure:?}");
            if failure != Failure::Commit {
                assert_eq!(f.scan().digest(), before, "step {step}");
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let restored = store
                .inspect_registration(store.token(), registration_op())
                .unwrap();
            assert_eq!(restored.is_some(), step > 0 || failure == Failure::Commit);
            if let Some(restored) = restored {
                assert_eq!(
                    restored.was_registered,
                    step == 6 && failure == Failure::Commit
                );
            }
            assert!(
                store
                    .issue_device_registration(store.token(), registration_op())
                    .is_err()
            );
            refresh(&mut store, &grant);
            if step == 0 {
                let retained = store
                    .db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=4",
                        [],
                        |r| r.get::<_, Vec<u8>>(0),
                    )
                    .optional()
                    .unwrap();
                stage(&mut store);
                let before = store
                    .db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=4",
                        [],
                        |r| r.get::<_, Vec<u8>>(0),
                    )
                    .unwrap();
                stage(&mut store);
                let after = store
                    .db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=4",
                        [],
                        |r| r.get::<_, Vec<u8>>(0),
                    )
                    .unwrap();
                assert_eq!(before, after);
                if let Some(retained) = retained {
                    assert_eq!(before, retained);
                }
            }
        }
    }
}

#[test]
fn cancelled_parent_and_child_are_retained_while_a_new_epoch_can_register() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let grant = approved(&mut store);
    stage(&mut store);
    status(&mut store, &[device("active")]);
    let old = store
        .issue_device_envelope(store.token(), registration_op())
        .unwrap();
    store.cancel_approval(store.token(), approval_op()).unwrap();
    let next = OperationId::from_bytes([212; 16]);
    let child = OperationId::from_bytes([213; 16]);
    let public = private().public_key().unwrap();
    let parent = store
        .stage_legacy_approval(store.token(), next, &public, "device", "mac")
        .unwrap();
    assert_eq!(parent.enrollment_epoch, 2);
    let list = store.issue_approval_list(store.token(), next).unwrap();
    store
        .finish_approval_list(list, ListResult::Pending(&[]))
        .unwrap();
    let create = store.issue_approval_create(store.token(), next).unwrap();
    store
        .finish_approval_create(create, CreateResult::Created("next-request"))
        .unwrap();
    let poll = store.issue_approval_poll(store.token(), next).unwrap();
    store
        .finish_approval_poll(
            poll,
            PollResult::Request {
                request: &PendingRequest {
                    request_id: "next-request".into(),
                    public_key: public.as_bytes().to_vec(),
                },
                status: RequestStatus::Approved(&grant),
            },
        )
        .unwrap();
    store
        .stage_approval_registration(store.token(), child, next, &private(), "device", "mac")
        .unwrap();
    assert!(
        store
            .finish_device_envelope(old, EnvelopeResult::Envelope(&grant), &private())
            .is_err()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    assert!(
        store
            .stage_approval_registration(
                store.token(),
                OperationId::from_bytes([214; 16]),
                next,
                &private(),
                "device",
                "mac"
            )
            .is_err()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.issue_device_status(store.token(), child).is_err());
    store
        .execute_at(store.token(), &request(215, "ordinary edit"), date())
        .unwrap();
}

#[test]
fn approval_source_binding_and_ciphertext_mismatch_are_refused_without_changing_evidence() {
    for change in [
        "format_version=2",
        "enrollment_epoch=9",
        "target_identity=x'00'",
        "evidence=x'00'",
        "stage=5,outcome=1",
        "request_id='forbidden'",
        "secret_reference='forbidden'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        approved(&mut store);
        stage(&mut store);
        status(&mut store, &[device("active")]);
        let get = store
            .issue_device_envelope(store.token(), registration_op())
            .unwrap();
        let other = seal_device(&[84; 32], &private().public_key().unwrap()).unwrap();
        assert!(
            store
                .finish_device_envelope(get, EnvelopeResult::Envelope(&other), &private())
                .is_err()
        );
        assert!(!state(&store).was_registered);
        drop(store);
        f.connection()
            .execute_batch(&format!(
                "UPDATE lifecycle_journals SET {change} WHERE kind=4"
            ))
            .unwrap();
        let before = f.scan().digest();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan().digest(), before);
    }
}

#[test]
fn a_verified_approved_device_cannot_reenroll_from_an_old_packet_after_absence() {
    for missing_envelope in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let grant = approved(&mut store);
        stage(&mut store);
        status(&mut store, &[device("active")]);
        let get = store
            .issue_device_envelope(store.token(), registration_op())
            .unwrap();
        let (proof, _) = store
            .finish_device_envelope(get, EnvelopeResult::Envelope(&grant), &private())
            .unwrap()
            .unwrap();
        let active_devices = [device("active")];
        status(
            &mut store,
            if missing_envelope {
                &active_devices
            } else {
                &[]
            },
        );
        if missing_envelope {
            let get = store
                .issue_device_envelope(store.token(), registration_op())
                .unwrap();
            store
                .finish_device_envelope(get, EnvelopeResult::Missing, &private())
                .unwrap();
        }
        assert_eq!(state(&store).stage, Stage::JoinRequired);
        assert!(
            store
                .validate_device_authorization(store.token(), &proof)
                .is_err()
        );
        assert!(
            store
                .issue_device_registration(store.token(), registration_op())
                .is_err()
        );
    }
}

#[test]
fn approval_registration_crash_child() {
    let Ok(path) = std::env::var("PHI_APPROVED_REGISTRATION_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let grant = crate::data::approval::grant_snapshot(&store.db, approval_op()).unwrap();
    refresh(&mut store, &grant.envelope);
    let step = std::env::var("PHI_APPROVED_REGISTRATION_STEP").unwrap();
    if step == "post" {
        status(&mut store, &[]);
    }
    if std::env::var("PHI_APPROVED_REGISTRATION_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(71) }))
            .unwrap();
    }
    if step == "post" {
        store
            .issue_device_registration(store.token(), registration_op())
            .unwrap();
    } else {
        stage(&mut store);
    }
    std::process::exit(72);
}

#[test]
fn process_exit_preserves_parent_binding_and_uncertain_registration_dispatch() {
    for step in ["stage", "post"] {
        for when in ["before_commit", "before_ack"] {
            let f = Fixture::new();
            {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                approved(&mut store);
                if step == "post" {
                    stage(&mut store);
                }
            }
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::approval_registration_tests::approval_registration_crash_child",
                    "--nocapture",
                ])
                .env("PHI_APPROVED_REGISTRATION_DATA", &f.path)
                .env("PHI_APPROVED_REGISTRATION_STEP", step)
                .env("PHI_APPROVED_REGISTRATION_WHEN", when)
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
            let value = store
                .inspect_registration(store.token(), registration_op())
                .unwrap();
            assert_eq!(value.is_some(), step == "post" || when == "before_ack");
            if step == "post" {
                assert_eq!(
                    value.unwrap().stage,
                    if when == "before_ack" {
                        Stage::RegistrationUncertain
                    } else {
                        Stage::ReadyToRegister
                    }
                );
            }
            assert!(
                store
                    .issue_device_registration(store.token(), registration_op())
                    .is_err()
            );
        }
    }
}

#[test]
fn a_registered_approval_child_goes_on_after_a_remount_without_the_grant_permit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let grant = approved(&mut store);
    stage(&mut store);
    status(&mut store, &[device("active")]);
    let get = store
        .issue_device_envelope(store.token(), registration_op())
        .unwrap();
    store
        .finish_device_envelope(get, EnvelopeResult::Envelope(&grant), &private())
        .unwrap()
        .unwrap();
    assert!(state(&store).was_registered);
    // In the joining mount, an effect issued after the registration reached
    // the service is consumed under the rule that issued it.
    status(&mut store, &[device("active")]);
    assert_eq!(state(&store).stage, Stage::NeedsEnvelope);
    // An effect issued before a remount is refused after it.
    let old = store
        .issue_device_envelope(store.token(), registration_op())
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .finish_device_envelope(old, EnvelopeResult::Envelope(&grant), &private())
            .is_err()
    );
    // Without a new read of the approval, the device is checked and its
    // envelope read again, and the proof holds.
    status(&mut store, &[device("active")]);
    assert_eq!(state(&store).stage, Stage::NeedsEnvelope);
    let get = store
        .issue_device_envelope(store.token(), registration_op())
        .unwrap();
    let (proof, key) = store
        .finish_device_envelope(get, EnvelopeResult::Envelope(&grant), &private())
        .unwrap()
        .unwrap();
    assert_eq!(key.expose(), &[83; 32]);
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    // A step of the approval in this mount still retires the proof.
    refresh(&mut store, &grant);
    assert!(
        store
            .validate_device_authorization(store.token(), &proof)
            .is_err()
    );
    // A cancelled approval refuses, in this mount and after a remount.
    store.cancel_approval(store.token(), approval_op()).unwrap();
    assert!(matches!(
        store.issue_device_status(store.token(), registration_op()),
        Err(Error::RecoveryRequired)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store.issue_device_status(store.token(), registration_op()),
        Err(Error::RecoveryRequired)
    ));
}

#[test]
fn an_approval_child_that_never_reached_the_service_still_needs_the_grant_permit() {
    for posted in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let grant = approved(&mut store);
        stage(&mut store);
        if posted {
            status(&mut store, &[]);
            let post = store
                .issue_device_registration(store.token(), registration_op())
                .unwrap();
            store
                .finish_device_registration(post, RegisterResult::Acknowledged)
                .unwrap();
        }
        assert!(!state(&store).was_registered);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.issue_device_status(store.token(), registration_op()),
            Err(Error::RecoveryRequired)
        ));
        // A fresh read of the approval in this mount gives the permit back.
        refresh(&mut store, &grant);
        status(&mut store, &[device("active")]);
        assert_eq!(state(&store).stage, Stage::NeedsEnvelope);
    }
}

/// A join by approval that began as this device's request to start sync
/// over (kind 3, format 3): the request waits, another device approves, the
/// approval is handed over and read as approved. Returns the grant.
fn approved_instead_of_starting_over(store: &mut Store<'_, '_>) -> Vec<u8> {
    let device = private().public_key().unwrap();
    let asked = OperationId::from_bytes([212; 16]);
    store
        .stage_start_over(store.token(), asked, &device, "device", "mac")
        .unwrap();
    store.issue_start_over_put(store.token(), asked).unwrap();
    store
        .record_start_over_pending(store.token(), asked, 5_000, "exact-request")
        .unwrap();
    let approval = store
        .approve_start_over(store.token(), asked, approval_op())
        .unwrap();
    assert_eq!(approval.protocol, approval::Protocol::StartOver);
    let grant = seal_device(&[83; 32], &device).unwrap();
    let poll = store
        .issue_approval_poll(store.token(), approval_op())
        .unwrap();
    store
        .finish_approval_poll(
            poll,
            PollResult::Operation {
                request: &request_row(),
                status: RequestStatus::Approved(&grant),
                cancelled: false,
            },
        )
        .unwrap();
    grant
}

/// Found on a device on 2026-12-08: the removal of a device that joined
/// through an approved request to start over was refused as damaged after
/// the service had revoked the device, because the retired history did not
/// know the approval's format 3. The cleanup's local retirement retires
/// that approval as it retires an ordinary one. A store that an earlier
/// build left in that state (the removal quiesced, nothing retired; here
/// made by a failed retirement commit) mounts, and the same removal resumes
/// at the next mount and finishes.
#[test]
fn a_removal_after_a_join_instead_of_starting_over_retires_and_resumes() {
    for fails in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let grant = approved_instead_of_starting_over(&mut store);
        stage(&mut store);
        status(&mut store, &[device("active")]);
        let get = store
            .issue_device_envelope(store.token(), registration_op())
            .unwrap();
        store
            .finish_device_envelope(get, EnvelopeResult::Envelope(&grant), &private())
            .unwrap()
            .unwrap();
        assert!(state(&store).was_registered);
        let op = OperationId::from_bytes([233; 16]);
        let staged = store
            .stage_sync_cleanup(
                store.token(),
                op,
                registration_op(),
                cleanup::Mode::RemoveDevice,
            )
            .unwrap();
        let a = store.issue_cleanup_revoke(store.token(), op).unwrap();
        let ready = store
            .finish_cleanup_revoke_receipt(
                a,
                op,
                &staged.device.id(),
                cleanup::RevokeOutcome::Revoked,
            )
            .unwrap();
        assert_eq!(ready.phase, cleanup::Phase::Ready);
        cleanup_tests::quiesce(&mut store, op);
        if fails {
            // The state of the device: the service revoked it, the cleanup
            // is quiesced, and nothing was retired.
            store.failure = Some(Failure::CleanupStage(2));
            assert!(store.retire_local_sync_metadata(store.token(), op).is_err());
            store.failure = None;
            let live: Vec<(i64, i64, i64)> = store
                .db
                .prepare("SELECT kind,format_version,stage FROM lifecycle_journals WHERE kind IN (3,10) ORDER BY kind")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(
                live,
                [
                    (3, 3, approval::Phase::Granted as i64),
                    (10, live[1].1, cleanup::Phase::Quiesced as i64)
                ]
            );
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store
                    .inspect_sync_cleanup(store.token(), op)
                    .unwrap()
                    .unwrap()
                    .phase,
                cleanup::Phase::Quiesced
            );
            cleanup_tests::quiesce(&mut store, op);
        }
        let retired = store.retire_local_sync_metadata(store.token(), op).unwrap();
        assert_eq!(retired.phase, cleanup::Phase::LocallyRetired, "{fails}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let history = retirement::read(&store.db, approval_op()).unwrap().unwrap();
        assert_eq!((history.kind, history.original_format), (3, 3));
        assert_eq!(history.original_stage, approval::Phase::Granted as i64);
        assert!(
            retirement::read(&store.db, registration_op())
                .unwrap()
                .is_some()
        );
    }
}
