use super::*;
use crate::data::{
    cleanup::{Artifact, ArtifactResult, ArtifactState},
    rotation::{self, HostResult, HostState},
};

pub(in crate::data::tests) fn artifacts(store: &mut Store<'_, '_>, op: OperationId) {
    let a = store
        .issue_cleanup_artifact_lookup(store.token(), op)
        .unwrap();
    let c = a.cleanup();
    let mut host = ArtifactState {
        reference: c.host_reference.clone().unwrap(),
        enrollment_epoch: c.enrollment_epoch,
        retired_revision: c.retired_revision.unwrap(),
        manifest_version: 1,
        quiesced: true,
        receipt: false,
        removed: vec![],
    };
    store
        .finish_cleanup_artifacts(a, ArtifactResult::State(host.clone()))
        .unwrap();
    let a = store
        .issue_cleanup_artifact_removal(store.token(), op)
        .unwrap();
    host.removed = Artifact::ALL.to_vec();
    host.receipt = true;
    store
        .finish_cleanup_artifacts(a, ArtifactResult::State(host))
        .unwrap();
}
fn cleaned(store: &mut Store<'_, '_>, mode: Mode) -> (DevicePrivateKey, Outcome) {
    let private = pairing_completion_tests::prepared(store);
    let receipt = store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    stage(store, mode);
    if mode == Mode::RemoveDevice {
        let a = store
            .issue_cleanup_revoke(store.token(), operation())
            .unwrap();
        store
            .finish_test_cleanup_revoke(a, RevokeResult::Acknowledged)
            .unwrap();
    }
    quiesce(store, operation());
    store
        .retire_local_sync_metadata(store.token(), operation())
        .unwrap();
    artifacts(store, operation());
    (private, receipt)
}
pub(in crate::data::tests) fn rotate(
    store: &mut Store<'_, '_>,
    r: &rotation::Rotation,
) -> DevicePrivateKey {
    let op = r.operation;
    let a = store.issue_rotation_lookup(store.token(), op).unwrap();
    store
        .finish_device_rotation(
            a,
            HostResult::Absent {
                current: Some(r.expected_old.clone()),
            },
        )
        .unwrap();
    let a = store.issue_rotation_stage(store.token(), op).unwrap();
    let private = DevicePrivateKey::from_bytes(a.private_key().unwrap().expose()).unwrap();
    let mut host = HostState {
        reference: r.reference.clone(),
        expected_old: r.expected_old.clone(),
        candidate: private.public_key().unwrap(),
        current: Some(r.expected_old.clone()),
        old_retired: false,
    };
    store
        .finish_device_rotation(a, HostResult::State(host.clone()))
        .unwrap();
    let a = store.issue_rotation_activation(store.token(), op).unwrap();
    host.current = Some(host.candidate.clone());
    store
        .finish_device_rotation(a, HostResult::State(host.clone()))
        .unwrap();
    let a = store.issue_rotation_retirement(store.token(), op).unwrap();
    host.old_retired = true;
    assert_eq!(
        store
            .finish_device_rotation(a, HostResult::State(host))
            .unwrap()
            .phase,
        rotation::Phase::Complete
    );
    private
}

#[test]
fn cleanup_completion_is_last_and_retries_preserve_original_receipts_after_remount() {
    for mode in [Mode::Reconfigure, Mode::RemoveDevice] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, paired) = cleaned(&mut store, mode);
        let high = store.control.state().unwrap().high_water;
        if mode == Mode::RemoveDevice {
            assert!(
                store
                    .complete_sync_cleanup(store.token(), operation())
                    .is_err()
            );
            let r = store
                .stage_cleanup_rotation(store.token(), operation())
                .unwrap();
            assert!(
                store
                    .complete_sync_cleanup(store.token(), operation())
                    .is_err()
            );
            assert!(
                store
                    .stage_device_rotation(
                        store.token(),
                        OperationId::from_bytes([240; 16]),
                        &r.expected_old
                    )
                    .is_err()
            );
            drop(store);
            let mut resumed = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                resumed
                    .stage_cleanup_rotation(resumed.token(), operation())
                    .unwrap(),
                r
            );
            rotate(&mut resumed, &r);
            drop(resumed);
            store = Store::open(&mut control, &f.path).unwrap();
        } else {
            assert!(
                store
                    .stage_cleanup_rotation(store.token(), operation())
                    .is_err()
            );
        }
        let result = store
            .complete_sync_cleanup(store.token(), operation())
            .unwrap();
        assert_eq!(state(&store).phase, Phase::Complete);
        assert_eq!(store.control.state().unwrap().high_water, high);
        assert!(store.require_sync_available().is_ok());
        assert_eq!(
            store
                .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
                .unwrap(),
            paired
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        assert_eq!(
            store
                .complete_sync_cleanup(store.token(), operation())
                .unwrap(),
            result
        );
        assert_eq!(
            store
                .stage_sync_cleanup(store.token(), operation(), registration(), mode)
                .unwrap()
                .phase,
            Phase::Complete
        );
        assert!(store.require_sync_available().is_ok());
        assert_eq!(f.scan(), before);
    }
}

pub(in crate::data::tests) fn pair(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &registration::DeviceAuthorization,
    ark: &phi_core::keys::SymmetricKey,
    domain: OperationId,
    parent: OperationId,
) -> Outcome {
    begin_pair(store, private, proof, ark, domain, parent);
    store
        .complete_pairing(store.token(), parent, private)
        .unwrap()
}
/// [`pair`] up to its confirmed pairing intent and Profile key, before
/// completion: a pairing in progress.
pub(in crate::data::tests) fn begin_pair(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &registration::DeviceAuthorization,
    ark: &phi_core::keys::SymmetricKey,
    domain: OperationId,
    parent: OperationId,
) {
    use phi_core::{
        ids::ProfileUuid,
        keys::{SymmetricKey, profiles},
    };
    store
        .stage_key_operation(
            store.token(),
            domain,
            proof,
            &key_effects::Intent::PhiDomain,
            private,
        )
        .unwrap();
    let a = store.issue_key_read(store.token(), domain, proof).unwrap();
    let body = profiles::seal(
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        "phi",
        None,
        ark,
    )
    .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), private)
        .unwrap();
    let body = profiles::seal(
        &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
        "Account",
        Some(true),
        ark,
    )
    .unwrap();
    let rows = vec![(
        ProfileUuid::new("account-default".into()).unwrap(),
        body.clone(),
    )];
    let native = vec![pairing_review::NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
    }];
    let h = pairing_key_tests::preview_registry_for_domain(store, proof, private, &rows, 0, domain);
    let a = store.issue_pairing_review(store.token(), &h, 0).unwrap();
    let h = store
        .finish_pairing_review(
            a,
            pairing_review::InventoryResult::Observed(native.clone()),
            0,
        )
        .unwrap();
    let choice = store
        .choose_pairing(store.token(), &h, Default::default(), 0)
        .unwrap();
    let h = pairing_key_tests::preview_registry_for_domain(store, proof, private, &rows, 1, domain);
    let a = store
        .issue_pairing_confirmation(store.token(), &choice, &h, 1)
        .unwrap();
    let confirmed = store
        .finish_pairing_confirmation(a, pairing_review::InventoryResult::Observed(native), 1)
        .unwrap();
    let p = store
        .begin_pairing_keys(store.token(), parent, &confirmed, private, 2)
        .unwrap();
    let a = store
        .issue_key_read(
            store.token(),
            p.profile_step(0).unwrap().key_operation,
            proof,
        )
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), private)
        .unwrap();
}
pub(in crate::data::tests) fn cleanup_from(
    store: &mut Store<'_, '_>,
    op: OperationId,
    reg: OperationId,
    mode: Mode,
) -> Outcome {
    store
        .stage_sync_cleanup(store.token(), op, reg, mode)
        .unwrap();
    if mode == Mode::RemoveDevice {
        let a = store.issue_cleanup_revoke(store.token(), op).unwrap();
        store
            .finish_test_cleanup_revoke(a, RevokeResult::Acknowledged)
            .unwrap();
    }
    if mode == Mode::ResetAccount {
        let a = store.issue_cleanup_reset(store.token(), op).unwrap();
        let reset = phi_core::keys::reset::Response::Reset {
            operation: op,
            device: a.cleanup().device.id(),
        };
        store.finish_cleanup_reset(a, &reset).unwrap();
    }
    finish_ready_cleanup(store, op)
}
/// The local chain shared by every mode once the remote prerequisite is Ready.
pub(in crate::data::tests) fn finish_ready_cleanup(
    store: &mut Store<'_, '_>,
    op: OperationId,
) -> Outcome {
    finish_ready_cleanup_keyed(store, op).0
}
/// [`finish_ready_cleanup`], also returning the rotated device key of a
/// device-removing mode (the key a post-reset bootstrap must use).
pub(in crate::data::tests) fn finish_ready_cleanup_keyed(
    store: &mut Store<'_, '_>,
    op: OperationId,
) -> (Outcome, Option<DevicePrivateKey>) {
    let mode = store
        .inspect_sync_cleanup(store.token(), op)
        .unwrap()
        .unwrap()
        .mode;
    quiesce(store, op);
    store.retire_local_sync_metadata(store.token(), op).unwrap();
    artifacts(store, op);
    let rotated = mode.removes_device().then(|| {
        let r = store.stage_cleanup_rotation(store.token(), op).unwrap();
        rotate(store, &r)
    });
    (
        store.complete_sync_cleanup(store.token(), op).unwrap(),
        rotated,
    )
}

#[test]
fn cleanup_completion_recovery_rejoins_same_account_then_repeats_without_old_authority() {
    use phi_core::keys::bootstrap::{AccountEnvelope, KDF_VERSION};
    use registration::{EnvelopeResult, RegisterResult, recovery::AccountResult};
    for mode in [Mode::Reconfigure, Mode::RemoveDevice] {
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
        let (proof, ark) = registration_tests::authorize(&mut store, &draft, &private);
        let initial = pair(
            &mut store,
            &private,
            &proof,
            &ark,
            OperationId::from_bytes([21; 16]),
            OperationId::from_bytes([229; 16]),
        );
        let old_callback = store
            .issue_device_status(store.token(), registration())
            .unwrap();
        store
            .stage_sync_cleanup(store.token(), operation(), registration(), mode)
            .unwrap();
        if mode == Mode::RemoveDevice {
            let a = store
                .issue_cleanup_revoke(store.token(), operation())
                .unwrap();
            store
                .finish_test_cleanup_revoke(a, RevokeResult::Acknowledged)
                .unwrap();
        }
        quiesce(&mut store, operation());
        store
            .retire_local_sync_metadata(store.token(), operation())
            .unwrap();
        artifacts(&mut store, operation());
        let current_private = if mode == Mode::RemoveDevice {
            let r = store
                .stage_cleanup_rotation(store.token(), operation())
                .unwrap();
            rotate(&mut store, &r)
        } else {
            DevicePrivateKey::from_bytes(private.expose()).unwrap()
        };
        let completed = store
            .complete_sync_cleanup(store.token(), operation())
            .unwrap();
        if mode == Mode::RemoveDevice {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
        }
        let reg = OperationId::from_bytes([234; 16]);
        let account = AccountEnvelope {
            kdf_version: KDF_VERSION.into(),
            salt: draft.salt().to_vec(),
            recovery_envelope: draft.recovery_envelope().to_vec(),
        };
        if mode == Mode::RemoveDevice {
            assert!(
                store
                    .issue_recovery_account(store.token(), reg, draft.device(), "device", "mac")
                    .is_err()
            );
        }
        let a = store
            .issue_recovery_account(
                store.token(),
                reg,
                &current_private.public_key().unwrap(),
                "device",
                "mac",
            )
            .unwrap();
        store
            .finish_recovery_account(a, AccountResult::Account(&account))
            .unwrap();
        let joined = store
            .confirm_recovery_registration(store.token(), reg, code.expose(), &current_private)
            .unwrap();
        assert!(joined.enrollment_epoch > 1);
        let mut envelope = draft.device_envelope().to_vec();
        if mode == Mode::RemoveDevice {
            let a = store.issue_device_status(store.token(), reg).unwrap();
            store
                .finish_device_status(a, StatusResult::Devices(&[]))
                .unwrap();
            let a = store.issue_device_registration(store.token(), reg).unwrap();
            envelope = a.envelope().to_vec();
            store
                .finish_device_registration(a, RegisterResult::Acknowledged)
                .unwrap();
        }
        let a = store.issue_device_status(store.token(), reg).unwrap();
        store
            .finish_device_status(
                a,
                StatusResult::Devices(&[device(&current_private.public_key().unwrap(), "active")]),
            )
            .unwrap();
        let a = store.issue_device_envelope(store.token(), reg).unwrap();
        let (new_proof, new_ark) = store
            .finish_device_envelope(a, EnvelopeResult::Envelope(&envelope), &current_private)
            .unwrap()
            .unwrap();
        assert_eq!(new_ark.expose(), ark.expose());
        assert!(
            store
                .finish_device_status(
                    old_callback,
                    StatusResult::Devices(&[device(draft.device(), "active")])
                )
                .is_err()
        );
        assert_eq!(
            store
                .complete_sync_cleanup(store.token(), operation())
                .unwrap(),
            completed
        );
        store
            .stage_sync_cleanup(store.token(), operation(), registration(), mode)
            .unwrap();
        store
            .validate_device_authorization(store.token(), &new_proof)
            .unwrap();
        assert!(
            store
                .validate_device_authorization(store.token(), &proof)
                .is_err()
        );
        let second_pair = OperationId::from_bytes([236; 16]);
        let second = pair(
            &mut store,
            &current_private,
            &new_proof,
            &new_ark,
            OperationId::from_bytes([235; 16]),
            second_pair,
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .complete_pairing(store.token(), second_pair, &current_private)
                .unwrap(),
            second
        );
        assert_eq!(
            store
                .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
                .unwrap(),
            initial
        );
        let second_cleanup = OperationId::from_bytes([237; 16]);
        store
            .stage_sync_cleanup(store.token(), second_cleanup, reg, mode)
            .unwrap();
        assert_eq!(
            store
                .complete_sync_cleanup(store.token(), operation())
                .unwrap(),
            completed
        );
        store
            .stage_sync_cleanup(store.token(), operation(), registration(), mode)
            .unwrap();
        assert!(store.require_sync_available().is_err());
        let receipt = cleanup_from(&mut store, second_cleanup, reg, mode);
        assert_eq!(
            store
                .complete_sync_cleanup(store.token(), operation())
                .unwrap(),
            completed
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .complete_sync_cleanup(store.token(), second_cleanup)
                .unwrap(),
            receipt
        );
        assert!(store.require_sync_available().is_ok());
        assert_eq!(store.control.state().unwrap().high_water, 50);
    }
}

#[test]
fn cleanup_completion_all_new_transaction_boundaries_rollback_or_recover_one_result() {
    for point in 0..2 {
        let failures = if point == 0 {
            vec![
                Failure::CleanupRotation,
                Failure::Row,
                Failure::Sequence,
                Failure::Commit,
            ]
        } else {
            vec![
                Failure::Receipt,
                Failure::Row,
                Failure::Sequence,
                Failure::Commit,
            ]
        };
        for failure in failures {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            cleaned(&mut store, Mode::RemoveDevice);
            if point == 1 {
                let r = store
                    .stage_cleanup_rotation(store.token(), operation())
                    .unwrap();
                rotate(&mut store, &r);
            }
            let before = f.scan();
            store.failure = Some(failure);
            if point == 0 {
                assert!(
                    store
                        .stage_cleanup_rotation(store.token(), operation())
                        .is_err()
                );
            } else {
                assert!(
                    store
                        .complete_sync_cleanup(store.token(), operation())
                        .is_err()
                );
            }
            store.failure = None;
            assert!(store.require_sync_available().is_err());
            if failure != Failure::Commit {
                assert_eq!(f.scan(), before);
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let r = store
                .stage_cleanup_rotation(store.token(), operation())
                .unwrap();
            if r.phase != rotation::Phase::Complete {
                rotate(&mut store, &r);
            }
            let receipt = store
                .complete_sync_cleanup(store.token(), operation())
                .unwrap();
            assert_eq!(
                store
                    .complete_sync_cleanup(store.token(), operation())
                    .unwrap(),
                receipt
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=9",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
        }
    }
}

#[test]
fn cleanup_completion_failed_control_reads_retire_previously_granted_rotation_permission() {
    for api in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        cleaned(&mut store, Mode::RemoveDevice);
        let r = store
            .stage_cleanup_rotation(store.token(), operation())
            .unwrap();
        let a = store
            .issue_rotation_lookup(store.token(), r.operation)
            .unwrap();
        store
            .finish_device_rotation(
                a,
                HostResult::Absent {
                    current: Some(r.expected_old),
                },
            )
            .unwrap();
        let db = Connection::open(f.dir.join("control.sqlite")).unwrap();
        db.execute_batch("ALTER TABLE control_meta RENAME TO unavailable_control")
            .unwrap();
        let failed = match api {
            0 => store
                .complete_sync_cleanup(store.token(), operation())
                .map(|_| ()),
            1 => store
                .stage_cleanup_rotation(store.token(), operation())
                .map(|_| ()),
            _ => store
                .stage_sync_cleanup(
                    store.token(),
                    operation(),
                    registration(),
                    Mode::RemoveDevice,
                )
                .map(|_| ()),
        };
        assert!(failed.is_err());
        db.execute_batch("ALTER TABLE unavailable_control RENAME TO control_meta")
            .unwrap();
        assert!(
            store
                .issue_rotation_stage(store.token(), r.operation)
                .is_err(),
            "api {api}"
        );
    }
}

#[test]
fn cleanup_completion_abandoned_pairing_allows_fresh_approval_and_preserves_its_history() {
    use crate::data::approval::{ListResult, OperationResult, PollResult, RequestStatus};
    use phi_core::keys::{approval::PendingRequest, open_device_key, seal_device};
    use registration::EnvelopeResult;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = pairing_completion_tests::prepared(&mut store); // Intent/key effects exist, completion does not.
    let draft = store
        .inspect_bootstrap(store.token(), registration_tests::bootstrap())
        .unwrap()
        .unwrap()
        .draft;
    let ark = open_device_key(draft.device_envelope(), &private).unwrap();
    let finished = cleanup_from(&mut store, operation(), registration(), Mode::Reconfigure);
    let approval = OperationId::from_bytes([210; 16]);
    let reg = OperationId::from_bytes([211; 16]);
    let public = private.public_key().unwrap();
    store
        .stage_approval(store.token(), approval, &public, "device", "mac")
        .unwrap();
    let a = store.issue_approval_list(store.token(), approval).unwrap();
    store
        .finish_approval_list(a, ListResult::Pending(&[]))
        .unwrap();
    let a = store
        .issue_approval_operation(store.token(), approval)
        .unwrap();
    store
        .finish_approval_operation(a, OperationResult::Unavailable)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let a = store
        .issue_approval_operation(store.token(), approval)
        .unwrap();
    store
        .finish_approval_operation(
            a,
            OperationResult::Receipt {
                operation: approval,
                request_id: "new-approval",
                cancelled: false,
            },
        )
        .unwrap();
    let grant = seal_device(ark.expose(), &public).unwrap();
    let a = store.issue_approval_poll(store.token(), approval).unwrap();
    store
        .finish_approval_poll(
            a,
            PollResult::Operation {
                cancelled: false,
                request: &PendingRequest {
                    request_id: "new-approval".into(),
                    public_key: public.as_bytes().to_vec(),
                },
                status: RequestStatus::Approved(&grant),
            },
        )
        .unwrap();
    store
        .stage_approval_registration(store.token(), reg, approval, &private, "device", "mac")
        .unwrap();
    let a = store.issue_device_status(store.token(), reg).unwrap();
    store
        .finish_device_status(a, StatusResult::Devices(&[device(&public, "active")]))
        .unwrap();
    let a = store.issue_device_envelope(store.token(), reg).unwrap();
    let (proof, key) = store
        .finish_device_envelope(a, EnvelopeResult::Envelope(&grant), &private)
        .unwrap()
        .unwrap();
    let parent = OperationId::from_bytes([236; 16]);
    let paired = pair(
        &mut store,
        &private,
        &proof,
        &key,
        OperationId::from_bytes([235; 16]),
        parent,
    );
    assert_eq!(
        store
            .complete_sync_cleanup(store.token(), operation())
            .unwrap(),
        finished
    );
    store
        .validate_device_authorization(store.token(), &proof)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .complete_pairing(store.token(), parent, &private)
            .unwrap(),
        paired
    );
    assert!(
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
            .is_err()
    );
    let before = f.scan();
    assert_eq!(
        store.cancel_approval(store.token(), approval),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(
        store.stage_approval(
            store.token(),
            OperationId::from_bytes([213; 16]),
            &public,
            "new",
            "mac"
        ),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(f.scan(), before);
    let next_cleanup = OperationId::from_bytes([212; 16]);
    let receipt = cleanup_from(&mut store, next_cleanup, reg, Mode::Reconfigure);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .complete_sync_cleanup(store.token(), next_cleanup)
            .unwrap(),
        receipt
    );
    assert_eq!(
        store
            .complete_pairing(store.token(), parent, &private)
            .unwrap(),
        paired
    );
}

#[test]
fn cleanup_completion_rotation_child_collision_refuses_without_changing_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    cleaned(&mut store, Mode::RemoveDevice);
    let mut h = Sha256::new();
    h.update(b"phi-sync-cleanup-rotation-v1\0");
    h.update(operation().as_bytes());
    let hash: [u8; 32] = h.finalize().into();
    let mut id = [0; 16];
    id.copy_from_slice(&hash[..16]);
    let mut req = request(1, "intentional local edit");
    req.operation = OperationId::from_bytes(id);
    req.expected_revision = None;
    store.execute(store.token(), &req).unwrap();
    let before = f.scan();
    assert!(matches!(
        store.stage_cleanup_rotation(store.token(), operation()),
        Err(Error::OperationIdConflict)
    ));
    assert_eq!(f.scan(), before);
    assert_eq!(state(&store).phase, Phase::ArtifactsCleared);
    assert!(store.require_sync_available().is_err());
}

#[test]
fn cleanup_completion_crash_child() {
    let Ok(path) = std::env::var("PHI_CLEANUP_COMPLETE_DATA") else {
        return;
    };
    let path = PathBuf::from(path);
    let mut lock = locking::AccountLock::acquire(path.parent().unwrap()).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let step = std::env::var("PHI_CLEANUP_COMPLETE_STEP").unwrap();
    if std::env::var("PHI_CLEANUP_COMPLETE_WHEN").unwrap() == "before_commit" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(81) }))
            .unwrap();
    }
    if step == "link" {
        store
            .stage_cleanup_rotation(store.token(), operation())
            .unwrap();
    } else {
        store
            .complete_sync_cleanup(store.token(), operation())
            .unwrap();
    }
    std::process::exit(82);
}

#[test]
fn cleanup_completion_process_exit_preserves_link_and_final_receipt_atomicity() {
    for step in ["link", "receipt"] {
        for when in ["before_commit", "before_ack"] {
            let f = Fixture::new();
            {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                cleaned(&mut store, Mode::RemoveDevice);
                if step == "receipt" {
                    let r = store
                        .stage_cleanup_rotation(store.token(), operation())
                        .unwrap();
                    rotate(&mut store, &r);
                }
            }
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::cleanup_tests::completion_tests::cleanup_completion_crash_child",
                    "--nocapture",
                ])
                .env("PHI_CLEANUP_COMPLETE_DATA", &f.path)
                .env("PHI_CLEANUP_COMPLETE_STEP", step)
                .env("PHI_CLEANUP_COMPLETE_WHEN", when)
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
            if step == "link" && when == "before_commit" {
                assert_eq!(state(&store).phase, Phase::ArtifactsCleared);
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT count(*) FROM lifecycle_journals WHERE kind=9",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    0
                );
            }
            assert_eq!(
                read_receipt(&store.db, operation()).unwrap().is_some(),
                step == "receipt" && when == "before_ack"
            );
            let r = store
                .stage_cleanup_rotation(store.token(), operation())
                .unwrap();
            if r.phase != rotation::Phase::Complete {
                rotate(&mut store, &r);
            }
            let outcome = store
                .complete_sync_cleanup(store.token(), operation())
                .unwrap();
            let before = f.scan();
            assert_eq!(
                store
                    .complete_sync_cleanup(store.token(), operation())
                    .unwrap(),
                outcome
            );
            assert_eq!(f.scan(), before);
            assert!(store.require_sync_available().is_ok());
        }
    }
}

#[test]
fn cleanup_completion_corrupt_links_or_missing_receipts_refuse_mount_without_erasing_history() {
    for variant in 0..7 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        cleaned(&mut store, Mode::RemoveDevice);
        let r = store
            .stage_cleanup_rotation(store.token(), operation())
            .unwrap();
        rotate(&mut store, &r);
        store
            .complete_sync_cleanup(store.token(), operation())
            .unwrap();
        drop(store);
        let db = f.connection();
        match variant {
            0 => {
                db.execute(
                    "DELETE FROM command_receipts WHERE operation_uuid=?",
                    [operation().as_bytes().as_slice()],
                )
                .unwrap();
            }
            1 => {
                db.execute(
                    "DELETE FROM lifecycle_journals WHERE operation_uuid=?",
                    [r.operation.as_bytes().as_slice()],
                )
                .unwrap();
            }
            2 => {
                db.execute("UPDATE command_receipts SET command_digest=zeroblob(32) WHERE operation_uuid=?",[operation().as_bytes().as_slice()]).unwrap();
            }
            3 => {
                let outcome = Outcome::Changed(StoreRevision::new(1).unwrap());
                db.execute("UPDATE command_receipts SET result=?,committed_revision=1 WHERE operation_uuid=?",params![outcome.encode(),operation().as_bytes().as_slice()]).unwrap();
            }
            _ => {
                let (mut bytes,epoch,security,attempt,device,revision):(Vec<u8>,i64,i64,i64,Vec<u8>,i64)=db.query_row("SELECT evidence,enrollment_epoch,security_generation,attempt_count,public_key_identity,expected_revision FROM lifecycle_journals WHERE operation_uuid=?",[operation().as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).unwrap();
                let n = bytes.len();
                match variant {
                    4 => bytes[n - 16..].fill(99), // Different, nonexistent child under a valid digest.
                    5 => {
                        bytes.truncate(n - 16);
                        bytes[n - 17] = 0;
                    } // Self-removal cannot omit its child.
                    _ => bytes[n - 17] = 2,
                }
                let mut h = Sha256::new();
                h.update(b"phi-sync-cleanup-journal-v4\0");
                h.update(operation().as_bytes());
                for v in [11, epoch, security, attempt] {
                    h.update(v.to_be_bytes());
                }
                h.update(device);
                h.update(&bytes);
                h.update(revision.to_be_bytes());
                let hash: [u8; 32] = h.finalize().into();
                db.execute("UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE operation_uuid=?",params![bytes,hash.as_slice(),operation().as_bytes().as_slice()]).unwrap();
                db.execute(
                    "UPDATE command_receipts SET command_digest=? WHERE operation_uuid=?",
                    params![hash.as_slice(), operation().as_bytes().as_slice()],
                )
                .unwrap();
            }
        }
        drop(db);
        let before = f.scan();
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "variant {variant}"
        );
        assert_eq!(f.scan(), before);
    }
}
