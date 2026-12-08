use super::*;
use crate::data::registration::{EnvelopeResult, StatusResult};
use phi_core::keys::{bootstrap::Draft, devices::Device};

fn inventory() -> InventoryResult {
    InventoryResult::Observed(vec![NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }])
}
fn domain_bytes(store: &Store<'_, '_>) -> Vec<u8> {
    key_effects::read(&store.db, domain())
        .unwrap()
        .unwrap()
        .observed_envelope()
        .unwrap()
        .to_vec()
}
fn unlock_domain(
    store: &mut Store<'_, '_>,
    h: &startup::Handle,
    private: &DevicePrivateKey,
    draft: &Draft,
    bytes: &[u8],
    now: u64,
) {
    unlock_device(store, h, private, draft, now);
    let Work::DomainRead(a) = advance(store, h, private, now) else {
        panic!("domain read")
    };
    store
        .finish_sync_startup_domain_read(a, key_effects::ReadResult::Envelope(bytes), private, now)
        .unwrap();
}
use sync::startup::{self, Work};

fn registration() -> OperationId {
    OperationId::from_bytes([191; 16])
}
fn draft(store: &Store<'_, '_>) -> Draft {
    store
        .inspect_bootstrap(store.token(), registration_tests::bootstrap())
        .unwrap()
        .unwrap()
        .draft
}
fn active(draft: &Draft) -> Vec<Device> {
    vec![Device {
        id: draft.device().id(),
        public_key: draft.device().as_bytes().to_vec(),
        status: "active".into(),
    }]
}
fn advance(
    store: &mut Store<'_, '_>,
    h: &startup::Handle,
    private: &DevicePrivateKey,
    now: u64,
) -> Work {
    store
        .advance_sync_startup(store.token(), h, private, now)
        .unwrap()
}
fn unlock_device(
    store: &mut Store<'_, '_>,
    h: &startup::Handle,
    private: &DevicePrivateKey,
    draft: &Draft,
    now: u64,
) {
    let Work::Status(a) = advance(store, h, private, now) else {
        panic!("status")
    };
    store
        .finish_sync_startup_status(a, StatusResult::Devices(&active(draft)), now)
        .unwrap();
    let Work::Envelope(a) = advance(store, h, private, now) else {
        panic!("envelope")
    };
    assert_eq!(a.device_id(), draft.device().id());
    store
        .finish_sync_startup_envelope(
            a,
            EnvelopeResult::Envelope(draft.device_envelope()),
            private,
            now,
        )
        .unwrap();
}

#[test]
fn cold_start_uses_fresh_device_domain_inventory_and_mapping_evidence_before_ready() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, old_proof) = paired(&mut store);
    let draft = draft(&store);
    let domain_bytes = key_effects::read(&store.db, domain())
        .unwrap()
        .unwrap()
        .observed_envelope()
        .unwrap()
        .to_vec();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let h = store
        .begin_sync_startup(store.token(), registration(), domain(), 0)
        .unwrap();
    assert!(
        store
            .validate_device_authorization(store.token(), &old_proof)
            .is_err()
    );
    // Before the device is checked the pass holds no authorization.
    assert_eq!(store.sync_startup_authorization(&h).unwrap(), None);
    assert!(
        store
            .profile_sync_info(
                store.token(),
                &LocalProfileId::new("Default".into()).unwrap(),
                &private,
                0
            )
            .unwrap()
            .is_none()
    );
    unlock_device(&mut store, &h, &private, &draft, 0);
    let Work::DomainRead(a) = advance(&mut store, &h, &private, 0) else {
        panic!("fresh domain GET")
    };
    store
        .finish_sync_startup_domain_read(
            a,
            key_effects::ReadResult::Envelope(&domain_bytes),
            &private,
            0,
        )
        .unwrap();
    let Work::ObserveProfiles(a) = advance(&mut store, &h, &private, 0) else {
        panic!("inventory")
    };
    let maintenance = a.handle().clone();
    store
        .finish_profile_maintenance_inventory(
            a,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            }]),
            0,
        )
        .unwrap();
    let Work::Repair { work, .. } = advance(&mut store, &h, &private, 0) else {
        panic!("repair")
    };
    // The repair pass can use the fresh authorization of this pass, which
    // is not the one of the mount before and is valid.
    let during = store.sync_startup_authorization(&h).unwrap().unwrap();
    assert_ne!(during, old_proof);
    assert!(
        store
            .validate_device_authorization(store.token(), &during)
            .is_ok()
    );
    let sync::profile_maintenance::repair::Work::Register(a) = *work else {
        panic!("initial register review")
    };
    let child = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(
            a,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Local".into(),
                device_only: false,
            }]),
            0,
        )
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, b"[]", 0)
        .unwrap();
    let sync::profiles::register::Work::Read(a) = store
        .next_profile_registration_review(store.token(), &child, 0)
        .unwrap()
    else {
        panic!("mapped key")
    };
    let ark = draft
        .open_registered_envelope(draft.device_envelope(), &private)
        .unwrap();
    let bytes = profiles::seal(
        &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
        "Local",
        Some(true),
        &ark,
    )
    .unwrap();
    use base64::Engine;
    let body=serde_json::to_vec(&serde_json::json!({"profile_uuid":a.profile().as_str(),"profile_key_envelope":base64::engine::general_purpose::STANDARD.encode(bytes)})).unwrap();
    store
        .finish_profile_registration_key(a, 200, &body, &private, 0)
        .unwrap();
    assert!(matches!(
        store
            .next_profile_registration_review(store.token(), &child, 0)
            .unwrap(),
        sync::profiles::register::Work::Done
    ));
    assert!(matches!(
        advance(&mut store, &h, &private, 0),
        Work::Repair { .. }
    ));
    let Work::Ready(ready) = advance(&mut store, &h, &private, 0) else {
        panic!("ready after actual repair")
    };
    assert!(
        store
            .profile_maintenance_update(store.token(), &maintenance, 0)
            .is_ok()
    );
    assert!(
        store
            .profile_sync_info(
                store.token(),
                &LocalProfileId::new("Default".into()).unwrap(),
                &private,
                0
            )
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .begin_sync_round(store.token(), domain(), &ready.authorization, &private, 0)
            .is_ok()
    );
    // `Ready` hands out the authorization that the repair pass could use,
    // and a startup that ended answers nothing.
    assert_eq!(during, ready.authorization);
    assert_eq!(
        store.sync_startup_authorization(&h).unwrap(),
        Some(ready.authorization)
    );
    store.cancel_sync_startup(store.token(), &h).unwrap();
    assert!(store.sync_startup_authorization(&h).is_err());
    // The handle of a startup that ended names nothing of the next one.
    let next = store
        .begin_sync_startup(store.token(), registration(), domain(), 0)
        .unwrap();
    assert!(store.sync_startup_authorization(&h).is_err());
    assert_eq!(store.sync_startup_authorization(&next).unwrap(), None);
}

#[test]
fn cold_unlock_retry_rejects_early_and_old_callbacks_and_an_abandoned_request_expires() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _) = paired(&mut store);
    let draft = draft(&store);
    let h = store
        .begin_sync_startup(store.token(), registration(), domain(), 0)
        .unwrap();
    let Work::Status(late) = advance(&mut store, &h, &private, 0) else {
        panic!("status")
    };
    let Work::Wait(update) = advance(&mut store, &h, &private, 120_000) else {
        panic!("expiry")
    };
    let timer = update.retry.unwrap();
    assert_eq!(timer.deadline_ms(), 125_000);
    assert!(
        store
            .fire_sync_startup_timer(timer.clone(), 124_999)
            .is_err()
    );
    store.fire_sync_startup_timer(timer, 125_000).unwrap();
    let Work::Status(current) = advance(&mut store, &h, &private, 125_000) else {
        panic!("retry")
    };
    assert!(matches!(
        store.finish_sync_startup_status(late, StatusResult::Unauthorized, u64::MAX),
        Err(Error::StaleSession)
    ));
    store
        .finish_sync_startup_status(current, StatusResult::Devices(&active(&draft)), 125_000)
        .unwrap();
    assert!(matches!(
        advance(&mut store, &h, &private, 125_000),
        Work::Envelope(_)
    ));
}

#[test]
fn repeated_transient_failures_follow_the_frozen_backoff_and_401_cancels_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = store
        .begin_sync_startup(store.token(), registration(), domain(), 0)
        .unwrap();
    assert!(
        store
            .validate_device_authorization(store.token(), &proof)
            .is_err()
    );
    let mut now = 0;
    for delay in [5000, 10000, 20000, 40000, 60000, 60000] {
        let Work::Status(a) = advance(&mut store, &h, &private, now) else {
            panic!("status")
        };
        let update = store
            .finish_sync_startup_status(a, StatusResult::Unavailable, now)
            .unwrap();
        assert_eq!(update.status, startup::Status::Waiting);
        let timer = update.retry.unwrap();
        assert_eq!(timer.deadline_ms(), now + delay);
        now += delay;
        store.fire_sync_startup_timer(timer, now).unwrap();
    }
    let Work::Status(a) = advance(&mut store, &h, &private, now) else {
        panic!("status")
    };
    let update = store
        .finish_sync_startup_status(a, StatusResult::Unauthorized, now)
        .unwrap();
    assert_eq!(update.status, startup::Status::NotSignedIn);
    assert!(update.retry.is_none());
    assert!(
        store
            .validate_device_authorization(store.token(), &proof)
            .is_err()
    );
    assert!(matches!(
        advance(&mut store, &h, &private, now),
        Work::Wait(_)
    ));
}

#[test]
fn missing_or_revoked_devices_and_missing_envelope_require_join_without_reenrollment() {
    for step in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _) = paired(&mut store);
        let draft = draft(&store);
        let h = store
            .begin_sync_startup(store.token(), registration(), domain(), 0)
            .unwrap();
        let Work::Status(a) = advance(&mut store, &h, &private, 0) else {
            panic!("status")
        };
        let mut devices = active(&draft);
        store.request_sync_startup(store.token(), &h, 0).unwrap();
        if step == 0 {
            devices.clear();
        }
        if step == 1 {
            devices[0].status = "revoked".into();
        }
        let mut update = store
            .finish_sync_startup_status(a, StatusResult::Devices(&devices), 0)
            .unwrap();
        if step == 2 {
            let Work::Envelope(a) = advance(&mut store, &h, &private, 0) else {
                panic!("envelope")
            };
            update = store
                .finish_sync_startup_envelope(a, EnvelopeResult::Missing, &private, 0)
                .unwrap();
        }
        assert_eq!(update.status, startup::Status::NeedsJoin);
        assert!(update.retry.is_none());
        assert!(!update.pending);
        assert!(matches!(
            advance(&mut store, &h, &private, 0),
            Work::Wait(_)
        ));
        assert!(store.request_sync_startup(store.token(), &h, 0).is_err());
        assert!(
            store
                .inspect_registration(store.token(), registration())
                .unwrap()
                .unwrap()
                .was_registered
        );
        assert!(
            store
                .issue_device_registration(store.token(), registration())
                .is_err()
        );
    }
}

#[test]
fn lost_domain_put_reuses_exact_candidate_after_restart_and_requires_verification_get() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _) = paired(&mut store);
    let draft = draft(&store);
    let h = store
        .begin_sync_startup(store.token(), registration(), domain(), 0)
        .unwrap();
    unlock_device(&mut store, &h, &private, &draft, 0);
    let Work::DomainRead(a) = advance(&mut store, &h, &private, 0) else {
        panic!("GET")
    };
    store
        .finish_sync_startup_domain_read(a, key_effects::ReadResult::Missing, &private, 0)
        .unwrap();
    let Work::DomainWrite(late) = advance(&mut store, &h, &private, 0) else {
        panic!("PUT")
    };
    let original = late.envelope().to_vec();
    assert!(late.expected().is_none());
    assert_eq!(late.target(), &key_effects::Target::PhiDomain);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_key_operation(store.token(), domain())
            .unwrap()
            .unwrap()
            .phase,
        key_effects::Phase::WriteUncertain
    );
    let current = store
        .begin_sync_startup(store.token(), registration(), domain(), 0)
        .unwrap();
    assert!(matches!(
        store.finish_sync_startup_domain_write(
            late,
            key_effects::WriteResult::Unauthorized,
            u64::MAX
        ),
        Err(Error::StaleSession)
    ));
    unlock_device(&mut store, &current, &private, &draft, 0);
    let Work::DomainRead(a) = advance(&mut store, &current, &private, 0) else {
        panic!("read retained target first")
    };
    store
        .finish_sync_startup_domain_read(a, key_effects::ReadResult::Missing, &private, 0)
        .unwrap();
    let Work::DomainWrite(a) = advance(&mut store, &current, &private, 0) else {
        panic!("retry exact PUT")
    };
    assert_eq!(a.envelope(), original);
    store
        .finish_sync_startup_domain_write(a, key_effects::WriteResult::Applied, 0)
        .unwrap();
    let Work::DomainRead(a) = advance(&mut store, &current, &private, 0) else {
        panic!("ACK is not authority")
    };
    store
        .finish_sync_startup_domain_read(
            a,
            key_effects::ReadResult::Envelope(&original),
            &private,
            0,
        )
        .unwrap();
    assert!(matches!(
        advance(&mut store, &current, &private, 0),
        Work::ObserveProfiles(_)
    ));
    assert_eq!(
        store
            .inspect_key_operation(store.token(), domain())
            .unwrap()
            .unwrap()
            .writes,
        2
    );
}

#[test]
fn missing_after_domain_conflict_has_only_one_write_per_pass_and_preserves_candidate() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _) = paired(&mut store);
    let draft = draft(&store);
    let h = store
        .begin_sync_startup(store.token(), registration(), domain(), 0)
        .unwrap();
    unlock_device(&mut store, &h, &private, &draft, 0);
    let Work::DomainRead(a) = advance(&mut store, &h, &private, 0) else {
        panic!("GET")
    };
    store
        .finish_sync_startup_domain_read(a, key_effects::ReadResult::Missing, &private, 0)
        .unwrap();
    let Work::DomainWrite(a) = advance(&mut store, &h, &private, 0) else {
        panic!("PUT")
    };
    let original = a.envelope().to_vec();
    store
        .finish_sync_startup_domain_write(a, key_effects::WriteResult::Conflict, 0)
        .unwrap();
    let Work::DomainRead(a) = advance(&mut store, &h, &private, 0) else {
        panic!("conflict GET")
    };
    let update = store
        .finish_sync_startup_domain_read(a, key_effects::ReadResult::Missing, &private, 0)
        .unwrap();
    let timer = update.retry.unwrap();
    assert_eq!(timer.deadline_ms(), 5000);
    assert!(matches!(
        advance(&mut store, &h, &private, 0),
        Work::Wait(_)
    ));
    store.fire_sync_startup_timer(timer, 5000).unwrap();
    unlock_device(&mut store, &h, &private, &draft, 5000);
    let Work::DomainRead(a) = advance(&mut store, &h, &private, 5000) else {
        panic!("fresh GET")
    };
    store
        .finish_sync_startup_domain_read(a, key_effects::ReadResult::Missing, &private, 5000)
        .unwrap();
    let Work::DomainWrite(a) = advance(&mut store, &h, &private, 5000) else {
        panic!("retained PUT")
    };
    assert_eq!(a.envelope(), original);
    let update = store
        .finish_sync_startup_domain_write(a, key_effects::WriteResult::Unavailable, 5000)
        .unwrap();
    assert_eq!(update.retry.unwrap().deadline_ms(), 15000);
}

#[test]
fn coalesced_requests_wait_for_real_profile_termination_then_start_exactly_one_followup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _) = paired(&mut store);
    let draft = draft(&store);
    let bytes = domain_bytes(&store);
    let h = store
        .begin_sync_startup(store.token(), registration(), domain(), 0)
        .unwrap();
    unlock_domain(&mut store, &h, &private, &draft, &bytes, 0);
    let Work::ObserveProfiles(a) = advance(&mut store, &h, &private, 0) else {
        panic!("inventory")
    };
    store
        .finish_profile_maintenance_inventory(a, inventory(), 0)
        .unwrap();
    let Work::Repair { work, .. } = advance(&mut store, &h, &private, 0) else {
        panic!("repair")
    };
    let sync::profile_maintenance::repair::Work::Register(a) = *work else {
        panic!("register")
    };
    for _ in 0..30 {
        assert!(
            store
                .request_sync_startup(store.token(), &h, 0)
                .unwrap()
                .pending
        );
    }
    let Work::Repair { work, .. } = advance(&mut store, &h, &private, 0) else {
        panic!("still resolving")
    };
    assert!(matches!(
        *work,
        sync::profile_maintenance::repair::Work::Wait { .. }
    ));
    // The host reports only the real inventory failure, never parent Done.
    assert!(
        store
            .finish_profile_registration_inventory(a, InventoryResult::Unavailable, 0)
            .is_err()
    );
    let Work::Repair { work, .. } = advance(&mut store, &h, &private, 0) else {
        panic!("actual completion")
    };
    assert!(matches!(
        *work,
        sync::profile_maintenance::repair::Work::Complete { .. }
    ));
    assert!(matches!(
        advance(&mut store, &h, &private, 0),
        Work::Status(_)
    ));
    let Work::Wait(update) = advance(&mut store, &h, &private, 0) else {
        panic!("single followup")
    };
    assert!(!update.pending);
}

#[test]
fn foreign_device_or_domain_refresh_retires_parent_before_old_timer_or_callback_side_effects() {
    for domain_refresh in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _) = paired(&mut store);
        let draft = draft(&store);
        let bytes = domain_bytes(&store);
        let h = store
            .begin_sync_startup(store.token(), registration(), domain(), 0)
            .unwrap();
        if domain_refresh {
            unlock_domain(&mut store, &h, &private, &draft, &bytes, 0);
            let Work::ObserveProfiles(a) = advance(&mut store, &h, &private, 0) else {
                panic!("inventory")
            };
            store
                .finish_profile_maintenance_inventory(a, inventory(), 0)
                .unwrap();
            let Work::Repair { work, .. } = advance(&mut store, &h, &private, 0) else {
                panic!("repair")
            };
            let sync::profile_maintenance::repair::Work::Register(a) = *work else {
                panic!("registration")
            };
            assert!(
                store
                    .finish_profile_registration_inventory(a, InventoryResult::Unavailable, 0)
                    .is_err()
            );
            assert!(matches!(
                advance(&mut store, &h, &private, 0),
                Work::Repair { .. }
            ));
            let Work::Ready(ready) = advance(&mut store, &h, &private, 0) else {
                panic!("resolution ended")
            };
            let proof = ready.authorization;
            let fresh = store
                .issue_key_read(store.token(), domain(), &proof)
                .unwrap();
            assert!(matches!(
                store.advance_sync_startup(store.token(), &h, &private, u64::MAX),
                Err(Error::StaleSession)
            ));
            store
                .finish_key_read(fresh, key_effects::ReadResult::Envelope(&bytes), &private)
                .unwrap();
        } else {
            let Work::Status(a) = advance(&mut store, &h, &private, 0) else {
                panic!("status")
            };
            let timer = store
                .finish_sync_startup_status(a, StatusResult::Unavailable, 0)
                .unwrap()
                .retry
                .unwrap();
            let fresh = store
                .issue_device_status(store.token(), registration())
                .unwrap();
            assert!(matches!(
                store.fire_sync_startup_timer(timer, u64::MAX),
                Err(Error::StaleSession)
            ));
            store
                .finish_device_status(fresh, StatusResult::Devices(&active(&draft)))
                .unwrap();
        }
        let current = store
            .begin_sync_startup(store.token(), registration(), domain(), 0)
            .unwrap();
        assert!(matches!(
            store.cancel_sync_startup(store.token(), &h),
            Err(Error::StaleSession)
        ));
        assert!(matches!(
            advance(&mut store, &current, &private, 0),
            Work::Status(_)
        ));
    }
}

#[test]
fn all_abandoned_child_effects_expire_and_late_unauthorized_cannot_retire_replacement() {
    for step in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _) = paired(&mut store);
        let draft = draft(&store);
        let h = store
            .begin_sync_startup(store.token(), registration(), domain(), 0)
            .unwrap();
        let Work::Status(a) = advance(&mut store, &h, &private, 0) else {
            panic!("status")
        };
        store
            .finish_sync_startup_status(a, StatusResult::Devices(&active(&draft)), 0)
            .unwrap();
        let mut late = advance(&mut store, &h, &private, 0);
        if step > 0 {
            let Work::Envelope(a) = late else {
                panic!("envelope")
            };
            store
                .finish_sync_startup_envelope(
                    a,
                    EnvelopeResult::Envelope(draft.device_envelope()),
                    &private,
                    0,
                )
                .unwrap();
            late = advance(&mut store, &h, &private, 0);
        }
        if step > 1 {
            let Work::DomainRead(a) = late else {
                panic!("GET")
            };
            store
                .finish_sync_startup_domain_read(a, key_effects::ReadResult::Missing, &private, 0)
                .unwrap();
            late = advance(&mut store, &h, &private, 0);
        }
        let Work::Wait(update) = advance(&mut store, &h, &private, 120000) else {
            panic!("expired")
        };
        store
            .fire_sync_startup_timer(update.retry.unwrap(), 125000)
            .unwrap();
        let Work::Status(current) = advance(&mut store, &h, &private, 125000) else {
            panic!("current")
        };
        let old_result = match late {
            Work::Envelope(a) => store.finish_sync_startup_envelope(
                a,
                EnvelopeResult::Unauthorized,
                &private,
                u64::MAX,
            ),
            Work::DomainRead(a) => store.finish_sync_startup_domain_read(
                a,
                key_effects::ReadResult::Unauthorized,
                &private,
                u64::MAX,
            ),
            Work::DomainWrite(a) => store.finish_sync_startup_domain_write(
                a,
                key_effects::WriteResult::Unauthorized,
                u64::MAX,
            ),
            _ => panic!("wrong late effect"),
        };
        assert!(matches!(old_result, Err(Error::StaleSession)));
        store
            .finish_sync_startup_status(current, StatusResult::Devices(&active(&draft)), 125000)
            .unwrap();
        assert!(matches!(
            advance(&mut store, &h, &private, 125000),
            Work::Envelope(_)
        ));
    }
}

#[test]
fn malformed_current_keys_arm_retry_while_regressed_callbacks_do_not_consume_effects() {
    for step in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _) = paired(&mut store);
        let draft = draft(&store);
        let h = store
            .begin_sync_startup(store.token(), registration(), domain(), 50)
            .unwrap();
        let Work::Status(a) = advance(&mut store, &h, &private, 50) else {
            panic!("status")
        };
        if step == 0 {
            let before = store
                .inspect_registration(store.token(), registration())
                .unwrap();
            assert!(matches!(
                store.finish_sync_startup_status(a, StatusResult::Unauthorized, 49),
                Err(Error::SyncUnlock(_))
            ));
            assert_eq!(
                store
                    .inspect_registration(store.token(), registration())
                    .unwrap(),
                before
            );
            let update = store.sync_startup_update(store.token(), &h).unwrap();
            assert_eq!(update.effect_deadline_ms, Some(120050));
            assert!(update.retry.is_none());
            continue;
        }
        store
            .finish_sync_startup_status(a, StatusResult::Devices(&active(&draft)), 50)
            .unwrap();
        let Work::Envelope(a) = advance(&mut store, &h, &private, 50) else {
            panic!("envelope")
        };
        if step == 1 {
            assert!(
                store
                    .finish_sync_startup_envelope(
                        a,
                        EnvelopeResult::Envelope(b"invalid"),
                        &private,
                        50
                    )
                    .is_err()
            );
        } else {
            store
                .finish_sync_startup_envelope(
                    a,
                    EnvelopeResult::Envelope(draft.device_envelope()),
                    &private,
                    50,
                )
                .unwrap();
            let Work::DomainRead(a) = advance(&mut store, &h, &private, 50) else {
                panic!("domain")
            };
            assert!(
                store
                    .finish_sync_startup_domain_read(
                        a,
                        key_effects::ReadResult::Envelope(b"invalid"),
                        &private,
                        50
                    )
                    .is_err()
            );
        }
        assert_eq!(
            store
                .sync_startup_update(store.token(), &h)
                .unwrap()
                .retry
                .unwrap()
                .deadline_ms(),
            5050
        );
    }
}

#[test]
fn callback_transaction_failures_never_restore_authority_from_a_reopened_journal() {
    for step in 0..3 {
        for failure in [Failure::Row, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, _) = paired(&mut store);
            let draft = draft(&store);
            let bytes = domain_bytes(&store);
            let h = store
                .begin_sync_startup(store.token(), registration(), domain(), 0)
                .unwrap();
            let Work::Status(a) = advance(&mut store, &h, &private, 0) else {
                panic!("status")
            };
            if step == 0 {
                store.failure = Some(failure);
                assert!(
                    store
                        .finish_sync_startup_status(a, StatusResult::Devices(&active(&draft)), 0)
                        .is_err()
                );
            } else {
                store
                    .finish_sync_startup_status(a, StatusResult::Devices(&active(&draft)), 0)
                    .unwrap();
                let Work::Envelope(a) = advance(&mut store, &h, &private, 0) else {
                    panic!("envelope")
                };
                if step == 1 {
                    store.failure = Some(failure);
                    assert!(
                        store
                            .finish_sync_startup_envelope(
                                a,
                                EnvelopeResult::Envelope(draft.device_envelope()),
                                &private,
                                0
                            )
                            .is_err()
                    );
                } else {
                    store
                        .finish_sync_startup_envelope(
                            a,
                            EnvelopeResult::Envelope(draft.device_envelope()),
                            &private,
                            0,
                        )
                        .unwrap();
                    let Work::DomainRead(a) = advance(&mut store, &h, &private, 0) else {
                        panic!("domain")
                    };
                    store.failure = Some(failure);
                    assert!(
                        store
                            .finish_sync_startup_domain_read(
                                a,
                                key_effects::ReadResult::Envelope(&bytes),
                                &private,
                                0
                            )
                            .is_err()
                    );
                }
            }
            assert!(!matches!(
                store.advance_sync_startup(store.token(), &h, &private, 0),
                Ok(Work::Ready(_))
            ));
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert!(matches!(
                store.advance_sync_startup(store.token(), &h, &private, 0),
                Err(Error::StaleSession)
            ));
            let h = store
                .begin_sync_startup(store.token(), registration(), domain(), 0)
                .unwrap();
            unlock_domain(&mut store, &h, &private, &draft, &bytes, 0);
            assert!(matches!(
                advance(&mut store, &h, &private, 0),
                Work::ObserveProfiles(_)
            ));
            assert!(
                store
                    .profile_sync_info(
                        store.token(),
                        &LocalProfileId::new("Default".into()).unwrap(),
                        &private,
                        0
                    )
                    .unwrap()
                    .is_none()
            );
        }
    }
}

#[test]
fn the_unlockable_enrollment_is_the_registered_device_with_its_domain_operation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    // A store without a registration has nothing to unlock.
    assert_eq!(store.unlockable_enrollment(store.token()).unwrap(), None);
    // A staged registration that never reached the service is not one either,
    // and `begin_sync_startup` refuses it.
    let (private, draft, _) = registration_tests::prepare(&mut store);
    assert_eq!(store.unlockable_enrollment(store.token()).unwrap(), None);
    assert!(matches!(
        store.begin_sync_startup(store.token(), registration(), domain(), 0),
        Err(Error::RecoveryRequired)
    ));
    // Registered and authorized, but pairing is not complete: a startup
    // refuses that store, so it is not named.
    registration_tests::authorize(&mut store, &draft, &private);
    assert_eq!(store.unlockable_enrollment(store.token()).unwrap(), None);
    assert!(matches!(
        store.begin_sync_startup(store.token(), registration(), domain(), 0),
        Err(Error::RecoveryRequired)
    ));
    drop(store);

    // A paired store: the registration with the domain operation that the
    // startup of the witnesses above uses.
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    paired(&mut store);
    let found = store
        .unlockable_enrollment(store.token())
        .unwrap()
        .expect("a paired store can unlock");
    assert_eq!(
        found,
        startup::Enrollment {
            registration: registration(),
            domain: Some(domain()),
        }
    );
    // It is what a startup accepts, also after a remount.
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.unlockable_enrollment(store.token()).unwrap(),
        Some(found)
    );
    assert!(
        store
            .begin_sync_startup(store.token(), found.registration, found.domain.unwrap(), 0)
            .is_ok()
    );
}
