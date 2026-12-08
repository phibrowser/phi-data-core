use super::*;
use phi_core::sync::profile_pause::{Category, Error as PauseError, Reason, Status};
use sync::profile_maintenance as maintenance;
#[path = "data_sync_profile_repair_tests.rs"]
mod repair_tests;

#[test]
fn deletion_withdrawal_retires_old_reads_and_cancellation_needs_a_new_key_observation() {
    use crate::data::profile_deletion::{NativeBlockers, Observation, Start};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    ordinary(&store);
    let h = maintenance(&mut store, &private, &proof, true, 0);
    observations(&mut store, &private, &proof, true, [200, 200], 0);
    assert!(info(&mut store, &private, "Ordinary", 0).is_some());
    let old = review(&mut store, &private, &proof, true, 0);
    let register::Work::Read(late) = store
        .next_profile_registration_review(store.token(), &old, 0)
        .unwrap()
    else {
        panic!("read")
    };
    let op = OperationId::from_bytes([159; 16]);
    let id = local("Ordinary");
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), op, &id, 0)
        .unwrap()
    else {
        panic!("review")
    };
    store
        .finish_profile_deletion_review(
            a,
            Observation::Present {
                local: id,
                incarnation: [8; 32],
                blockers: NativeBlockers::default(),
            },
            0,
        )
        .unwrap();
    assert!(matches!(
        store.finish_profile_registration_key(late, 401, b"", &private, u64::MAX),
        Err(Error::StaleSession)
    ));
    assert!(info(&mut store, &private, "Ordinary", 0).is_none());
    let u = store
        .profile_maintenance_update(store.token(), &h, 0)
        .unwrap();
    assert!(u.keys_changed);
    store.cancel_profile_deletion(store.token(), op).unwrap();
    assert!(info(&mut store, &private, "Ordinary", 0).is_none());
    observations(&mut store, &private, &proof, true, [200, 200], 0);
    assert!(info(&mut store, &private, "Ordinary", 0).is_some());
}

fn local(id: &str) -> LocalProfileId {
    LocalProfileId::new(id.into()).unwrap()
}
fn natives(two: bool) -> InventoryResult {
    InventoryResult::Observed(
        if two {
            vec!["Default", "Ordinary"]
        } else {
            vec!["Default"]
        }
        .into_iter()
        .map(|id| NativeProfile {
            id: local(id),
            name: id.into(),
            device_only: false,
        })
        .collect(),
    )
}
fn ordinary(store: &Store<'_, '_>) {
    store.db.execute("INSERT INTO profiles(local_id,guid,availability,revision,scope) VALUES('Ordinary','ordinary-guid',0,0,0)", []).unwrap();
    store
        .db
        .execute(
            "INSERT INTO profile_mappings VALUES('Ordinary',CAST('ordinary-remote' AS BLOB),0,0)",
            [],
        )
        .unwrap();
}
fn maintenance(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    two: bool,
    now: u64,
) -> maintenance::Handle {
    let a = store
        .begin_profile_maintenance(store.token(), domain(), proof, private, now)
        .unwrap();
    let h = a.handle().clone();
    store
        .finish_profile_maintenance_inventory(a, natives(two), now)
        .unwrap();
    h
}
fn review(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    two: bool,
    now: u64,
) -> Handle {
    let a = store
        .begin_profile_registration_review(store.token(), domain(), proof, private, now)
        .unwrap();
    let h = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, natives(two), now)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, b"[]", now)
        .unwrap();
    h
}
fn observations(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    two: bool,
    statuses: [u16; 2],
    now: u64,
) {
    let h = review(store, private, proof, two, now);
    for _ in 0..if two { 2 } else { 1 } {
        let register::Work::Read(a) = store
            .next_profile_registration_review(store.token(), &h, now)
            .unwrap()
        else {
            panic!("read")
        };
        let ordinary = a.profile().as_str() == "ordinary-remote";
        let status = statuses[usize::from(ordinary)];
        let body = key(store, private, proof, a.profile().as_str(), Some(!ordinary));
        store
            .finish_profile_registration_key(
                a,
                status,
                if status == 200 { &body } else { b"" },
                private,
                now,
            )
            .unwrap();
    }
    let _ = store
        .next_profile_registration_review(store.token(), &h, now)
        .unwrap();
    store.cancel_profile_discovery(store.token(), &h).unwrap();
}
fn info(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    id: &str,
    now: u64,
) -> Option<maintenance::ProfileSyncInfo> {
    store
        .profile_sync_info(store.token(), &local(id), private, now)
        .unwrap()
}

#[test]
fn initial_native_enumeration_retries_without_treating_failure_as_empty_success() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let a = store
        .begin_profile_maintenance(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    assert!(matches!(
        store.begin_sync_round(store.token(), domain(), &proof, &private, 0),
        Err(Error::SyncGate(round::Gate::AwaitingProfiles))
    ));
    let old = a.clone();
    let u = store
        .finish_profile_maintenance_inventory(a, InventoryResult::Unavailable, 0)
        .unwrap();
    assert_eq!(u.list_wait_since_ms, Some(0));
    assert_eq!(u.timers.len(), 1);
    let t = u.timers[0].clone();
    assert_eq!(t.deadline_ms(), 5_000);
    assert!(matches!(
        store.fire_profile_maintenance_timer(t.clone(), 4_999),
        Err(Error::SyncProfilePause(PauseError::InvalidInput))
    ));
    let u = store
        .fire_profile_maintenance_timer(t.clone(), 5_000)
        .unwrap();
    assert_eq!(u.timers[0].deadline_ms(), 15_000);
    let current = u.inventory.unwrap();
    assert!(matches!(
        store.finish_profile_maintenance_inventory(old, natives(false), u64::MAX),
        Err(Error::StaleSession)
    ));
    assert!(matches!(
        store.fire_profile_maintenance_timer(t, u64::MAX),
        Err(Error::SyncProfilePause(PauseError::Stale))
    ));
    // A rejected complete enumeration is consumed, allowing a fresh list retry.
    assert!(
        store
            .finish_profile_maintenance_inventory(current, InventoryResult::Observed(vec![]), 5_000)
            .is_err()
    );
    let u = store
        .fire_profile_maintenance_timer(u.timers[0].clone(), 15_000)
        .unwrap();
    let a = u.inventory.unwrap();
    assert!(matches!(
        store.finish_profile_maintenance_inventory(a.clone(), natives(false), 14_999),
        Err(Error::SyncProfilePause(PauseError::TimeRegressed))
    ));
    let u = store
        .finish_profile_maintenance_inventory(a, natives(false), 15_000)
        .unwrap();
    assert_eq!(u.list_wait_since_ms, None);
    assert!(u.timers.is_empty());
    assert!(!u.keys_withdrawn);
    assert!(info(&mut store, &private, "Default", 15_000).is_none());
    assert!(
        store
            .profile_maintenance_update(store.token(), &h, 15_000)
            .is_ok()
    );
    assert!(
        store
            .begin_sync_round(store.token(), domain(), &proof, &private, 15_000)
            .is_ok()
    );
}

/// M5, ABI 1.39: the reason that the runtime answers when the maintenance
/// hands out no Chromium passphrase. It follows the maintenance's own
/// eligibility and adds no rule.
#[test]
fn a_refusal_names_why_no_chromium_passphrase_is_handed_out() {
    use maintenance::SyncInfoRefusal as Refusal;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    ordinary(&store);
    let refusal = |store: &Store<'_, '_>, id: &str| {
        store
            .profile_sync_refusal(store.token(), &local(id))
            .unwrap()
    };
    // No maintenance runs yet.
    assert_eq!(refusal(&store, "Default"), Refusal::NotRunning);
    let h = maintenance(&mut store, &private, &proof, true, 0);
    observations(&mut store, &private, &proof, true, [200, 200], 0);
    assert!(info(&mut store, &private, "Default", 0).is_some());
    // A Profile that the store does not hold.
    assert!(info(&mut store, &private, "Nobody", 0).is_none());
    assert_eq!(refusal(&store, "Nobody"), Refusal::Unmapped);
    // The key of the default Profile is missing: it is mapped and not
    // eligible, while the grace of the pause runs.
    observations(&mut store, &private, &proof, true, [404, 503], 0);
    assert!(info(&mut store, &private, "Default", 0).is_none());
    assert_eq!(refusal(&store, "Default"), Refusal::NotEligible);
    assert!(info(&mut store, &private, "Ordinary", 14_999).is_some());
    // After the grace every key is withdrawn.
    assert!(info(&mut store, &private, "Ordinary", 15_000).is_none());
    assert_eq!(refusal(&store, "Ordinary"), Refusal::Withdrawn);
    // The reads wrote nothing that a maintenance update would report as a
    // change of its own; the pause ends with new observations.
    observations(&mut store, &private, &proof, true, [200, 200], 15_000);
    let u = store
        .profile_maintenance_update(store.token(), &h, 15_000)
        .unwrap();
    assert!(!u.keys_withdrawn);
    assert!(info(&mut store, &private, "Ordinary", 15_000).is_some());
    // A Profile of this device without a Profile of the account.
    store.db.execute("INSERT INTO profiles(local_id,guid,availability,revision,scope) VALUES('Loose','loose-guid',0,0,0)", []).unwrap();
    assert!(info(&mut store, &private, "Loose", 15_000).is_none());
    assert_eq!(refusal(&store, "Loose"), Refusal::Unmapped);
}

#[test]
fn missing_key_withdraws_its_identity_immediately_and_all_chromium_keys_after_grace() {
    for deliver_status_timer in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        ordinary(&store);
        let h = maintenance(&mut store, &private, &proof, true, 0);
        observations(&mut store, &private, &proof, true, [200, 200], 0);
        assert!(info(&mut store, &private, "Default", 0).is_some());
        let key = info(&mut store, &private, "Ordinary", 0).unwrap();
        assert_eq!(key.profile.as_str(), "ordinary-remote");
        assert!(!format!("{key:?}").contains("SEhISE"));
        observations(&mut store, &private, &proof, true, [404, 503], 0);
        let u = store
            .profile_maintenance_update(store.token(), &h, 0)
            .unwrap();
        assert_eq!(u.status, Status::Grace);
        assert!(u.keys_changed);
        assert!(!u.keys_withdrawn);
        assert!(info(&mut store, &private, "Default", 0).is_none());
        assert!(info(&mut store, &private, "Ordinary", 14_999).is_some());
        assert!(matches!(
            store.begin_sync_round(store.token(), domain(), &proof, &private, 14_999),
            Err(Error::SyncGate(round::Gate::MappingPaused))
        ));
        if deliver_status_timer {
            let timer = u
                .timers
                .iter()
                .find(|t| t.deadline_ms() == 15_000)
                .unwrap()
                .clone();
            assert!(matches!(
                store.fire_profile_maintenance_timer(timer.clone(), 14_999),
                Err(Error::SyncProfilePause(PauseError::InvalidInput))
            ));
            store.fire_profile_maintenance_timer(timer, 15_000).unwrap();
        }
        // Reading the key enforces elapsed grace even if the host lost the timer.
        assert!(info(&mut store, &private, "Ordinary", 15_000).is_none());
        let u = store
            .profile_maintenance_update(store.token(), &h, 15_000)
            .unwrap();
        assert!(u.keys_withdrawn);
        assert!(matches!(
            u.status,
            Status::Paused {
                reason: Reason::Retrying,
                category: Some(Category::ServerError),
                ..
            }
        ));
        observations(&mut store, &private, &proof, true, [200, 200], 15_000);
        let u = store
            .profile_maintenance_update(store.token(), &h, 15_000)
            .unwrap();
        assert_eq!(u.status, Status::None);
        assert!(!u.keys_withdrawn);
        assert!(info(&mut store, &private, "Default", 15_000).is_some());
        assert!(info(&mut store, &private, "Ordinary", 15_000).is_some());
    }
}

#[test]
fn key_cache_follows_mapping_and_native_identity_but_survives_a_name_edit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    maintenance(&mut store, &private, &proof, false, 0);
    observations(&mut store, &private, &proof, false, [200, 200], 0);
    store
        .db
        .execute(
            "UPDATE profiles SET display_name='Renamed',revision=revision+1",
            [],
        )
        .unwrap();
    assert!(info(&mut store, &private, "Default", 0).is_some());
    store
        .db
        .execute("UPDATE profiles SET guid='new-incarnation'", [])
        .unwrap();
    assert!(info(&mut store, &private, "Default", 0).is_none());
    observations(&mut store, &private, &proof, false, [200, 200], 0);
    assert!(info(&mut store, &private, "Default", 0).is_some());
    store
        .db
        .execute(
            "UPDATE profile_mappings SET mapping_revision=mapping_revision+1",
            [],
        )
        .unwrap();
    assert!(info(&mut store, &private, "Default", 0).is_none());
    observations(&mut store, &private, &proof, false, [200, 200], 0);
    store
        .db
        .execute("UPDATE profiles SET availability=1", [])
        .unwrap();
    assert!(info(&mut store, &private, "Default", 0).is_none());
}

#[test]
fn authorization_refresh_retires_keys_and_stale_callbacks_cannot_poison_new_clock() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let a = store
        .begin_profile_maintenance(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    let t = store
        .profile_maintenance_update(store.token(), &h, 0)
        .unwrap()
        .timers[0]
        .clone();
    store
        .finish_profile_maintenance_inventory(a.clone(), natives(false), 0)
        .unwrap();
    observations(&mut store, &private, &proof, false, [200, 200], 0);
    let proof = fresh(&mut store, &private);
    assert!(info(&mut store, &private, "Default", 0).is_none());
    let new = maintenance(&mut store, &private, &proof, false, 0);
    assert!(matches!(
        store.fire_profile_maintenance_timer(t, u64::MAX),
        Err(Error::StaleSession)
    ));
    assert!(matches!(
        store.finish_profile_maintenance_inventory(a, natives(false), u64::MAX),
        Err(Error::StaleSession)
    ));
    assert!(info(&mut store, &private, "Default", 0).is_none());
    assert!(
        store
            .profile_maintenance_update(store.token(), &new, 0)
            .is_ok()
    );
    observations(&mut store, &private, &proof, false, [200, 200], 0);
    assert!(info(&mut store, &private, "Default", 0).is_some());
}

#[test]
fn regressed_key_callback_keeps_current_attempt_and_cannot_withdraw_a_cached_key() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = maintenance(&mut store, &private, &proof, false, 0);
    observations(&mut store, &private, &proof, false, [200, 200], 0);
    let r = review(&mut store, &private, &proof, false, 0);
    let a = next_read(&mut store, &r);
    store
        .profile_maintenance_update(store.token(), &h, 5)
        .unwrap();
    assert!(matches!(
        store.finish_profile_registration_key(a.clone(), 404, b"", &private, 0),
        Err(Error::SyncProfilePause(PauseError::TimeRegressed))
    ));
    assert!(info(&mut store, &private, "Default", 5).is_some());
    store
        .finish_profile_registration_key(a, 404, b"", &private, 5)
        .unwrap();
    assert!(info(&mut store, &private, "Default", 5).is_none());
}

#[test]
fn completed_runtime_registration_installs_only_the_freshly_verified_committed_key() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    maintenance(&mut store, &private, &proof, false, 0);
    let (h, op) = reserve(&mut store, &private, &proof);
    ready_key(&mut store, &private, &proof, &op);
    assert!(info(&mut store, &private, "Default", 0).is_none());
    complete(&mut store, &private, &h);
    assert_eq!(
        info(&mut store, &private, "Default", 0).unwrap().profile,
        op.profile
    );
}

#[test]
fn lost_completion_receipt_never_restores_key_permission_from_a_ready_journal() {
    for failure in [Failure::SyncRegistration(6), Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        maintenance(&mut store, &private, &proof, false, 0);
        let (h, op) = reserve(&mut store, &private, &proof);
        ready_key(&mut store, &private, &proof, &op);
        let CompletionWork::Observe(a) = store
            .issue_profile_registration_completion(store.token(), &h, operation(), &private, 0)
            .unwrap()
        else {
            panic!("observe")
        };
        store.failure = Some(failure);
        assert!(
            store
                .finish_profile_registration_completion(a, inventory(), &private, 0)
                .is_err()
        );
        assert!(!matches!(
            store.profile_sync_info(store.token(), &local("Default"), &private, 0),
            Ok(Some(_))
        ));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        maintenance(&mut store, &private, &proof, false, 0);
        assert!(info(&mut store, &private, "Default", 0).is_none());
        if failure == Failure::Commit {
            assert!(store.receipt(store.token(), operation()).unwrap().is_some());
            observations(&mut store, &private, &proof, false, [200, 200], 0);
            assert_eq!(
                info(&mut store, &private, "Default", 0).unwrap().profile,
                op.profile
            );
        }
    }
}

#[test]
fn committed_local_changes_invalidate_pause_cache_and_stale_inventory_is_retryable() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let a = store
        .begin_profile_maintenance(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE profiles SET display_name='Later',revision=?",
                [header(db)?.0 + 1],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        store.finish_profile_maintenance_inventory(a, natives(false), 0),
        Err(Error::StaleSession)
    ));
    let u = store
        .profile_maintenance_update(store.token(), &h, 0)
        .unwrap();
    let u = store
        .fire_profile_maintenance_timer(u.timers[0].clone(), 5_000)
        .unwrap();
    store
        .finish_profile_maintenance_inventory(u.inventory.unwrap(), natives(false), 5_000)
        .unwrap();
    assert_eq!(
        store
            .profile_maintenance_update(store.token(), &h, 5_000)
            .unwrap()
            .status,
        Status::None
    );
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO profiles(local_id,guid,availability,revision,scope) VALUES('Ordinary','ordinary-guid',0,?,0)", [header(db)?.0+1])?;
        Ok(())
    }).unwrap();
    assert_eq!(
        store
            .profile_maintenance_update(store.token(), &h, 5_000)
            .unwrap()
            .status,
        Status::Grace
    );
    assert!(matches!(
        store.begin_sync_round(store.token(), domain(), &proof, &private, 5_000),
        Err(Error::SyncGate(round::Gate::MappingPaused))
    ));
}

#[test]
fn a_large_missing_key_pass_keeps_all_evidence_without_rebuilding_the_pause_for_each_member() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let mut rows = vec![NativeProfile {
        id: local("Default"),
        name: "Default".into(),
        device_only: false,
    }];
    store
        .commit_lifecycle(|db| {
            let revision = header(db)?.0 + 1;
            let mut p = db.prepare(
                "INSERT INTO profiles(local_id,guid,availability,revision,scope) VALUES(?,?,0,?,0)",
            )?;
            let mut m = db.prepare("INSERT INTO profile_mappings VALUES(?,?,?,0)")?;
            for i in 0..2048 {
                let id = format!("Local {i}");
                p.execute(params![id, format!("guid-{i}"), revision])?;
                m.execute(params![id, format!("remote-{i}").as_bytes(), revision])?;
                rows.push(NativeProfile {
                    id: local(&id),
                    name: id,
                    device_only: false,
                });
            }
            Ok(())
        })
        .unwrap();
    let a = store
        .begin_profile_maintenance(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    store
        .finish_profile_maintenance_inventory(a, InventoryResult::Observed(rows.clone()), 0)
        .unwrap();
    let a = store
        .begin_profile_registration_review(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let child = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, InventoryResult::Observed(rows), 0)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, b"[]", 0)
        .unwrap();
    for _ in 0..2049 {
        let register::Work::Read(a) = store
            .next_profile_registration_review(store.token(), &child, 0)
            .unwrap()
        else {
            panic!("read")
        };
        store
            .finish_profile_registration_key(a, 404, b"", &private, 0)
            .unwrap();
    }
    assert_eq!(
        store
            .profile_mapping_pause(store.token())
            .unwrap()
            .locals()
            .len(),
        2049
    );
    assert_eq!(
        store
            .profile_maintenance_update(store.token(), &h, 0)
            .unwrap()
            .status,
        Status::Grace
    );
    assert!(matches!(
        store
            .next_profile_registration_review(store.token(), &child, 0)
            .unwrap(),
        register::Work::Eligible(_)
    ));
}
