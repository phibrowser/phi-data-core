use super::*;
use maintenance::repair::Work as RepairWork;

fn advance(
    store: &mut Store<'_, '_>,
    h: &maintenance::Handle,
    private: &DevicePrivateKey,
    now: u64,
) -> RepairWork {
    store
        .advance_profile_maintenance(store.token(), h, private, now)
        .unwrap()
}
fn registration(
    store: &mut Store<'_, '_>,
    a: register::InventoryAttempt,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    two: bool,
    statuses: [u16; 2],
    now: u64,
) -> (Handle, register::Work) {
    let h = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, natives(two), now)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, b"[]", now)
        .unwrap();
    loop {
        match store
            .next_profile_registration_review(store.token(), &h, now)
            .unwrap()
        {
            register::Work::Read(a) => {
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
            work => return (h, work),
        }
    }
}

#[test]
fn initial_repair_resolves_keys_before_replay_and_backfill_never_holds_data_readiness() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = maintenance(&mut store, &private, &proof, false, 0);
    let RepairWork::Register(a) = advance(&mut store, &h, &private, 0) else {
        panic!("initial registration")
    };
    assert!(matches!(
        advance(&mut store, &h, &private, 0),
        RepairWork::Wait { .. }
    ));
    assert!(matches!(
        registration(&mut store, a, &private, &proof, false, [200, 200], 0).1,
        register::Work::Done
    ));
    let RepairWork::Complete { update, backfill } = advance(&mut store, &h, &private, 0) else {
        panic!("complete")
    };
    assert_eq!(update.status, Status::None);
    assert!(update.keys_changed);
    assert!(backfill.is_some());
    assert!(info(&mut store, &private, "Default", 0).is_some());
    assert!(matches!(
        advance(&mut store, &h, &private, 0),
        RepairWork::Idle
    ));
    // The optional backfill still waits on native inventory here.
    assert!(
        store
            .begin_sync_round(store.token(), domain(), &proof, &private, 0)
            .is_ok()
    );
}

#[test]
fn discovery_failure_still_runs_registration_and_preserves_native_failure_precedence() {
    for (status, reason, category) in [
        (503, Reason::Retrying, Category::ServerError),
        (400, Reason::NeedsAttention, Category::Other),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &[]);
        observations(&mut store, &private, &proof, false, [404, 404], 0);
        let h = maintenance(&mut store, &private, &proof, false, 0);
        let RepairWork::Discover(a) = advance(&mut store, &h, &private, 0) else {
            panic!("discovery first")
        };
        let a = store
            .finish_profile_discovery_inventory(a, natives(false), 0)
            .unwrap();
        assert_eq!(
            store.finish_profile_discovery_list(a, status, b"", 0),
            Err(Error::SyncHttp(status))
        );
        let RepairWork::Register(a) = advance(&mut store, &h, &private, 0) else {
            panic!("registration after failed discovery")
        };
        assert!(matches!(
            registration(&mut store, a, &private, &proof, false, [503, 503], 0).1,
            register::Work::Blocked
        ));
        let RepairWork::Complete { update, .. } = advance(&mut store, &h, &private, 0) else {
            panic!("complete")
        };
        assert!(!update.repair_pending);
        assert!(update.timers.iter().any(|t| t.deadline_ms() == 5_000));
        let update = store
            .profile_maintenance_update(store.token(), &h, 15_000)
            .unwrap();
        assert!(
            matches!(update.status, Status::Paused {reason:r, category:Some(c), ..} if r==reason && c==category)
        );
        assert!(update.keys_withdrawn);
        let timer = update
            .timers
            .iter()
            .find(|t| t.deadline_ms() == 5_000)
            .unwrap()
            .clone();
        let update = store.fire_profile_maintenance_timer(timer, 15_000).unwrap();
        assert!(update.repair_pending);
        assert!(matches!(
            advance(&mut store, &h, &private, 15_000),
            RepairWork::Discover(_)
        ));
    }
}

#[test]
fn concurrent_retry_kicks_coalesce_to_one_followup_and_then_resume_backoff() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    observations(&mut store, &private, &proof, false, [404, 404], 0);
    let h = maintenance(&mut store, &private, &proof, false, 0);
    let RepairWork::Register(a) = advance(&mut store, &h, &private, 0) else {
        panic!("registration")
    };
    for now in 1..=3 {
        store
            .kick_profile_maintenance(store.token(), &h, now)
            .unwrap();
    }
    assert!(matches!(
        registration(&mut store, a, &private, &proof, false, [503, 503], 3).1,
        register::Work::Blocked
    ));
    let RepairWork::Complete { update, .. } = advance(&mut store, &h, &private, 3) else {
        panic!("complete")
    };
    assert!(update.repair_pending);
    let RepairWork::Register(a) = advance(&mut store, &h, &private, 3) else {
        panic!("one followup")
    };
    assert!(matches!(
        registration(&mut store, a, &private, &proof, false, [503, 503], 3).1,
        register::Work::Blocked
    ));
    let RepairWork::Complete { update, .. } = advance(&mut store, &h, &private, 3) else {
        panic!("complete")
    };
    assert!(!update.repair_pending);
    assert!(update.timers.iter().any(|t| t.deadline_ms() == 5_003));
    assert!(matches!(
        advance(&mut store, &h, &private, 3),
        RepairWork::Idle
    ));
}

#[test]
fn each_committed_registration_reenters_fresh_review_until_all_locals_are_resolved() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    ordinary(&store);
    let h = maintenance(&mut store, &private, &proof, true, 0);
    for (id, statuses, expected) in [(171, [404, 404], "Default"), (172, [200, 404], "Ordinary")] {
        let RepairWork::Register(a) = advance(&mut store, &h, &private, 0) else {
            panic!("registration")
        };
        let (child, work) = registration(&mut store, a, &private, &proof, true, statuses, 0);
        let register::Work::Eligible(selection) = work else {
            panic!("eligible")
        };
        assert_eq!(selection.local().as_str(), expected);
        let operation = OperationId::from_bytes([id; 16]);
        let op = store
            .reserve_profile_registration(selection, operation, &private, 0)
            .unwrap();
        ready_key(&mut store, &private, &proof, &op);
        let CompletionWork::Observe(a) = store
            .issue_profile_registration_completion(store.token(), &child, operation, &private, 0)
            .unwrap()
        else {
            panic!("observe")
        };
        store
            .finish_profile_registration_completion(a, natives(true), &private, 0)
            .unwrap();
        assert_eq!(
            info(&mut store, &private, expected, 0).unwrap().profile,
            op.profile
        );
    }
    let RepairWork::Register(a) = advance(&mut store, &h, &private, 0) else {
        panic!("final fresh review")
    };
    assert!(matches!(
        registration(&mut store, a, &private, &proof, true, [200, 200], 0).1,
        register::Work::Done
    ));
    let RepairWork::Complete { update, .. } = advance(&mut store, &h, &private, 0) else {
        panic!("complete")
    };
    assert_eq!(update.status, Status::None);
    assert!(!update.keys_withdrawn);
    assert!(info(&mut store, &private, "Default", 0).is_some());
    assert!(info(&mut store, &private, "Ordinary", 0).is_some());
}

#[test]
fn old_repair_and_child_callbacks_cannot_retire_or_advance_a_new_controller() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let old = maintenance(&mut store, &private, &proof, false, 0);
    let RepairWork::Register(a) = advance(&mut store, &old, &private, 0) else {
        panic!("register")
    };
    let a = store
        .finish_profile_registration_inventory(a, natives(false), 0)
        .unwrap();
    let proof = fresh(&mut store, &private);
    let current = maintenance(&mut store, &private, &proof, false, 0);
    assert!(matches!(
        store.advance_profile_maintenance(store.token(), &old, &private, u64::MAX),
        Err(Error::StaleSession)
    ));
    assert_eq!(
        store.finish_profile_registration_list(a, 401, b"", u64::MAX),
        Err(Error::StaleSession)
    );
    let RepairWork::Register(a) = advance(&mut store, &current, &private, 0) else {
        panic!("current register")
    };
    assert!(matches!(
        registration(&mut store, a, &private, &proof, false, [200, 200], 0).1,
        register::Work::Done
    ));
    assert!(matches!(
        advance(&mut store, &current, &private, 0),
        RepairWork::Complete { .. }
    ));
}

#[test]
fn an_admitted_data_round_drains_before_initial_maintenance_starts() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let data = begin(&mut store, &private, &proof);
    let h = maintenance(&mut store, &private, &proof, false, 0);
    assert!(matches!(
        advance(&mut store, &h, &private, 0),
        RepairWork::Wait { .. }
    ));
    finish(&mut store, &data, &private, &page(b"drained", false, &[])).unwrap();
    store.end_sync_round(store.token(), &data, 0).unwrap();
    assert!(matches!(
        advance(&mut store, &h, &private, 0),
        RepairWork::Discover(_)
    ));
}

#[test]
fn another_owner_advancing_time_cannot_consume_a_retry_timer_with_an_older_callback() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let a = store
        .begin_profile_maintenance(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let u = store
        .finish_profile_maintenance_inventory(a, InventoryResult::Unavailable, 0)
        .unwrap();
    let t = u.timers[0].clone();
    store
        .request_sync(
            store.token(),
            10_000,
            phi_core::sync::schedule::Demand::User,
        )
        .unwrap();
    assert!(matches!(
        store.fire_profile_maintenance_timer(t.clone(), 5_000),
        Err(Error::SyncProfilePause(PauseError::TimeRegressed))
    ));
    assert!(
        store
            .fire_profile_maintenance_timer(t, 10_000)
            .unwrap()
            .inventory
            .is_some()
    );
}

#[test]
fn an_abandoned_discovery_expires_without_waiting_for_a_transport_callback() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["remote"]);
    let h = maintenance(&mut store, &private, &proof, false, 0);
    let RepairWork::Discover(a) = advance(&mut store, &h, &private, 0) else {
        panic!("discover")
    };
    let child = a.handle().clone();
    let a = store
        .finish_profile_discovery_inventory(a, natives(false), 0)
        .unwrap();
    store
        .finish_profile_discovery_list(a, 200, br#"[{"profile_uuid":"remote"}]"#, 0)
        .unwrap();
    let late = read(&mut store, &child, 0);
    assert_eq!(
        store
            .profile_maintenance_update(store.token(), &h, 0)
            .unwrap()
            .repair_deadline_ms,
        Some(120_000)
    );
    assert!(matches!(
        advance(&mut store, &h, &private, 119_999),
        RepairWork::Wait {
            deadline_ms: Some(120_000)
        }
    ));
    let RepairWork::Register(a) = advance(&mut store, &h, &private, 120_000) else {
        panic!("expiry must continue to mappings")
    };
    assert_eq!(
        store.finish_profile_discovery_key(late, 401, b"", &private, u64::MAX),
        Err(Error::StaleSession)
    );
    assert!(matches!(
        registration(&mut store, a, &private, &proof, false, [200, 200], 120_000).1,
        register::Work::Done
    ));
    assert!(matches!(
        advance(&mut store, &h, &private, 120_000),
        RepairWork::Complete { .. }
    ));
    assert!(info(&mut store, &private, "Default", 120_000).is_some());
}

#[test]
fn current_child_key_failures_keep_their_definitive_classification_after_parent_stops() {
    for malformed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = maintenance(&mut store, &private, &proof, false, 0);
        let RepairWork::Register(a) = advance(&mut store, &h, &private, 0) else {
            panic!("registration")
        };
        let (_, register::Work::Eligible(selection)) =
            registration(&mut store, a, &private, &proof, false, [404, 404], 0)
        else {
            panic!("eligible")
        };
        let op = store
            .reserve_profile_registration(selection, operation(), &private, 0)
            .unwrap();
        let a = store
            .issue_key_read(store.token(), op.key_operation, &proof)
            .unwrap();
        let ark = store
            .open_authorized_ark(store.token(), &proof, &private)
            .unwrap();
        let bytes = if malformed {
            let mut bytes = profiles::seal(
                &SymmetricKey::from_bytes(&[42; 32]).unwrap(),
                "Damaged",
                Some(true),
                &ark,
            )
            .unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            bytes
        } else {
            profiles::seal(
                &SymmetricKey::from_bytes(&[42; 32]).unwrap(),
                "Wrong role",
                Some(false),
                &ark,
            )
            .unwrap()
        };
        let error = store
            .finish_key_read(a, key_effects::ReadResult::Envelope(&bytes), &private)
            .unwrap_err();
        if malformed {
            assert!(matches!(error, Error::Key(_)));
        } else {
            assert_eq!(error, Error::ProfileDefaultMismatch);
        }
        store
            .stop_profile_registration(store.token(), operation())
            .unwrap();
        assert!(matches!(
            advance(&mut store, &h, &private, 0),
            RepairWork::Complete { .. }
        ));
        let update = store
            .profile_maintenance_update(store.token(), &h, 15_000)
            .unwrap();
        assert!(matches!(
            update.status,
            Status::Paused {
                reason: Reason::NeedsAttention,
                category: Some(Category::Other),
                ..
            }
        ));
    }
}

#[test]
fn expired_child_key_callbacks_cannot_revoke_authority_and_uncertain_writes_are_retained() {
    for write in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = maintenance(&mut store, &private, &proof, false, 0);
        let RepairWork::Register(a) = advance(&mut store, &h, &private, 0) else {
            panic!("registration")
        };
        let (_, register::Work::Eligible(selection)) =
            registration(&mut store, a, &private, &proof, false, [404, 404], 0)
        else {
            panic!("eligible")
        };
        let op = store
            .reserve_profile_registration(selection, operation(), &private, 0)
            .unwrap();
        let read = store
            .issue_key_read(store.token(), op.key_operation, &proof)
            .unwrap();
        let (late_read, late_write) = if write {
            store
                .finish_key_read(read, key_effects::ReadResult::Missing, &private)
                .unwrap();
            let a = store
                .issue_key_write(store.token(), op.key_operation, &proof)
                .unwrap();
            (None, Some(a))
        } else {
            (Some(read), None)
        };
        assert!(matches!(
            advance(&mut store, &h, &private, 120_000),
            RepairWork::Complete { .. }
        ));
        assert!(matches!(
            advance(&mut store, &h, &private, 120_000),
            RepairWork::Register(_)
        ));
        if let Some(a) = late_read {
            assert_eq!(
                store.finish_key_read(a, key_effects::ReadResult::Unauthorized, &private),
                Err(Error::StaleSession)
            );
        }
        if let Some(a) = late_write {
            assert_eq!(
                store.finish_key_write(a, key_effects::WriteResult::Unauthorized),
                Err(Error::StaleSession)
            );
            let retained = key_effects::read(&store.db, op.key_operation)
                .unwrap()
                .unwrap();
            assert_eq!(retained.public.phase, key_effects::Phase::WriteUncertain);
            assert_eq!(retained.public.writes, 1);
        }
        assert!(
            store
                .open_authorized_ark(store.token(), &proof, &private)
                .is_ok()
        );
        assert_eq!(
            store
                .inspect_profile_registration(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase,
            Phase::Reserved
        );
        assert_ne!(metadata_tests::mapped(&store).0, op.profile.as_str());
    }
}

#[test]
fn a_due_timer_rechecks_committed_identity_changes_before_starting_an_old_episode() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    observations(&mut store, &private, &proof, false, [404, 404], 0);
    let h = maintenance(&mut store, &private, &proof, false, 0);
    let RepairWork::Register(a) = advance(&mut store, &h, &private, 0) else {
        panic!("registration")
    };
    assert!(matches!(
        registration(&mut store, a, &private, &proof, false, [503, 503], 0).1,
        register::Work::Blocked
    ));
    let RepairWork::Complete { update, .. } = advance(&mut store, &h, &private, 0) else {
        panic!("complete")
    };
    let timer = update
        .timers
        .iter()
        .find(|t| t.deadline_ms() == 5_000)
        .unwrap()
        .clone();
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE profile_mappings SET mapping_revision=?",
                [header(db)?.0 + 1],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        store.fire_profile_maintenance_timer(timer, 5_000),
        Err(Error::SyncProfilePause(PauseError::Stale))
    ));
    let update = store
        .profile_maintenance_update(store.token(), &h, 5_000)
        .unwrap();
    assert_eq!(update.status, Status::None);
    assert!(!update.repair_pending);
    assert!(matches!(
        advance(&mut store, &h, &private, 5_000),
        RepairWork::Idle
    ));
}
