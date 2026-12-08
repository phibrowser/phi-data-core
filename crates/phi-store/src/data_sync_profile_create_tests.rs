use super::*;
use sync::profiles::claims::native::{self, Stage};
#[path = "data_sync_profile_native_identity_tests.rs"]
mod native_identity_tests;
#[path = "data_sync_profile_reuse_tests.rs"]
mod reuse_tests;

fn native_inventory() -> Vec<NativeProfile> {
    let InventoryResult::Observed(rows) = inventory() else {
        panic!("inventory")
    };
    rows
}
pub(super) fn reserve(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::profiles::Handle {
    let mapped = metadata_tests::mapped(store).0;
    let h = list(store, private, proof, &[mapped.as_str(), "a"], 0);
    let a = read(store, &h, 0);
    let body = key(store, private, proof, "a", Some(false));
    store
        .finish_profile_discovery_key(a, 200, &body, private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!("compare")
    };
    let claim = store
        .finish_profile_discovery_names(a, &[false], inventory(), 0)
        .unwrap();
    store.reserve_profile_claim(claim, operation(), 0).unwrap();
    h
}
pub(super) fn ready_key(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) {
    let op = store
        .inspect_profile_claim(store.token(), operation())
        .unwrap()
        .unwrap();
    let read = store
        .issue_key_read(store.token(), op.key_operation, proof)
        .unwrap();
    let ark = store
        .open_authorized_ark(store.token(), proof, private)
        .unwrap();
    let envelope = profiles::seal(
        &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
        "Envelope name",
        Some(false),
        &ark,
    )
    .unwrap();
    store
        .finish_key_read(read, key_effects::ReadResult::Envelope(&envelope), private)
        .unwrap();
}
pub(super) fn names(
    store: &mut Store<'_, '_>,
    h: &sync::profiles::Handle,
    private: &DevicePrivateKey,
) -> native::Effect {
    let a = store
        .issue_profile_claim_names(h, operation(), "Profile", private, 0)
        .unwrap();
    let flags = vec![false; a.candidates().len()];
    store
        .finish_profile_claim_names(
            a,
            pairing::native_profiles::Names {
                native: native_inventory(),
                unavailable: flags,
            },
            private,
            0,
        )
        .unwrap()
}
fn effect(store: &Store<'_, '_>) -> native::Effect {
    store
        .inspect_profile_claim_native(store.token(), operation())
        .unwrap()
}

#[test]
fn profile_row_or_key_metadata_changes_retire_the_original_creation_choice() {
    for metadata in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let h = reserve(&mut store, &private, &proof);
        ready_key(&mut store, &private, &proof);
        names(&mut store, &h, &private);
        if metadata {
            let child = store
                .inspect_profile_claim(store.token(), operation())
                .unwrap()
                .unwrap()
                .key_operation;
            let a = store.issue_key_read(store.token(), child, &proof).unwrap();
            let ark = store
                .open_authorized_ark(store.token(), &proof, &private)
                .unwrap();
            let envelope = profiles::seal(
                &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
                "Envelope name",
                Some(true),
                &ark,
            )
            .unwrap();
            store
                .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), &private)
                .unwrap();
        } else {
            store.commit_lifecycle(|db| {
                db.execute("UPDATE profiles SET display_name='Changed',revision=? WHERE local_id='Default'",[header(db)?.0+1])?;
                Ok(())
            }).unwrap();
        }
        assert!(matches!(
            store.issue_profile_claim_create(&h, operation(), &private, 0),
            Err(Error::StaleSession)
        ));
        assert_eq!(effect(&store).stage, Stage::Prepared);
    }
}

#[test]
fn malformed_native_records_refuse_mount_and_preserve_original_evidence() {
    for change in [
        "UPDATE host_effects SET attempt_count=0 WHERE kind=3",
        "UPDATE host_effects SET response=x'00' WHERE kind=3",
        "UPDATE host_effects SET operation_uuid=zeroblob(16) WHERE kind=3",
        "UPDATE host_effects SET request=x'00' WHERE kind=3",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let h = reserve(&mut store, &private, &proof);
        ready_key(&mut store, &private, &proof);
        names(&mut store, &h, &private);
        store
            .issue_profile_claim_create(&h, operation(), &private, 0)
            .unwrap();
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
        f.connection().execute(change, []).unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn a_created_receipt_cannot_borrow_an_unavailable_local_through_a_unicode_alias() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO profiles(local_id,guid,availability,revision,scope) VALUES(?,'old-guid',1,?,0)",params!["caf\u{e9}",header(db)?.0+1])?;
        Ok(())
    }).unwrap();
    let h = reserve(&mut store, &private, &proof);
    ready_key(&mut store, &private, &proof);
    names(&mut store, &h, &private);
    let a = store
        .issue_profile_claim_create(&h, operation(), &private, 0)
        .unwrap();
    assert_eq!(
        store.finish_profile_claim_create(
            a,
            native::Outcome::Created(LocalProfileId::new("cafe\u{301}".into()).unwrap())
        ),
        Err(Error::InvalidData)
    );
    assert_eq!(effect(&store).stage, Stage::Unknown);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(effect(&store).stage, Stage::Unknown);
}

#[test]
fn dispatched_creation_reopens_as_lookup_only_and_retains_exact_created_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve(&mut store, &private, &proof);
    assert!(
        store
            .issue_profile_claim_names(&h, operation(), "Profile", &private, 0)
            .is_err()
    );
    let h = reserve(&mut store, &private, &proof);
    ready_key(&mut store, &private, &proof);
    assert_eq!(names(&mut store, &h, &private).stage, Stage::Prepared);
    let attempt = store
        .issue_profile_claim_create(&h, operation(), &private, 0)
        .unwrap();
    assert!(!attempt.is_lookup());
    assert_eq!(effect(&store).stage, Stage::Unknown);
    let identity = attempt.request().effect;
    assert!(
        store
            .issue_profile_claim_create(&h, operation(), &private, 0)
            .is_err()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store.finish_profile_claim_create(attempt, native::Outcome::NotCreated),
        Err(Error::StaleSession)
    ));
    let lookup = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert!(lookup.is_lookup());
    assert_eq!(lookup.request().effect, identity);
    store
        .finish_profile_claim_create(lookup, native::Outcome::Unresolved)
        .unwrap();
    assert_eq!(effect(&store).stage, Stage::Unknown);
    let lookup = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    let created = LocalProfileId::new("Profile 1".into()).unwrap();
    let result = store
        .finish_profile_claim_create(lookup, native::Outcome::Created(created.clone()))
        .unwrap();
    assert_eq!(result.stage, Stage::Created);
    assert_eq!(result.local, Some(created.clone()));
    assert_eq!(metadata_tests::mapped(&store).0, "account-default");
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id='Profile 1')",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let lookup = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert_eq!(lookup.request().local, Some(created.clone()));
    assert_eq!(
        store
            .finish_profile_claim_create(lookup, native::Outcome::Created(created))
            .unwrap(),
        result
    );
}

#[test]
fn prepared_restart_requires_fresh_key_and_native_name_evidence() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve(&mut store, &private, &proof);
    ready_key(&mut store, &private, &proof);
    let prepared = names(&mut store, &h, &private);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = reserve(&mut store, &private, &proof);
    ready_key(&mut store, &private, &proof);
    assert!(
        store
            .issue_profile_claim_create(&h, operation(), &private, 0)
            .is_err()
    );
    let h = reserve(&mut store, &private, &proof);
    let a = store
        .issue_profile_claim_names(&h, operation(), "Profile", &private, 0)
        .unwrap();
    assert!(!a.reserved_names().contains(prepared.name.as_ref().unwrap()));
    let mut flags = vec![false; a.candidates().len()];
    flags[0] = true;
    assert_eq!(
        store.finish_profile_claim_names(
            a,
            pairing::native_profiles::Names {
                native: native_inventory(),
                unavailable: flags
            },
            &private,
            0
        ),
        Err(Error::Busy)
    );
    assert_eq!(effect(&store), prepared);
    let h = reserve(&mut store, &private, &proof);
    names(&mut store, &h, &private);
    store
        .issue_profile_claim_create(&h, operation(), &private, 0)
        .unwrap();
    assert_eq!(effect(&store).stage, Stage::Unknown);
}

#[test]
fn stale_queries_and_receipts_cannot_consume_current_native_capabilities() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve(&mut store, &private, &proof);
    ready_key(&mut store, &private, &proof);
    let old = store
        .issue_profile_claim_names(&h, operation(), "Profile", &private, 0)
        .unwrap();
    let current = store
        .issue_profile_claim_names(&h, operation(), "Profile", &private, 0)
        .unwrap();
    let input = || pairing::native_profiles::Names {
        native: native_inventory(),
        unavailable: vec![false; 51],
    };
    assert_eq!(
        store.finish_profile_claim_names(old, input(), &private, u64::MAX),
        Err(Error::StaleSession)
    );
    store
        .finish_profile_claim_names(current, input(), &private, 0)
        .unwrap();
    let direct = store
        .issue_profile_claim_create(&h, operation(), &private, 0)
        .unwrap();
    let lookup = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert_eq!(
        store.finish_profile_claim_create(direct, native::Outcome::NotCreated),
        Err(Error::StaleSession)
    );
    assert_eq!(
        store.finish_profile_claim_create(
            lookup,
            native::Outcome::Created(LocalProfileId::new("Default".into()).unwrap())
        ),
        Err(Error::InvalidData)
    );
    assert_eq!(effect(&store).stage, Stage::Unknown);
    let lookup = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    store
        .finish_profile_claim_create(lookup, native::Outcome::NotCreated)
        .unwrap();
    assert_eq!(effect(&store).stage, Stage::NotCreated);
}

#[test]
fn native_journal_failures_never_forget_a_possible_dispatch_or_landed_receipt() {
    for point in 0..3 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            drain(&mut store, &private, &proof, &["a"]);
            let h = reserve(&mut store, &private, &proof);
            ready_key(&mut store, &private, &proof);
            if point == 0 {
                let a = store
                    .issue_profile_claim_names(&h, operation(), "Profile", &private, 0)
                    .unwrap();
                let flags = vec![false; a.candidates().len()];
                store.failure = Some(failure);
                assert!(
                    store
                        .finish_profile_claim_names(
                            a,
                            pairing::native_profiles::Names {
                                native: native_inventory(),
                                unavailable: flags
                            },
                            &private,
                            0
                        )
                        .is_err()
                );
            } else {
                names(&mut store, &h, &private);
                if point == 1 {
                    store.failure = Some(failure);
                    assert!(
                        store
                            .issue_profile_claim_create(&h, operation(), &private, 0)
                            .is_err()
                    );
                } else {
                    let a = store
                        .issue_profile_claim_create(&h, operation(), &private, 0)
                        .unwrap();
                    store.failure = Some(failure);
                    assert!(
                        store
                            .finish_profile_claim_create(
                                a,
                                native::Outcome::Created(
                                    LocalProfileId::new("Profile 1".into()).unwrap()
                                )
                            )
                            .is_err()
                    );
                }
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let stages = [
                Stage::Reserved,
                Stage::Prepared,
                Stage::Unknown,
                Stage::Created,
            ];
            assert_eq!(
                effect(&store).stage,
                stages[point + usize::from(failure == Failure::Commit)]
            );
            if effect(&store).stage == Stage::Unknown {
                assert!(
                    store
                        .lookup_profile_claim_create(store.token(), operation())
                        .unwrap()
                        .is_lookup()
                );
            }
        }
    }
}

#[test]
fn cleanup_waits_for_unknown_creation_and_retains_browsing_after_terminal_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve(&mut store, &private, &proof);
    ready_key(&mut store, &private, &proof);
    names(&mut store, &h, &private);
    store
        .issue_profile_claim_create(&h, operation(), &private, 0)
        .unwrap();
    let cleanup = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup);
    assert_eq!(
        store.retire_local_sync_metadata(store.token(), cleanup),
        Err(Error::CleanupPendingNativeEffects)
    );
    let lookup = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    store
        .finish_profile_claim_create(lookup, native::Outcome::NotCreated)
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .inspect_profile_claim(store.token(), operation())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}
#[test]
fn local_profile_creation_and_runtime_created_receipts_can_both_materialize_without_identity_aliasing()
 {
    use crate::data::profile_creation as local_create;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve(&mut store, &private, &proof);
    ready_key(&mut store, &private, &proof);
    names(&mut store, &h, &private);
    let a = store
        .issue_profile_claim_create(&h, operation(), &private, 0)
        .unwrap();
    let runtime = LocalProfileId::new("Runtime directory".into()).unwrap();
    store
        .finish_profile_claim_create(
            a,
            native::Outcome::CreatedIncarnation {
                local: runtime.clone(),
                incarnation: [42; 32],
            },
        )
        .unwrap();
    let local_op = OperationId::from_bytes([211; 16]);
    let local = LocalProfileId::new("Local directory".into()).unwrap();
    let mut rows = native_inventory();
    rows.push(NativeProfile {
        id: runtime.clone(),
        name: "Entity a".into(),
        device_only: false,
    });
    let local_create::Start::Check(q) = store
        .begin_profile_creation(store.token(), local_op, "Local work".into())
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_profile_creation_check(
            q,
            Some(local_create::Names {
                native: rows.clone(),
                unavailable: false,
            }),
        )
        .unwrap();
    let a = store
        .issue_profile_creation(store.token(), local_op)
        .unwrap();
    assert!(
        store
            .finish_profile_creation(
                a,
                local_create::Outcome::Created {
                    local: runtime.clone(),
                    incarnation: [43; 32]
                }
            )
            .is_err()
    );
    let a = store
        .lookup_profile_creation(store.token(), local_op)
        .unwrap();
    store
        .finish_profile_creation(
            a,
            local_create::Outcome::Created {
                local: local.clone(),
                incarnation: [43; 32],
            },
        )
        .unwrap();
    rows.push(NativeProfile {
        id: local.clone(),
        name: "Local work".into(),
        device_only: false,
    });
    let a = store
        .observe_profile_creation(store.token(), local_op)
        .unwrap();
    store
        .complete_profile_creation(
            a,
            local_create::Observation {
                local: local.clone(),
                incarnation: [43; 32],
                native: rows.clone(),
            },
        )
        .unwrap();
    // Resume the original runtime claim under a fresh complete inventory. The
    // newly created local remains independent; it is never a fake pending map.
    let a = store
        .begin_profile_discovery(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    let lookup = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    store
        .finish_profile_claim_create(
            lookup,
            native::Outcome::CreatedIncarnation {
                local: runtime.clone(),
                incarnation: [42; 32],
            },
        )
        .unwrap();
    let a = store
        .finish_profile_discovery_inventory(a, InventoryResult::Observed(rows.clone()), 0)
        .unwrap();
    store
        .finish_profile_discovery_list(
            a,
            200,
            br#"[{"profile_uuid":"account-default"},{"profile_uuid":"a"}]"#,
            0,
        )
        .unwrap();
    let a = read(&mut store, &h, 0);
    let body = key(&store, &private, &proof, "a", Some(false));
    store
        .finish_profile_discovery_key(a, 200, &body, &private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!()
    };
    let flags = vec![false; a.locals().len()];
    let claim = store
        .finish_profile_discovery_names(a, &flags, InventoryResult::Observed(rows.clone()), 0)
        .unwrap();
    assert_eq!(claim.target(), &Target::ReuseCreated(runtime.clone()));
    store.reserve_profile_claim(claim, operation(), 0).unwrap();
    ready_key(&mut store, &private, &proof);
    let sync::profiles::claims::completion::Work::Observe(a) = store
        .issue_profile_claim_completion(store.token(), &h, operation(), &private, 0)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_profile_claim_completion(a, InventoryResult::Observed(rows), &private, 0)
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE local_id=?)",
                [local.as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
