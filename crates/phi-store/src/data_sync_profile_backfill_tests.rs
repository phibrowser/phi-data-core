use super::*;
use key_effects::{ReadResult, WriteResult};
use sync::profile_backfill::{Handle, Work};

fn inventory(two: bool) -> InventoryResult {
    InventoryResult::Observed(
        if two {
            vec!["Default", "Ordinary"]
        } else {
            vec!["Default"]
        }
        .into_iter()
        .map(|id| NativeProfile {
            id: LocalProfileId::new(id.into()).unwrap(),
            name: if id == "Default" { "Local" } else { id }.into(),
            device_only: false,
        })
        .collect(),
    )
}
fn start(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    two: bool,
) -> Handle {
    let a = store
        .begin_profile_default_backfill(store.token(), domain(), proof, private)
        .unwrap();
    let h = a.handle().clone();
    store
        .finish_profile_default_inventory(a, inventory(two))
        .unwrap();
    h
}
fn next(store: &mut Store<'_, '_>, h: &Handle, private: &DevicePrivateKey, id: u8) -> Work {
    store
        .next_profile_default_backfill(store.token(), h, OperationId::from_bytes([id; 16]), private)
        .unwrap()
}
fn read(
    store: &mut Store<'_, '_>,
    h: &Handle,
    private: &DevicePrivateKey,
    id: u8,
) -> sync::profile_backfill::ReadAttempt {
    let Work::Read(a) = next(store, h, private, id) else {
        panic!("read")
    };
    a
}
fn envelope(
    store: &Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    flag: Option<bool>,
) -> Vec<u8> {
    let ark = store
        .open_authorized_ark(store.token(), proof, private)
        .unwrap();
    profiles::seal(
        &SymmetricKey::from_bytes(&[42; 32]).unwrap(),
        "Legacy name",
        flag,
        &ark,
    )
    .unwrap()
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

#[test]
fn backfill_caches_confirmed_mappings_without_holding_an_admitted_data_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let bytes = envelope(&store, &private, &proof, Some(true));
    let h = start(&mut store, &private, &proof, false);
    assert!(matches!(
        store.begin_profile_default_backfill(store.token(), domain(), &proof, &private),
        Err(Error::Busy)
    ));
    let a = read(&mut store, &h, &private, 160);
    assert!(matches!(next(&mut store, &h, &private, 161), Work::Wait));
    let data = begin(&mut store, &private, &proof);
    finish(&mut store, &data, &private, &page(b"parallel", false, &[])).unwrap();
    store
        .finish_profile_default_read(a, ReadResult::Envelope(&bytes), &private)
        .unwrap();
    assert!(matches!(next(&mut store, &h, &private, 161), Work::Done));
    let before = header(&store.db).unwrap();
    let h = start(&mut store, &private, &proof, false);
    assert!(matches!(next(&mut store, &h, &private, 161), Work::Done));
    assert_eq!(header(&store.db).unwrap(), before);
    // Refreshing domain authorization withdraws the volatile confirmed cache.
    let proof = fresh(&mut store, &private);
    let h = start(&mut store, &private, &proof, false);
    let a = read(&mut store, &h, &private, 161);
    assert_eq!(a.operation(), OperationId::from_bytes([160; 16]));
    store
        .finish_profile_default_read(a, ReadResult::Envelope(&bytes), &private)
        .unwrap();
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn backfill_only_fills_missing_or_default_false_and_never_clears_remote_true() {
    for flag in [None, Some(false), Some(true)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        ordinary(&store);
        let old = envelope(&store, &private, &proof, flag);
        let h = start(&mut store, &private, &proof, true);
        for (i, desired) in [true, false].into_iter().enumerate() {
            let op = 160 + i as u8;
            let a = read(&mut store, &h, &private, op);
            store
                .finish_profile_default_read(a, ReadResult::Envelope(&old), &private)
                .unwrap();
            if flag != Some(true) && flag != Some(desired) {
                let Work::Write(a) = next(&mut store, &h, &private, op) else {
                    panic!("write")
                };
                assert_eq!(a.expected(), old);
                let new = a.envelope().to_vec();
                let ark = store
                    .open_authorized_ark(store.token(), &proof, &private)
                    .unwrap();
                let payload = profiles::Payload::open(&new, &ark).unwrap();
                assert_eq!(payload.is_default(), Some(desired));
                assert_eq!(payload.name(), "Legacy name");
                assert_eq!(payload.key().expose(), &[42; 32]);
                store
                    .finish_profile_default_write(a, WriteResult::Applied)
                    .unwrap();
                let a = read(&mut store, &h, &private, op);
                store
                    .finish_profile_default_read(a, ReadResult::Envelope(&new), &private)
                    .unwrap();
            }
        }
        assert!(matches!(next(&mut store, &h, &private, 162), Work::Done));
        let h = start(&mut store, &private, &proof, true);
        assert!(matches!(next(&mut store, &h, &private, 162), Work::Done));
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
    }
}

#[test]
fn backfill_failed_items_do_not_starve_siblings_or_manufacture_mapping_repair() {
    for failure in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        ordinary(&store);
        let before = store.sync_state(store.token()).unwrap();
        let good = envelope(&store, &private, &proof, Some(true));
        let ark = store
            .open_authorized_ark(store.token(), &proof, &private)
            .unwrap();
        let bad = phi_core::keys::seal_symmetric(b"invalid-json", &ark).unwrap();
        let h = start(&mut store, &private, &proof, true);
        let a = read(&mut store, &h, &private, 160);
        let result = match failure {
            0 => ReadResult::Missing,
            1 => ReadResult::Unavailable,
            2 => ReadResult::Envelope(b"bad"),
            _ => ReadResult::Envelope(&bad),
        };
        store
            .finish_profile_default_read(a, result, &private)
            .unwrap();
        let a = read(&mut store, &h, &private, 161);
        assert_eq!(
            a.target(),
            &key_effects::Target::Profile(
                phi_core::ids::ProfileUuid::new("ordinary-remote".into()).unwrap()
            )
        );
        store
            .finish_profile_default_read(a, ReadResult::Envelope(&good), &private)
            .unwrap();
        assert!(matches!(next(&mut store, &h, &private, 162), Work::Done));
        assert_eq!(store.sync_state(store.token()).unwrap(), before);
        let h = start(&mut store, &private, &proof, true);
        let a = read(&mut store, &h, &private, 162);
        assert_eq!(a.operation(), OperationId::from_bytes([160; 16]));
        store
            .finish_profile_default_read(a, ReadResult::Missing, &private)
            .unwrap();
        assert!(matches!(next(&mut store, &h, &private, 162), Work::Done));
    }
}

#[test]
fn backfill_restart_reads_then_reuses_exact_uncertain_cas_and_rejects_old_callback() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let old = envelope(&store, &private, &proof, None);
    let h = start(&mut store, &private, &proof, false);
    let a = read(&mut store, &h, &private, 160);
    store
        .finish_profile_default_read(a, ReadResult::Envelope(&old), &private)
        .unwrap();
    let Work::Write(late) = next(&mut store, &h, &private, 160) else {
        panic!("write")
    };
    let exact = late.envelope().to_vec();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = start(&mut store, &private, &proof, false);
    let a = read(&mut store, &h, &private, 161);
    assert_eq!(a.operation(), OperationId::from_bytes([160; 16]));
    let before = header(&store.db).unwrap();
    assert_eq!(
        store.finish_profile_default_write(late, WriteResult::Unauthorized),
        Err(Error::StaleSession)
    );
    assert_eq!(header(&store.db).unwrap(), before);
    store
        .finish_profile_default_read(a, ReadResult::Envelope(&old), &private)
        .unwrap();
    let Work::Write(a) = next(&mut store, &h, &private, 161) else {
        panic!("write")
    };
    assert_eq!(a.envelope(), exact);
    assert_eq!(a.expected(), old);
    store
        .finish_profile_default_write(a, WriteResult::Applied)
        .unwrap();
    let a = read(&mut store, &h, &private, 161);
    store
        .finish_profile_default_read(a, ReadResult::Envelope(&exact), &private)
        .unwrap();
    assert!(matches!(next(&mut store, &h, &private, 161), Work::Done));
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn backfill_three_conflicts_end_the_pass_and_next_pass_reserves_a_new_operation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let old = envelope(&store, &private, &proof, None);
    let h = start(&mut store, &private, &proof, false);
    for _ in 0..3 {
        let a = read(&mut store, &h, &private, 160);
        store
            .finish_profile_default_read(a, ReadResult::Envelope(&old), &private)
            .unwrap();
        let Work::Write(a) = next(&mut store, &h, &private, 160) else {
            panic!("write")
        };
        store
            .finish_profile_default_write(a, WriteResult::Conflict)
            .unwrap();
    }
    assert!(matches!(next(&mut store, &h, &private, 160), Work::Done));
    let h = start(&mut store, &private, &proof, false);
    let a = read(&mut store, &h, &private, 161);
    assert_eq!(a.operation(), OperationId::from_bytes([161; 16]));
    store
        .finish_profile_default_read(a, ReadResult::Envelope(&old), &private)
        .unwrap();
    assert!(matches!(
        next(&mut store, &h, &private, 161),
        Work::Write(_)
    ));
    assert_eq!(
        store
            .inspect_key_operation(store.token(), OperationId::from_bytes([160; 16]))
            .unwrap()
            .unwrap()
            .writes,
        3
    );
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn backfill_observations_and_callbacks_are_bound_to_current_inventory_mapping_and_authorization() {
    for changed in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let old = envelope(&store, &private, &proof, None);
        let a = store
            .begin_profile_default_backfill(store.token(), domain(), &proof, &private)
            .unwrap();
        let h = a.handle().clone();
        if changed == 0 {
            assert!(
                store
                    .finish_profile_default_inventory(a, InventoryResult::Observed(vec![]))
                    .is_err()
            );
            continue;
        }
        store
            .finish_profile_default_inventory(a, inventory(false))
            .unwrap();
        let a = read(&mut store, &h, &private, 160);
        match changed {
            1 => {
                store.db.execute("UPDATE profiles SET guid='new-incarnation',revision=revision+1 WHERE local_id='Default'",[]).unwrap();
            }
            2 => {
                store.db.execute("UPDATE profile_mappings SET mapping_revision=mapping_revision+1 WHERE local_id='Default'",[]).unwrap();
            }
            3 => {
                fresh(&mut store, &private);
            }
            _ => {
                store
                    .cancel_profile_default_backfill(store.token(), &h)
                    .unwrap();
                let _ = start(&mut store, &private, &proof, false);
            }
        }
        let before = header(&store.db).unwrap();
        assert!(
            store
                .finish_profile_default_read(a, ReadResult::Envelope(&old), &private)
                .is_err()
        );
        assert_eq!(header(&store.db).unwrap(), before);
    }
}

#[test]
fn backfill_cache_is_not_authority_after_failed_read_or_write_receipt_transactions() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        for write in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            let old = envelope(
                &store,
                &private,
                &proof,
                if write { None } else { Some(true) },
            );
            let h = start(&mut store, &private, &proof, false);
            let a = read(&mut store, &h, &private, 160);
            let remote = if write {
                store
                    .finish_profile_default_read(a, ReadResult::Envelope(&old), &private)
                    .unwrap();
                let Work::Write(a) = next(&mut store, &h, &private, 160) else {
                    panic!("write")
                };
                let remote = a.envelope().to_vec();
                store.failure = Some(failure);
                assert!(
                    store
                        .finish_profile_default_write(a, WriteResult::Applied)
                        .is_err()
                );
                remote
            } else {
                store.failure = Some(failure);
                assert!(
                    store
                        .finish_profile_default_read(a, ReadResult::Envelope(&old), &private)
                        .is_err()
                );
                old
            };
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = start(&mut store, &private, &proof, false);
            let a = read(&mut store, &h, &private, 161);
            assert_eq!(a.operation(), OperationId::from_bytes([160; 16]));
            store
                .finish_profile_default_read(a, ReadResult::Envelope(&remote), &private)
                .unwrap();
            assert!(matches!(next(&mut store, &h, &private, 161), Work::Done));
        }
    }
}

#[test]
fn backfill_current_unauthorized_reply_retires_both_maintenance_and_data_authority() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = start(&mut store, &private, &proof, false);
    let a = read(&mut store, &h, &private, 160);
    let data = begin(&mut store, &private, &proof);
    assert_eq!(
        store.finish_profile_default_read(a, ReadResult::Unauthorized, &private),
        Err(Error::RecoveryRequired)
    );
    assert!(store.issue_sync_pull(store.token(), &data).is_err());
    assert!(
        store
            .next_profile_default_backfill(
                store.token(),
                &h,
                OperationId::from_bytes([161; 16]),
                &private
            )
            .is_err()
    );
    assert!(
        store
            .begin_profile_default_backfill(store.token(), domain(), &proof, &private)
            .is_err()
    );
}

#[test]
fn backfill_confirmation_and_operation_reuse_follow_the_exact_local_binding() {
    for sql in [
        "UPDATE profiles SET revision=revision+1 WHERE local_id='Default'",
        "UPDATE profile_mappings SET mapping_revision=mapping_revision+1 WHERE local_id='Default'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let bytes = envelope(&store, &private, &proof, Some(true));
        let h = start(&mut store, &private, &proof, false);
        let a = read(&mut store, &h, &private, 160);
        store
            .finish_profile_default_read(a, ReadResult::Envelope(&bytes), &private)
            .unwrap();
        assert!(matches!(next(&mut store, &h, &private, 161), Work::Done));
        store.db.execute(sql, []).unwrap();
        let h = start(&mut store, &private, &proof, false);
        let a = read(&mut store, &h, &private, 161);
        assert_eq!(a.operation(), OperationId::from_bytes([161; 16]));
        store
            .finish_profile_default_read(a, ReadResult::Envelope(&bytes), &private)
            .unwrap();
        assert!(matches!(next(&mut store, &h, &private, 161), Work::Done));
    }
}
