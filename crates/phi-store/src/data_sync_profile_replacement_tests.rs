use super::*;
use crate::data::profile_deletion::{
    NativeBlockers, NativeResult, Observation, Start, Work as DeleteWork,
};
use sync::profiles::claims::{native, retention};
#[path = "data_sync_profile_cross_replacement_tests.rs"]
mod cross_tests;
#[path = "data_sync_profile_reenrollment_tests.rs"]
mod reenrollment_tests;

fn local() -> LocalProfileId {
    LocalProfileId::new("Profile 1".into()).unwrap()
}
fn rows() -> InventoryResult {
    let InventoryResult::Observed(mut rows) = inventory() else {
        panic!()
    };
    rows.push(NativeProfile {
        id: local(),
        name: "Replacement".into(),
        device_only: false,
    });
    InventoryResult::Observed(rows)
}
fn reserve_new(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    global: &str,
    op: OperationId,
) -> Handle {
    let native = store.db.prepare("SELECT local_id,CASE WHEN local_id='Default' THEN 'Local' ELSE COALESCE(display_name,'') END FROM profiles WHERE availability=0 ORDER BY local_id").unwrap()
        .query_map([], |r| Ok(NativeProfile { id: LocalProfileId::new(r.get(0)?).unwrap(), name: r.get(1)?, device_only: false })).unwrap()
        .collect::<Result<Vec<_>, _>>().unwrap();
    let a = store
        .begin_profile_discovery(store.token(), domain(), proof, private, 0)
        .unwrap();
    let h = a.handle().clone();
    let a = store
        .finish_profile_discovery_inventory(a, InventoryResult::Observed(native.clone()), 0)
        .unwrap();
    let mut globals = store
        .db
        .prepare("SELECT global_uuid FROM profile_mappings ORDER BY global_uuid")
        .unwrap()
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| String::from_utf8(r.unwrap()).unwrap())
        .collect::<Vec<_>>();
    globals.push(global.to_owned());
    let body = serde_json::to_vec(
        &globals
            .into_iter()
            .map(|id| serde_json::json!({"profile_uuid":id}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    store
        .finish_profile_discovery_list(a, 200, &body, 0)
        .unwrap();
    let a = read(store, &h, 0);
    let body = key(store, private, proof, global, Some(false));
    store
        .finish_profile_discovery_key(a, 200, &body, private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!()
    };
    let flags = vec![false; a.locals().len()];
    let choice = store
        .finish_profile_discovery_names(a, &flags, InventoryResult::Observed(native.clone()), 0)
        .unwrap();
    let claim = store.reserve_profile_claim(choice, op, 0).unwrap();
    let a = store
        .issue_key_read(store.token(), claim.key_operation, proof)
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
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), private)
        .unwrap();
    let a = store
        .issue_profile_claim_names(&h, op, "Profile", private, 0)
        .unwrap();
    let unavailable = vec![false; a.candidates().len()];
    store
        .finish_profile_claim_names(
            a,
            pairing::native_profiles::Names {
                native,
                unavailable,
            },
            private,
            0,
        )
        .unwrap();
    h
}
fn create_result(identity: u8) -> native::Outcome {
    native::Outcome::CreatedIncarnation {
        local: local(),
        incarnation: [identity; 32],
    }
}
fn materialize(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    h: &Handle,
    op: OperationId,
    retain: bool,
) -> Result<Outcome, Error> {
    if retain {
        let retention::Work::Observe(a) = store.issue_profile_claim_retention(store.token(), op)?
        else {
            panic!()
        };
        store.finish_profile_claim_retention(a, rows())
    } else {
        let completion::Work::Observe(a) =
            store.issue_profile_claim_completion(store.token(), h, op, private, 0)?
        else {
            panic!()
        };
        store.finish_profile_claim_completion(a, rows(), private, 0)
    }
}
fn delete(store: &mut Store<'_, '_>, op: OperationId, identity: u8) {
    let observe = || Observation::Present {
        local: local(),
        incarnation: [identity; 32],
        blockers: NativeBlockers::default(),
    };
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), op, &local(), 0)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_profile_deletion_review_at(a, observe(), 0, 100)
        .unwrap();
    let DeleteWork::Observe(a) = store.issue_profile_deletion(store.token(), op, 0).unwrap() else {
        panic!()
    };
    let a = store
        .finish_profile_deletion_check(a, observe(), 0)
        .unwrap();
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
}

#[test]
fn basename_replacement_keeps_three_distinct_claims_and_unsent_old_tombstones_through_cleanup() {
    for retain_old in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, mut proof) = paired(&mut store);
        let mut receipts = Vec::new();
        for (n, global) in ["a", "b", "c"].into_iter().enumerate() {
            drain(&mut store, &private, &proof, &[global]);
            let op = OperationId::from_bytes([180 + n as u8; 16]);
            let h = reserve_new(&mut store, &private, &proof, global, op);
            let a = store
                .issue_profile_claim_create(&h, op, &private, 0)
                .unwrap();
            store
                .finish_profile_claim_create(a, create_result(8 + n as u8))
                .unwrap();
            receipts.push((
                op,
                materialize(&mut store, &private, &h, op, retain_old && n == 0).unwrap(),
            ));
            if n != 2 {
                delete(
                    &mut store,
                    OperationId::from_bytes([159 + n as u8; 16]),
                    8 + n as u8,
                );
            }
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            proof = fresh(&mut store, &private);
            for (op, receipt) in &receipts {
                assert_eq!(
                    store.receipt(store.token(), *op).unwrap(),
                    Some(receipt.clone())
                );
            }
        }
        let global: Vec<u8> = store
            .db
            .query_row(
                "SELECT global_uuid FROM profile_mappings WHERE local_id='Profile 1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(global, b"c");
        for global in if retain_old {
            vec![b"b"]
        } else {
            vec![b"a", b"b"]
        } {
            assert!(
                crate::data::profile_deletion::disposition(&store.db, global)
                    .unwrap()
                    .is_some()
            );
        }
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
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        for (op, receipt) in receipts {
            assert_eq!(store.receipt(store.token(), op).unwrap(), Some(receipt));
        }
    }
}

#[test]
fn basename_replacement_native_and_mapping_faults_preserve_exact_old_receipts() {
    for at_creation in [true, false] {
        for failure in [
            Some(Failure::Row),
            Some(Failure::Sequence),
            Some(Failure::Commit),
            None,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            drain(&mut store, &private, &proof, &["a"]);
            let h = reserve_create(&mut store, &private, &proof);
            let old = materialize(&mut store, &private, &h, operation(), false).unwrap();
            delete(&mut store, OperationId::from_bytes([159; 16]), 8);
            drain(&mut store, &private, &proof, &["b"]);
            let op = OperationId::from_bytes([181; 16]);
            let h = reserve_new(&mut store, &private, &proof, "b", op);
            let a = store
                .issue_profile_claim_create(&h, op, &private, 0)
                .unwrap();
            let a = if !at_creation {
                store
                    .finish_profile_claim_create(a, create_result(9))
                    .unwrap();
                None
            } else {
                Some(a)
            };
            let before = f.scan();
            store.failure = failure;
            if failure.is_none() {
                store.db.execute_batch(if at_creation {
                    "CREATE TEMP TRIGGER replacement_abort BEFORE UPDATE ON host_effects WHEN NEW.kind=3 AND NEW.stage=3 BEGIN SELECT RAISE(ABORT,'synthetic receipt failure'); END"
                } else {
                    "CREATE TEMP TRIGGER replacement_abort BEFORE INSERT ON profile_mappings WHEN NEW.local_id='Profile 1' BEGIN SELECT RAISE(ABORT,'synthetic mapping failure'); END"
                }).unwrap();
            }
            if at_creation {
                assert!(
                    store
                        .finish_profile_claim_create(a.unwrap(), create_result(9))
                        .is_err()
                );
            } else {
                assert!(materialize(&mut store, &private, &h, op, false).is_err());
            }
            if failure != Some(Failure::Commit) {
                assert_eq!(before, f.scan());
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store.receipt(store.token(), operation()).unwrap(),
                Some(old)
            );
            assert_eq!(
                store.receipt(store.token(), op).unwrap().is_some(),
                !at_creation && failure == Some(Failure::Commit)
            );
            if store.receipt(store.token(), op).unwrap().is_none() {
                let a = store
                    .lookup_profile_claim_create(store.token(), op)
                    .unwrap();
                assert!(a.is_lookup());
                store
                    .finish_profile_claim_create(a, create_result(9))
                    .unwrap();
            }
            // Retaining the fresh exact native result does not redispatch creation.
            if store.receipt(store.token(), op).unwrap().is_none() {
                let retention::Work::Observe(a) = store
                    .issue_profile_claim_retention(store.token(), op)
                    .unwrap()
                else {
                    panic!()
                };
                store.finish_profile_claim_retention(a, rows()).unwrap();
            }
            drop(store);
            assert!(Store::open(&mut control, &f.path).is_ok());
        }
    }
}

#[test]
fn basename_replacement_pending_claim_fences_old_deletion_and_stopped_claim_cannot_create() {
    for dispatch_before in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a", "b"]);
        let h = reserve_create(&mut store, &private, &proof);
        materialize(&mut store, &private, &h, operation(), true).unwrap();
        let op = OperationId::from_bytes([181; 16]);
        let h = reserve_new(&mut store, &private, &proof, "b", op);
        let a = if dispatch_before {
            Some(
                store
                    .issue_profile_claim_create(&h, op, &private, 0)
                    .unwrap(),
            )
        } else {
            None
        };
        let delete_op = OperationId::from_bytes([159; 16]);
        let before = f.scan();
        assert!(
            store
                .request_local_profile_deletion(store.token(), delete_op, &local(), 0)
                .is_err()
        );
        assert_eq!(before, f.scan());
        if let Some(a) = a {
            store
                .finish_profile_claim_create(a, native::Outcome::NotCreated)
                .unwrap();
        }
        store.stop_profile_claim(store.token(), op).unwrap();
        delete(&mut store, delete_op, 8);
        assert!(
            store
                .issue_profile_claim_create(&h, op, &private, 0)
                .is_err()
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn basename_replacement_mount_requires_the_exact_new_model_and_mapping_proof() {
    for sql in [
        "UPDATE profiles SET guid='unproven-guid' WHERE local_id='Profile 1'",
        "UPDATE profile_mappings SET global_uuid=x'61' WHERE local_id='Profile 1'",
        "DELETE FROM host_effects WHERE kind=3 AND target_identity=x'62'",
        "UPDATE profile_mappings SET mapping_revision=mapping_revision-1 WHERE local_id='Profile 1'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let h = reserve_create(&mut store, &private, &proof);
        materialize(&mut store, &private, &h, operation(), false).unwrap();
        delete(&mut store, OperationId::from_bytes([159; 16]), 8);
        drain(&mut store, &private, &proof, &["b"]);
        let op = OperationId::from_bytes([181; 16]);
        let h = reserve_new(&mut store, &private, &proof, "b", op);
        let a = store
            .issue_profile_claim_create(&h, op, &private, 0)
            .unwrap();
        store
            .finish_profile_claim_create(a, create_result(9))
            .unwrap();
        materialize(&mut store, &private, &h, op, false).unwrap();
        store.db.execute_batch(sql).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(before, f.scan());
    }
}

#[test]
fn basename_replacement_deletion_must_use_the_materialized_native_identity() {
    for absent in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let op = OperationId::from_bytes([181; 16]);
        let h = reserve_new(&mut store, &private, &proof, "a", op);
        let a = store
            .issue_profile_claim_create(&h, op, &private, 0)
            .unwrap();
        store
            .finish_profile_claim_create(a, create_result(9))
            .unwrap();
        materialize(&mut store, &private, &h, op, false).unwrap();
        let delete_op = OperationId::from_bytes([159; 16]);
        let Start::Review(a) = store
            .request_local_profile_deletion(store.token(), delete_op, &local(), 0)
            .unwrap()
        else {
            panic!()
        };
        let observation = if absent {
            Observation::Absent {
                local: local(),
                guid: a.guid().to_owned(),
                incarnation: [8; 32],
            }
        } else {
            Observation::Present {
                local: local(),
                incarnation: [8; 32],
                blockers: NativeBlockers::default(),
            }
        };
        let before = f.scan();
        assert!(
            store
                .finish_profile_deletion_review_at(a, observation, 0, 100)
                .is_err()
        );
        assert_eq!(before, f.scan());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        delete(&mut store, delete_op, 9);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}
