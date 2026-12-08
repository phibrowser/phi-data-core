use super::*;
use crate::data::tests::pairing_resume_tests::materialization_tests;

fn replaced() -> LocalProfileId {
    LocalProfileId::new("created-1".into()).unwrap()
}
fn native_rows() -> InventoryResult {
    InventoryResult::Observed(vec![
        NativeProfile {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Local".into(),
            device_only: false,
        },
        NativeProfile {
            id: replaced(),
            name: "Replacement".into(),
            device_only: false,
        },
    ])
}

fn resume(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    op: OperationId,
) -> Handle {
    let a = store
        .begin_profile_discovery(store.token(), domain(), proof, private, 0)
        .unwrap();
    let h = a.handle().clone();
    let lookup = store
        .lookup_profile_claim_create(store.token(), op)
        .unwrap();
    store
        .finish_profile_claim_create(
            lookup,
            native::Outcome::CreatedIncarnation {
                local: replaced(),
                incarnation: [42; 32],
            },
        )
        .unwrap();
    let a = store
        .finish_profile_discovery_inventory(a, native_rows(), 0)
        .unwrap();
    store
        .finish_profile_discovery_list(
            a,
            200,
            br#"[{"profile_uuid":"remote-0"},{"profile_uuid":"b"}]"#,
            0,
        )
        .unwrap();
    let a = read(store, &h, 0);
    let body = key(store, private, proof, "b", Some(false));
    store
        .finish_profile_discovery_key(a, 200, &body, private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!()
    };
    let choice = store
        .finish_profile_discovery_names(a, &[false, false], native_rows(), 0)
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
    h
}

fn register_retained(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> (OperationId, Outcome) {
    use sync::profiles::register::{CompletionWork, Work as RegisterWork};
    let a = store
        .begin_profile_registration_review(store.token(), domain(), proof, private, 0)
        .unwrap();
    let h = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, native_rows(), 0)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, b"[]", 0)
        .unwrap();
    let RegisterWork::Read(a) = store
        .next_profile_registration_review(store.token(), &h, 0)
        .unwrap()
    else {
        panic!()
    };
    let body = key(store, private, proof, a.profile().as_str(), Some(true));
    store
        .finish_profile_registration_key(a, 200, &body, private, 0)
        .unwrap();
    let RegisterWork::Eligible(a) = store
        .next_profile_registration_review(store.token(), &h, 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(a.local(), &replaced());
    let operation = OperationId::from_bytes([171; 16]);
    let op = store
        .reserve_profile_registration(a, operation, private, 0)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), op.key_operation, proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, private)
        .unwrap();
    let a = store
        .issue_key_write(store.token(), op.key_operation, proof)
        .unwrap();
    let bytes = a.envelope().to_vec();
    store
        .finish_key_write(a, key_effects::WriteResult::Applied)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), op.key_operation, proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&bytes), private)
        .unwrap();
    let CompletionWork::Observe(a) = store
        .issue_profile_registration_completion(store.token(), &h, operation, private, 0)
        .unwrap()
    else {
        panic!()
    };
    let receipt = store
        .finish_profile_registration_completion(a, native_rows(), private, 0)
        .unwrap();
    (operation, receipt)
}

#[test]
fn cross_replacement_pairing_to_runtime_preserves_both_native_families_through_full_cleanup() {
    for cancelled_source in [false, true] {
        for retain in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let old = materialization_tests::completed_and_deleted(&mut store, cancelled_source);
            let DeleteWork::Done(deleted) = store
                .issue_profile_deletion(store.token(), OperationId::from_bytes([159; 16]), 0)
                .unwrap()
            else {
                panic!()
            };
            drain(&mut store, &old.private, &old.proof, &["b"]);
            let op = OperationId::from_bytes([181; 16]);
            let h = reserve_new(&mut store, &old.private, &old.proof, "b", op);
            let a = store
                .issue_profile_claim_create(&h, op, &old.private, 0)
                .unwrap();
            let before = f.scan();
            assert!(
                store
                    .finish_profile_claim_create(
                        a,
                        native::Outcome::CreatedIncarnation {
                            local: replaced(),
                            incarnation: [41; 32],
                        }
                    )
                    .is_err()
            );
            assert_eq!(before, f.scan());
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &old.private);
            let a = store
                .lookup_profile_claim_create(store.token(), op)
                .unwrap();
            let created = store
                .finish_profile_claim_create(
                    a,
                    native::Outcome::CreatedIncarnation {
                        local: replaced(),
                        incarnation: [42; 32],
                    },
                )
                .unwrap();
            assert_eq!(created.incarnation, Some([42; 32]));
            // A reopened discovery has no authority to complete its old handle;
            // retain the created native object locally when requested, otherwise
            // reattach the durable claim to a fresh discovery.
            let receipt = if retain {
                let retention::Work::Observe(a) = store
                    .issue_profile_claim_retention(store.token(), op)
                    .unwrap()
                else {
                    panic!()
                };
                store
                    .finish_profile_claim_retention(a, native_rows())
                    .unwrap()
            } else {
                let h = resume(&mut store, &old.private, &proof, op);
                let completion::Work::Observe(a) = store
                    .issue_profile_claim_completion(store.token(), &h, op, &old.private, 0)
                    .unwrap()
                else {
                    panic!()
                };
                store
                    .finish_profile_claim_completion(a, native_rows(), &old.private, 0)
                    .unwrap()
            };
            let registered = retain.then(|| register_retained(&mut store, &old.private, &proof));
            let native_count: i64 = store
                .db
                .query_row(
                    "SELECT count(*) FROM host_effects WHERE kind IN(1,3)",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(native_count, 2);
            assert!(
                pairing::native_profiles::unmaterialized(&store.db)
                    .unwrap()
                    .is_empty()
            );
            let cleanup_op = OperationId::from_bytes([233; 16]);
            let cleanup_receipt = cleanup_tests::completion_tests::cleanup_from(
                &mut store,
                cleanup_op,
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure,
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            for (operation, expected) in [
                (old.parent, old.receipt),
                (op, receipt),
                (cleanup_op, cleanup_receipt.clone()),
            ]
            .into_iter()
            .chain(registered)
            {
                assert_eq!(
                    store.receipt(store.token(), operation).unwrap(),
                    Some(expected)
                );
            }
            assert_eq!(
                store
                    .complete_sync_cleanup(store.token(), cleanup_op)
                    .unwrap(),
                cleanup_receipt
            );
            assert_eq!(
                store
                    .inspect_pairing_profile(store.token(), old.effect.effect)
                    .unwrap(),
                Some(old.effect)
            );
            assert_eq!(
                store
                    .inspect_profile_claim_native(store.token(), op)
                    .unwrap(),
                created
            );
            let DeleteWork::Done(retained_delete) = store
                .issue_profile_deletion(store.token(), OperationId::from_bytes([159; 16]), 0)
                .unwrap()
            else {
                panic!()
            };
            assert_eq!(retained_delete, deleted);
            assert!(
                pairing::native_profiles::unmaterialized(&store.db)
                    .unwrap()
                    .is_empty()
            );
        }
    }
}
