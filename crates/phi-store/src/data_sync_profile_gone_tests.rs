use super::*;
use sync::profiles::claims::native;

fn pending(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    recorded: bool,
) -> Handle {
    if recorded {
        return reserve_create(store, private, proof);
    }
    let h = native_tests::reserve(store, private, proof);
    native_tests::ready_key(store, private, proof);
    native_tests::names(store, &h, private);
    store
        .issue_profile_claim_create(&h, operation(), private, 0)
        .unwrap();
    h
}
fn gone() -> native::Outcome {
    native::Outcome::Gone(LocalProfileId::new("Profile 1".into()).unwrap())
}
fn settle(store: &mut Store<'_, '_>) -> native::Effect {
    let a = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert!(a.is_lookup());
    store.finish_profile_claim_create(a, gone()).unwrap()
}

#[test]
fn exact_native_gone_recovery_finishes_unknown_or_created_claim_without_a_model_or_mapping() {
    for recorded in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        pending(&mut store, &private, &proof, recorded);
        let original = store
            .inspect_profile_claim_native(store.token(), operation())
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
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
        let a = store
            .lookup_profile_claim_create(store.token(), operation())
            .unwrap();
        store
            .finish_profile_claim_create(a, native::Outcome::Unresolved)
            .unwrap();
        cleanup_tests::quiesce(&mut store, cleanup);
        assert_eq!(
            store.retire_local_sync_metadata(store.token(), cleanup),
            Err(Error::CleanupPendingNativeEffects)
        );
        let next = settle(&mut store);
        assert_eq!(next.stage, native::Stage::Gone);
        assert_eq!(next.effect, original.effect);
        assert_eq!(
            store
                .inspect_profile_claim(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase,
            Phase::NativeGone
        );
        let receipt = store.receipt(store.token(), operation()).unwrap().unwrap();
        let before = header(&store.db).unwrap();
        assert_eq!(settle(&mut store), next);
        assert_eq!(header(&store.db).unwrap(), before);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM profile_mappings WHERE global_uuid=CAST('a' AS BLOB)",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        cleanup_tests::quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.receipt(store.token(), operation()).unwrap(),
            Some(receipt)
        );
        assert_eq!(settle(&mut store), next);
    }
}

#[test]
fn native_gone_receipt_child_cancellation_and_claim_completion_commit_atomically() {
    for failure in [
        Failure::SyncClaim(10),
        Failure::SyncClaim(11),
        Failure::Receipt,
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        pending(&mut store, &private, &proof, true);
        let a = store
            .lookup_profile_claim_create(store.token(), operation())
            .unwrap();
        store.failure = Some(failure);
        assert!(store.finish_profile_claim_create(a, gone()).is_err());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let committed = failure == Failure::Commit;
        let op = store
            .inspect_profile_claim(store.token(), operation())
            .unwrap()
            .unwrap();
        assert_eq!(
            op.phase,
            if committed {
                Phase::NativeGone
            } else {
                Phase::Reserved
            }
        );
        assert_eq!(
            store
                .inspect_key_operation(store.token(), op.key_operation)
                .unwrap()
                .unwrap()
                .cancelled,
            committed
        );
        assert_eq!(
            store.receipt(store.token(), operation()).unwrap().is_some(),
            committed
        );
        settle(&mut store);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn native_gone_rejects_wrong_creation_identity_stale_lookup_and_cannot_revive_or_adopt_old_effect()
{
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = pending(&mut store, &private, &proof, true);
    let old = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    let current = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert!(matches!(
        store.finish_profile_claim_create(old, gone()),
        Err(Error::StaleSession)
    ));
    assert!(
        store
            .finish_profile_claim_create(
                current,
                native::Outcome::Gone(LocalProfileId::new("Another".into()).unwrap())
            )
            .is_err()
    );
    assert_eq!(
        store
            .inspect_profile_claim_native(store.token(), operation())
            .unwrap()
            .stage,
        native::Stage::Created
    );
    let terminal = settle(&mut store);
    let a = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    assert!(
        store
            .finish_profile_claim_create(
                a,
                native::Outcome::Created(LocalProfileId::new("Profile 1".into()).unwrap())
            )
            .is_err()
    );
    assert!(
        store
            .issue_profile_claim_create(&h, operation(), &private, 0)
            .is_err()
    );
    assert!(
        store
            .issue_profile_claim_completion(store.token(), &h, operation(), &private, 0)
            .is_err()
    );
    assert!(
        store
            .issue_profile_claim_retention(store.token(), operation())
            .is_err()
    );
    assert_eq!(
        store
            .inspect_profile_claim_native(store.token(), operation())
            .unwrap(),
        terminal
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn completed_or_locally_retained_native_creation_cannot_be_retired_by_unmapped_gone_recovery() {
    for retained in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let h = reserve_create(&mut store, &private, &proof);
        if retained {
            let sync::profiles::claims::retention::Work::Observe(a) = store
                .issue_profile_claim_retention(store.token(), operation())
                .unwrap()
            else {
                panic!("retention")
            };
            store
                .finish_profile_claim_retention(a, created_rows())
                .unwrap();
        } else {
            let a = issue(&mut store, &h, &private);
            store
                .finish_profile_claim_completion(a, created_rows(), &private, 0)
                .unwrap();
        }
        let before = f.scan();
        let a = store
            .lookup_profile_claim_create(store.token(), operation())
            .unwrap();
        assert!(store.finish_profile_claim_create(a, gone()).is_err());
        assert_eq!(f.scan(), before);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn native_gone_cannot_be_forged_from_partial_journal_or_missing_receipt() {
    for change in [
        "UPDATE host_effects SET stage=3 WHERE kind=3",
        "UPDATE host_effects SET response=x'00' WHERE kind=3",
        "UPDATE lifecycle_journals SET stage=4 WHERE kind=11",
        "UPDATE lifecycle_journals SET evidence=x'00' WHERE kind=11",
        "DELETE FROM command_receipts WHERE operation_uuid IN(SELECT operation_uuid FROM lifecycle_journals WHERE kind=11)",
        "UPDATE command_receipts SET committed_sequence=1 WHERE operation_uuid IN(SELECT operation_uuid FROM lifecycle_journals WHERE kind=11)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        pending(&mut store, &private, &proof, true);
        settle(&mut store);
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
        f.connection().execute(change, []).unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn fresh_creation_after_native_gone_uses_a_new_effect_even_when_native_reuses_the_basename() {
    fresh_creation_after_gone(None);
}
#[test]
fn runtime_profile_basename_reuse_cannot_recycle_a_known_gone_physical_identity() {
    for identity in [8, 9] {
        fresh_creation_after_gone(Some(identity));
    }
}
fn fresh_creation_after_gone(identity: Option<u8>) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    pending(&mut store, &private, &proof, identity.is_none());
    if identity.is_some() {
        let a = store
            .lookup_profile_claim_create(store.token(), operation())
            .unwrap();
        store
            .finish_profile_claim_create(
                a,
                native::Outcome::CreatedIncarnation {
                    local: LocalProfileId::new("Profile 1".into()).unwrap(),
                    incarnation: [8; 32],
                },
            )
            .unwrap();
    }
    let old = settle(&mut store);
    let old_receipt = store.receipt(store.token(), operation()).unwrap().unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = list(&mut store, &private, &proof, &["account-default", "a"], 0);
    let a = read(&mut store, &h, 0);
    let body = key(&store, &private, &proof, "a", Some(false));
    store
        .finish_profile_discovery_key(a, 200, &body, &private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!("compare")
    };
    let choice = store
        .finish_profile_discovery_names(a, &[false], inventory(), 0)
        .unwrap();
    let next_op = OperationId::from_bytes([160; 16]);
    let claim = store.reserve_profile_claim(choice, next_op, 0).unwrap();
    assert_ne!(claim.native_effect, Some(old.effect));
    let a = store
        .issue_key_read(store.token(), claim.key_operation, &proof)
        .unwrap();
    let ark = store
        .open_authorized_ark(store.token(), &proof, &private)
        .unwrap();
    let envelope = profiles::seal(
        &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
        "Envelope name",
        Some(false),
        &ark,
    )
    .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), &private)
        .unwrap();
    let a = store
        .issue_profile_claim_names(&h, next_op, "Profile", &private, 0)
        .unwrap();
    let flags = vec![false; a.candidates().len()];
    let InventoryResult::Observed(native) = inventory() else {
        panic!("inventory")
    };
    store
        .finish_profile_claim_names(
            a,
            pairing::native_profiles::Names {
                native,
                unavailable: flags,
            },
            &private,
            0,
        )
        .unwrap();
    let a = store
        .issue_profile_claim_create(&h, next_op, &private, 0)
        .unwrap();
    let before = f.scan();
    let result = store.finish_profile_claim_create(
        a,
        if let Some(identity) = identity {
            native::Outcome::CreatedIncarnation {
                local: LocalProfileId::new("Profile 1".into()).unwrap(),
                incarnation: [identity; 32],
            }
        } else {
            native::Outcome::Created(LocalProfileId::new("Profile 1".into()).unwrap())
        },
    );
    if identity == Some(8) {
        assert_eq!(result, Err(Error::InvalidData));
        assert_eq!(before, f.scan());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(settle(&mut store), old);
        return;
    }
    result.unwrap();
    let completion::Work::Observe(a) = store
        .issue_profile_claim_completion(store.token(), &h, next_op, &private, 0)
        .unwrap()
    else {
        panic!("completion")
    };
    let next_receipt = store
        .finish_profile_claim_completion(a, created_rows(), &private, 0)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    assert_eq!(settle(&mut store), old);
    assert_eq!(f.scan(), before);
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(old_receipt)
    );
    assert_eq!(
        store.receipt(store.token(), next_op).unwrap(),
        Some(next_receipt)
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM profiles WHERE local_id='Profile 1' AND availability=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
}
