use super::*;
use crate::data::profile_deletion::{
    NativeBlockers, NativeResult, Observation, Start, Work as DeleteWork,
};

#[test]
fn completed_runtime_creation_keeps_exact_mapping_history_through_deletion_and_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve_create(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private);
    let original = store
        .finish_profile_claim_completion(a, created_rows(), &private, 0)
        .unwrap();
    let id = LocalProfileId::new("Profile 1".into()).unwrap();
    let op = OperationId::from_bytes([159; 16]);
    let observe = || Observation::Present {
        local: id.clone(),
        incarnation: [8; 32],
        blockers: NativeBlockers::default(),
    };
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), op, &id, 0)
        .unwrap()
    else {
        panic!("review")
    };
    store
        .finish_profile_deletion_review(a, observe(), 0)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let DeleteWork::Observe(a) = store.issue_profile_deletion(store.token(), op, 0).unwrap() else {
        panic!("check")
    };
    let a = store
        .finish_profile_deletion_check(a, observe(), 0)
        .unwrap();
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(original.clone())
    );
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
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(original)
    );
}

#[test]
fn created_then_retained_unmapped_identity_can_be_deleted_without_invalidating_its_creation_receipt()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    reserve_create(&mut store, &private, &proof);
    let sync::profiles::claims::retention::Work::Observe(a) = store
        .issue_profile_claim_retention(store.token(), operation())
        .unwrap()
    else {
        panic!("retention")
    };
    let original = store
        .finish_profile_claim_retention(a, created_rows())
        .unwrap();
    let id = LocalProfileId::new("Profile 1".into()).unwrap();
    let op = OperationId::from_bytes([159; 16]);
    let observe = || Observation::Present {
        local: id.clone(),
        incarnation: [8; 32],
        blockers: NativeBlockers::default(),
    };
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), op, &id, 0)
        .unwrap()
    else {
        panic!("review")
    };
    store
        .finish_profile_deletion_review(a, observe(), 0)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let DeleteWork::Observe(a) = store.issue_profile_deletion(store.token(), op, 0).unwrap() else {
        panic!("check")
    };
    let a = store
        .finish_profile_deletion_check(a, observe(), 0)
        .unwrap();
    store
        .finish_profile_deletion(a, NativeResult::Deleted, 0)
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(original)
    );
}

#[test]
fn completed_runtime_creation_keeps_receipts_through_deletion_retention_and_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve_create(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private);
    let original = store
        .finish_profile_claim_completion(a, created_rows(), &private, 0)
        .unwrap();
    let id = LocalProfileId::new("Profile 1".into()).unwrap();
    let op = OperationId::from_bytes([159; 16]);
    let observe = || Observation::Present {
        local: id.clone(),
        incarnation: [8; 32],
        blockers: NativeBlockers::default(),
    };
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), op, &id, 0)
        .unwrap()
    else {
        panic!("review")
    };
    store
        .finish_profile_deletion_review(a, observe(), 0)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let DeleteWork::Observe(a) = store.issue_profile_deletion(store.token(), op, 0).unwrap() else {
        panic!("check")
    };
    let a = store
        .finish_profile_deletion_check(a, observe(), 0)
        .unwrap();
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(original.clone())
    );
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let tag = phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::Profile,
        identity: b"a".to_vec(),
    }
    .tag()
    .unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(b"deleted", false, &[entity(&tag, 2, true, &[])]),
    )
    .unwrap();
    assert_eq!(
        store
            .sweep_sync_profile_retention(
                store.token(),
                &h,
                1001 + phi_core::sync::profile_deletion::RETENTION_MS
            )
            .unwrap()
            .purged,
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(original.clone())
    );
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
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(original)
    );
}

#[test]
fn runtime_profile_recreation_preserves_both_incarnations_and_old_creation_deletion_receipts() {
    runtime_profile_recreation(false, None);
}

#[test]
fn runtime_profile_basename_reuse_requires_a_new_physical_incarnation_and_preserves_both_histories()
{
    runtime_profile_recreation(true, Some(9));
}

#[test]
fn runtime_profile_basename_reuse_refuses_a_missing_or_previous_incarnation_without_rewriting() {
    for identity in [None, Some(8)] {
        runtime_profile_recreation(true, identity);
    }
}

fn runtime_profile_recreation(reuse_basename: bool, identity: Option<u8>) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve_create(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private);
    let original = store
        .finish_profile_claim_completion(a, created_rows(), &private, 0)
        .unwrap();
    let id = LocalProfileId::new("Profile 1".into()).unwrap();
    let delete_op = OperationId::from_bytes([159; 16]);
    let observe = || Observation::Present {
        local: id.clone(),
        incarnation: [8; 32],
        blockers: NativeBlockers::default(),
    };
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), delete_op, &id, 0)
        .unwrap()
    else {
        panic!("review")
    };
    store
        .finish_profile_deletion_review(a, observe(), 0)
        .unwrap();
    let DeleteWork::Observe(a) = store
        .issue_profile_deletion(store.token(), delete_op, 0)
        .unwrap()
    else {
        panic!("check")
    };
    let a = store
        .finish_profile_deletion_check(a, observe(), 0)
        .unwrap();
    let deleted = store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    let tag =
        phi_core::sync::prepared::EntityKey::from_payload(&metadata_tests::profile("a", "", 0))
            .unwrap()
            .tag()
            .unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(b"gone", false, &[entity(&tag, 2, true, &[])]),
    )
    .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"recreate",
            false,
            &[metadata_tests::arrival(
                3,
                &metadata_tests::profile("a", "New a", 1),
            )],
        ),
    )
    .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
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
    assert!(
        crate::data::profile_deletion::reserved_local_ids(&store.db)
            .unwrap()
            .contains(&"Profile 1".to_string())
    );
    let flags = vec![false; a.candidates().len()];
    let InventoryResult::Observed(native) = inventory() else {
        panic!("inventory")
    };
    let effect = store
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
    assert_eq!(effect.name.as_deref(), Some("New a"));
    let a = store
        .issue_profile_claim_create(&h, next_op, &private, 0)
        .unwrap();
    let next_id = LocalProfileId::new(
        if reuse_basename {
            "Profile 1"
        } else {
            "Profile 2"
        }
        .into(),
    )
    .unwrap();
    let before = f.scan();
    let result = store.finish_profile_claim_create(
        a,
        if let Some(identity) = identity {
            sync::profiles::claims::native::Outcome::CreatedIncarnation {
                local: next_id.clone(),
                incarnation: [identity; 32],
            }
        } else {
            sync::profiles::claims::native::Outcome::Created(next_id.clone())
        },
    );
    if reuse_basename && identity != Some(9) {
        assert_eq!(result, Err(Error::InvalidData));
        assert_eq!(before, f.scan());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let a = store
            .lookup_profile_claim_create(store.token(), next_op)
            .unwrap();
        assert!(a.is_lookup());
        assert_eq!(
            a.request().stage,
            sync::profiles::claims::native::Stage::Unknown
        );
        assert_eq!(a.request().incarnation, None);
        let DeleteWork::Done(old) = store
            .issue_profile_deletion(store.token(), delete_op, 0)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(old, deleted);
        return;
    }
    result.unwrap();
    let completion::Work::Observe(a) = store
        .issue_profile_claim_completion(store.token(), &h, next_op, &private, 0)
        .unwrap()
    else {
        panic!("completion")
    };
    let InventoryResult::Observed(mut native) = inventory() else {
        panic!("inventory")
    };
    native.push(NativeProfile {
        id: next_id,
        name: "New a".into(),
        device_only: false,
    });
    let next = store
        .finish_profile_claim_completion(a, InventoryResult::Observed(native), &private, 0)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(original.clone())
    );
    assert_eq!(
        store.receipt(store.token(), next_op).unwrap(),
        Some(next.clone())
    );
    let DeleteWork::Done(old) = store
        .issue_profile_deletion(store.token(), delete_op, 0)
        .unwrap()
    else {
        panic!("exact old receipt")
    };
    assert_eq!(old, deleted);
    // A second delete/recreate cycle must not reactivate the first history.
    let next_delete = OperationId::from_bytes([162; 16]);
    let second_id = LocalProfileId::new(
        if reuse_basename {
            "Profile 1"
        } else {
            "Profile 2"
        }
        .into(),
    )
    .unwrap();
    let observe = || Observation::Present {
        local: second_id.clone(),
        incarnation: [9; 32],
        blockers: NativeBlockers::default(),
    };
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), next_delete, &second_id, 0)
        .unwrap()
    else {
        panic!("second review")
    };
    store
        .finish_profile_deletion_review(a, observe(), 0)
        .unwrap();
    let DeleteWork::Observe(a) = store
        .issue_profile_deletion(store.token(), next_delete, 0)
        .unwrap()
    else {
        panic!("second check")
    };
    let a = store
        .finish_profile_deletion_check(a, observe(), 0)
        .unwrap();
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 200)
        .unwrap();
    let proof = fresh(&mut store, &private);
    for entries in [
        vec![entity(&tag, 4, true, &[])],
        vec![metadata_tests::arrival(
            5,
            &metadata_tests::profile("a", "Third a", 1),
        )],
    ] {
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"second-cycle", false, &entries),
        )
        .unwrap();
        store.end_sync_round(store.token(), &h, 0).unwrap();
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        crate::data::profile_deletion::disposition(&store.db, b"a")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(original.clone())
    );
    assert_eq!(
        store.receipt(store.token(), next_op).unwrap(),
        Some(next.clone())
    );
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
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(original)
    );
    assert_eq!(store.receipt(store.token(), next_op).unwrap(), Some(next));
}
