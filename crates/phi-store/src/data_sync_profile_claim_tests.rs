use super::*;
use phi_core::ids::{generate_runtime_profile_effect, generate_runtime_profile_key_operation};
#[path = "data_sync_profile_completion_tests.rs"]
mod completion_tests;
#[path = "data_sync_profile_create_tests.rs"]
mod native_tests;
#[path = "data_sync_profile_claim_stop_tests.rs"]
mod stop_tests;

fn operation() -> OperationId {
    OperationId::from_bytes([209; 16])
}
fn proposal(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    create: bool,
) -> sync::profiles::Claim {
    let mapped = metadata_tests::mapped(store).0;
    let ids = if create {
        vec![mapped.as_str(), "a"]
    } else {
        vec!["a"]
    };
    let h = list(store, private, proof, &ids, 0);
    let a = read(store, &h, 0);
    let body = key(store, private, proof, "a", Some(!create));
    store
        .finish_profile_discovery_key(a, 200, &body, private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!("compare")
    };
    store
        .finish_profile_discovery_names(a, &[false], inventory(), 0)
        .unwrap()
}
fn parents(db: &Connection) -> i64 {
    db.query_row(
        "SELECT count(*) FROM lifecycle_journals WHERE kind=11 AND stage<>100",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

#[test]
fn existing_local_changes_cannot_retarget_a_reserved_claim_on_retry() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let claim = proposal(&mut store, &private, &proof, false);
    let original = store.reserve_profile_claim(claim, operation(), 0).unwrap();
    store.commit_lifecycle(|db| {
        db.execute("UPDATE profiles SET display_name='Edited locally',revision=? WHERE local_id='Default'",[header(db)?.0+1])?;
        Ok(())
    }).unwrap();
    let claim = proposal(&mut store, &private, &proof, false);
    let before = header(&store.db).unwrap();
    assert_eq!(
        store.reserve_profile_claim(claim, operation(), 0),
        Err(Error::OperationIdConflict)
    );
    assert_eq!(header(&store.db).unwrap(), before);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_profile_claim(store.token(), operation())
            .unwrap(),
        Some(original)
    );
}

#[test]
fn reservation_keeps_one_parent_read_only_child_and_unexecutable_native_identity_across_reopen() {
    for create in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let claim = proposal(&mut store, &private, &proof, create);
        let before = header(&store.db).unwrap();
        let op = store.reserve_profile_claim(claim, operation(), 0).unwrap();
        assert_eq!(header(&store.db).unwrap(), (before.0 + 1, before.1 + 1));
        assert_eq!(parents(&store.db), 1);
        assert_eq!(
            op.key_operation,
            generate_runtime_profile_key_operation(store.token().store, operation())
        );
        assert_eq!(
            op.native_effect,
            create.then(|| generate_runtime_profile_effect(store.token().store, operation()))
        );
        assert_eq!(store.db.query_row("SELECT count(*) FROM host_effects WHERE kind=3 AND stage=0 AND attempt_count=0",[],|r|r.get::<_,i64>(0)).unwrap(),i64::from(create));
        let child = store
            .inspect_key_operation(store.token(), op.key_operation)
            .unwrap()
            .unwrap();
        assert_eq!(child.phase, key_effects::Phase::NeedsRead);
        assert_eq!(child.writes, 0);
        assert!(
            store
                .open_key_payload(store.token(), op.key_operation, &proof, &private)
                .is_err()
        );
        assert_eq!(metadata_tests::mapped(&store).0, "account-default");
        assert!(store.receipt(store.token(), operation()).unwrap().is_none());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_profile_claim(store.token(), operation())
                .unwrap(),
            Some(op.clone())
        );
        let proof = fresh(&mut store, &private);
        let claim = proposal(&mut store, &private, &proof, create);
        let before = header(&store.db).unwrap();
        assert_eq!(
            store.reserve_profile_claim(claim, operation(), 0).unwrap(),
            op
        );
        assert_eq!(header(&store.db).unwrap(), before);
        let read = store
            .issue_key_read(store.token(), op.key_operation, &proof)
            .unwrap();
        let ark = store
            .open_authorized_ark(store.token(), &proof, &private)
            .unwrap();
        let envelope = profiles::seal(
            &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
            "Envelope name",
            Some(!create),
            &ark,
        )
        .unwrap();
        store
            .finish_key_read(read, key_effects::ReadResult::Envelope(&envelope), &private)
            .unwrap();
        assert!(
            store
                .open_key_payload(store.token(), op.key_operation, &proof, &private)
                .is_ok()
        );
        assert_eq!(metadata_tests::mapped(&store).0, "account-default");
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        assert!(
            store
                .open_key_payload(store.token(), op.key_operation, &proof, &private)
                .is_err()
        );
        assert_eq!(
            store
                .inspect_profile_claim(store.token(), operation())
                .unwrap(),
            Some(op)
        );
    }
}

#[test]
fn every_reservation_row_and_commit_failure_preserves_all_or_none_of_the_family() {
    for failure in [
        Failure::SyncClaim(0),
        Failure::SyncClaim(1),
        Failure::SyncClaim(2),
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
        let claim = proposal(&mut store, &private, &proof, true);
        let before = header(&store.db).unwrap();
        let child = generate_runtime_profile_key_operation(store.token().store, operation());
        store.failure = Some(failure);
        assert!(store.reserve_profile_claim(claim, operation(), 0).is_err());
        store.failure = None;
        if failure != Failure::Commit {
            assert_eq!(header(&store.db).unwrap(), before)
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let landed = failure == Failure::Commit;
        assert_eq!(parents(&store.db), i64::from(landed));
        assert_eq!(
            store
                .inspect_key_operation(store.token(), child)
                .unwrap()
                .is_some(),
            landed
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM host_effects WHERE kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            i64::from(landed)
        );
    }
}

#[test]
fn competing_claims_and_child_identity_collisions_do_not_retarget_existing_work() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let child = generate_runtime_profile_key_operation(store.token().store, operation());
    let other = key_effects::Intent::Adopt {
        profile: phi_core::ids::ProfileUuid::new("other".into()).unwrap(),
        local_is_default: false,
    };
    store
        .stage_key_operation(store.token(), child, &proof, &other, &private)
        .unwrap();
    let claim = proposal(&mut store, &private, &proof, true);
    assert_eq!(
        store.reserve_profile_claim(claim, operation(), 0),
        Err(Error::OperationIdConflict)
    );
    assert_eq!(parents(&store.db), 0);
    let claim = proposal(&mut store, &private, &proof, true);
    let first = store
        .reserve_profile_claim(claim, OperationId::from_bytes([210; 16]), 0)
        .unwrap();
    let claim = proposal(&mut store, &private, &proof, true);
    assert_eq!(
        store.reserve_profile_claim(claim, OperationId::from_bytes([211; 16]), 0),
        Err(Error::Busy)
    );
    assert_eq!(
        store
            .inspect_profile_claim(store.token(), first.operation)
            .unwrap(),
        Some(first)
    );
    assert_eq!(parents(&store.db), 1);
}

#[test]
fn corrupt_or_detached_reservations_refuse_mount_without_rewriting_the_evidence() {
    for change in [
        "UPDATE lifecycle_journals SET expected_revision=expected_revision+1 WHERE kind=11",
        "DELETE FROM host_effects WHERE kind=3",
        "UPDATE host_effects SET stage=1 WHERE kind=3",
        "UPDATE lifecycle_journals SET target_identity=x'62' WHERE kind=11",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let claim = proposal(&mut store, &private, &proof, true);
        store.reserve_profile_claim(claim, operation(), 0).unwrap();
        drop(store);
        // Establish that the untampered family passes the complete mount verifier.
        drop(Store::open(&mut control, &f.path).unwrap());
        f.connection().execute(change, []).unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn cleanup_retires_undispatched_claim_and_child_as_one_history_transaction() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let claim = proposal(&mut store, &private, &proof, true);
    let op = store.reserve_profile_claim(claim, operation(), 0).unwrap();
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
    assert_eq!(parents(&store.db), 0);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT stage FROM lifecycle_journals WHERE operation_uuid=?",
                [operation().as_bytes().as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        100
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT stage FROM lifecycle_journals WHERE operation_uuid=?",
                [op.key_operation.as_bytes().as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        100
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects WHERE kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .inspect_profile_claim(store.token(), operation())
            .unwrap()
            .is_none()
    );
}
