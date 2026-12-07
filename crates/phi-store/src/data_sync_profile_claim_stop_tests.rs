use super::*;
use native_tests::{names, ready_key, reserve};
use sync::profiles::claims::{Phase, native};

#[test]
fn stopping_an_undispatched_create_releases_its_display_name_reservation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve(&mut store, &private, &proof);
    ready_key(&mut store, &private, &proof);
    let original = names(&mut store, &h, &private);
    store
        .stop_profile_claim(store.token(), operation())
        .unwrap();
    let mapped = metadata_tests::mapped(&store).0;
    let h = list(&mut store, &private, &proof, &[mapped.as_str(), "a"], 0);
    let a = read(&mut store, &h, 0);
    let body = key(&store, &private, &proof, "a", Some(false));
    store
        .finish_profile_discovery_key(a, 200, &body, &private, 0)
        .unwrap();
    let Work::Compare(a) = store.next_profile_discovery(store.token(), &h, 0).unwrap() else {
        panic!("compare")
    };
    let claim = store
        .finish_profile_discovery_names(a, &[false], inventory(), 0)
        .unwrap();
    let op = store
        .reserve_profile_claim(claim, OperationId::from_bytes([210; 16]), 0)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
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
        .issue_profile_claim_names(&h, op.operation, "Profile", &private, 0)
        .unwrap();
    assert!(a.reserved_names().is_empty());
    let flags = vec![false; a.candidates().len()];
    let InventoryResult::Observed(native) = inventory() else {
        panic!("inventory")
    };
    let new = store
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
    assert_eq!(new.name, original.name);
    assert_ne!(new.effect, original.effect);
}

#[test]
fn stopped_claims_release_the_remote_but_never_their_operation_or_child_identities() {
    for create in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let claim = proposal(&mut store, &private, &proof, create);
        let op = store.reserve_profile_claim(claim, operation(), 0).unwrap();
        assert_eq!(
            store.cancel_key_operation(store.token(), op.key_operation),
            Err(Error::RecoveryRequired)
        );
        let read = store
            .issue_key_read(store.token(), op.key_operation, &proof)
            .unwrap();
        let stopped = store
            .stop_profile_claim(store.token(), operation())
            .unwrap();
        assert_eq!(stopped.phase, Phase::Stopped);
        assert!(
            store
                .finish_key_read(read, key_effects::ReadResult::Missing, &private)
                .is_err()
        );
        let before = header(&store.db).unwrap();
        assert_eq!(
            store
                .stop_profile_claim(store.token(), operation())
                .unwrap(),
            stopped
        );
        assert_eq!(header(&store.db).unwrap(), before);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        assert!(matches!(
            store.issue_key_read(store.token(), op.key_operation, &proof),
            Err(Error::RecoveryRequired)
        ));
        let claim = proposal(&mut store, &private, &proof, create);
        assert_eq!(
            store.reserve_profile_claim(claim, operation(), 0),
            Err(Error::OperationIdConflict)
        );
        let claim = proposal(&mut store, &private, &proof, create);
        let replacement = store
            .reserve_profile_claim(claim, OperationId::from_bytes([210; 16]), 0)
            .unwrap();
        assert_eq!(replacement.phase, Phase::Reserved);
        assert_ne!(replacement.key_operation, op.key_operation);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_profile_claim(store.token(), operation())
                .unwrap(),
            Some(stopped)
        );
    }
}

#[test]
fn prepared_and_terminally_refused_creation_can_stop_but_unknown_or_created_cannot() {
    for stage in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        let h = reserve(&mut store, &private, &proof);
        ready_key(&mut store, &private, &proof);
        names(&mut store, &h, &private);
        if stage > 0 {
            let a = store
                .issue_profile_claim_create(&h, operation(), &private, 0)
                .unwrap();
            if stage == 2 {
                store
                    .finish_profile_claim_create(a, native::Outcome::NotCreated)
                    .unwrap();
            } else if stage == 3 {
                store
                    .finish_profile_claim_create(
                        a,
                        native::Outcome::Created(LocalProfileId::new("Profile 1".into()).unwrap()),
                    )
                    .unwrap();
            }
        }
        let stopped = matches!(stage, 0 | 2);
        let result = store.stop_profile_claim(store.token(), operation());
        if stopped {
            assert_eq!(result.unwrap().phase, Phase::Stopped)
        } else {
            assert_eq!(result, Err(Error::CleanupPendingNativeEffects))
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_profile_claim(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase,
            if stopped {
                Phase::Stopped
            } else {
                Phase::Reserved
            }
        );
    }
}

#[test]
fn stopping_parent_and_child_is_atomic_and_failure_retires_volatile_key_permission() {
    for failure in [
        Failure::SyncClaim(3),
        Failure::SyncClaim(4),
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
        reserve(&mut store, &private, &proof);
        ready_key(&mut store, &private, &proof);
        let op = store
            .inspect_profile_claim(store.token(), operation())
            .unwrap()
            .unwrap();
        let before = header(&store.db).unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .stop_profile_claim(store.token(), operation())
                .is_err()
        );
        store.failure = None;
        assert!(
            store
                .open_key_payload(store.token(), op.key_operation, &proof, &private)
                .is_err()
        );
        if failure != Failure::Commit {
            assert_eq!(header(&store.db).unwrap(), before)
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let stopped = failure == Failure::Commit;
        assert_eq!(
            store
                .inspect_profile_claim(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase
                == Phase::Stopped,
            stopped
        );
        assert_eq!(
            store
                .inspect_key_operation(store.token(), op.key_operation)
                .unwrap()
                .unwrap()
                .cancelled,
            stopped
        );
    }
}

#[test]
fn cleanup_archives_stopped_parent_and_child_without_erasing_native_profiles() {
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
        .stop_profile_claim(store.token(), operation())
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
    let old = retirement::read(&store.db, operation()).unwrap().unwrap();
    assert_eq!(old.original_stage, 2);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}
