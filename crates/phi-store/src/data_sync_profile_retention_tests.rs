use super::*;
use sync::profiles::claims::{native, retention};

fn refresh_native(store: &mut Store<'_, '_>) {
    let a = store
        .lookup_profile_claim_create(store.token(), operation())
        .unwrap();
    store
        .finish_profile_claim_create(
            a,
            native::Outcome::Created(LocalProfileId::new("Profile 1".into()).unwrap()),
        )
        .unwrap();
}
fn issue_retention(store: &mut Store<'_, '_>) -> retention::Attempt {
    let retention::Work::Observe(a) = store
        .issue_profile_claim_retention(store.token(), operation())
        .unwrap()
    else {
        panic!("observe")
    };
    a
}

#[test]
fn cleanup_requires_retaining_created_identity_and_retention_never_grants_a_mapping() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    let h = reserve_create(&mut store, &private, &proof);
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
    let before = f.scan();
    assert_eq!(
        store.retire_local_sync_metadata(store.token(), cleanup),
        Err(Error::CleanupPendingNativeEffects)
    );
    assert_eq!(f.scan(), before);
    assert!(
        store
            .issue_profile_claim_retention(store.token(), operation())
            .is_err()
    );
    refresh_native(&mut store);
    let a = issue_retention(&mut store);
    let result = store
        .finish_profile_claim_retention(a, created_rows())
        .unwrap();
    assert_eq!(metadata_tests::mapped(&store).0, "account-default");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT sync_uuid FROM profiles WHERE local_id='Profile 1'",
                [],
                |r| r.get::<_, Option<Vec<u8>>>(0)
            )
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM profile_mappings WHERE local_id='Profile 1'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .inspect_profile_claim(store.token(), operation())
            .unwrap()
            .unwrap()
            .phase,
        Phase::RetainedLocal
    );
    cleanup_tests::quiesce(&mut store, cleanup);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(result.clone())
    );
    assert!(
        matches!(store.issue_profile_claim_retention(store.token(),operation()).unwrap(),retention::Work::Retained(r) if r==result)
    );
    assert!(
        store
            .issue_profile_claim_completion(store.token(), &h, operation(), &private, 0)
            .is_err()
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=3 AND stage=3",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
}

#[test]
fn retention_faults_preserve_native_identity_and_cancel_child_only_with_the_local_row() {
    for failure in [
        Failure::SyncClaim(8),
        Failure::SyncClaim(9),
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
        reserve_create(&mut store, &private, &proof);
        let a = issue_retention(&mut store);
        let before = header(&store.db).unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .finish_profile_claim_retention(a, created_rows())
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let retained = failure == Failure::Commit;
        let parent = store
            .inspect_profile_claim(store.token(), operation())
            .unwrap()
            .unwrap();
        assert_eq!(
            parent.phase,
            if retained {
                Phase::RetainedLocal
            } else {
                Phase::Reserved
            }
        );
        assert_eq!(
            store
                .inspect_key_operation(store.token(), parent.key_operation)
                .unwrap()
                .unwrap()
                .cancelled,
            retained
        );
        assert_eq!(
            store.receipt(store.token(), operation()).unwrap().is_some(),
            retained
        );
        assert_eq!(
            header(&store.db).unwrap(),
            if retained {
                (before.0 + 1, before.1 + 1)
            } else {
                before
            }
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1 + i64::from(retained)
        );
        if !retained {
            assert!(
                store
                    .issue_profile_claim_retention(store.token(), operation())
                    .is_err()
            );
            refresh_native(&mut store);
            let a = issue_retention(&mut store);
            store
                .finish_profile_claim_retention(a, created_rows())
                .unwrap();
        }
    }
}

#[test]
fn refreshed_unresolved_or_missing_native_inventory_cannot_preserve_an_unproved_identity() {
    for missing in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        reserve_create(&mut store, &private, &proof);
        let a = issue_retention(&mut store);
        if !missing {
            let lookup = store
                .lookup_profile_claim_create(store.token(), operation())
                .unwrap();
            store
                .finish_profile_claim_create(lookup, native::Outcome::Unresolved)
                .unwrap();
        }
        assert!(
            store
                .finish_profile_claim_retention(
                    a,
                    if missing { inventory() } else { created_rows() }
                )
                .is_err()
        );
        assert!(store.receipt(store.token(), operation()).unwrap().is_none());
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }
}

#[test]
fn superseded_retention_observation_cannot_consume_newer_observation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    reserve_create(&mut store, &private, &proof);
    let old = issue_retention(&mut store);
    let current = issue_retention(&mut store);
    assert_eq!(
        store.finish_profile_claim_retention(old, created_rows()),
        Err(Error::StaleSession)
    );
    store
        .finish_profile_claim_retention(current, created_rows())
        .unwrap();
}

#[test]
fn a_new_claim_can_adopt_retained_local_metadata_without_recreating_the_native_profile() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    reserve_create(&mut store, &private, &proof);
    let a = issue_retention(&mut store);
    store
        .finish_profile_claim_retention(a, created_rows())
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let a = store
        .begin_profile_discovery(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    let a = store
        .finish_profile_discovery_inventory(a, created_rows(), 0)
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
        panic!("compare")
    };
    let claim = store
        .finish_profile_discovery_names(a, &[false, true], created_rows(), 0)
        .unwrap();
    assert!(matches!(claim.target(),Target::Adopt {local,..} if local.as_str()=="Profile 1"));
    let op = store
        .reserve_profile_claim(claim, OperationId::from_bytes([210; 16]), 0)
        .unwrap();
    assert!(op.native_effect.is_none());
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    let ark = store
        .open_authorized_ark(store.token(), &proof, &private)
        .unwrap();
    let body = profiles::seal(
        &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
        "Envelope name",
        Some(false),
        &ark,
    )
    .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&body), &private)
        .unwrap();
    let completion::Work::Observe(a) = store
        .issue_profile_claim_completion(store.token(), &h, op.operation, &private, 0)
        .unwrap()
    else {
        panic!("observe")
    };
    store
        .finish_profile_claim_completion(a, created_rows(), &private, 0)
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=3 AND attempt_count=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT global_uuid FROM profile_mappings WHERE local_id='Profile 1'",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        b"a"
    );
}

#[test]
fn retaining_with_missing_remote_key_retires_late_reads_without_requiring_new_authorization() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a"]);
    reserve_create(&mut store, &private, &proof);
    let parent = store
        .inspect_profile_claim(store.token(), operation())
        .unwrap()
        .unwrap();
    let key = store
        .issue_key_read(store.token(), parent.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(key, key_effects::ReadResult::Missing, &private)
        .unwrap();
    let late = store
        .issue_key_read(store.token(), parent.key_operation, &proof)
        .unwrap();
    let a = issue_retention(&mut store);
    store
        .finish_profile_claim_retention(a, created_rows())
        .unwrap();
    assert!(
        store
            .finish_key_read(late, key_effects::ReadResult::Missing, &private)
            .is_err()
    );
    assert!(
        store
            .issue_key_read(store.token(), parent.key_operation, &proof)
            .is_err()
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_profile_claim(store.token(), operation())
            .unwrap()
            .unwrap()
            .phase,
        Phase::RetainedLocal
    );
}

#[test]
fn forgetting_retained_local_metadata_or_its_receipt_refuses_mount() {
    for sql in [
        "DELETE FROM profiles WHERE local_id='Profile 1'",
        "DELETE FROM command_receipts WHERE operation_uuid IN (SELECT operation_uuid FROM lifecycle_journals WHERE kind=11)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &["a"]);
        reserve_create(&mut store, &private, &proof);
        let a = issue_retention(&mut store);
        store
            .finish_profile_claim_retention(a, created_rows())
            .unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        store.db.execute(sql, []).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}
