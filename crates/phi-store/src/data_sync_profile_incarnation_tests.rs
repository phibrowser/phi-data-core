use super::*;

fn deleted(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> deletion::Operation {
    mapped_ordinary(store, private, proof);
    reserve(store);
    let a = dispatch(store);
    let receipt = store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    pull(store, private, proof, &[tombstone("ordinary", 2)]);
    receipt
}

#[test]
fn newer_profile_incarnation_retires_old_sync_intent_but_preserves_exact_physical_receipt() {
    for purge in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let receipt = deleted(&mut store, &private, &proof);
        if purge {
            let h = begin(&mut store, &private, &proof);
            finish(&mut store, &h, &private, &page(b"drain", false, &[])).unwrap();
            store
                .sweep_sync_profile_retention(
                    store.token(),
                    &h,
                    1001 + phi_core::sync::profile_deletion::RETENTION_MS,
                )
                .unwrap();
            store.end_sync_round(store.token(), &h, 0).unwrap();
        }
        let next = profile("ordinary", "New incarnation", 1);
        pull(&mut store, &private, &proof, &[arrival(3, &next)]);
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (3, false, false, None, 0)
        );
        let pending = store.pending_sync_metadata(store.token(), None).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].projection, next);
        assert!(
            deletion::disposition(&store.db, b"ordinary")
                .unwrap()
                .is_none()
        );
        // Global recreation must not erase the original directory reservation.
        assert_eq!(
            deletion::reserved_local_ids(&store.db).unwrap(),
            vec!["Ordinary"]
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM profiles WHERE local_id='Ordinary'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let Work::Done(found) = store
            .issue_profile_deletion(store.token(), op(), 0)
            .unwrap()
        else {
            panic!("old receipt only")
        };
        assert_eq!(found, receipt);
        let proof = fresh(&mut store, &private);
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (3, false, false, None, 0)
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn profile_incarnation_transition_and_page_marker_survive_faults_atomically() {
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        deleted(&mut store, &private, &proof);
        let h = begin(&mut store, &private, &proof);
        store.failure = Some(failure);
        assert!(
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"recreated",
                    false,
                    &[arrival(3, &profile("ordinary", "New", 1))]
                )
            )
            .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let committed = failure == Failure::Commit;
        assert_eq!(
            deletion_cursor(&store, "ordinary").0,
            if committed { 3 } else { 2 }
        );
        assert_eq!(
            deletion::disposition(&store.db, b"ordinary")
                .unwrap()
                .is_none(),
            committed
        );
        let proof = fresh(&mut store, &private);
        pull(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &profile("ordinary", "New", 1))],
        );
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (3, false, false, None, 0)
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn equal_or_contradictory_live_version_cannot_retire_profile_deletion_history() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    deleted(&mut store, &private, &proof);
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &profile("ordinary", "Equal", 2))],
    );
    assert!(
        deletion::disposition(&store.db, b"ordinary")
            .unwrap()
            .is_some()
    );
    pull(
        &mut store,
        &private,
        &proof,
        &[
            arrival(3, &profile("ordinary", "A", 3)),
            arrival(3, &profile("ordinary", "B", 3)),
        ],
    );
    assert_eq!(deletion_cursor(&store, "ordinary").0, 2);
    assert!(
        deletion::disposition(&store.db, b"ordinary")
            .unwrap()
            .is_some()
    );
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(4, &profile("ordinary", "Resolved", 4))],
    );
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (4, false, false, None, 0)
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn uncertain_old_request_blocks_incarnation_until_exact_settlement_then_retained_live_retries() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"owed",
            false,
            &[arrival(2, &profile("ordinary", "Old", 0))],
        ),
    )
    .unwrap();
    let a = issue(&mut store, &h, &private, 180);
    let exact = a.body().to_vec();
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 3)]);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"held-new",
            false,
            &[arrival(4, &profile("ordinary", "New", 1))],
        ),
    )
    .unwrap();
    assert!(
        deletion::disposition(&store.db, b"ordinary")
            .unwrap()
            .is_some()
    );
    assert_eq!(deletion_cursor(&store, "ordinary").0, 3);
    let a = issue(&mut store, &h, &private, 181);
    assert_eq!(a.body(), exact);
    let j = retained(&store, 180);
    complete(&mut store, a, &results(&j, 1, 2));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    // The server no longer returns version 4. The retained raw arrival must retry.
    pull(&mut store, &private, &proof, &[]);
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (4, false, false, None, 0)
    );
    assert!(
        deletion::disposition(&store.db, b"ordinary")
            .unwrap()
            .is_none()
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn incarnation_history_survives_cleanup_and_rejects_missing_or_corrupt_source_evidence() {
    for change in [
        None,
        Some("UPDATE lifecycle_journals SET evidence=x'00' WHERE kind=13"),
        Some("DELETE FROM unreadable_arrivals WHERE server_version=3"),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let original = deleted(&mut store, &private, &proof);
        pull(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &profile("ordinary", "New", 1))],
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if let Some(change) = change {
            drop(store);
            f.connection().execute(change, []).unwrap();
            let before = f.scan();
            assert!(Store::open(&mut control, &f.path).is_err());
            assert_eq!(f.scan(), before);
        } else {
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
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let Work::Done(found) = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap()
            else {
                panic!("retained receipt")
            };
            assert_eq!(found, original);
            assert!(
                deletion::disposition(&store.db, b"ordinary")
                    .unwrap()
                    .is_none()
            );
        }
    }
}
