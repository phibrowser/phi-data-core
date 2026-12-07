//! Original decisions, request capture and receipts share failure boundaries.
use super::*;

#[test]
fn bookmark_deletion_capture_and_exact_prepared_request_commit_or_roll_back_together() {
    for failure in [
        Failure::SyncPrepared(0),
        Failure::SyncPrepared(1),
        Failure::SyncBookmarkDeleteCapture,
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &bookmark("removed", "", false, 100))],
        );
        remove(&mut store, "removed");
        claim_tests::settle_settings(&mut store, &h, &private);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([220; 16]),
                    &private
                )
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let retained = journal::read(&store.db, BatchId::from_bytes([220; 16])).unwrap();
        if failure == Failure::Commit {
            assert_eq!(retained.as_ref().unwrap().status, journal::Status::Prepared);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=21",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
        } else {
            assert!(retained.is_none());
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 220);
        if let Some(old) = retained {
            assert_eq!(old.artifact.record(), j.artifact.record());
        }
        complete(&mut store, a, &j, 2, 1).unwrap();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_deletion_ack_conflict_and_third_invalid_are_atomic_at_every_receipt_boundary() {
    for code in [1, 2, 4] {
        for failure in [
            Failure::SyncMetadataReceipt(0),
            Failure::SyncCommit(0),
            Failure::SyncCommit(1),
            Failure::Row,
            Failure::Sequence,
            Failure::Commit,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            drain(
                &mut store,
                &private,
                &proof,
                &[arrival(1, &bookmark("removed", "", false, 100))],
            );
            remove(&mut store, "removed");
            if code == 4 {
                for n in 0..2 {
                    drop(store);
                    store = Store::open(&mut control, &f.path).unwrap();
                    let proof = fresh(&mut store, &private);
                    let h = drain(&mut store, &private, &proof, &[]);
                    let (a, j) = issue(&mut store, &h, &private, 150 + n * 5);
                    complete(&mut store, a, &j, 1, 4).unwrap();
                }
            }
            let proof = fresh(&mut store, &private);
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 180);
            let before = f.scan();
            store.failure = Some(failure);
            assert!(
                complete(&mut store, a, &j, if code == 4 { 1 } else { 2 }, code).is_err(),
                "{code}/{failure:?}"
            );
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            let recovered = journal::read(&store.db, j.artifact.record().context.batch)
                .unwrap()
                .unwrap();
            assert_eq!(recovered.artifact.record(), j.artifact.record());
            if failure == Failure::Commit {
                assert_eq!(recovered.status, journal::Status::Processed);
                assert_eq!(store.db.query_row("SELECT pending_delete FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap(),code==2);
            } else {
                assert_eq!(recovered.status, journal::Status::OutcomeUnknown);
                assert_eq!(f.scan(), before, "{code}/{failure:?}");
            }
        }
    }
}

#[test]
fn bookmark_same_saturated_clock_deletions_have_distinct_rejection_incarnations() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("removed", "", false, 100))],
    );
    store.control.observe(i64::MAX).unwrap();
    remove(&mut store, "removed");
    let first: i64=store.db.query_row("SELECT expected_revision FROM lifecycle_journals WHERE kind=20 AND target_identity=CAST('removed' AS BLOB)",[],|r|r.get(0)).unwrap();
    for n in 0..3 {
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 150 + n * 5);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.local_revision,
            first
        );
        complete(&mut store, a, &j, 1, 4).unwrap();
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &bookmark("removed", "", false, i64::MAX))],
    );
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND delete_rejections=0 AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    remove_at(&mut store, "removed", 237);
    let second:i64=store.db.query_row("SELECT max(expected_revision) FROM lifecycle_journals WHERE kind=20 AND target_identity=CAST('removed' AS BLOB)",[],|r|r.get(0)).unwrap();
    assert!(second > first);
    assert_eq!(store.db.query_row("SELECT delete_decided_at FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get::<_,i64>(0)).unwrap(),i64::MAX);
    let (a, j) = issue(&mut store, &h, &private, 180);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.local_revision,
        second
    );
    complete(&mut store, a, &j, 2, 4).unwrap();
    assert_eq!(store.db.query_row("SELECT delete_rejections FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
