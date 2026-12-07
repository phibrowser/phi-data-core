//! Actual tombstone requests require the original local decision and child ACKs.
use super::*;

#[test]
fn bookmark_remote_tombstone_settles_a_previously_rejected_local_delete() {
    for rejected in [1, 3] {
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
        for n in 0..rejected {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 150 + n * 5);
            complete(&mut store, a, &j, 1, 4).unwrap();
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(
            &mut store,
            &private,
            &proof,
            &[revival_tests::death("removed", 2)],
        );
        assert!(store.db.query_row("SELECT pending_delete=0 AND delete_rejections=0 AND delete_decided_at IS NULL AND deleted_at_ms IS NOT NULL AND server_version=2 FROM entity_cursors WHERE kind=3 AND identity=CAST('removed' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_large_first_deleted_subtree_can_cross_250_but_requests_stay_at_25() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let mut rows = vec![
        arrival(1, &bookmark("a-parent", "", true, 100)),
        arrival(1, &bookmark("z-independent", "", false, 100)),
    ];
    rows.extend((0..275).map(|i| {
        arrival(
            1,
            &bookmark(&format!("child-{i:03}"), "a-parent", false, 100),
        )
    }));
    let h = drain(&mut store, &private, &proof, &rows);
    remove(&mut store, "a-parent");
    remove_at(&mut store, "z-independent", 237);
    let mut sent = BTreeSet::new();
    for chunk in 0..11 {
        let (a, j) = issue(&mut store, &h, &private, 100 + chunk * 3);
        assert_eq!(j.artifact.record().entries.len(), 25);
        for entry in &j.artifact.record().entries {
            assert!(entry.snapshot.deleted);
            assert!(entry.snapshot.key.identity.starts_with(b"child-"));
            assert!(sent.insert(entry.snapshot.key.identity.clone()));
        }
        complete(&mut store, a, &j, 2, 1).unwrap();
    }
    assert_eq!(sent.len(), 275);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([140; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=3 AND pending_delete=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 145);
    assert_eq!(
        j.artifact
            .record()
            .entries
            .iter()
            .map(|e| e.snapshot.key.identity.clone())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([b"a-parent".to_vec(), b"z-independent".to_vec()])
    );
    complete(&mut store, a, &j, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_parent_b8_exception_is_bound_to_three_child_receipts_and_reported_after_dispatch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[
            arrival(1, &bookmark("parent", "", true, 100)),
            arrival(1, &bookmark("child", "parent", false, 100)),
        ],
    );
    remove(&mut store, "parent");
    for count in 1..=3 {
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 150 + count * 5);
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(j.artifact.record().entries[0].snapshot.key, key("child"));
        complete(&mut store, a, &j, 1, 4).unwrap();
        assert!(
            store
                .bookmark_deletion_warnings(store.token(), None)
                .unwrap()
                .warnings
                .is_empty()
        );
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (p, _) = claim_tests::initial_preparation(&mut store, &h, &private);
    assert!(
        store
            .bookmark_deletion_warnings(store.token(), None)
            .unwrap()
            .warnings
            .is_empty()
    );
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    let batch: Vec<u8> = store
        .db
        .query_row(
            "SELECT batch_uuid FROM prepared_batches WHERE status=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let j = journal::read(&store.db, BatchId::from_bytes(batch.try_into().unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("parent"));
    let warnings = store
        .bookmark_deletion_warnings(store.token(), None)
        .unwrap();
    assert_eq!(warnings.warnings.len(), 1);
    assert_eq!(warnings.warnings[0].rejected_descendants, 1);
    assert_eq!(
        warnings.warnings[0].batch,
        j.artifact.record().context.batch
    );
    for sql in [
        "DELETE FROM lifecycle_journals WHERE kind=20",
        "DELETE FROM lifecycle_journals WHERE kind=21",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=21",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=20",
        "UPDATE lifecycle_journals SET target_identity=CAST('different' AS BLOB) WHERE kind=21",
        "UPDATE prepared_commits SET local_revision=local_revision+1 WHERE kind=3 AND is_deleted=1",
        "UPDATE entity_cursors SET server_version=server_version+1 WHERE kind=3 AND identity=CAST('child' AS BLOB)",
    ] {
        store
            .db
            .execute_batch("SAVEPOINT corrupted_deletion")
            .unwrap();
        store.db.execute_batch(sql).unwrap();
        assert!(sync::validate(&store.db).is_err(), "{sql}");
        store
            .db
            .execute_batch("ROLLBACK TO corrupted_deletion; RELEASE corrupted_deletion")
            .unwrap();
    }
    let exact = a.body().to_vec();
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .bookmark_deletion_warnings(store.token(), None)
            .unwrap(),
        warnings
    );
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, recovered) = issue(&mut store, &h, &private, 185);
    assert_eq!(a.body(), exact);
    complete(&mut store, a, &recovered, 2, 1).unwrap();
    assert!(matches!(
        store.bookmark_deletion_warnings(store.token(), warnings.after),
        Err(Error::StaleSession)
    ));
    assert!(store.db.query_row("SELECT deleted_at_ms IS NOT NULL AND delete_rejections=3 AND server_version=1 FROM entity_cursors WHERE kind=3 AND identity=CAST('child' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_local_deletion_publishes_a_versioned_tombstone_and_reopens_after_ack() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("deleted", "", false, 100))],
    );
    remove(&mut store, "deleted");
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(j.artifact.record().entries.len(), 1);
    let sent = &j.artifact.record().entries[0].snapshot;
    assert_eq!(sent.key, key("deleted"));
    assert!(sent.deleted);
    assert!(sent.projection.is_none());
    assert!(sent.local_claim.is_none());
    assert_eq!(sent.base_server_version, 1);
    assert_eq!(
        complete(&mut store, a, &j, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    assert!(store.db.query_row("SELECT pending_delete=0 AND deleted_at_ms IS NOT NULL AND local_claim IS NULL AND server_version=2 AND server_payload IS NULL AND reconciled_payload IS NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('deleted' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([225; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
}

#[test]
fn bookmark_recursive_deletion_settles_an_unknown_child_before_publishing_its_parent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[
            arrival(1, &bookmark("a-parent", "", true, 100)),
            arrival(1, &bookmark("z-child", "a-parent", false, 100)),
        ],
    );
    remove(&mut store, "a-parent");
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("z-child"));
    assert!(j.artifact.record().entries[0].snapshot.deleted);
    let exact = a.body().to_vec();
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, recovered) = issue(&mut store, &h, &private, 225);
    assert_eq!(a.body(), exact);
    assert_eq!(recovered.artifact.record(), j.artifact.record());
    complete(&mut store, a, &recovered, 2, 1).unwrap();
    let (a, parent) = issue(&mut store, &h, &private, 230);
    assert_eq!(parent.artifact.record().entries.len(), 1);
    assert_eq!(
        parent.artifact.record().entries[0].snapshot.key,
        key("a-parent")
    );
    assert!(parent.artifact.record().entries[0].snapshot.deleted);
    complete(&mut store, a, &parent, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_tombstone_three_invalid_rounds_retain_the_original_decision_without_claiming_acceptance()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("deleted", "", false, 100))],
    );
    remove(&mut store, "deleted");
    let decision:i64=store.db.query_row("SELECT delete_decided_at FROM entity_cursors WHERE kind=3 AND identity=CAST('deleted' AS BLOB)",[],|r|r.get(0)).unwrap();
    for count in 1..=3 {
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 150 + count * 5);
        assert!(j.artifact.record().entries[0].snapshot.deleted);
        complete(&mut store, a, &j, 1, 4).unwrap();
        let state:(i64,i64,bool,bool,i64)=store.db.query_row("SELECT delete_rejections,delete_decided_at,pending_delete,deleted_at_ms IS NOT NULL,server_version FROM entity_cursors WHERE kind=3 AND identity=CAST('deleted' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        assert_eq!(state, (count.into(), decision, count < 3, count == 3, 1));
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([235; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
}
