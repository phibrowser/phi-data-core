//! Child barriers survive conflicts, parked input, splitting and epoch cleanup.
use super::*;

#[test]
fn bookmark_unsent_parent_replaces_a_b8_witness_after_the_child_reappears_elsewhere() {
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
    for n in 0..3 {
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 150 + n * 5);
        assert_eq!(j.artifact.record().entries[0].snapshot.key, key("child"));
        complete(&mut store, a, &j, 1, 4).unwrap();
    }
    let h = drain(&mut store, &private, &proof, &[]);
    let (unsent, old) = claim_tests::initial_preparation(&mut store, &h, &private);
    assert_eq!(old.artifact.record().entries[0].snapshot.key, key("parent"));
    drop(unsent);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &bookmark("child", "", false, 10_000))],
    );
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND delete_rejections=0 FROM entity_cursors WHERE kind=3 AND identity=CAST('child' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    let (a, replacement) = issue(&mut store, &h, &private, 225);
    assert_eq!(
        replacement.artifact.record().entries[0].snapshot.key,
        key("parent")
    );
    assert_ne!(
        replacement.artifact.record().context.batch,
        old.artifact.record().context.batch
    );
    assert_eq!(
        journal::read(&store.db, old.artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::WithdrawnUnsent
    );
    assert!(
        store
            .bookmark_deletion_warnings(store.token(), None)
            .unwrap()
            .warnings
            .is_empty()
    );
    complete(&mut store, a, &replacement, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_child_delete_conflict_retries_the_harvested_base_before_releasing_parent() {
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
            arrival(1, &bookmark("parent", "", true, 100)),
            arrival(1, &bookmark("child", "parent", false, 100)),
        ],
    );
    remove(&mut store, "parent");
    let (a, original) = issue(&mut store, &h, &private, 220);
    assert_eq!(
        original.artifact.record().entries[0].snapshot.key,
        key("child")
    );
    assert_eq!(
        complete(&mut store, a, &original, 2, 2).unwrap(),
        publish::Progress::PullRequired
    );
    assert!(snapshot(&store.db, &key("parent")).unwrap().is_none());
    finish(
        &mut store,
        &h,
        &private,
        &page(b"no-redelivery", false, &[]),
    )
    .unwrap();
    let (a, retry) = issue(&mut store, &h, &private, 225);
    let sent = &retry.artifact.record().entries[0].snapshot;
    assert_eq!(sent.key, key("child"));
    assert!(sent.deleted);
    assert_eq!(sent.base_server_version, 2);
    assert_eq!(
        sent.local_revision,
        original.artifact.record().entries[0]
            .snapshot
            .local_revision
    );
    complete(&mut store, a, &retry, 3, 1).unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, parent) = issue(&mut store, &h, &private, 230);
    assert_eq!(
        parent.artifact.record().entries[0].snapshot.key,
        key("parent")
    );
    complete(&mut store, a, &parent, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_unreadable_child_cannot_release_its_parent_but_independent_live_work_continues() {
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
            arrival(1, &bookmark("peer", "", false, 100)),
        ],
    );
    remove(&mut store, "parent");
    rename(&mut store, "peer", 235);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[entity(&key("child").tag().unwrap(), 2, false, &[])],
    );
    assert!(snapshot(&store.db, &key("child")).unwrap().is_none());
    assert!(snapshot(&store.db, &key("parent")).unwrap().is_none());
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("peer"));
    assert!(!j.artifact.record().entries[0].snapshot.deleted);
    complete(&mut store, a, &j, 2, 1).unwrap();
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
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_tombstone_split_children_reuse_root_decisions_and_cleanup_retains_only_history() {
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
            arrival(1, &bookmark("one", "", false, 100)),
            arrival(1, &bookmark("two", "", false, 100)),
        ],
    );
    remove(&mut store, "one");
    remove_at(&mut store, "two", 237);
    let (a, root) = issue(&mut store, &h, &private, 220);
    assert_eq!(root.artifact.record().entries.len(), 2);
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    let rejection = serde_json::to_vec(
        &reference["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["case"] == "gzip-over")
            .unwrap()["response"],
    )
    .unwrap();
    assert_eq!(
        store
            .finish_sync_commit(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt::default(),
                    status: 413,
                    body: &rejection
                }
            )
            .unwrap(),
        publish::Progress::RetryLater
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    for (i, op) in [225, 230].into_iter().enumerate() {
        let (a, j) = issue(&mut store, &h, &private, op);
        assert_eq!(
            j.artifact.record().context.parent,
            Some(root.artifact.record().context.batch)
        );
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(
            j.artifact.record().entries[0].snapshot,
            root.artifact.record().entries[i].snapshot
        );
        complete(&mut store, a, &j, 2, 1).unwrap();
    }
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
    let op = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            op,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, op);
    store.retire_local_sync_metadata(store.token(), op).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=20",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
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
    assert!(
        store
            .bookmark_deletion_warnings(store.token(), None)
            .unwrap()
            .warnings
            .is_empty()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
