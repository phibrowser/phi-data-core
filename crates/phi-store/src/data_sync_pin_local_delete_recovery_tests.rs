//! Exact deletion captures survive preparation failures, splitting and retirement.
use super::*;

#[test]
fn a_local_pin_terminal_cursor_cannot_claim_a_version_without_exact_terminal_evidence() {
    for invalid in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("terminal-proof", "", "V", 100))],
        );
        remove(&mut store, "terminal-proof", 231);
        for n in 0..if invalid { 3 } else { 1 } {
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 150 + n * 5);
            complete(
                &mut store,
                a,
                &j,
                if invalid { 1 } else { 2 },
                if invalid { 4 } else { 1 },
            )
            .unwrap();
        }
        drop(store);
        let db = f.connection();
        db.execute(
            "UPDATE entity_cursors SET server_version=999 WHERE kind=4 AND identity=?",
            [key("terminal-proof")],
        )
        .unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        let before = f.scan();
        assert!(
            matches!(Store::open(&mut control, &f.path), Err(Error::InvalidData)),
            "invalid={invalid}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn pin_tombstone_request_and_original_capture_commit_atomically() {
    for failure in [
        Failure::SyncPrepared(0),
        Failure::SyncPrepared(1),
        Failure::SyncPinDeleteCapture,
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("delete-capture", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        remove(&mut store, "delete-capture", 231);
        let h = drain(&mut store, &private, &proof, &[]);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([210; 16]),
                    &private
                )
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert!(store.db.query_row("SELECT pending_delete=1 AND local_claim IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("delete-capture")],|r|r.get::<_,bool>(0)).unwrap());
        if failure == Failure::Commit {
            assert_eq!(
                journal::read(&store.db, BatchId::from_bytes([210; 16]))
                    .unwrap()
                    .unwrap()
                    .status,
                journal::Status::Prepared
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=25",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
        } else {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn pin_tombstone_mount_requires_its_original_decision_and_exact_root_capture() {
    for change in [
        "DELETE FROM lifecycle_journals WHERE kind=25",
        "DELETE FROM lifecycle_journals WHERE kind=24",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=25",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=25",
        "UPDATE lifecycle_journals SET target_identity=zeroblob(16) WHERE kind=25",
        "UPDATE lifecycle_journals SET format_version=2 WHERE kind=25",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("delete-corrupt", "", "V", 100))],
        );
        remove(&mut store, "delete-corrupt", 231);
        let (a, _) = issue(&mut store, &h, &private, 210);
        store.fail_sync_commit(a).unwrap();
        drop(store);
        let db = f.connection();
        db.execute_batch(change).unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        let before = f.scan();
        assert!(
            matches!(
                Store::open(&mut control, &f.path),
                Err(Error::InvalidData | Error::RecoveryRequired)
            ),
            "{change}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn split_pin_tombstones_keep_one_root_capture_across_restart_and_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[
            arrival(1, &pin("delete-split-a", "delete-split-b", "V", 100)),
            arrival(1, &pin("delete-split-b", "delete-split-a", "W", 100)),
        ],
    );
    remove(&mut store, "delete-split-a", 231);
    let (a, root) = issue(&mut store, &h, &private, 210);
    assert_eq!(root.artifact.record().entries.len(), 2);
    assert!(
        root.artifact
            .record()
            .entries
            .iter()
            .all(|e| e.snapshot.deleted)
    );
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    let rejection = serde_json::to_vec(
        &fixture["cases"]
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
    for i in 0..2 {
        let (a, j) = issue(&mut store, &h, &private, 220 + i * 3);
        assert_eq!(
            j.artifact.record().context.parent,
            Some(root.artifact.record().context.batch)
        );
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(
            j.artifact.record().entries[0].snapshot,
            root.artifact.record().entries[usize::from(i)].snapshot
        );
        complete(&mut store, a, &j, 2, 1).unwrap();
    }
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=25",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    let operation = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            operation,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, operation);
    store
        .retire_local_sync_metadata(store.token(), operation)
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=24",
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
                "SELECT count(*) FROM lifecycle_journals WHERE kind=25",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4) OR EXISTS(SELECT 1 FROM prepared_commits WHERE kind=4)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_terminal_rejection_proof_cannot_borrow_an_earlier_cas_base_after_conflict() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("terminal-cas", "", "V", 100))],
    );
    remove(&mut store, "terminal-cas", 231);
    let (a, j) = issue(&mut store, &h, &private, 210);
    complete(&mut store, a, &j, 1, 4).unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 215);
    assert_eq!(
        complete(&mut store, a, &j, 7, 2).unwrap(),
        publish::Progress::PullRequired
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(b"terminal-cas-conflict", false, &[]),
    )
    .unwrap();
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        7
    );
    complete(&mut store, a, &j, 7, 4).unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 225);
    complete(&mut store, a, &j, 7, 4).unwrap();
    assert!(store.db.query_row("SELECT server_version=7 AND delete_rejections=3 AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key("terminal-cas")],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
    let db = f.connection();
    db.execute(
        "UPDATE entity_cursors SET server_version=1 WHERE kind=4 AND identity=?",
        [key("terminal-cas")],
    )
    .unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    let before = f.scan();
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::InvalidData)
    ));
    assert_eq!(f.scan(), before);
}

#[test]
fn local_pin_terminal_ack_must_belong_to_the_current_deletion_incarnation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    store.control.observe(i64::MAX).unwrap();
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("terminal-incarnation", "", "V", 100))],
    );
    let first_stamp = remove(&mut store, "terminal-incarnation", 231);
    let (a, j) = issue(&mut store, &h, &private, 210);
    complete(&mut store, a, &j, 2, 1).unwrap();
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &pin("terminal-incarnation", "", "V", 100))],
    );
    assert_eq!(remove(&mut store, "terminal-incarnation", 232), first_stamp);
    let (a, j) = issue(&mut store, &h, &private, 220);
    complete(&mut store, a, &j, 4, 1).unwrap();
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
    let db = f.connection();
    db.execute(
        "UPDATE entity_cursors SET server_version=2 WHERE kind=4 AND identity=?",
        [key("terminal-incarnation")],
    )
    .unwrap();
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
        [],
    )
    .unwrap();
    let before = f.scan();
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::InvalidData)
    ));
    assert_eq!(f.scan(), before);
}
