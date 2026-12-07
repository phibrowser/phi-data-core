use super::*;

#[test]
fn a_newer_live_rule_can_park_after_confirmed_tombstone_without_losing_its_payload() {
    for remote in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let local = delete_remote(&mut store, &private, &proof);
        if remote {
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"remote", false, &[tomb("rule-a", 2)]),
            )
            .unwrap();
        } else {
            let h = publication::drain(&mut store, &private, &proof);
            let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
            receipt(&mut store, attempt, &j, 2, 1).unwrap();
        }
        let h = begin(&mut store, &private, &proof);
        let next = rule("rule-a", "unmapped-space", "waiting.test", false, 200);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"parked", false, &[arrival(3, &next)]),
        )
        .unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT pending_inbound FROM entity_cursors WHERE kind=5",
                    [],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap(),
            next
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"resolved",
                false,
                &[arrival(
                    4,
                    &rule("rule-a", "incognito-space", "resolved.test", false, 201),
                )],
            ),
        )
        .unwrap();
        assert_eq!(row(&store, "rule-a"), local);
        assert_eq!(count(&store), 1);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn late_rule_delete_receipts_cannot_erase_a_restoration_or_count_toward_a_new_delete() {
    for (delete_again, code) in [(false, 1), (false, 4), (true, 1), (true, 4)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let local = delete_remote(&mut store, &private, &proof);
        let decision: i64 = store
            .db
            .query_row("SELECT delete_decided_at FROM url_rules", [], |r| r.get(0))
            .unwrap();
        let h = publication::drain(&mut store, &private, &proof);
        let (attempt, original) = publication::issue(&mut store, &h, &private, 220);
        store.fail_sync_commit(attempt).unwrap();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"restored",
                false,
                &[arrival(
                    3,
                    &rule(
                        "rule-a",
                        "incognito-space",
                        "restored.test",
                        false,
                        decision + 1,
                    ),
                )],
            ),
        )
        .unwrap();
        assert_eq!(row(&store, "rule-a"), local);
        assert!(
            store
                .db
                .query_row("SELECT deleted_at IS NULL FROM url_rules", [], |r| r
                    .get::<_, bool>(0))
                .unwrap()
        );
        if delete_again {
            change(
                &mut store,
                235,
                rules::Request {
                    deletes: vec![local.clone()],
                    ..Default::default()
                },
            );
        }
        let (attempt, j) = publication::issue(&mut store, &h, &private, 225);
        assert_eq!(j.artifact.record(), original.artifact.record());
        receipt(&mut store, attempt, &j, 2, code).unwrap();
        assert_eq!(row(&store, "rule-a"), local);
        assert!(store.db.query_row("SELECT server_version=3 AND delete_rejections=0 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT pending_delete FROM entity_cursors WHERE kind=5",
                    [],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap(),
            delete_again
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT deleted_at IS NOT NULL FROM url_rules", [], |r| r
                    .get::<_, bool>(
                    0
                ))
                .unwrap(),
            delete_again
        );
        if delete_again {
            assert!(
                store
                    .db
                    .query_row(
                        "SELECT delete_decided_at>? FROM url_rules",
                        [decision],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
            let h = publication::drain(&mut store, &private, &proof);
            let (attempt, j) = publication::issue(&mut store, &h, &private, 230);
            assert!(j.artifact.record().entries[0].snapshot.deleted);
            assert_eq!(
                j.artifact.record().entries[0].snapshot.base_server_version,
                3
            );
            receipt(&mut store, attempt, &j, 4, 1).unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn newer_rule_after_delete_giveup_parks_without_losing_terminal_proof_then_restores() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let local = delete_remote(&mut store, &private, &proof);
    let decision: i64 = store
        .db
        .query_row("SELECT delete_decided_at FROM url_rules", [], |r| r.get(0))
        .unwrap();
    for op in [220, 225, 230] {
        let h = publication::drain(&mut store, &private, &proof);
        let (attempt, j) = publication::issue(&mut store, &h, &private, op);
        receipt(&mut store, attempt, &j, 0, 4).unwrap();
    }
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"parked",
            false,
            &[arrival(
                2,
                &rule(
                    "rule-a",
                    "unmapped-space",
                    "waiting.test",
                    false,
                    decision + 1,
                ),
            )],
        ),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL AND deleted_at_ms=1000 AND delete_rejections=3 AND pending_delete=0 AND local_claim IS NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"resolved",
            false,
            &[arrival(
                3,
                &rule(
                    "rule-a",
                    "incognito-space",
                    "resolved.test",
                    false,
                    decision + 2,
                ),
            )],
        ),
    )
    .unwrap();
    assert_eq!(row(&store, "rule-a"), local);
    assert!(
        store
            .db
            .query_row(
                "SELECT deleted_at IS NULL AND host='resolved.test' FROM url_rules",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert!(store.db.query_row("SELECT pending_inbound IS NULL AND deleted_at_ms IS NULL AND delete_rejections=0 AND pending_delete=0 AND local_claim IS NOT NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_deletion_reservation_and_decision_capture_share_all_prepare_boundaries() {
    for failure in [
        Failure::SyncPrepared(0),
        Failure::SyncPrepared(1),
        Failure::SyncRuleCapture,
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        delete_remote(&mut store, &private, &proof);
        let h = publication::drain(&mut store, &private, &proof);
        let Preparation::Ready(p) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([220; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!()
        };
        let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
        let settings = journal::read(&store.db, BatchId::from_bytes([220; 16]))
            .unwrap()
            .unwrap();
        assert_eq!(
            settings.artifact.record().entries[0].snapshot.key.kind,
            phi_core::projection::Kind::Settings
        );
        receipt(&mut store, a, &settings, 1, 1).unwrap();
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([221; 16]),
                    &private
                )
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let captures: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=16",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let batch = journal::read(&store.db, BatchId::from_bytes([221; 16])).unwrap();
        if failure == Failure::Commit {
            assert_eq!(captures, 1);
            assert_eq!(batch.unwrap().status, journal::Status::Prepared);
        } else {
            assert_eq!(captures, 0);
            assert!(batch.is_none());
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn malformed_rule_deletion_capture_or_unproven_rejection_refuses_dispatch_and_mount() {
    for corruption in [
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=16",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=16",
        "UPDATE lifecycle_journals SET target_identity=zeroblob(16) WHERE kind=16",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence || x'00' AS BLOB) WHERE kind=16",
        "UPDATE entity_cursors SET delete_rejections=1 WHERE kind=5",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        delete_remote(&mut store, &private, &proof);
        let h = publication::drain(&mut store, &private, &proof);
        let (a, j) = publication::issue(&mut store, &h, &private, 220);
        store.fail_sync_commit(a).unwrap();
        let h = publication::drain(&mut store, &private, &proof);
        let Preparation::Ready(p) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([225; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!()
        };
        store.db.execute(corruption, []).unwrap();
        if corruption.contains("lifecycle_journals") {
            assert!(
                store.issue_sync_commit(store.token(), p, &private).is_err(),
                "{corruption}"
            );
            assert_eq!(
                journal::read(&store.db, j.artifact.record().context.batch)
                    .unwrap()
                    .unwrap()
                    .attempt,
                1
            );
        }
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corruption}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn rule_tombstone_split_children_inherit_the_root_decision_and_keep_exact_order() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    delete_remote(&mut store, &private, &proof);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"second",
            false,
            &[arrival(
                1,
                &rule("rule-b", "incognito-space", "b.test", false, 100),
            )],
        ),
    )
    .unwrap();
    let second = row(&store, "rule-b");
    change(
        &mut store,
        235,
        rules::Request {
            deletes: vec![second],
            ..Default::default()
        },
    );
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, root) = publication::issue(&mut store, &h, &private, 220);
    assert_eq!(root.artifact.record().entries.len(), 2);
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    let body = serde_json::to_vec(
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
                attempt,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt::default(),
                    status: 413,
                    body: &body
                }
            )
            .unwrap(),
        publish::Progress::RetryLater
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = publication::drain(&mut store, &private, &proof);
    for (index, op) in [225, 230].into_iter().enumerate() {
        let (attempt, j) = publication::issue(&mut store, &h, &private, op);
        assert_eq!(
            j.artifact.record().context.parent,
            Some(root.artifact.record().context.batch)
        );
        assert_eq!(j.artifact.record().entries.len(), 1);
        assert_eq!(
            j.artifact.record().entries[0].snapshot,
            root.artifact.record().entries[index].snapshot
        );
        receipt(&mut store, attempt, &j, 2, 1).unwrap();
    }
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=16",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_deletion_capture_remains_history_only_after_confirmed_cleanup() {
    for code in [1, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        delete_remote(&mut store, &private, &proof);
        let h = publication::drain(&mut store, &private, &proof);
        let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
        receipt(&mut store, attempt, &j, 2, code).unwrap();
        let evidence: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=16",
                [],
                |r| r.get(0),
            )
            .unwrap();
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
        assert!(
            journal::read(&store.db, j.artifact.record().context.batch)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT evidence FROM lifecycle_journals WHERE kind=16",
                    [],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap(),
            evidence
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            if code == 1 { 0 } else { 1 }
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
