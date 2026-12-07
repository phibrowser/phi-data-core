//! Actual versioned Pin tombstone requests and exact receipt recovery.
use super::*;
#[path = "data_sync_pin_missing_association_tests.rs"]
mod missing_association;
#[path = "data_sync_pin_local_delete_recovery_tests.rs"]
mod recovery;

fn remove(store: &mut Store<'_, '_>, id: &str, op: u8) -> i64 {
    remove_operation(store, id, OperationId::from_bytes([op; 16]))
}
fn remove_operation(store: &mut Store<'_, '_>, id: &str, operation: OperationId) -> i64 {
    let request = Request {
        store: store.token.store,
        operation,
        expected_revision: None,
        command: Command::DeletePin(phi_core::pins::Delete {
            only_this_pane: false,
            id: LocalTabId::new(local(&store.db, id)).unwrap(),
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    store
        .db
        .query_row(
            "SELECT delete_decided_at FROM entity_cursors WHERE kind=4 AND identity=?",
            [key(id)],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn a_local_pin_deletion_publishes_an_exact_versioned_tombstone_and_reopens_after_ack() {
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
        &[arrival(1, &pin("local-delete", "", "V", 100))],
    );
    let stamp = remove(&mut store, "local-delete", 231);
    let revision: i64 = store
        .db
        .query_row(
            "SELECT expected_revision FROM lifecycle_journals WHERE kind=24 AND target_identity=?",
            [key("local-delete")],
            |r| r.get(0),
        )
        .unwrap();
    let (attempt, j) = issue(&mut store, &h, &private, 210);
    let s = &j.artifact.record().entries[0].snapshot;
    assert_eq!(s.key.identity, key("local-delete"));
    assert!(s.deleted && s.local_claim.is_none() && s.projection.is_none());
    assert_eq!(s.base_server_version, 1);
    assert_eq!(s.local_revision, revision);
    assert_eq!(s.scope_generation, Some(0));
    assert!(store.db.query_row("SELECT pending_delete=1 AND delete_decided_at=? FROM entity_cursors WHERE kind=4 AND identity=?",params![stamp,key("local-delete")],|r|r.get::<_,bool>(0)).unwrap());
    complete(&mut store, attempt, &j, 2, 1).unwrap();
    assert!(store.db.query_row("SELECT pending_delete=0 AND local_claim IS NULL AND server_version=2 AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NULL AND deleted_at_ms=1000 AND delete_rejections=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key("local-delete")],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &pin("local-delete", "", "V", 100))],
    );
    assert!(store.db.query_row("SELECT pending_delete=0 AND local_claim IS NOT NULL AND server_version=3 AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("local-delete")],|r|r.get::<_,bool>(0)).unwrap());
}

#[test]
fn three_exact_pin_tombstone_invalids_stop_only_the_same_original_deletion() {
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
        &[arrival(1, &pin("invalid-delete", "", "V", 100))],
    );
    let stamp = remove(&mut store, "invalid-delete", 231);
    let revision: i64 = store
        .db
        .query_row(
            "SELECT expected_revision FROM lifecycle_journals WHERE kind=24 AND target_identity=?",
            [key("invalid-delete")],
            |r| r.get(0),
        )
        .unwrap();
    for n in 0..3 {
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (attempt, j) = issue(&mut store, &h, &private, 150 + n * 5);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.local_revision,
            revision
        );
        complete(&mut store, attempt, &j, 1, 4).unwrap();
        assert!(store.db.query_row("SELECT delete_rejections=? AND delete_decided_at=? AND pending_delete=? AND server_version=1 AND server_id IS NOT NULL AND (deleted_at_ms IS NOT NULL)=? FROM entity_cursors WHERE kind=4 AND identity=?",params![n+1,stamp,n<2,n==2,key("invalid-delete")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn a_pin_tombstone_conflict_retries_its_observed_base_without_recreating_the_row() {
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
        &[arrival(1, &pin("delete-conflict", "", "V", 100))],
    );
    let stamp = remove(&mut store, "delete-conflict", 231);
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        complete(&mut store, a, &j, 7, 2).unwrap(),
        publish::Progress::PullRequired
    );
    assert!(store.db.query_row("SELECT pending_delete=1 AND delete_decided_at=? AND local_claim IS NULL AND server_version=7 AND server_payload IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",params![stamp,key("delete-conflict")],|r|r.get::<_,bool>(0)).unwrap());
    finish(
        &mut store,
        &h,
        &private,
        &page(b"pin-delete-conflict", false, &[]),
    )
    .unwrap();
    let (a, retry) = issue(&mut store, &h, &private, 220);
    let sent = &retry.artifact.record().entries[0].snapshot;
    assert!(sent.deleted);
    assert_eq!(sent.base_server_version, 7);
    assert_eq!(
        sent.local_revision,
        j.artifact.record().entries[0].snapshot.local_revision
    );
    complete(&mut store, a, &retry, 8, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn cancelling_or_reviving_rejected_pin_deletion_resets_only_the_new_incarnations_counter() {
    for rounds in 1..=3u8 {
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
            &[arrival(1, &pin("delete-reset", "", "V", 100))],
        );
        if rounds == 3 {
            store.control.observe(i64::MAX).unwrap();
        }
        let stamp = remove(&mut store, "delete-reset", 231);
        for n in 0..rounds {
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 150 + n * 5);
            complete(&mut store, a, &j, 1, 4).unwrap();
        }
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(
                2,
                &pin(
                    "delete-reset",
                    "",
                    "V",
                    if rounds == 3 { 100 } else { stamp + 1 },
                ),
            )],
        );
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND pending_delete=0 AND deleted_at_ms IS NULL AND delete_rejections=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key("delete-reset")],|r|r.get::<_,bool>(0)).unwrap());
        remove(&mut store, "delete-reset", 232);
        let (a, j) = issue(&mut store, &h, &private, 220);
        complete(&mut store, a, &j, 2, 4).unwrap();
        assert!(store.db.query_row("SELECT pending_delete=1 AND delete_rejections=1 FROM entity_cursors WHERE kind=4 AND identity=?",[key("delete-reset")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn an_unknown_first_pin_create_ack_after_unpin_publishes_the_original_delete_next_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    claim_tests::create(&mut store, 2, true, 230);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, first) = issue(&mut store, &h, &private, 210);
    let lineage = phi_core::pin_identity::Key::decode(
        &first.artifact.record().entries[0].snapshot.key.identity,
    )
    .unwrap()
    .lineage()
    .to_owned();
    remove(&mut store, &lineage, 231);
    let revision = header(&store.db).unwrap().0;
    complete(&mut store, a, &first, 1, 1).unwrap();
    assert_eq!(store.db.query_row("SELECT count(*) FROM entity_cursors WHERE kind=4 AND pending_delete=1 AND local_claim IS NULL AND deleted_before_publish=0",[],|r|r.get::<_,i64>(0)).unwrap(),2);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, deleted) = issue(&mut store, &h, &private, 220);
    assert_eq!(deleted.artifact.record().entries.len(), 2);
    assert!(
        deleted
            .artifact
            .record()
            .entries
            .iter()
            .all(|e| e.snapshot.deleted
                && e.snapshot.local_revision == revision
                && e.snapshot.base_server_version == 1)
    );
    complete(&mut store, a, &deleted, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_tombstones_precede_live_work_across_the_25_entry_request_boundary() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let mut rows: Vec<_> = (0..26)
        .map(|i| arrival(1, &pin(&format!("z-delete-{i:02}"), "", "V", 100)))
        .collect();
    rows.push(arrival(1, &pin("aaa-live", "", "V", 100)));
    let h = drain(&mut store, &private, &proof, &rows);
    for i in 0..26 {
        let mut operation = [0xa4; 16];
        operation[15] = i;
        remove_operation(
            &mut store,
            &format!("z-delete-{i:02}"),
            OperationId::from_bytes(operation),
        );
    }
    edit(&mut store, "aaa-live", 230);
    for (op, count, deleted) in [(200, 25, true), (210, 1, true), (220, 1, false)] {
        let (a, j) = issue(&mut store, &h, &private, op);
        assert_eq!(j.artifact.record().entries.len(), count);
        assert!(
            j.artifact
                .record()
                .entries
                .iter()
                .all(|e| e.snapshot.deleted == deleted)
        );
        if !deleted {
            assert_eq!(
                j.artifact.record().entries[0].snapshot.key.identity,
                key("aaa-live")
            );
        }
        complete(&mut store, a, &j, 2, 1).unwrap();
    }
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([240; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_cold_unknown_pin_tombstone_settles_exact_bytes_while_new_scope_work_is_blocked() {
    for target in [phi_core::pins::Scope::Profile, phi_core::pins::Scope::Space] {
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
            &[arrival(1, &pin("delete-unknown", "", "V", 100))],
        );
        remove(&mut store, "delete-unknown", 231);
        let (a, original) = issue(&mut store, &h, &private, 210);
        let exact = a.body().to_vec();
        store.fail_sync_commit(a).unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &pin("delete-unknown", "", "V", 50000))],
        );
        assert!(store.db.query_row("SELECT local_claim IS NULL AND pending_delete=1 FROM entity_cursors WHERE kind=4 AND identity=?",[key("delete-unknown")],|r|r.get::<_,bool>(0)).unwrap());
        let pending = request_scope(&mut store, target);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert_eq!(a.body(), exact);
        assert_eq!(j.artifact.record(), original.artifact.record());
        complete(&mut store, a, &j, 2, 1).unwrap();
        assert!(matches!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([240; 16]),
                    &private
                )
                .unwrap(),
            Preparation::Blocked(publish::Block::PinScope)
        ));
        assert_eq!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending,
            Some(pending.clone())
        );
        cancel_scope(&mut store, &pending);
        drain(&mut store, &private, &proof, &[]);
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND server_version=3 AND pending_delete=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key("delete-unknown")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_tombstone_ack_conflict_and_terminal_invalid_share_the_exact_receipt_transaction() {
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
            app_scope(&mut store);
            drain(
                &mut store,
                &private,
                &proof,
                &[arrival(1, &pin("delete-atomic", "", "V", 100))],
            );
            remove(&mut store, "delete-atomic", 231);
            if code == 4 {
                for n in 0..2 {
                    let h = drain(&mut store, &private, &proof, &[]);
                    let (a, j) = issue(&mut store, &h, &private, 150 + n * 5);
                    complete(&mut store, a, &j, 1, 4).unwrap();
                }
            }
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 210);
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
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT pending_delete FROM entity_cursors WHERE kind=4 AND identity=?",
                            [key("delete-atomic")],
                            |r| r.get::<_, bool>(0)
                        )
                        .unwrap(),
                    code == 2
                );
            } else {
                assert_eq!(recovered.status, journal::Status::OutcomeUnknown);
                assert_eq!(f.scan(), before);
            }
        }
    }
}
