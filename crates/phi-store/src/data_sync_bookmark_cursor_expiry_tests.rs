use super::*;
use phi_core::sync::space_deletion::RETENTION_MS;

fn cursors(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM entity_cursors WHERE kind=3 AND identity=CAST('expired' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn bookmark_cursor_expiry_uses_strict_completion_age_and_new_live_data_can_return() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("expired", "", false, 100))],
    );
    remove(&mut store, "expired");
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 210);
    complete(&mut store, a, &j, 2, 1).unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    assert_eq!(
        store
            .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1000 + RETENTION_MS)
            .unwrap()
            .expired,
        0
    );
    let h = drain(&mut store, &private, &proof, &[]);
    let progress = store
        .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!(
        (progress.examined, progress.expired, progress.deferred),
        (1, 1, 0)
    );
    assert_eq!(cursors(&store), 0);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let tag = key("expired").tag().unwrap();
    for entries in [vec![entity(&tag, 2, true, &[])], vec![]] {
        drain(&mut store, &private, &proof, &entries);
        assert_eq!(cursors(&store), 0);
    }
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &bookmark("expired", "", false, 200))],
    );
    assert_eq!(cursors(&store), 1);
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND deleted_at_ms IS NULL AND server_version=3 FROM entity_cursors WHERE kind=3 AND identity=CAST('expired' AS BLOB)", [], |r| r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_cursor_expiry_keeps_three_rejection_witnesses_for_the_pending_parent() {
    expired_child(false);
    expired_child(true);
}
fn expired_child(remote_deleted: bool) {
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
            arrival(1, &bookmark("expired", "parent", false, 100)),
        ],
    );
    remove(&mut store, "parent");
    for op in [160, 165, 170] {
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, op);
        assert_eq!(j.artifact.record().entries[0].snapshot.key, key("expired"));
        complete(&mut store, a, &j, 0, 4).unwrap();
    }
    let h = drain(&mut store, &private, &proof, &[]);
    let p = store
        .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!((p.examined, p.expired, p.deferred), (1, 1, 0));
    assert_eq!(cursors(&store), 0);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let entries = if remote_deleted {
        vec![entity(&key("expired").tag().unwrap(), 2, true, &[])]
    } else {
        vec![]
    };
    let h = drain(&mut store, &private, &proof, &entries);
    let (a, j) = issue(&mut store, &h, &private, 180);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("parent"));
    let report = store
        .bookmark_deletion_warnings(store.token(), None)
        .unwrap();
    assert_eq!(report.warnings.len(), usize::from(!remote_deleted));
    if !remote_deleted {
        assert_eq!(report.warnings[0].rejected_descendants, 1);
    }
    complete(&mut store, a, &j, 2, 1).unwrap();
    assert_eq!(cursors(&store), 0);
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
                "SELECT count(*) FROM lifecycle_journals WHERE kind=22",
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

#[test]
fn bookmark_cursor_expiry_new_incarnation_supersedes_old_dead_owner_history() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    orphan_tests::dead_space(&mut store, &private, &proof);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(
            1,
            &orphan_tests::owned("expired", "", "dying-space", true),
        )],
    );
    assert_eq!(
        store
            .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .expired,
        1
    );
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &bookmark("expired", "", true, 200))],
    );
    remove(&mut store, "expired");
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = issue(&mut store, &h, &private, 210);
    complete(&mut store, a, &j, 3, 1).unwrap();
    let h = drain(&mut store, &private, &proof, &[]);
    assert_eq!(
        store
            .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .expired,
        1
    );
    assert_eq!(cursors(&store), 0);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(4, &bookmark("expired", "", true, 300))],
    );
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND server_version=4 AND owner_uuid=CAST('default-space' AS BLOB) FROM entity_cursors WHERE kind=3 AND identity=CAST('expired' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

fn remote_death(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) {
    drain(
        store,
        private,
        proof,
        &[arrival(1, &bookmark("expired", "", false, 100))],
    );
    drain(
        store,
        private,
        proof,
        &[entity(&key("expired").tag().unwrap(), 2, true, &[])],
    );
}

#[test]
fn bookmark_cursor_expiry_proof_and_removal_commit_or_reopen_together() {
    for failure in [
        Failure::SyncBookmarkCursorRetention(0),
        Failure::SyncBookmarkCursorRetention(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        remote_death(&mut store, &private, &proof);
        let h = drain(&mut store, &private, &proof, &[]);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let records: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=22",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            (cursors(&store), records),
            if failure == Failure::Commit {
                (0, 1)
            } else {
                (1, 0)
            },
            "{failure:?}"
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
            let proof = fresh(&mut store, &private);
            let h = drain(&mut store, &private, &proof, &[]);
            assert_eq!(
                store
                    .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
                    .unwrap()
                    .expired,
                1
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_cursor_expiry_missing_or_damaged_evidence_refuses_mount_without_rewrite() {
    for sql in [
        "DELETE FROM lifecycle_journals WHERE kind=22",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=22",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=22",
        "UPDATE lifecycle_journals SET target_identity=CAST('other' AS BLOB) WHERE kind=22",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence||x'00' AS BLOB) WHERE kind=22",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        remote_death(&mut store, &private, &proof);
        let h = drain(&mut store, &private, &proof, &[]);
        assert_eq!(
            store
                .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
                .unwrap()
                .expired,
            1
        );
        drop(store);
        f.connection().execute(sql, []).unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before, "{sql}");
    }
}

#[test]
fn bookmark_cursor_expiry_bounds_each_transaction_and_finishes_once_per_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let ids: Vec<_> = (0..28).map(|n| format!("retired-{n:02}")).collect();
    drain(
        &mut store,
        &private,
        &proof,
        &ids.iter()
            .map(|id| arrival(1, &bookmark(id, "", false, 100)))
            .collect::<Vec<_>>(),
    );
    let h = drain(
        &mut store,
        &private,
        &proof,
        &ids.iter()
            .map(|id| entity(&key(id).tag().unwrap(), 2, true, &[]))
            .collect::<Vec<_>>(),
    );
    let first = store
        .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!((first.examined, first.expired, first.more), (25, 25, true));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = drain(&mut store, &private, &proof, &[]);
    let rest = store
        .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!((rest.examined, rest.expired, rest.more), (3, 3, false));
    let before = f.scan();
    let again = store
        .sweep_sync_bookmark_cursor_retention(store.token(), &h, i64::MAX)
        .unwrap();
    assert_eq!(again, Default::default());
    assert_eq!(f.scan(), before);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=22",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        28
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_cursor_expiry_defers_unsent_and_unknown_creates_until_their_real_outcome() {
    for unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let row = claim_tests::create_distinct(&mut store, 150);
        let mut h = drain(&mut store, &private, &proof, &[]);
        let (prepared, j) = claim_tests::initial_preparation(&mut store, &h, &private);
        assert_eq!(
            j.artifact.record().entries[0]
                .snapshot
                .local_claim
                .as_deref(),
            Some(row.as_str())
        );
        let id = String::from_utf8(j.artifact.record().entries[0].snapshot.key.identity.clone())
            .unwrap();
        if unknown {
            let attempt = store
                .issue_sync_commit(store.token(), prepared, &private)
                .unwrap();
            store.fail_sync_commit(attempt).unwrap();
            h = drain(&mut store, &private, &proof, &[]);
        } else {
            drop(prepared);
        }
        remove(&mut store, &id);
        let before:(i64,bool,Option<i64>)=store.db.query_row("SELECT delete_decided_at,deleted_before_publish,deleted_at_ms FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        let p = store
            .sweep_sync_bookmark_cursor_retention(store.token(), &h, i64::MAX)
            .unwrap();
        assert_eq!((p.examined, p.expired, p.deferred), (1, 0, 1));
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=22",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert!(
            store
                .db
                .query_row(
                    "SELECT deleted_before_publish FROM entity_cursors WHERE kind=3 AND identity=?",
                    [id.as_bytes()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        // The scan transaction may advance its receipt sequence, but no local
        // decision, request or cursor can disappear while transport is retained.
        assert_eq!(
            j.artifact.record(),
            journal::read(&store.db, j.artifact.record().context.batch)
                .unwrap()
                .unwrap()
                .artifact
                .record()
        );
        let after:(i64,bool,Option<i64>)=store.db.query_row("SELECT delete_decided_at,deleted_before_publish,deleted_at_ms FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(after, before);
        if unknown {
            let (attempt, recovered) = issue(&mut store, &h, &private, 230);
            assert_eq!(recovered.artifact.record(), j.artifact.record());
            complete(&mut store, attempt, &recovered, 1, 1).unwrap();
            let h = drain(&mut store, &private, &proof, &[]);
            assert_eq!(
                store
                    .sweep_sync_bookmark_cursor_retention(store.token(), &h, i64::MAX)
                    .unwrap()
                    .expired,
                0
            );
            let (a, deleted) = issue(&mut store, &h, &private, 235);
            assert!(deleted.artifact.record().entries[0].snapshot.deleted);
            complete(&mut store, a, &deleted, 2, 1).unwrap();
        } else {
            assert!(matches!(
                store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([230; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::NoChange
            ));
        }
        let h = drain(&mut store, &private, &proof, &[]);
        assert_eq!(
            store
                .sweep_sync_bookmark_cursor_retention(store.token(), &h, i64::MAX)
                .unwrap()
                .expired,
            1
        );
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=3 AND identity=?)",
                    [id.as_bytes()],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_cursor_expiry_preserves_yielded_rows_and_newer_parked_arrivals() {
    for yielded in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &bookmark("expired", "", false, 100))],
        );
        if yielded {
            rename(&mut store, "expired", 150);
        }
        let mut h = drain(
            &mut store,
            &private,
            &proof,
            &[entity(&key("expired").tag().unwrap(), 2, true, &[])],
        );
        if !yielded {
            h = drain(
                &mut store,
                &private,
                &proof,
                &[arrival(
                    3,
                    &bookmark("expired", "missing-parent", false, 300),
                )],
            );
        }
        let before = cursor(&store.db, "expired");
        let p = store
            .sweep_sync_bookmark_cursor_retention(store.token(), &h, i64::MAX)
            .unwrap();
        assert_eq!((p.examined, p.expired, p.deferred), (1, 0, 1));
        assert_eq!(cursor(&store.db, "expired"), before);
        assert_eq!(store.db.query_row("SELECT local_claim IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('expired' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap(),yielded);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_cursor_expiry_rejected_identity_can_park_newer_input_before_reconstruction() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("expired", "", false, 100))],
    );
    remove(&mut store, "expired");
    for op in [160, 165, 170] {
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, op);
        complete(&mut store, a, &j, 0, 4).unwrap();
    }
    let h = drain(&mut store, &private, &proof, &[]);
    assert_eq!(
        store
            .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .expired,
        1
    );
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &bookmark("expired", "later-parent", false, 300))],
    );
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL AND local_claim IS NULL AND delete_rejections=3 FROM entity_cursors WHERE kind=3 AND identity=CAST('expired' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &bookmark("later-parent", "", true, 300))],
    );
    assert!(store.db.query_row("SELECT pending_inbound IS NULL AND local_claim IS NOT NULL AND delete_rejections=0 AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('expired' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_cursor_expiry_older_capture_cannot_override_a_newer_dead_owner_disposition() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    remote_death(&mut store, &private, &proof);
    let h = drain(&mut store, &private, &proof, &[]);
    assert_eq!(
        store
            .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .expired,
        1
    );
    orphan_tests::dead_space(&mut store, &private, &proof);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(
            3,
            &orphan_tests::owned("expired", "", "dying-space", true),
        )],
    );
    assert_eq!(
        store
            .sweep_sync_space_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .purged,
        1
    );
    assert_eq!(cursors(&store), 0);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(
            1,
            &orphan_tests::owned("late-child", "expired", "default-space", false),
        )],
    );
    assert!(store.db.query_row("SELECT deleted_at_ms IS NOT NULL AND owner_uuid=CAST('dying-space' AS BLOB) AND pending_inbound IS NULL AND local_claim IS NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('late-child' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(4, &bookmark("expired", "", true, 400))],
    );
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND owner_uuid=CAST('default-space' AS BLOB) FROM entity_cursors WHERE kind=3 AND identity=CAST('expired' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_cursor_expiry_repeated_death_and_parked_rejection_reopen_as_whole_pages() {
    for rejected in [false, true] {
        let mut reached = 0;
        for failure in [
            Failure::SyncPage(0),
            Failure::SyncPage(1),
            Failure::Row,
            Failure::Sequence,
            Failure::Commit,
        ]
        .into_iter()
        .chain((0..16).map(Failure::SyncBookmark))
        {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            if rejected {
                drain(
                    &mut store,
                    &private,
                    &proof,
                    &[arrival(1, &bookmark("expired", "", false, 100))],
                );
                remove(&mut store, "expired");
                for op in [160, 165, 170] {
                    let h = drain(&mut store, &private, &proof, &[]);
                    let (a, j) = issue(&mut store, &h, &private, op);
                    complete(&mut store, a, &j, 0, 4).unwrap();
                }
            } else {
                remote_death(&mut store, &private, &proof);
            }
            let h = drain(&mut store, &private, &proof, &[]);
            assert_eq!(
                store
                    .sweep_sync_bookmark_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
                    .unwrap()
                    .expired,
                1
            );
            let h = begin(&mut store, &private, &proof);
            let before = f.scan();
            let entries = if rejected {
                vec![arrival(
                    2,
                    &bookmark("expired", "waiting-parent", false, 300),
                )]
            } else {
                vec![entity(&key("expired").tag().unwrap(), 2, true, &[])]
            };
            store.failure = Some(failure);
            let result = finish(
                &mut store,
                &h,
                &private,
                &page(b"expiry-page-atomic", false, &entries),
            );
            let exhausted = matches!(failure, Failure::SyncBookmark(_)) && result.is_ok();
            if !exhausted {
                assert_eq!(
                    result,
                    Err(if failure == Failure::Commit {
                        Error::CommitOutcomeUnknown
                    } else {
                        Error::Storage(None)
                    }),
                    "{rejected}/{failure:?}"
                );
            }
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            if exhausted || failure == Failure::Commit {
                assert_eq!(
                    store
                        .sync_state(store.token())
                        .unwrap()
                        .unwrap()
                        .marker
                        .as_deref(),
                    Some(b"expiry-page-atomic".as_slice())
                );
                if rejected {
                    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL AND delete_rejections=3 AND local_claim IS NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('expired' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
                } else {
                    assert_eq!(cursors(&store), 0);
                    assert_eq!(
                        store
                            .db
                            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                                .get::<_, i64>(0))
                            .unwrap(),
                        0
                    );
                }
            } else {
                assert_eq!(f.scan(), before, "{rejected}/{failure:?}");
            }
            if exhausted {
                break;
            }
            if matches!(failure, Failure::SyncBookmark(_)) {
                reached += 1;
            }
        }
        assert!(reached > 0 && reached < 16, "{rejected}/{reached}");
    }
}
