//! Actual completion-time retention, distinct from row deletion and owner purge.
use super::*;
use phi_core::sync::space_deletion::RETENTION_MS;

fn count(store: &Store<'_, '_>, id: &str) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM entity_cursors WHERE kind=4 AND identity=?",
            [key(id)],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn pin_cursor_expiry_keeps_exact_death_history_without_recreating_a_cursor() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let raw = pin("expired-pin", "", "V", 100);
    drain(&mut store, &private, &proof, &[arrival(1, &raw)]);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[deletion_tests::death("expired-pin", 2)],
    );
    let deleted: i64 = store
        .db
        .query_row(
            "SELECT deleted_at_ms FROM entity_cursors WHERE kind=4 AND identity=?",
            [key("expired-pin")],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        store
            .sweep_sync_pin_cursor_retention(store.token(), &h, deleted + RETENTION_MS)
            .unwrap()
            .expired,
        0
    );
    let h = drain(&mut store, &private, &proof, &[]);
    let p = store
        .sweep_sync_pin_cursor_retention(store.token(), &h, deleted + RETENTION_MS + 1)
        .unwrap();
    assert_eq!((p.examined, p.expired, p.deferred), (1, 1, 0));
    assert_eq!(count(&store, "expired-pin"), 0);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    for entries in [
        vec![],
        vec![arrival(1, &raw)],
        vec![deletion_tests::death("expired-pin", 2)],
        vec![deletion_tests::death("expired-pin", 3)],
        vec![arrival(2, &raw)],
        vec![],
    ] {
        drain(&mut store, &private, &proof, &entries);
        assert_eq!(count(&store, "expired-pin"), 0);
    }
    drain(&mut store, &private, &proof, &[arrival(4, &raw)]);
    assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND server_version=4 AND server_payload=? AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",params![raw,key("expired-pin")],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

fn unpin(store: &mut Store<'_, '_>, id: &str, operation: u8) {
    let request = Request {
        store: store.token().store,
        operation: OperationId::from_bytes([operation; 16]),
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
}
fn expiry_time(store: &Store<'_, '_>, id: &str) -> i64 {
    let deleted: i64 = store
        .db
        .query_row(
            "SELECT deleted_at_ms FROM entity_cursors WHERE kind=4 AND identity=?",
            [key(id)],
            |r| r.get(0),
        )
        .unwrap();
    deleted + RETENTION_MS + 1
}
fn remote_terminal(
    store: &mut Store<'_, '_>,
) -> (DevicePrivateKey, DeviceAuthorization, sync::Handle) {
    let (private, proof) = paired(store);
    app_scope(store);
    drain(
        store,
        &private,
        &proof,
        &[arrival(1, &pin("expired-pin", "", "V", 100))],
    );
    let h = drain(
        store,
        &private,
        &proof,
        &[deletion_tests::death("expired-pin", 2)],
    );
    (private, proof, h)
}
#[test]
fn pin_cursor_expiry_preserves_original_ack_and_b8_history_across_later_incarnations() {
    for invalid in [false, true] {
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
            &[arrival(1, &pin("expired-pin", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        unpin(&mut store, "expired-pin", 230);
        for i in 0..if invalid { 3 } else { 1 } {
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 210 + i * 3);
            complete(
                &mut store,
                a,
                &j,
                if invalid { 0 } else { 2 },
                if invalid { 4 } else { 1 },
            )
            .unwrap();
        }
        let h = drain(&mut store, &private, &proof, &[]);
        let wall = expiry_time(&store, "expired-pin");
        assert_eq!(
            store
                .sweep_sync_pin_cursor_retention(store.token(), &h, wall)
                .unwrap()
                .expired,
            1
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(&mut store, &private, &proof, &[]);
        assert_eq!(count(&store, "expired-pin"), 0);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &pin("expired-pin", "", "V", 200))],
        );
        assert_eq!(count(&store, "expired-pin"), 1);
        unpin(&mut store, "expired-pin", 231);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 220);
        complete(&mut store, a, &j, 4, 1).unwrap();
        let h = drain(&mut store, &private, &proof, &[]);
        let wall = expiry_time(&store, "expired-pin");
        assert_eq!(
            store
                .sweep_sync_pin_cursor_retention(store.token(), &h, wall)
                .unwrap()
                .expired,
            1
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &pin("expired-pin", "", "V", 200))],
        );
        assert_eq!(count(&store, "expired-pin"), 0);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(5, &pin("expired-pin", "", "V", 300))],
        );
        assert!(store.db.query_row("SELECT server_version=5 AND local_claim IS NOT NULL AND delete_rejections=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key("expired-pin")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn pin_cursor_expiry_capture_removal_and_commit_failures_reopen_one_complete_state() {
    for failure in [
        Failure::SyncPinCursorRetention(0),
        Failure::SyncPinCursorRetention(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, _, h) = remote_terminal(&mut store);
        let wall = expiry_time(&store, "expired-pin");
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .sweep_sync_pin_cursor_retention(store.token(), &h, wall)
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit {
            assert_eq!(count(&store, "expired-pin"), 0)
        } else {
            assert_eq!(f.scan(), before, "{failure:?}")
        }
    }
}
#[test]
fn pin_cursor_expiry_missing_or_corrupted_history_refuses_mount_without_rewriting() {
    for change in [
        "DELETE FROM lifecycle_journals WHERE kind=28",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=28",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=28",
        "UPDATE lifecycle_journals SET enrollment_epoch=enrollment_epoch+1 WHERE kind=28",
        "UPDATE lifecycle_journals SET stage=0 WHERE kind=28",
        "UPDATE lifecycle_journals SET target_identity=x'00' WHERE kind=28",
        "UPDATE lifecycle_journals SET evidence=x'00' WHERE kind=28",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_, _, h) = remote_terminal(&mut store);
        let wall = expiry_time(&store, "expired-pin");
        store
            .sweep_sync_pin_cursor_retention(store.token(), &h, wall)
            .unwrap();
        drop(store);
        f.connection().execute_batch(change).unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before, "{change}");
    }
}
#[test]
fn pin_cursor_expiry_cleanup_keeps_history_without_old_enrollment_authority() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (_, _, h) = remote_terminal(&mut store);
    let wall = expiry_time(&store, "expired-pin");
    store
        .sweep_sync_pin_cursor_retention(store.token(), &h, wall)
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
    store.failure = Some(Failure::Commit);
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), op),
        Err(Error::CommitOutcomeUnknown)
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=28",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(
        crate::data::pins::expiry::retained_keys(&store.db)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn pin_cursor_expiry_is_bounded_and_finishes_once_per_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let live: Vec<_> = (0..51)
        .map(|n| arrival(1, &pin(&format!("expiry-{n:03}"), "", "V", 100)))
        .collect();
    drain(&mut store, &private, &proof, &live);
    let deaths: Vec<_> = (0..51)
        .map(|n| deletion_tests::death(&format!("expiry-{n:03}"), 2))
        .collect();
    let h = drain(&mut store, &private, &proof, &deaths);
    for (expired, more) in [(25, true), (25, true), (1, false)] {
        let p = store
            .sweep_sync_pin_cursor_retention(store.token(), &h, i64::MAX)
            .unwrap();
        assert_eq!(
            (p.examined, p.expired, p.deferred, p.more),
            (expired, expired, 0, more)
        );
    }
    let before = f.scan();
    assert_eq!(
        store
            .sweep_sync_pin_cursor_retention(store.token(), &h, i64::MAX)
            .unwrap(),
        sync::PinCursorRetentionProgress::default()
    );
    assert_eq!(f.scan(), before);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=28",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        51
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn pin_cursor_expiry_retains_missing_association_actual_redelivery_semantics() {
    for version in [1, 2] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let raw = pin("expired-pin", "", "V", 100);
        let first = arrival(1, &raw);
        let h = drain(&mut store, &private, &proof, std::slice::from_ref(&first));
        claim_tests::settle_empty(&mut store, &h, &private);
        edit(&mut store, "expired-pin", 230);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 210);
        complete(&mut store, a, &j, 0, 4).unwrap();
        unpin(&mut store, "expired-pin", 231);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let wall = expiry_time(&store, "expired-pin");
        assert_eq!(
            store
                .sweep_sync_pin_cursor_retention(store.token(), &h, wall)
                .unwrap()
                .expired,
            1
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        drain(&mut store, &private, &proof, &[]);
        assert_eq!(count(&store, "expired-pin"), 0);
        drain(
            &mut store,
            &private,
            &proof,
            &[if version == 1 {
                first.clone()
            } else {
                arrival(version, &raw)
            }],
        );
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND server_version=? AND server_payload=? AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",params![i64::try_from(version).unwrap(),raw,key("expired-pin")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
#[test]
fn pin_cursor_expiry_retains_prepared_and_unknown_first_reservations_until_real_settlement() {
    for reserved in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        let local = claim_tests::create(&mut store, 1, false, 230).remove(0);
        let lineage: Vec<u8> = store
            .db
            .query_row(
                "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
                [local.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        let lineage = String::from_utf8(lineage).unwrap();
        let mut exact = None;
        if reserved > 0 {
            let h = drain(&mut store, &private, &proof, &[]);
            if reserved == 1 {
                assert!(matches!(
                    store
                        .prepare_sync_next(
                            store.token(),
                            &h,
                            OperationId::from_bytes([210; 16]),
                            &private
                        )
                        .unwrap(),
                    Preparation::Ready(_)
                ));
            } else {
                let (a, _) = issue(&mut store, &h, &private, 210);
                exact = Some(a.body().to_vec());
                drop(a);
            }
            store
                .end_sync_round(store.token(), &h, store.sync_session.observed_time())
                .unwrap();
        }
        let request = Request {
            store: store.token().store,
            operation: OperationId::from_bytes([231; 16]),
            expected_revision: None,
            command: Command::DeletePin(phi_core::pins::Delete {
                only_this_pane: false,
                id: local,
                owner: phi_core::pins::Owner::App,
                scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            }),
        };
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let h = drain(&mut store, &private, &proof, &[]);
        let p = store
            .sweep_sync_pin_cursor_retention(store.token(), &h, i64::MAX)
            .unwrap();
        assert_eq!(
            (p.expired, p.deferred),
            if reserved == 0 { (1, 0) } else { (0, 1) }
        );
        if reserved == 1 {
            claim_tests::settle_empty(&mut store, &h, &private)
        }
        if reserved == 2 {
            let (a, j) = issue(&mut store, &h, &private, 220);
            assert_eq!(Some(a.body().to_vec()), exact);
            complete(&mut store, a, &j, 1, 1).unwrap();
            let h = drain(&mut store, &private, &proof, &[]);
            let (a, j) = issue(&mut store, &h, &private, 225);
            assert!(j.artifact.record().entries[0].snapshot.deleted);
            complete(&mut store, a, &j, 2, 1).unwrap();
        }
        if reserved > 0 {
            let h = drain(&mut store, &private, &proof, &[]);
            assert_eq!(
                store
                    .sweep_sync_pin_cursor_retention(store.token(), &h, i64::MAX)
                    .unwrap()
                    .expired,
                1
            );
        }
        assert_eq!(count(&store, &lineage), 0);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_cursor_expiry_preserves_dead_owner_history_through_later_death_and_old_contradiction() {
    use super::super::orphan_tests::{hide, owned, space, space_scope};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    space_scope(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"space", true, &[arrival(1, &space())]),
    )
    .unwrap();
    hide(&mut store, &h, &private);
    let raw = owned("expired-orphan", PinOwner::Space("dying-space".into()));
    let key = phi_core::sync::prepared::EntityKey::from_payload(&raw).unwrap();
    let first = arrival(1, &raw);
    let h = drain(&mut store, &private, &proof, std::slice::from_ref(&first));
    assert_eq!(
        store
            .sweep_sync_pin_cursor_retention(store.token(), &h, i64::MAX)
            .unwrap()
            .expired,
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    for entries in [vec![], vec![first]] {
        drain(&mut store, &private, &proof, &entries);
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4)",
                    [],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
    }
    let h = drain(&mut store, &private, &proof, &[arrival(2, &raw)]);
    assert_eq!(
        store
            .sweep_sync_pin_cursor_retention(store.token(), &h, i64::MAX)
            .unwrap()
            .expired,
        1
    );
    for version in [3, 1] {
        drain(
            &mut store,
            &private,
            &proof,
            &[entity(&key.tag().unwrap(), version, true, &[])],
        );
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4)",
                    [],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
    }
    drain(&mut store, &private, &proof, &[arrival(4, &raw)]);
    assert!(store.db.query_row("SELECT server_version=4 AND local_claim IS NULL AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[&key.identity],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pin_cursor_expiry_defers_yielded_rows_and_changed_round_scope() {
    for yielded in [false, true] {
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
            &[arrival(1, &pin("expired-pin", "", "V", 100))],
        );
        if yielded {
            edit(&mut store, "expired-pin", 230)
        }
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[deletion_tests::death("expired-pin", 2)],
        );
        if !yielded {
            store
                .commit_lifecycle(|db| {
                    db.execute("UPDATE data_settings SET desired_pin_scope=1", [])?;
                    Ok(())
                })
                .unwrap();
        }
        let p = store
            .sweep_sync_pin_cursor_retention(store.token(), &h, i64::MAX)
            .unwrap();
        assert_eq!((p.expired, p.deferred), (0, 1));
        assert_eq!(count(&store, "expired-pin"), 1);
        if !yielded {
            store
                .commit_lifecycle(|db| {
                    db.execute("UPDATE data_settings SET desired_pin_scope=0", [])?;
                    Ok(())
                })
                .unwrap();
            let h = drain(&mut store, &private, &proof, &[]);
            assert_eq!(
                store
                    .sweep_sync_pin_cursor_retention(store.token(), &h, i64::MAX)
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
fn pin_cursor_expiry_repeated_death_page_writes_and_marker_recover_together() {
    let mut visited = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..12).map(Failure::SyncPin))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, h) = remote_terminal(&mut store);
        store
            .sweep_sync_pin_cursor_retention(store.token(), &h, i64::MAX)
            .unwrap();
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(
                b"retired-pin-page",
                false,
                &[deletion_tests::death("expired-pin", 3)],
            ),
        );
        let exhausted = matches!(failure, Failure::SyncPin(_)) && result.is_ok();
        assert!(result.is_err() || exhausted, "{failure:?}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(count(&store, "expired-pin"), 0);
        if failure == Failure::Commit || exhausted {
            assert_eq!(
                store
                    .sync_state(store.token())
                    .unwrap()
                    .unwrap()
                    .marker
                    .as_deref(),
                Some(b"retired-pin-page".as_slice())
            );
            assert!(store.db.query_row("SELECT disposition=7 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=3",[phi_core::sync::prepared::EntityKey{kind:Kind::Pin,identity:key("expired-pin")}.tag().unwrap()],|r|r.get::<_,bool>(0)).unwrap());
        } else {
            assert_eq!(f.scan(), before, "{failure:?}")
        }
        if exhausted {
            assert!(visited >= 3);
            return;
        }
        if matches!(failure, Failure::SyncPin(_)) {
            visited += 1
        }
    }
    panic!("retired death callbacks did not finish");
}
