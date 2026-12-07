//! Versioned publication of a durable local survivor of a remote tombstone.
use super::*;

pub(super) fn death(id: &str, version: u64) -> Vec<u8> {
    entity(&key(id).tag().unwrap(), version, true, &[])
}

fn yield_one(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    drain(
        store,
        private,
        proof,
        &[arrival(1, &bookmark("yielded", "", false, 100))],
    );
    rename(store, "yielded", 235);
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(b"yielded-death", false, &[death("yielded", 2)]),
    )
    .unwrap();
    h
}

#[test]
fn yielded_bookmark_revives_from_its_exact_tombstone_after_restart_and_preserves_later_intent() {
    for later in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &bookmark("yielded", "", false, 100))],
        );
        let row = local(&store.db, "yielded");
        let created: TimestampValue = store
            .db
            .query_row(
                "SELECT created_at FROM tab_rows WHERE local_id=?",
                [&row],
                |r| r.get(0),
            )
            .unwrap();
        rename(&mut store, "yielded", 235);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"yielded-death", false, &[death("yielded", 2)]),
        )
        .unwrap();
        assert!(store.db.query_row("SELECT server_version=2 AND deleted_at_ms IS NOT NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NOT NULL AND local_claim=? FROM entity_cursors WHERE kind=3 AND identity=CAST('yielded' AS BLOB)",[&row],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert_eq!(j.artifact.record().entries.len(), 1);
        let s = &j.artifact.record().entries[0].snapshot;
        assert_eq!(s.key, key("yielded"));
        assert_eq!(s.base_server_version, 2);
        assert_eq!(
            s.base_server_id,
            Some(format!("server-{}", key("yielded").tag().unwrap()))
        );
        let Some(EntityKind::Bookmark(b)) = PhiEntity::decode(s.projection.as_ref().unwrap())
            .unwrap()
            .kind
        else {
            panic!()
        };
        assert_eq!(value(&b.title).str(), "local title 235");
        let exact = a.body().to_vec();
        drop(a);
        if later == 1 {
            rename(&mut store, "yielded", 236);
        }
        if later == 2 {
            remove(&mut store, "yielded");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, recovered) = issue(&mut store, &h, &private, 225);
        assert_eq!(a.body(), exact);
        assert_eq!(recovered.artifact.record(), j.artifact.record());
        complete(&mut store, a, &recovered, 3, 1).unwrap();
        assert!(store.db.query_row("SELECT server_version=3 AND deleted_at_ms IS NULL AND server_payload=? AND reconciled_payload=? AND pending_delete=? FROM entity_cursors WHERE kind=3 AND identity=CAST('yielded' AS BLOB)",params![s.projection,s.projection,later==2],|r|r.get::<_,bool>(0)).unwrap());
        if later == 2 {
            assert!(
                !store
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                        [&row],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        } else {
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT created_at FROM tab_rows WHERE local_id=?",
                        [&row],
                        |r| r.get::<_, TimestampValue>(0)
                    )
                    .unwrap(),
                created
            );
            let expected = if later == 1 {
                "local title 236"
            } else {
                "local title 235"
            };
            assert_eq!(
                store
                    .db
                    .query_row("SELECT title FROM tab_rows WHERE local_id=?", [&row], |r| r
                        .get::<_, String>(0))
                    .unwrap(),
                expected
            );
            if later == 1 {
                let pending:Vec<u8> = store.db.query_row("SELECT pending_outbound FROM entity_cursors WHERE kind=3 AND identity=CAST('yielded' AS BLOB)",[],|r|r.get(0)).unwrap();
                let Some(EntityKind::Bookmark(b)) = PhiEntity::decode(&pending).unwrap().kind
                else {
                    panic!()
                };
                assert_eq!(value(&b.title).str(), expected);
            }
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn yielded_bookmark_rejection_preserves_original_death_proof_and_waits_for_a_current_server_base() {
    for code in [2, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &bookmark("yielded", "", false, 100))],
        );
        rename(&mut store, "yielded", 235);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"yielded-death", false, &[death("yielded", 2)]),
        )
        .unwrap();
        let (a, j) = issue(&mut store, &h, &private, 220);
        assert_eq!(
            complete(&mut store, a, &j, 3, code).unwrap(),
            if code == 2 {
                publish::Progress::PullRequired
            } else {
                publish::Progress::RetryLater
            }
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let version:i64 = store.db.query_row("SELECT server_version FROM entity_cursors WHERE kind=3 AND identity=CAST('yielded' AS BLOB)",[],|r|r.get(0)).unwrap();
        assert_eq!(version, if code == 2 { 3 } else { 0 });
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND deleted_at_ms IS NOT NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('yielded' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
        assert!(store.db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=2 AND reason=5 AND disposition=7)",[key("yielded").tag().unwrap()],|r|r.get::<_,bool>(0)).unwrap());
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
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"current-death", false, &[death("yielded", 4)]),
        )
        .unwrap();
        let (a, j) = issue(&mut store, &h, &private, 230);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.base_server_version,
            4
        );
        complete(&mut store, a, &j, 5, 1).unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert!(store.db.query_row("SELECT deleted_at_ms IS NULL AND server_version=5 AND local_claim IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('yielded' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    }
}

#[test]
fn yielded_bookmark_outcomes_and_original_death_reopen_atomically_at_every_receipt_boundary() {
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
            let h = yield_one(&mut store, &private, &proof);
            let (a, j) = issue(&mut store, &h, &private, 220);
            let before = f.scan();
            store.failure = Some(failure);
            assert!(
                complete(&mut store, a, &j, 3, code).is_err(),
                "{code}/{failure:?}"
            );
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            let restored = journal::read(&store.db, j.artifact.record().context.batch)
                .unwrap()
                .unwrap();
            assert_eq!(restored.artifact.record(), j.artifact.record());
            if failure == Failure::Commit {
                assert_eq!(restored.status, journal::Status::Processed);
                assert!(snapshot(&store.db, &key("yielded")).unwrap().is_none());
                assert_eq!(store.db.query_row("SELECT deleted_at_ms IS NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('yielded' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap(),code==1);
            } else {
                assert_eq!(restored.status, journal::Status::OutcomeUnknown);
                assert_eq!(f.scan(), before, "{code}/{failure:?}");
            }
        }
    }
}

#[test]
fn yielded_bookmark_rejected_revival_requires_the_exact_original_death_and_receipt() {
    for code in [2, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = yield_one(&mut store, &private, &proof);
        let (a, j) = issue(&mut store, &h, &private, 220);
        complete(&mut store, a, &j, 3, code).unwrap();
        rename(&mut store, "yielded", 236);
        sync::validate(&store.db).unwrap();
        for sql in [
            "DELETE FROM unreadable_arrivals WHERE tag_hash=?",
            "UPDATE unreadable_arrivals SET disposition=0 WHERE tag_hash=?",
            "UPDATE unreadable_arrivals SET birthday='other-birthday' WHERE tag_hash=?",
            "UPDATE entity_cursors SET server_version=server_version+1,server_id=coalesce(server_id,'forged-server') WHERE kind=3 AND identity=CAST('yielded' AS BLOB) AND ? IS NOT NULL",
            "UPDATE prepared_batches SET enrollment_epoch=enrollment_epoch+1 WHERE ? IS NOT NULL",
            "UPDATE prepared_commits SET local_claim='another-row' WHERE kind=3 AND ? IS NOT NULL",
            "DELETE FROM prepared_batches WHERE ? IS NOT NULL",
        ] {
            store.db.execute_batch("SAVEPOINT damaged_proof").unwrap();
            store
                .db
                .execute(sql, [key("yielded").tag().unwrap()])
                .unwrap();
            assert!(sync::validate(&store.db).is_err(), "{code}/{sql}");
            store
                .db
                .execute_batch("ROLLBACK TO damaged_proof; RELEASE damaged_proof")
                .unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn yielded_bookmark_rejection_then_new_live_input_keeps_later_local_edit() {
    for code in [2, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = yield_one(&mut store, &private, &proof);
        let (a, j) = issue(&mut store, &h, &private, 220);
        complete(&mut store, a, &j, 3, code).unwrap();
        rename(&mut store, "yielded", 236);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"new-live",
                false,
                &[arrival(4, &bookmark("yielded", "", false, 101))],
            ),
        )
        .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT title FROM tab_rows WHERE sync_uuid=CAST('yielded' AS BLOB)",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "local title 236"
        );
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = issue(&mut store, &h, &private, 230);
        assert_eq!(
            j.artifact.record().entries[0].snapshot.base_server_version,
            4
        );
        complete(&mut store, a, &j, 5, 1).unwrap();
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn yielded_bookmark_parent_must_be_confirmed_before_its_yielded_child() {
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
            arrival(1, &bookmark("z-parent", "", true, 100)),
            arrival(1, &bookmark("a-child", "z-parent", false, 100)),
        ],
    );
    rename(&mut store, "z-parent", 235);
    rename(&mut store, "a-child", 236);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"both-deaths",
            false,
            &[death("a-child", 2), death("z-parent", 2)],
        ),
    )
    .unwrap();
    assert!(snapshot(&store.db, &key("a-child")).unwrap().is_none());
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("z-parent"));
    complete(&mut store, a, &j, 3, 1).unwrap();
    let (a, j) = issue(&mut store, &h, &private, 225);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert_eq!(j.artifact.record().entries[0].snapshot.key, key("a-child"));
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        2
    );
    complete(&mut store, a, &j, 3, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
