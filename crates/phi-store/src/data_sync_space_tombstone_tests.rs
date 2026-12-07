use super::*;
fn tombstone(id: &str, version: u64) -> Vec<u8> {
    let key = EntityKey::from_payload(&payload(id, "account-default", "", "V", 0)).unwrap();
    entity(&key.tag().unwrap(), version, true, &[])
}
fn pull(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    entries: &[Vec<u8>],
) {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"space-delete", false, entries)).unwrap();
}
type Deletion = (i64, bool, bool, Option<i64>, Option<String>);
fn deletion(store: &Store<'_, '_>, id: &str) -> Deletion {
    store.db.query_row("SELECT server_version,pending_tombstone,hidden,deleted_at_ms,local_claim FROM entity_cursors WHERE kind=2 AND identity=?", [id.as_bytes()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap()
}
#[test]
fn mapped_tombstone_parks_exact_raw_without_claiming_a_window_hide_or_losing_rows() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("s", "account-default", "Keep", "V", 10)],
    );
    let id = local(&store, "s");
    let original = cursor(&store, "s");
    pull(&mut store, &private, &proof, &[tombstone("s", 2)]);
    assert_eq!(
        deletion(&store, "s"),
        (1, true, false, None, Some(id.clone()))
    );
    assert_eq!(cursor(&store, "s"), original);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT visibility FROM spaces WHERE local_id=?",
                [&id],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition=7 AND server_version=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    pull(&mut store, &private, &proof, &[]);
    assert_eq!(deletion(&store, "s"), (1, true, false, None, Some(id)));
}

#[test]
fn default_first_arrival_keeps_original_tombstone_when_cursor_has_no_server_baseline() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let date = TimestampValue(phi_core::timestamp::LocalTimestamp::from_unix_milliseconds(
        1,
    ));
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO spaces VALUES('default-space','Default','Home','#ffffff','circle',0,0,?,?,0,0)",params![date,date])?;
        Ok(())
    }).unwrap();
    pull(
        &mut store,
        &private,
        &proof,
        &[tombstone("default-space", 9)],
    );
    assert_eq!(
        deletion(&store, "default-space"),
        (0, true, false, None, Some("default-space".into()))
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    pull(&mut store, &private, &proof, &[]);
    assert_eq!(deletion(&store, "default-space").0, 0);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT server_version FROM unreadable_arrivals WHERE disposition=7",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        9
    );
}

#[test]
fn unmapped_space_tombstone_finishes_without_creating_rows_and_newer_live_cannot_resurrect() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload(
            "unmapped",
            "missing-profile",
            "Never create",
            "V",
            10,
        )],
    );
    assert!(deletion(&store, "unmapped").4.is_none());
    pull(&mut store, &private, &proof, &[tombstone("unmapped", 2)]);
    let expected = deletion(&store, "unmapped");
    assert!(expected.2);
    assert!(expected.3.is_some());
    assert!(!expected.1);
    land(
        &mut store,
        &private,
        &proof,
        3,
        &[payload(
            "unmapped",
            "account-default",
            "Must not create",
            "V",
            30,
        )],
    );
    assert_eq!(deletion(&store, "unmapped"), expected);
    assert!(
        store
            .pending_sync_metadata(store.token(), None)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition=9",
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
fn pending_space_delete_wins_newer_live_without_consuming_its_tombstone_proof() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("s", "account-default", "Keep", "V", 10)],
    );
    pull(&mut store, &private, &proof, &[tombstone("s", 2)]);
    let expected = deletion(&store, "s");
    land(
        &mut store,
        &private,
        &proof,
        3,
        &[payload("s", "account-default", "Ignored", "V", 30)],
    );
    assert_eq!(deletion(&store, "s"), expected);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition=7",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT name FROM spaces WHERE local_id=?",
                [local(&store, "s")],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "Keep"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn old_readable_space_routes_unknown_tombstone_without_creating_its_row() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    pull(&mut store, &private, &proof, &[tombstone("unknown", 9)]);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload(
            "unknown",
            "account-default",
            "Do not create",
            "V",
            10,
        )],
    );
    assert_eq!(
        deletion(&store, "unknown"),
        (9, false, true, Some(1000), None)
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn matched_space_quarantine_preserves_history_and_removed_proof_refuses_mount() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("s", "account-default", "Keep", "V", 10)],
    );
    pull(&mut store, &private, &proof, &[tombstone("s", 2)]);
    let expected = deletion(&store, "s");
    land(
        &mut store,
        &private,
        &proof,
        2,
        &[payload("s", "account-default", "Contradiction", "V", 30)],
    );
    assert_eq!(deletion(&store, "s"), expected);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE disposition=8",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    store
        .db
        .execute("DELETE FROM unreadable_arrivals WHERE disposition=8", [])
        .unwrap();
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}

#[test]
fn space_tombstone_marker_flags_and_raw_proof_commit_atomically() {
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
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload("s", "account-default", "Keep", "V", 10)],
        );
        let old = deletion(&store, "s");
        let h = begin(&mut store, &private, &proof);
        store.failure = Some(failure);
        assert!(
            finish(
                &mut store,
                &h,
                &private,
                &page(b"space-delete", false, &[tombstone("s", 2)])
            )
            .is_err()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let committed = failure == Failure::Commit;
        let mut expected = old;
        expected.1 = committed;
        assert_eq!(deletion(&store, "s"), expected);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM unreadable_arrivals WHERE disposition=7",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            i64::from(committed)
        );
        assert_eq!(
            store
                .sync_state(store.token())
                .unwrap()
                .unwrap()
                .marker
                .as_deref(),
            Some(if committed {
                b"space-delete".as_slice()
            } else {
                b"space".as_slice()
            })
        );
    }
}

#[test]
fn older_and_repeated_space_tombstones_do_not_recreate_unmatched_work_or_restart_retention() {
    for mapped in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload(
                "s",
                if mapped {
                    "account-default"
                } else {
                    "unavailable"
                },
                "Keep",
                "V",
                10,
            )],
        );
        pull(&mut store, &private, &proof, &[tombstone("s", 3)]);
        let expected = deletion(&store, "s");
        for version in [2, 3, 4, 2] {
            pull(&mut store, &private, &proof, &[tombstone("s", version)]);
            assert_eq!(deletion(&store, "s"), expected);
            assert_eq!(
                store
                    .db
                    .query_row("SELECT count(*) FROM unmatched_tombstones", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn deleting_space_flags_cannot_be_erased_or_forge_a_mapped_hide_without_a_receipt() {
    for update in [
        "pending_tombstone=0",
        "hidden=1,pending_tombstone=0,deleted_at_ms=1000",
        "server_version=20",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload("s", "account-default", "Keep", "V", 10)],
        );
        pull(&mut store, &private, &proof, &[tombstone("s", 3)]);
        store
            .db
            .execute(
                &format!("UPDATE entity_cursors SET {update} WHERE kind=2"),
                [],
            )
            .unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{update}");
    }
}

#[test]
fn actual_account_retirement_clears_space_deletion_metadata_and_keeps_browsing_rows() {
    for mapped in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload(
                "s",
                if mapped { "account-default" } else { "missing" },
                "Keep",
                "V",
                10,
            )],
        );
        let count: i64 = store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get(0))
            .unwrap();
        pull(&mut store, &private, &proof, &[tombstone("s", 3)]);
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
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            count
        );
        for table in [
            "unreadable_arrivals",
            "unmatched_tombstones",
            "space_mappings",
        ] {
            assert_eq!(
                store
                    .db
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
    }
}

#[test]
fn reserved_default_identity_requires_window_reconciliation_even_without_a_space_row() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    pull(
        &mut store,
        &private,
        &proof,
        &[tombstone("default-space", 9)],
    );
    assert_eq!(
        deletion(&store, "default-space"),
        (0, true, false, None, Some("default-space".into()))
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn stale_tombstone_resolved_by_newer_live_cannot_authorize_a_fabricated_pending_delete() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        10,
        &[payload("s", "account-default", "Live", "V", 10)],
    );
    pull(&mut store, &private, &proof, &[tombstone("s", 9)]);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT disposition FROM unreadable_arrivals WHERE server_version=9",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        4
    );
    assert!(!deletion(&store, "s").1);
    store.db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0,server_payload=NULL,server_provenance=NULL,pending_tombstone=1 WHERE kind=2",[]).unwrap();
    assert!(sync::validate(&store.db).is_err());
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}

#[test]
fn pending_mapped_space_cannot_claim_hidden_model_visibility_before_a_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("s", "account-default", "Keep", "V", 10)],
    );
    pull(&mut store, &private, &proof, &[tombstone("s", 3)]);
    store
        .db
        .execute("UPDATE spaces SET visibility=1", [])
        .unwrap();
    assert!(sync::validate(&store.db).is_err());
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
}
