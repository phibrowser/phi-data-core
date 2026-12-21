//! Pending local deletions meet later live arrivals through the shared page owner.
use super::*;
fn remove(store: &mut Store<'_, '_>, id: &str, operation: u8) {
    use phi_core::bookmarks::{
        deletion::DeleteRequest,
        movement::{Owner, Selection},
    };
    let request = Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::DeleteBookmarks(DeleteRequest {
            selection: Selection::new(vec![LocalTabId::new(local(&store.db, id)).unwrap()])
                .unwrap(),
            owner: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
}
#[test]
fn pending_bookmark_delete_requires_strictly_newer_content_or_location_before_recreating_row() {
    for case in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let original = bookmark("restore", "", false, 100);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"live",
                true,
                &[arrival(1, &space()), arrival(1, &original)],
            ),
        )
        .unwrap();
        remove(&mut store, "restore", 224);
        let decided:i64=store.db.query_row("SELECT delete_decided_at FROM entity_cursors WHERE kind=3 AND identity=CAST('restore' AS BLOB)",[],|r|r.get(0)).unwrap();
        let mut new = PhiEntity::decode(&original).unwrap();
        let Some(EntityKind::Bookmark(b)) = &mut new.kind else {
            panic!()
        };
        match case {
            0 => b.title = Some(SettingValue::string("newer content", decided + 1)),
            1 => b.title = Some(SettingValue::string("equal content", decided)),
            2 => b.title = Some(SettingValue::string("older content", decided - 1)),
            3 => b.rank = Some(SettingValue::string("z", decided + 1)),
            4 => b.title = Some(SettingValue::string("restore", decided + 1)),
            _ => unreachable!(),
        }
        let packet = new.encode();
        finish(
            &mut store,
            &h,
            &private,
            &page(b"decision", false, &[arrival(2, &packet)]),
        )
        .unwrap();
        let restored = matches!(case, 0 | 4);
        let state:(bool,bool,i64,Option<Vec<u8>>,Option<Vec<u8>>)=store.db.query_row("SELECT local_claim IS NOT NULL,pending_delete,server_version,server_payload,pending_outbound FROM entity_cursors WHERE kind=3 AND identity=CAST('restore' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        assert_eq!(
            (state.0, state.1, state.2),
            (restored, !restored, 2),
            "case {case}"
        );
        assert_eq!(state.3, Some(packet));
        assert!(state.4.is_none());
        if restored {
            assert!(store.db.query_row("SELECT delete_decided_at IS NULL FROM entity_cursors WHERE identity=CAST('restore' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn newer_bookmark_live_edit_keeps_local_deletion_pending_until_its_parent_can_land() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"live",
            true,
            &[
                arrival(1, &space()),
                arrival(1, &bookmark("restore", "", false, 100)),
            ],
        ),
    )
    .unwrap();
    remove(&mut store, "restore", 225);
    let peer = bookmark("restore", "later-folder", false, 2000);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"waiting", false, &[arrival(2, &peer)]),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT pending_delete=1 AND local_claim IS NULL AND pending_inbound IS NOT NULL AND server_version=2 FROM entity_cursors WHERE identity=CAST('restore' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"restored",
            false,
            &[arrival(1, &bookmark("later-folder", "", true, 2001))],
        ),
    )
    .unwrap();
    let restored = local(&store.db, "restore");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT parent_id FROM tab_rows WHERE local_id=?",
                [restored],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        local(&store.db, "later-folder")
    );
    assert!(store.db.query_row("SELECT pending_delete=0 AND delete_decided_at IS NULL AND pending_inbound IS NULL FROM entity_cursors WHERE identity=CAST('restore' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn bookmark_delete_cancellation_is_atomic_at_every_recreation_and_marker_boundary() {
    let mut visited = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..32).map(Failure::SyncBookmark))
    {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"live",
                true,
                &[
                    arrival(1, &space()),
                    arrival(1, &bookmark("restore", "", false, 100)),
                ],
            ),
        )
        .unwrap();
        remove(&mut store, "restore", 226);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(
                b"cancelled-delete",
                false,
                &[arrival(2, &bookmark("restore", "", false, 2000))],
            ),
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
                "{failure:?}"
            );
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit || exhausted {
            assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND pending_delete=0 AND delete_decided_at IS NULL AND server_version=2 FROM entity_cursors WHERE identity=CAST('restore' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"cancelled-delete".to_vec())
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        if exhausted {
            assert!(visited >= 3);
            return;
        }
        if matches!(failure, Failure::SyncBookmark(_)) {
            visited += 1;
        }
    }
    panic!("Cancellation callback enumeration did not terminate");
}

#[test]
fn a_later_remote_tombstone_settles_a_parked_local_delete_without_recreating_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"live",
            true,
            &[
                arrival(1, &space()),
                arrival(1, &bookmark("restore", "", false, 100)),
            ],
        ),
    )
    .unwrap();
    remove(&mut store, "restore", 227);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"pending-parent",
            true,
            &[arrival(
                2,
                &bookmark("restore", "missing-parent", false, 2000),
            )],
        ),
    )
    .unwrap();
    let key = EntityKey::from_payload(&bookmark("restore", "", false, 100)).unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"confirmed-death",
            false,
            &[entity(&key.tag().unwrap(), 3, true, &[])],
        ),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT local_claim IS NULL AND pending_delete=0 AND delete_decided_at IS NULL AND pending_inbound IS NULL AND pending_outbound IS NULL AND server_version=3 AND deleted_at_ms=1000 FROM entity_cursors WHERE identity=CAST('restore' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// A deletion with a decision older than the entity (a clock that ran behind,
/// or a legacy store) is cancelled by an arrival of the unchanged entity: its
/// row is made again and the page, with everything else on it, lands.
#[test]
fn an_unchanged_arrival_that_cancels_a_deletion_lands_the_page() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let restore = bookmark("restore", "", false, 100);
    let live = page(b"live", true, &[arrival(1, &space()), arrival(1, &restore)]);
    finish(&mut store, &h, &private, &live).unwrap();
    remove(&mut store, "restore", 219);
    store
        .db
        .execute(
            "UPDATE entity_cursors SET delete_decided_at=1 WHERE pending_delete=1",
            [],
        )
        .unwrap();
    let replay = page(
        b"replay",
        false,
        &[
            arrival(2, &restore),
            arrival(2, &bookmark("other", "", false, 101)),
        ],
    );
    finish(&mut store, &h, &private, &replay).unwrap();
    let rows: i64 = store.db.query_row("SELECT count(*) FROM tab_rows t JOIN entity_cursors c ON c.identity=t.sync_uuid AND c.local_claim=t.local_id WHERE c.pending_delete=0 AND c.delete_decided_at IS NULL AND c.identity IN(CAST('restore' AS BLOB),CAST('other' AS BLOB))",[],|r|r.get(0)).unwrap();
    assert_eq!(rows, 2);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn delete_cancellation_checks_the_effective_parent_inside_or_outside_this_pages_deleted_subtree() {
    for outside in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"live",
                true,
                &[
                    arrival(1, &space()),
                    arrival(1, &bookmark("dying-folder", "", true, 100)),
                    arrival(1, &bookmark("surviving-parent", "dying-folder", true, 101)),
                    arrival(1, &bookmark("restore", "", false, 102)),
                ],
            ),
        )
        .unwrap();
        remove(&mut store, "restore", 228);
        let dead = EntityKey::from_payload(&bookmark("dying-folder", "", true, 100)).unwrap();
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"scope-fenced",
                false,
                &[
                    entity(&dead.tag().unwrap(), 2, true, &[]),
                    arrival(
                        2,
                        &bookmark(
                            "restore",
                            if outside { "" } else { "surviving-parent" },
                            false,
                            2000,
                        ),
                    ),
                ],
            ),
        )
        .unwrap();
        let state:(bool,bool,bool,i64)=store.db.query_row("SELECT pending_delete,local_claim IS NOT NULL,pending_outbound IS NULL,server_version FROM entity_cursors WHERE identity=CAST('restore' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(state, (!outside, outside, true, 2));
        assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=CAST('dying-folder' AS BLOB))",[],|r|r.get::<_,bool>(0)).unwrap());
        assert_eq!(
        store
            .db
            .query_row(
                "SELECT parent_id FROM tab_rows WHERE sync_uuid=CAST('surviving-parent' AS BLOB)",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "root"
    );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
