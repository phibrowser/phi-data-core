//! Bookmark tombstones and survivor repair through the durable page owner.
use super::*;

fn tombstone(id: &str, version: u64) -> Vec<u8> {
    let key = EntityKey::from_payload(&bookmark(id, "", false, 1)).unwrap();
    entity(&key.tag().unwrap(), version, true, &[])
}
fn exists(db: &Connection, id: &str) -> bool {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE sync_uuid=?)",
        [id.as_bytes()],
        |r| r.get(0),
    )
    .unwrap()
}
fn rename(store: &mut Store<'_, '_>, id: &str, operation: u8) {
    let mut change = request(operation, &format!("saved local edit {operation}"));
    change.expected_revision = None;
    let Command::RenameBookmark(edit) = &mut change.command else {
        panic!()
    };
    edit.id = LocalTabId::new(local(&store.db, id)).unwrap();
    store.execute_at(store.token(), &change, date()).unwrap();
}

#[test]
fn remote_bookmark_death_removes_only_the_confirmed_row_and_records_an_idempotent_receipt() {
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
                arrival(1, &bookmark("deleted-leaf", "", false, 100)),
            ],
        ),
    )
    .unwrap();
    let death = tombstone("deleted-leaf", 2);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"dead", true, std::slice::from_ref(&death)),
    )
    .unwrap();
    assert!(!exists(&store.db, "deleted-leaf"));
    let state:(i64,Option<String>,Option<i64>,bool)=store.db.query_row("SELECT server_version,local_claim,deleted_at_ms,pending_delete FROM entity_cursors WHERE kind=3 AND identity=CAST('deleted-leaf' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(state, (2, None, Some(1000), false));
    assert_eq!(cursor(&store.db, "deleted-leaf"), (None, None, None));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT disposition FROM unreadable_arrivals WHERE server_version=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        7
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(b"dead-replay", false, &[death]),
    )
    .unwrap();
    assert!(!exists(&store.db, "deleted-leaf"));
    assert!(exists(
        &store.db,
        BookmarkUuid::from_uuid_bytes([3; 16]).as_str()
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(!exists(&store.db, "deleted-leaf"));
}

#[test]
fn bookmark_content_edits_survive_tombstones_while_rank_only_changes_do_not() {
    use phi_core::bookmarks::movement::{Destination, MoveRequest, Owner, Parent, Selection};
    for content in [false, true] {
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
                    arrival(1, &bookmark("edited-leaf", "", false, 100)),
                ],
            ),
        )
        .unwrap();
        if content {
            rename(&mut store, "edited-leaf", 216);
        } else {
            let owner = Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            };
            let change = Request {
                operation: OperationId::from_bytes([216; 16]),
                store: StoreId::from_bytes([2; 16]),
                expected_revision: None,
                command: Command::MoveBookmarks(MoveRequest {
                    selection: Selection::new(vec![
                        LocalTabId::new(local(&store.db, "edited-leaf")).unwrap(),
                    ])
                    .unwrap(),
                    source: owner.clone(),
                    destination: Destination {
                        owner,
                        parent: Parent::UseRoot,
                    },
                    index: Some(2),
                }),
            };
            assert!(matches!(
                store.execute_at(store.token(), &change, date()).unwrap(),
                Outcome::Changed(_)
            ));
        }
        let death = tombstone("edited-leaf", 2);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"decision", true, std::slice::from_ref(&death)),
        )
        .unwrap();
        assert_eq!(exists(&store.db, "edited-leaf"), content);
        let state:(i64,bool,bool)=store.db.query_row("SELECT server_version,pending_outbound IS NOT NULL,pending_delete FROM entity_cursors WHERE kind=3 AND identity=CAST('edited-leaf' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(state, (2, content, false));
        finish(
            &mut store,
            &h,
            &private,
            &page(b"decision-replay", false, &[death]),
        )
        .unwrap();
        assert_eq!(exists(&store.db, "edited-leaf"), content);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(exists(&store.db, "edited-leaf"), content);
    }
}

#[test]
fn deleted_folder_lifts_every_survivor_and_only_yielded_children_get_a_new_raw_location_date() {
    for yielded in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let payloads = [
            space(),
            bookmark("deleted-folder", "", true, 100),
            bookmark("surviving-folder", "deleted-folder", true, 101),
            bookmark("surviving-child", "surviving-folder", false, 102),
        ];
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"tree",
                true,
                &payloads.iter().map(|p| arrival(1, p)).collect::<Vec<_>>(),
            ),
        )
        .unwrap();
        let mut create = super::super::super::bookmark_creation::command();
        create.expected_revision = None;
        let Command::CreateBookmark(b) = &mut create.command else {
            panic!()
        };
        b.destination.parent = phi_core::bookmarks::movement::Parent::Explicit(
            LocalTabId::new(local(&store.db, "surviving-folder")).unwrap(),
        );
        let Outcome::Created { ids, .. } =
            store.execute_at(store.token(), &create, date()).unwrap()
        else {
            panic!()
        };
        let unsigned = ids[0].clone();
        if yielded {
            rename(&mut store, "surviving-child", 217);
        }
        let child_content:i64=store.db.query_row("SELECT content_stamp FROM tab_rows WHERE sync_uuid=CAST('surviving-child' AS BLOB)",[],|r|r.get(0)).unwrap();
        let mut deaths = vec![tombstone("deleted-folder", 2)];
        if yielded {
            deaths.push(tombstone("surviving-child", 2));
        }
        finish(&mut store, &h, &private, &page(b"lifted", true, &deaths)).unwrap();
        assert!(!exists(&store.db, "deleted-folder"));
        for id in ["surviving-folder", "surviving-child"] {
            let (parent, date): (String, Option<TimestampValue>) = store
                .db
                .query_row(
                    "SELECT parent_id,location_edited_at FROM tab_rows WHERE sync_uuid=?",
                    [id.as_bytes()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(parent, "root");
            assert_eq!(date.is_some(), yielded && id == "surviving-child");
            let pending: Vec<u8> = store
                .db
                .query_row(
                    "SELECT pending_outbound FROM entity_cursors WHERE kind=3 AND identity=?",
                    [id.as_bytes()],
                    |r| r.get(0),
                )
                .unwrap();
            let p = PhiEntity::decode(&pending).unwrap();
            let Some(EntityKind::Bookmark(b)) = p.kind else {
                panic!()
            };
            assert_eq!(value(&b.parent_uuid).str(), "");
            assert!(value(&b.parent_uuid).updated_at_ms > 102);
            assert_eq!(
                value(&b.title).updated_at_ms,
                if id == "surviving-folder" {
                    101
                } else {
                    child_content
                }
            );
            assert_eq!(
                value(&b.url).updated_at_ms,
                if id == "surviving-folder" { 101 } else { 102 }
            );
        }
        let unsigned_state:(String,Option<Vec<u8>>,Option<TimestampValue>,i64)=store.db.query_row("SELECT parent_id,sync_uuid,location_edited_at,location_stamp FROM tab_rows WHERE local_id=?",[unsigned.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(unsigned_state, ("root".into(), None, None, 0));
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM tab_assets WHERE tab_id=?",
                    [unsigned.as_str()],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
        let before:Vec<(Vec<u8>,Option<Vec<u8>>)>=store.db.prepare("SELECT identity,pending_outbound FROM entity_cursors WHERE kind=3 ORDER BY identity").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
        finish(
            &mut store,
            &h,
            &private,
            &page(b"lifted-replay", false, &deaths),
        )
        .unwrap();
        let after:Vec<(Vec<u8>,Option<Vec<u8>>)>=store.db.prepare("SELECT identity,pending_outbound FROM entity_cursors WHERE kind=3 ORDER BY identity").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
        assert_eq!(before, after);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn bookmark_tombstone_and_survivor_repairs_roll_back_at_every_durable_boundary() {
    let mut visited = 0;
    for failure in [
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ]
    .into_iter()
    .chain((0..64).map(Failure::SyncBookmark))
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
                b"before-death",
                true,
                &[
                    arrival(1, &space()),
                    arrival(1, &bookmark("folder", "", true, 100)),
                    arrival(1, &bookmark("child", "folder", false, 101)),
                ],
            ),
        )
        .unwrap();
        rename(&mut store, "child", 218);
        let before = f.scan();
        store.failure = Some(failure);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(
                b"atomic-death",
                false,
                &[tombstone("folder", 2), tombstone("child", 2)],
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
            assert!(!exists(&store.db, "folder"));
            assert!(exists(&store.db, "child"));
            let state:(String,bool)=store.db.query_row("SELECT parent_id,location_edited_at IS NOT NULL FROM tab_rows WHERE sync_uuid=CAST('child' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
            assert_eq!(state, ("root".into(), true));
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"atomic-death".to_vec())
            );
        } else {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        if exhausted {
            assert!(visited >= 6);
            return;
        }
        if matches!(failure, Failure::SyncBookmark(_)) {
            visited += 1;
        }
    }
    panic!("Deletion callback enumeration did not terminate");
}

#[test]
fn terminal_bookmark_revival_parks_until_its_new_parent_exists_and_retains_death_history() {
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
                arrival(1, &bookmark("revived", "", false, 100)),
            ],
        ),
    )
    .unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(b"dead", true, &[tombstone("revived", 2)]),
    )
    .unwrap();
    let newer = bookmark("revived", "missing-parent", false, 300);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"parked-revival", false, &[arrival(3, &newer)]),
    )
    .unwrap();
    assert!(!exists(&store.db, "revived"));
    assert_eq!(
        cursor(&store.db, "revived"),
        (Some(newer.clone()), None, Some(newer.clone()))
    );
    assert!(store.db.query_row("SELECT deleted_at_ms=1000 FROM entity_cursors WHERE identity=CAST('revived' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"revived",
            false,
            &[arrival(1, &bookmark("missing-parent", "", true, 301))],
        ),
    )
    .unwrap();
    assert!(exists(&store.db, "revived"));
    assert!(store.db.query_row("SELECT deleted_at_ms IS NULL FROM entity_cursors WHERE identity=CAST('revived' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        cursor(&store.db, "revived"),
        (Some(newer.clone()), Some(newer), None)
    );
}

#[test]
fn contradictory_or_newer_unreadable_evidence_never_grants_bookmark_deletion_authority() {
    for already_deleted in [false, true] {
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
                    arrival(1, &bookmark("held", "", false, 100)),
                ],
            ),
        )
        .unwrap();
        if already_deleted {
            finish(
                &mut store,
                &h,
                &private,
                &page(b"confirmed-dead", true, &[tombstone("held", 2)]),
            )
            .unwrap();
        }
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"contradiction",
                true,
                &[
                    tombstone("held", 2),
                    arrival(2, &bookmark("held", "", false, 200)),
                ],
            ),
        )
        .unwrap();
        assert_eq!(exists(&store.db, "held"), !already_deleted);
        let key = EntityKey::from_payload(&bookmark("held", "", false, 1)).unwrap();
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"unreadable",
                true,
                &[entity(&key.tag().unwrap(), 3, false, b"not encrypted")],
            ),
        )
        .unwrap();
        finish(
            &mut store,
            &h,
            &private,
            &page(b"stale-death", true, &[tombstone("held", 2)]),
        )
        .unwrap();
        assert_eq!(exists(&store.db, "held"), !already_deleted);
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
                &[arrival(4, &bookmark("held", "", false, 400))],
            ),
        )
        .unwrap();
        assert!(exists(&store.db, "held"));
    }
}

#[test]
fn old_yield_receipts_do_not_author_a_fresh_raw_repair_when_an_ancestor_dies_later() {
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
                arrival(1, &bookmark("folder", "", true, 100)),
                arrival(1, &bookmark("child", "folder", false, 101)),
            ],
        ),
    )
    .unwrap();
    rename(&mut store, "child", 219);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"yielded", true, &[tombstone("child", 2)]),
    )
    .unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(b"parent-dead-later", false, &[tombstone("folder", 2)]),
    )
    .unwrap();
    let state:(String,bool,i64)=store.db.query_row("SELECT parent_id,location_edited_at IS NULL,location_stamp FROM tab_rows WHERE sync_uuid=CAST('child' AS BLOB)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(state, ("root".into(), true, 0));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn older_readable_bookmark_can_identify_a_death_without_ever_creating_a_live_row() {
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
        &page(b"untyped-death", true, &[tombstone("unseen", 2)]),
    )
    .unwrap();
    assert!(!exists(&store.db, "unseen"));
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"typed-death",
            false,
            &[arrival(1, &bookmark("unseen", "absent-parent", false, 100))],
        ),
    )
    .unwrap();
    assert!(!exists(&store.db, "unseen"));
    assert!(store.db.query_row("SELECT server_version=2 AND local_claim IS NULL AND deleted_at_ms=1000 FROM entity_cursors WHERE kind=3 AND identity=CAST('unseen' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(cursor(&store.db, "unseen"), (None, None, None));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn uncomparable_bookmark_death_stays_durable_until_supported_provenance_can_be_retried() {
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
                arrival(1, &bookmark("held-death", "", false, 100)),
            ],
        ),
    )
    .unwrap();
    store.commit_lifecycle(|db| {db.execute("UPDATE entity_cursors SET reconciled_provenance=NULL WHERE kind=3 AND identity=CAST('held-death' AS BLOB)",[])?;Ok(())}).unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(b"held", false, &[tombstone("held-death", 2)]),
    )
    .unwrap();
    assert!(exists(&store.db, "held-death"));
    assert!(store.db.query_row("SELECT server_version=1 AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=3 AND identity=CAST('held-death' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store.commit_lifecycle(|db| {db.execute("UPDATE entity_cursors SET reconciled_provenance=3 WHERE kind=3 AND identity=CAST('held-death' AS BLOB)",[])?;Ok(())}).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"settled-without-redelivery", false, &[]),
    )
    .unwrap();
    assert!(!exists(&store.db, "held-death"));
}

#[test]
fn confirmed_bookmark_death_settles_an_existing_local_delete_intent() {
    use phi_core::bookmarks::{
        deletion::DeleteRequest,
        movement::{Owner, Selection},
    };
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
                arrival(1, &bookmark("local-death", "", false, 100)),
            ],
        ),
    )
    .unwrap();
    let request = Request {
        operation: OperationId::from_bytes([220; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::DeleteBookmarks(DeleteRequest {
            selection: Selection::new(vec![
                LocalTabId::new(local(&store.db, "local-death")).unwrap(),
            ])
            .unwrap(),
            owner: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
        }),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
    assert!(store.db.query_row("SELECT pending_delete=1 FROM entity_cursors WHERE identity=CAST('local-death' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    finish(
        &mut store,
        &h,
        &private,
        &page(b"confirmed-dead", false, &[tombstone("local-death", 2)]),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT pending_delete=0 AND delete_decided_at IS NULL AND server_version=2 AND deleted_at_ms=1000 FROM entity_cursors WHERE identity=CAST('local-death' AS BLOB)",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn damaged_bookmark_death_receipts_refuse_mount_without_rewriting_data() {
    for damage in [
        "UPDATE entity_cursors SET server_version=3 WHERE identity=CAST('receipt' AS BLOB)",
        "UPDATE entity_cursors SET server_id='unrelated' WHERE identity=CAST('receipt' AS BLOB)",
        "UPDATE entity_cursors SET deleted_at_ms=-1 WHERE identity=CAST('receipt' AS BLOB)",
        "UPDATE entity_cursors SET pending_outbound=NULL WHERE identity=CAST('receipt' AS BLOB)",
        "UPDATE unreadable_arrivals SET disposition=3 WHERE reason=5",
    ] {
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
                    arrival(1, &bookmark("receipt", "", false, 100)),
                ],
            ),
        )
        .unwrap();
        rename(&mut store, "receipt", 221);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"yielded", false, &[tombstone("receipt", 2)]),
        )
        .unwrap();
        drop(store);
        let db = f.connection();
        db.execute(damage, []).unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{damage}");
        assert_eq!(f.scan(), before, "{damage}");
    }
}

#[test]
fn failed_survivor_repair_clock_observation_rolls_back_death_and_preserves_next_edit_order() {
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
                arrival(1, &bookmark("folder", "", true, 100)),
                arrival(1, &bookmark("child", "folder", false, 101)),
            ],
        ),
    )
    .unwrap();
    rename(&mut store, "child", 222);
    let high = store.control.state().unwrap().high_water;
    let clock = Connection::open(f.dir.join("control.sqlite")).unwrap();
    clock.execute_batch(&format!("CREATE TRIGGER reject_survivor_clock BEFORE UPDATE OF high_water ON control_meta WHEN NEW.high_water>{high} BEGIN SELECT RAISE(ABORT,'synthetic survivor clock failure'); END")).unwrap();
    let before = f.scan();
    let packet = page(
        b"repaired",
        false,
        &[tombstone("folder", 2), tombstone("child", 2)],
    );
    assert!(matches!(
        finish(&mut store, &h, &private, &packet),
        Err(Error::Control(_))
    ));
    assert_eq!(f.scan(), before);
    clock
        .execute_batch("DROP TRIGGER reject_survivor_clock")
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &packet).unwrap();
    let repair: i64 = store
        .db
        .query_row(
            "SELECT location_stamp FROM tab_rows WHERE sync_uuid=CAST('child' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(repair > high);
    assert!(store.control.state().unwrap().high_water >= repair);
    rename(&mut store, "child", 223);
    let after: i64 = store
        .db
        .query_row(
            "SELECT content_stamp FROM tab_rows WHERE sync_uuid=CAST('child' AS BLOB)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(after > repair);
}

#[test]
fn terminal_or_parked_bookmark_deaths_cannot_claim_unapplied_baselines_or_unowned_intent() {
    for parked in [true, false] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let original = bookmark("receipt", "", false, 100);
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
        finish(
            &mut store,
            &h,
            &private,
            &page(b"dead", true, &[tombstone("receipt", 2)]),
        )
        .unwrap();
        if parked {
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"new-parent-pending",
                    false,
                    &[arrival(
                        3,
                        &bookmark("receipt", "missing-parent", false, 300),
                    )],
                ),
            )
            .unwrap();
        }
        drop(store);
        let db = f.connection();
        if parked {
            db.execute("UPDATE entity_cursors SET reconciled_payload=?,reconciled_provenance=3 WHERE kind=3 AND identity=CAST('receipt' AS BLOB)",[original]).unwrap();
        } else {
            db.execute("UPDATE entity_cursors SET pending_outbound=? WHERE kind=3 AND identity=CAST('receipt' AS BLOB)",[original]).unwrap();
        }
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        let before = f.scan();
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "parked={parked}"
        );
        assert_eq!(f.scan(), before);
    }
}
