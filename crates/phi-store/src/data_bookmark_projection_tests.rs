use super::*;
use crate::values::RankValue;
use phi_core::{
    bookmarks::movement::{Destination, MoveRequest, Owner, Parent, Selection},
    rank::StoredRank,
    wire::{BookmarkEntity, EntityKind, PhiEntity, SettingValue, value},
};

fn identity() -> BookmarkUuid {
    BookmarkUuid::from_uuid_bytes([3; 16])
}
fn payload(id: &str, title: &str, folder: bool, rank: &str) -> PhiEntity {
    PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            bookmark_uuid: id.into(),
            is_folder: folder,
            title: Some(SettingValue::string(title, 40)),
            url: Some(SettingValue::string("https://example.test/", 40)),
            space_uuid: Some(SettingValue::string("default-space", 30)),
            parent_uuid: Some(SettingValue::string("", 30)),
            rank: Some(SettingValue::string(rank, 20)),
            source: 2,
            created_at_ms: 5,
            unknown: vec![0x60, 7],
            ..Default::default()
        })),
        unknown: vec![0xa0, 6, 1],
    }
}
fn fixture() -> Fixture {
    let f = movement::fixture();
    let db = f.connection();
    let p = payload(identity().as_str(), "é", false, "k").encode();
    db.execute(
        "UPDATE entity_cursors SET server_payload=?,reconciled_payload=? WHERE kind=3",
        params![p, p],
    )
    .unwrap();
    f
}
fn sign_folder(db: &Connection) {
    let p = payload("folder-identity", "row", true, "V").encode();
    db.execute(
        "UPDATE tab_rows SET sync_uuid=CAST('folder-identity' AS BLOB) WHERE local_id='f'",
        [],
    )
    .unwrap();
    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,comparison_version,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(3,CAST('folder-identity' AS BLOB),'server-f',1,?,?,1,'f',0,0,0,0,0,0,0,0,0)",params![p,p]).unwrap();
}
fn project(db: &Connection, id: &str) -> Option<PhiEntity> {
    crate::data::bookmark_projection::project(db, id).unwrap()
}
fn bookmark(p: &PhiEntity) -> &BookmarkEntity {
    let Some(EntityKind::Bookmark(b)) = &p.kind else {
        panic!()
    };
    b
}
fn pending(db: &Connection) -> Option<Vec<u8>> {
    db.query_row(
        "SELECT pending_outbound FROM entity_cursors WHERE kind=3 AND local_claim='a'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}
fn move_to(parent: Parent, profile: &str) -> Request {
    let mut req = request(201, "unused");
    req.expected_revision = None;
    req.command = Command::MoveBookmarks(MoveRequest {
        selection: Selection::new(vec![LocalTabId::new("a".into()).unwrap()]).unwrap(),
        source: Owner {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
        },
        destination: Destination {
            owner: Owner {
                profile: LocalProfileId::new(profile.into()).unwrap(),
                space: SpaceRef::Default,
            },
            parent,
        },
        index: Some(0),
    });
    req
}
#[test]
fn projection_is_read_only_and_uses_current_rank_and_reserved_default_aliases() {
    let f = fixture();
    let db = f.connection();
    let before: i64 = db
        .query_row("SELECT total_changes()", [], |r| r.get(0))
        .unwrap();
    let p = project(&db, "a").unwrap();
    assert_eq!(bookmark(&p).rank, Some(SettingValue::string("k", 20)));
    assert_eq!(value(&bookmark(&p).space_uuid).str(), "default-space");
    assert_eq!(bookmark(&p).source, 2);
    assert_eq!(bookmark(&p).created_at_ms, 5);
    assert_eq!(p.unknown, vec![0xa0, 6, 1]);
    assert_eq!(
        db.query_row("SELECT total_changes()", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        before
    );
    assert_eq!(pending(&db), None);
    assert!(project(&db, "root").is_none());
    assert!(project(&db, "c").is_none());
    assert!(project(&db, "missing").is_none());
    // Default roots are aliases across Profiles, not ordinary Space mappings.
    db.execute("UPDATE tab_rows SET profile_id='Other',parent_id='other-root',location_stamp=90 WHERE local_id='a'",[]).unwrap();
    assert_eq!(project(&db, "a"), Some(p));
}
#[test]
fn unsigned_parent_is_held_and_its_later_claim_uses_the_original_move_stamp() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let req = move_to(
        Parent::Explicit(LocalTabId::new("f".into()).unwrap()),
        "Default",
    );
    store.execute_at(store.token(), &req, date()).unwrap();
    assert!(project(&store.db, "a").is_none());
    assert_eq!(pending(&store.db), None);
    drop(store);
    sign_folder(&f.connection()); // Synthetic parent-claim setup, not publication acceptance.
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let p = project(&store.db, "a").unwrap();
    assert_eq!(
        value(&bookmark(&p).parent_uuid),
        &SettingValue::string("folder-identity", 1123)
    );
    assert_eq!(value(&bookmark(&p).title).updated_at_ms, 40);
    assert_eq!(bookmark(&p).rank.as_ref().unwrap().updated_at_ms, 1123);
    // A read does not install pending bytes or author a new receipt/time.
    assert_eq!(pending(&store.db), None);
    let first = store
        .execute_at(
            store.token(),
            &req,
            LocalTimestamp::from_unix_milliseconds(9_999_999),
        )
        .unwrap();
    assert_eq!(first, Outcome::Changed(StoreRevision::new(1).unwrap()));
    assert_eq!(project(&store.db, "a"), Some(p));
}
#[test]
fn command_projection_commits_independent_content_move_and_rank_intents_with_receipt() {
    let f = fixture();
    sign_folder(&f.connection());
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(store.token(), &request(200, "renamed"), date())
        .unwrap();
    let req = move_to(
        Parent::Explicit(LocalTabId::new("f".into()).unwrap()),
        "Default",
    );
    store.failure = Some(Failure::Commit);
    assert_eq!(
        store.execute_at(
            store.token(),
            &req,
            LocalTimestamp::from_unix_milliseconds(2222)
        ),
        Err(Error::CommitOutcomeUnknown)
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let p = project(&store.db, "a").unwrap();
    assert_eq!(pending(&store.db), Some(p.encode()));
    let b = bookmark(&p);
    assert_eq!(value(&b.title), &SettingValue::string("renamed", 1123));
    assert_eq!(value(&b.url).updated_at_ms, 40);
    assert_eq!(
        value(&b.parent_uuid),
        &SettingValue::string("folder-identity", 2222)
    );
    assert_eq!(value(&b.rank).updated_at_ms, 2222);
    assert_eq!(b.unknown, vec![0x60, 7]);
    assert_eq!(
        store
            .execute_at(
                store.token(),
                &req,
                LocalTimestamp::from_unix_milliseconds(9_999_999)
            )
            .unwrap(),
        Outcome::Changed(StoreRevision::new(2).unwrap())
    );
    assert_eq!(pending(&store.db), Some(p.encode()));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(project(&store.db, "a"), Some(p));
}
#[test]
fn failure_after_projection_rolls_back_rows_pending_intent_and_receipt_together() {
    for failure in [
        Failure::MoveRow(0),
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let f = fixture();
        sign_folder(&f.connection());
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = project(&store.db, "a");
        let req = move_to(
            Parent::Explicit(LocalTabId::new("f".into()).unwrap()),
            "Default",
        );
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &req, date()).is_err(),
            "{failure:?}"
        );
        assert_eq!(project(&store.db, "a"), before, "{failure:?}");
        assert_eq!(pending(&store.db), None);
        assert!(read_receipt(&store.db, req.operation).unwrap().is_none());
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(project(&store.db, "a"), before);
    }
}
#[test]
fn ordinary_space_mapping_and_parent_claim_must_be_real_before_projection() {
    let f = fixture();
    let db = f.connection();
    let d = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    db.execute(
        "INSERT INTO spaces VALUES('local-space','Default','S','#fff','',0,0,?,?,0,0)",
        params![d, d],
    )
    .unwrap();
    db.execute("UPDATE tab_rows SET space_ref_kind=1,space_id='local-space',location_stamp=80 WHERE local_id IN ('a','root')",[]).unwrap();
    db.execute("UPDATE bookmark_roots SET space_ref_kind=1,space_ref_id='local-space' WHERE root_id='root'",[]).unwrap();
    assert!(project(&db, "a").is_none());
    db.execute(
        "INSERT INTO space_mappings VALUES(1,'local-space',CAST('remote-space' AS BLOB),0,0)",
        [],
    )
    .unwrap();
    let p = project(&db, "a").unwrap();
    assert_eq!(
        value(&bookmark(&p).space_uuid),
        &SettingValue::string("remote-space", 80)
    );
    assert_eq!(pending(&db), None);
    db.execute("UPDATE tab_rows SET parent_id='z' WHERE local_id='a'", [])
        .unwrap();
    assert!(crate::data::bookmark_projection::project(&db, "a").is_err());
}
#[test]
fn missing_rank_and_unattributed_content_hold_without_changing_cursor_evidence() {
    let f = fixture();
    let db = f.connection();
    db.execute("UPDATE tab_rows SET rank=NULL WHERE local_id='a'", [])
        .unwrap();
    assert_eq!(
        value(&bookmark(&project(&db, "a").unwrap()).rank),
        &SettingValue::string("k", 20)
    );
    db.execute(
        "UPDATE tab_rows SET title='unattributed' WHERE local_id='a'",
        [],
    )
    .unwrap();
    assert!(project(&db, "a").is_none());
    db.execute(
        "UPDATE tab_rows SET title='é',rank=? WHERE local_id='a'",
        params![RankValue(StoredRank::new("Q".into(), 77).unwrap())],
    )
    .unwrap();
    assert_eq!(
        value(&bookmark(&project(&db, "a").unwrap()).rank),
        &SettingValue::string("Q", 77)
    );
    assert_eq!(pending(&db), None);
}

#[test]
fn cross_space_subtree_projects_only_after_all_parent_and_child_owners_have_changed() {
    let f = fixture();
    let db = f.connection();
    sign_folder(&db);
    let mut child = payload("child-identity", "row", false, "V");
    let Some(EntityKind::Bookmark(b)) = &mut child.kind else {
        panic!()
    };
    b.parent_uuid = Some(SettingValue::string("folder-identity", 30));
    let child = child.encode();
    db.execute(
        "UPDATE tab_rows SET sync_uuid=CAST('child-identity' AS BLOB) WHERE local_id='c'",
        [],
    )
    .unwrap();
    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,comparison_version,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(3,CAST('child-identity' AS BLOB),'server-c',1,?,?,1,'c',0,0,0,0,0,0,0,0,0)",params![child,child]).unwrap();
    let d = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    db.execute(
        "INSERT INTO spaces VALUES('target','Other','T','#fff','',0,0,?,?,0,0)",
        params![d, d],
    )
    .unwrap();
    db.execute(
        "INSERT INTO space_mappings VALUES(1,'target',CAST('account-target' AS BLOB),0,0)",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE tab_rows SET space_ref_kind=1,space_id='target' WHERE profile_id='Other'",
        [],
    )
    .unwrap();
    db.execute(
        "UPDATE bookmark_roots SET space_ref_kind=1,space_ref_id='target' WHERE profile_id='Other'",
        [],
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = project(&store.db, "c").unwrap();
    let mut req = move_to(Parent::UseRoot, "Other");
    let Command::MoveBookmarks(ref mut cmd) = req.command else {
        panic!()
    };
    cmd.selection = Selection::new(vec![LocalTabId::new("f".into()).unwrap()]).unwrap();
    cmd.destination.owner.space = SpaceRef::Space(LocalSpaceId::new("target".into()).unwrap());
    store.execute_at(store.token(), &req, date()).unwrap();
    let parent = project(&store.db, "f").unwrap();
    assert_eq!(
        value(&bookmark(&parent).space_uuid),
        &SettingValue::string("account-target", 1123)
    );
    assert_eq!(
        value(&bookmark(&parent).parent_uuid),
        &SettingValue::string("", 1123)
    );
    // The diagnostic Space on a descendant is not a new location vote.
    assert_eq!(project(&store.db, "c"), Some(before.clone()));
    // The unchanged descendant equals its acknowledged server payload, so it
    // records no pending outbound bytes (finding G3-F3); only its containing
    // owner changes.
    assert_eq!(before.encode(), child);
    for (id, expected) in [("f", Some(parent.encode())), ("c", None)] {
        let (profile,space,raw):(String,String,Option<Vec<u8>>)=store.db.query_row("SELECT t.profile_id,t.space_id,c.pending_outbound FROM tab_rows t JOIN entity_cursors c ON c.kind=3 AND c.local_claim=t.local_id WHERE t.local_id=?",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!((profile.as_str(), space.as_str()), ("Other", "target"));
        assert_eq!(raw, expected);
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn later_content_command_preserves_saved_location_rank_and_latest_unknown_carrier() {
    let f = fixture();
    sign_folder(&f.connection());
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let req = move_to(
        Parent::Explicit(LocalTabId::new("f".into()).unwrap()),
        "Default",
    );
    store.execute_at(store.token(), &req, date()).unwrap();
    let mut latest = payload(identity().as_str(), "é", false, "k");
    latest.unknown = vec![0xa0, 6, 4];
    let Some(EntityKind::Bookmark(ref mut b)) = latest.kind else {
        panic!()
    };
    b.title.as_mut().unwrap().unknown = vec![0x78, 8];
    // Retained carrier update is fixture setup, not remote landing acceptance.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE entity_cursors SET server_payload=? WHERE kind=3 AND local_claim='a'",
                [latest.encode()],
            )?;
            Ok(())
        })
        .unwrap();
    let mut rename = request(202, "later");
    rename.expected_revision = None;
    store
        .execute_at(
            store.token(),
            &rename,
            LocalTimestamp::from_unix_milliseconds(2222),
        )
        .unwrap();
    let p = project(&store.db, "a").unwrap();
    assert_eq!(pending(&store.db), Some(p.encode()));
    assert_eq!(p.unknown, vec![0xa0, 6, 4]);
    let b = bookmark(&p);
    assert_eq!(value(&b.title).str(), "later");
    assert_eq!(value(&b.title).updated_at_ms, 2222);
    assert_eq!(value(&b.title).unknown, vec![0x78, 8]);
    assert_eq!(
        value(&b.parent_uuid),
        &SettingValue::string("folder-identity", 1123)
    );
    assert_eq!(value(&b.rank).updated_at_ms, 1123);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(project(&store.db, "a"), Some(p));
}

#[test]
fn missing_repair_intent_or_cursor_claim_never_silently_becomes_a_root_projection() {
    let f = fixture();
    let db = f.connection();
    sign_folder(&db);
    db.execute(
        "UPDATE tab_rows SET parent_id='f',location_stamp=NULL WHERE local_id='a'",
        [],
    )
    .unwrap();
    assert!(project(&db, "a").is_none());
    db.execute(
        "UPDATE tab_rows SET location_stamp=90 WHERE local_id='a'",
        [],
    )
    .unwrap();
    assert_eq!(
        value(&bookmark(&project(&db, "a").unwrap()).parent_uuid).updated_at_ms,
        90
    );
    db.execute(
        "UPDATE entity_cursors SET pending_tombstone=1 WHERE local_claim='f'",
        [],
    )
    .unwrap();
    assert!(project(&db, "a").is_none());
    db.execute("UPDATE entity_cursors SET pending_tombstone=0,local_claim=NULL WHERE identity=CAST('folder-identity' AS BLOB)",[]).unwrap();
    assert!(crate::data::bookmark_projection::project(&db, "a").is_err());
    assert_eq!(pending(&db), None);
}

#[test]
fn unsupported_descendant_rank_does_not_turn_projection_refresh_into_a_move_rejection() {
    let f = fixture();
    let db = f.connection();
    sign_folder(&db);
    let rank = RankValue(StoredRank::from_wire(SettingValue::string(
        "future rank",
        80,
    )));
    db.execute(
        "UPDATE tab_rows SET parent_id='f',rank=? WHERE local_id='a'",
        params![rank],
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut req = move_to(Parent::UseRoot, "Other");
    let Command::MoveBookmarks(ref mut cmd) = req.command else {
        panic!()
    };
    cmd.selection = Selection::new(vec![LocalTabId::new("f".into()).unwrap()]).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &req, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    assert!(project(&store.db, "a").is_none());
    assert_eq!(pending(&store.db), None);
    let (profile, parent, actual): (String, String, RankValue) = store
        .db
        .query_row(
            "SELECT profile_id,parent_id,rank FROM tab_rows WHERE local_id='a'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((profile.as_str(), parent.as_str()), ("Other", "f"));
    assert_eq!(actual, rank);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(project(&store.db, "a").is_none());
}
