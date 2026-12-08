use super::*;
use phi_core::bookmarks::{
    movement::{Destination, Owner, Parent},
    selection::{Gesture, Request as SelectionRequest},
};
use serde_json::Value;
use std::collections::BTreeMap;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-bookmark-movement.json"
    ))
    .unwrap()
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}
fn id(value: &str) -> LocalTabId {
    LocalTabId::new(value.into()).unwrap()
}
fn space(value: &str) -> SpaceRef {
    if value == "default-space" {
        SpaceRef::Default
    } else {
        SpaceRef::Space(LocalSpaceId::new(value.into()).unwrap())
    }
}
fn command(input: &Value) -> Request {
    Request {
        operation: OperationId::from_bytes([78; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::MoveBookmarkSelection(SelectionRequest {
            gesture: if text(input, "mode") == "selection" {
                Gesture::Selection
            } else {
                Gesture::SpaceBatch
            },
            selection: input["selection"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| id(v.as_str().unwrap()))
                .collect(),
            source_profile: LocalProfileId::new(text(input, "source_profile").into()).unwrap(),
            source_space: input["source_space"].as_str().map(space),
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new(text(input, "target_profile").into()).unwrap(),
                    space: space(text(input, "target_space")),
                },
                parent: input["parent"]
                    .as_str()
                    .map_or(Parent::UseRoot, |v| Parent::Explicit(id(v))),
            },
            index: input["index"].as_i64(),
        }),
    }
}
fn initial_date() -> LocalTimestamp {
    LocalTimestamp::from_unix_milliseconds(10_000)
}
fn fixture(before: &Value) -> Fixture {
    let f = Fixture::new();
    let db = f.connection();
    db.execute_batch("BEGIN; DELETE FROM entity_cursors; DELETE FROM bookmark_roots; DELETE FROM tab_rows; INSERT INTO profiles VALUES('Other','other-profile',NULL,NULL,NULL,0,0,0)").unwrap();
    let date = TimestampValue(initial_date());
    for (local, profile) in [
        ("default-space", "Default"),
        ("space-one", "Default"),
        ("space-two", "Other"),
    ] {
        db.execute(
            "INSERT INTO spaces VALUES(?,?,'Space','#123456','circle',0,0,?,?,0,0)",
            params![local, profile, date, date],
        )
        .unwrap();
        if local != "default-space" {
            db.execute(
                "INSERT INTO space_mappings VALUES(1,?,CAST(? AS BLOB),0,0)",
                params![local, local],
            )
            .unwrap();
        }
    }
    let rows = before.as_array().unwrap();
    let identities: BTreeMap<_, _> = rows
        .iter()
        .map(|r| (text(r, "id"), r["identity"].as_str()))
        .collect();
    for r in rows {
        let local = text(r, "id");
        let profile = text(r, "profile");
        let s = text(r, "space");
        let root = r["parent"].is_null();
        let (kind, local_space) = if s == "default-space" {
            (0, None)
        } else {
            (1, Some(s))
        };
        let identity = r["identity"].as_str();
        let parent = r["parent"].as_str();
        let folder = r["folder"].as_bool().unwrap();
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_dormant,sync_uuid,content_stamp,location_stamp,parent_id,content_edited_at,location_edited_at,revision) VALUES(?,?,0,?,?,?,?,?,0,'',0,0,0,?,?,?,0,?,10000,10000,?,?,?,0)",params![local,if folder{2}else{1},text(r,"title"),text(r,"url"),r["index"].as_i64().unwrap(),date,date,profile,kind,local_space,identity.map(str::as_bytes),parent,(!root).then_some(date),(!root).then_some(date)]).unwrap();
        if root {
            db.execute(
                "INSERT INTO bookmark_roots VALUES(?,?,?,?)",
                params![profile, kind, local_space.unwrap_or(""), local],
            )
            .unwrap();
        }
        if let Some(identity) = identity {
            let rank = match r["index"].as_i64().unwrap() {
                0 => "B",
                1 => "V",
                _ => "s",
            };
            let mut rank = wire::SettingValue::string(rank, 10000);
            rank.unknown = vec![0x78, 13];
            let payload = wire::PhiEntity {
                kind: Some(wire::EntityKind::Bookmark(wire::BookmarkEntity {
                    bookmark_uuid: identity.into(),
                    is_folder: folder,
                    title: Some(wire::SettingValue::string(text(r, "title"), 10000)),
                    url: Some(wire::SettingValue::string(text(r, "url"), 10000)),
                    parent_uuid: Some(wire::SettingValue::string(
                        parent.and_then(|p| identities[p]).unwrap_or(""),
                        10000,
                    )),
                    space_uuid: Some(wire::SettingValue::string(s, 10000)),
                    rank: Some(rank),
                    created_at_ms: 10000,
                    unknown: vec![0x60, 7],
                    ..Default::default()
                })),
                unknown: vec![0xa0, 6, 1],
            }
            .encode();
            db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,comparison_version,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(3,?,?,1,?,?,1,?,0,0,0,0,0,0,0,0,0)",params![identity.as_bytes(),format!("server-{identity}"),payload,payload,local]).unwrap();
            db.execute(
                "INSERT INTO tab_assets(tab_id,pane,format,bytes) VALUES(?,0,0,?)",
                params![local, vec![1_u8, 2, 3]],
            )
            .unwrap();
        }
    }
    db.execute_batch("UPDATE store_meta SET storage_commit_sequence=2; COMMIT")
        .unwrap();
    f
}
fn geometry(db: &Connection) -> Value {
    let date = |v: Option<TimestampValue>| -> Value {
        v.map_or(Value::Null, |v| Value::Bool(v.0 != initial_date()))
    };
    let mut stmt=db.prepare("SELECT local_id,parent_id,profile_id,space_ref_kind,space_id,local_index,sync_uuid,row_kind,title,url,updated_at,content_edited_at,location_edited_at,created_at FROM tab_rows ORDER BY local_id").unwrap();
    let values:Vec<Value>=stmt.query_map([],|r| {
        let identity:Option<Vec<u8>>=r.get(6)?;
        Ok(serde_json::json!({"id":r.get::<_,String>(0)?,"parent":r.get::<_,Option<String>>(1)?,"profile":r.get::<_,String>(2)?,"space":if r.get::<_,i64>(3)?==0 {"default-space".into()} else {r.get::<_,String>(4)?},"index":r.get::<_,i64>(5)?,"identity":identity.map(|v|String::from_utf8(v).unwrap()),"folder":r.get::<_,i64>(7)?==2,"title":r.get::<_,String>(8)?,"url":r.get::<_,String>(9)?,"updated":date(r.get(10)?),"content":date(r.get(11)?),"location":date(r.get(12)?),"created":date(r.get(13)?)}))
    }).unwrap().map(Result::unwrap).collect();
    Value::Array(values)
}

#[test]
fn native_vectors_persist_all_geometry_dates_identities_and_reopen_receipts() {
    let vectors = vectors();
    for c in vectors["cases"].as_array().unwrap() {
        let label = text(&c["input"], "label");
        let f = fixture(&c["output"]["before"]);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(geometry(&store.db), c["output"]["before"], "{label}: seed");
        let request = command(&c["input"]);
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        if c["output"]["error"].is_string() {
            assert!(
                matches!(outcome, Outcome::Rejected { .. }),
                "{label}: {outcome:?}"
            );
        } else {
            assert!(
                !matches!(outcome, Outcome::Rejected { .. }),
                "{label}: {outcome:?}"
            );
        }
        assert_eq!(geometry(&store.db), c["output"]["rows"], "{label}");
        let before = f.scan().digest();
        let high_water = store.control.state().unwrap().high_water;
        assert_eq!(
            store
                .execute_at(
                    store.token(),
                    &request,
                    LocalTimestamp::from_unix_milliseconds(i64::MAX / 2)
                )
                .unwrap(),
            outcome
        );
        assert_eq!(f.scan().digest(), before);
        assert_eq!(store.control.state().unwrap().high_water, high_water);
        let mut changed = request.clone();
        let Command::MoveBookmarkSelection(intent) = &mut changed.command else {
            panic!()
        };
        intent.gesture = if intent.gesture == Gesture::Selection {
            Gesture::SpaceBatch
        } else {
            Gesture::Selection
        };
        assert_eq!(
            store.execute_at(store.token(), &changed, date()),
            Err(Error::OperationIdConflict)
        );
        assert_eq!(f.scan().digest(), before);
        let mut stmt = store.db.prepare("SELECT bytes FROM tab_assets").unwrap();
        assert!(
            stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))
                .unwrap()
                .all(|v| v.unwrap() == [1, 2, 3])
        );
        drop(stmt);
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(geometry(&store.db), c["output"]["rows"], "{label}: reopen");
        assert_eq!(
            store.receipt(store.token(), request.operation).unwrap(),
            Some(outcome)
        );
    }
}

#[test]
fn every_selection_write_boundary_rolls_back_and_unknown_commit_replays() {
    let v = vectors();
    let c = &v["cases"][31]; // Nested explicit selection, across Default aliases.
    assert_eq!(c["input"]["selection"], serde_json::json!(["f", "a"]));
    let f = fixture(&c["output"]["before"]);
    let request = command(&c["input"]);
    let count = {
        let planned = plan_geometry(&f.connection(), &request)
            .unwrap()
            .unwrap()
            .unwrap();
        let Mutation::MoveSelection(p) = planned.mutation else {
            panic!()
        };
        p.changes.len()
    };
    for point in (0..count).map(Failure::MoveRow).chain([
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::Commit,
    ]) {
        let f = fixture(&c["output"]["before"]);
        let before = f.scan().digest();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let token = store.token();
        store.failure = Some(point);
        assert_eq!(
            store.execute_at(token, &request, date()),
            Err(if point == Failure::Commit {
                Error::CommitOutcomeUnknown
            } else {
                Error::Storage(None)
            }),
            "{point:?}"
        );
        if point != Failure::Commit {
            assert_eq!(f.scan().digest(), before, "{point:?}");
            assert_eq!(store.receipt(token, request.operation).unwrap(), None);
        }
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(token, &request, date()),
            Err(Error::StaleSession)
        );
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(geometry(&store.db), c["output"]["rows"]);
    }
}

#[test]
fn profile_wide_source_still_requires_each_actual_owner_to_be_writable() {
    let v = vectors();
    let c = &v["cases"][126]; // source_space=None, w and d.
    assert!(c["input"]["source_space"].is_null());
    for unavailable in ["profile", "source", "target"] {
        let f = fixture(&c["output"]["before"]);
        let db = f.connection();
        match unavailable {
            "profile" => db
                .execute(
                    "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                    [],
                )
                .unwrap(),
            "source" => db
                .execute(
                    "UPDATE spaces SET visibility=1 WHERE local_id='space-one'",
                    [],
                )
                .unwrap(),
            _ => db
                .execute(
                    "UPDATE profiles SET availability=1 WHERE local_id='Other'",
                    [],
                )
                .unwrap(),
        };
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let request = command(&c["input"]);
        let high_water = store.control.state().unwrap().high_water;
        assert!(
            matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Rejected {
                    reason: Rejection::UnavailableOwner,
                    ..
                }
            ),
            "{unavailable}"
        );
        assert_eq!(geometry(&store.db), c["output"]["before"]);
        assert_eq!(store.control.state().unwrap().high_water, high_water);
    }
}

#[test]
fn rank_unknowns_content_and_parent_ballots_survive_same_parent_raw_date_writes() {
    let v = vectors();
    let c = &v["cases"][3];
    let f = fixture(&c["output"]["before"]);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let request = command(&c["input"]);
    store.execute_at(store.token(), &request, date()).unwrap();
    let bytes: Vec<u8> = store
        .db
        .query_row(
            "SELECT pending_outbound FROM entity_cursors WHERE local_claim='d'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let entity = wire::PhiEntity::decode(&bytes).unwrap();
    assert_eq!(entity.unknown, [0xa0, 6, 1]);
    let Some(wire::EntityKind::Bookmark(b)) = entity.kind else {
        panic!()
    };
    assert_eq!(b.unknown, [0x60, 7]);
    assert_eq!(b.rank.as_ref().unwrap().unknown, [0x78, 13]);
    assert_eq!(b.rank.as_ref().unwrap().updated_at_ms, 10001);
    assert_eq!(b.parent_uuid.unwrap().updated_at_ms, 10000);
    assert_eq!(b.space_uuid.unwrap().updated_at_ms, 10000);
    assert_eq!(b.title.unwrap().updated_at_ms, 10000);
    assert_eq!(b.url.unwrap().updated_at_ms, 10000);
    let (logical, raw): (i64, TimestampValue) = store
        .db
        .query_row(
            "SELECT location_stamp,location_edited_at FROM tab_rows WHERE local_id='d'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(logical, 10000);
    assert_eq!(raw.0, date());
}
