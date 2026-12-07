//! Rebinding follows the pinned native changeSpaceProfileBody, including
//! preserved raw tags and inactive Space-shaped pin backups.
use super::*;
use crate::values::ContentIntentValue;
use phi_core::local_intent::{Field, Intents};
use rusqlite::types::Value;

#[path = "data_space_rebind_tests.rs"]
mod local_commands;

fn seed(store: &mut Store<'_, '_>, scope: i64, space: &str) {
    let date =
        TimestampValue(LocalTimestamp::from_apple_reference_bits(0x3ff123456789abcd).unwrap());
    let mut intent = Intents::default();
    intent.edit(Field::Title, "Kept".into(), 13, None).unwrap();
    store.commit_lifecycle(|db| {
        fixture_pin_scope(db, scope)?;
        crate::data::tests::sync_tests::drop_landed_root(db, space)?;
        for (id, kind, source, parent) in [
            ("rebind-root",2,3,None),
            ("rebind-child",1,2,Some("rebind-root")),
            ("rebind-raw",4,0,None),
            ("rebind-unknown",5,91,Some("rebind-raw")),
            ("rebind-pin",3,1,None),
        ] {
            db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,override_title,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,secondary_url,secondary_title,layout,last_seen,pin_lineage,pin_dormant,content_edited_at,location_edited_at,content_stamp,location_stamp,parent_id,pin_owner_kind,pin_owner_id,revision,content_intent) VALUES(?,?,?,'Kept','https://kept.test/','local title',7,?,?,4,'kept-icon',1,0,0,'Default',1,?,'https://other.test/','Second','vertical',?,?,0,?,?,13,11,?,?,?,0,?)",params![id,kind,source,date,date,space,date,if kind==3{Some(b"kept-pin".as_slice())}else{None},date,date,parent,if kind==3{Some(2)}else{None},if kind==3{Some(space)}else{None},if kind==3{Some(ContentIntentValue(intent.clone()))}else{None}])?;
            db.execute("INSERT INTO tab_assets VALUES(?,0,0,x'00fffe01',NULL,NULL)",[id])?;
        }
        db.execute("INSERT INTO bookmark_roots VALUES('Default',1,?,'rebind-root')",[space])?;
        Ok(())
    }).unwrap();
}

fn rows(db: &Connection, sql: &str) -> Vec<Vec<Value>> {
    db.prepare(sql)
        .unwrap()
        .query_map([], |r| {
            (0..r.as_ref().column_count())
                .map(|i| r.get(i))
                .collect::<Result<Vec<Value>, _>>()
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}
fn children(db: &Connection) -> Vec<Vec<Value>> {
    rows(
        db,
        "SELECT * FROM tab_rows WHERE local_id LIKE 'rebind-%' ORDER BY local_id",
    )
}
fn assets(db: &Connection) -> Vec<Vec<Value>> {
    rows(
        db,
        "SELECT * FROM tab_assets WHERE tab_id LIKE 'rebind-%' ORDER BY tab_id,pane",
    )
}
fn assert_rebound(db: &Connection, scope: i64, space: &str, mut before: Vec<Vec<Value>>) {
    let q = db.prepare("SELECT * FROM tab_rows").unwrap();
    let profile = q.column_index("profile_id").unwrap();
    let revision = q.column_index("revision").unwrap();
    let kind = q.column_index("row_kind").unwrap();
    let rev: i64 = db
        .query_row("SELECT view_revision FROM store_meta", [], |r| r.get(0))
        .unwrap();
    for row in &mut before {
        if matches!(row[kind], Value::Integer(1 | 2))
            || (scope == 2 && row[kind] == Value::Integer(3))
        {
            row[profile] = Value::Text("Other".into());
            row[revision] = Value::Integer(rev);
        }
    }
    assert_eq!(children(db), before, "scope {scope}");
    assert_eq!(
        db.query_row(
            "SELECT profile_id FROM spaces WHERE local_id=?",
            [space],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "Other"
    );
    assert_eq!(
        db.query_row(
            "SELECT profile_id FROM bookmark_roots WHERE root_id='rebind-root'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "Other"
    );
}
fn rebind(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    version: u64,
) -> Result<(), Error> {
    let h = begin_inventory(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"rebound",
            false,
            &[arrival(
                version,
                &payload("rebind", "other-profile", "Space", "V", 40),
            )],
        ),
    )
    .map(|_| ())
}

#[test]
fn space_rebinding_retags_only_bookmarks_and_current_space_pins_preserving_all_other_fields() {
    for scope in [0, 1, 2] {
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
            &[payload("rebind", "account-default", "Space", "V", 10)],
        );
        let space = local(&store, "rebind");
        add_profile(&mut store, "Other", "other-profile");
        seed(&mut store, scope, &space);
        let before = children(&store.db);
        let before_assets = assets(&store.db);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        rebind(&mut store, &private, &proof, 2).unwrap();
        assert_rebound(&store.db, scope, &space, before);
        let after = children(&store.db);
        assert_eq!(assets(&store.db), before_assets);
        rebind(&mut store, &private, &proof, 3).unwrap();
        assert_eq!(
            children(&store.db),
            after,
            "same binding does not touch children"
        );
        let h = begin_inventory(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"older-binding",
                false,
                &[arrival(
                    4,
                    &payload("rebind", "account-default", "Space", "V", 20),
                )],
            ),
        )
        .unwrap();
        assert_eq!(
            children(&store.db),
            after,
            "older binding cannot retag children"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(children(&store.db), after);
        assert_eq!(assets(&store.db), before_assets);
    }
}

#[test]
fn space_rebinding_owner_and_cursor_transaction_recovers_every_landing_boundary() {
    for scope in [0, 2] {
        for failure in [
            Some(Failure::SyncSpace(0)),
            Some(Failure::SyncSpace(1)),
            Some(Failure::SyncSpace(2)),
            Some(Failure::SyncSpace(3)),
            Some(Failure::SyncSpace(4)),
            Some(Failure::SyncPage(1)),
            Some(Failure::Sequence),
            Some(Failure::Commit),
            None,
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
                &[payload("rebind", "account-default", "Space", "V", 10)],
            );
            let space = local(&store, "rebind");
            add_profile(&mut store, "Other", "other-profile");
            seed(&mut store, scope, &space);
            let before_children = children(&store.db);
            let before_assets = assets(&store.db);
            let h = begin_inventory(&mut store, &private, &proof);
            let before = f.scan();
            if failure.is_none() {
                store.db.execute_batch("CREATE TEMP TRIGGER reject_rebind BEFORE UPDATE ON bookmark_roots WHEN OLD.root_id='rebind-root' BEGIN SELECT RAISE(ABORT,'rebind rollback'); END;").unwrap();
            }
            store.failure = failure;
            let p = payload("rebind", "other-profile", "Space", "V", 40);
            assert!(
                finish(
                    &mut store,
                    &h,
                    &private,
                    &page(b"rebound", false, &[arrival(2, &p)])
                )
                .is_err(),
                "{scope} {failure:?}"
            );
            store.failure = None;
            if failure.is_none() {
                store
                    .db
                    .execute_batch("DROP TRIGGER reject_rebind")
                    .unwrap();
            }
            if failure != Some(Failure::Commit) {
                assert_eq!(f.scan(), before, "{scope} {failure:?}");
            } else {
                assert_rebound(&store.db, scope, &space, before_children.clone());
                assert_eq!(
                    cursor(&store, "rebind"),
                    (Some(p.clone()), Some(p.clone()), None)
                );
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if failure != Some(Failure::Commit) {
                let proof = fresh(&mut store, &private);
                rebind(&mut store, &private, &proof, 2).unwrap();
                assert_rebound(&store.db, scope, &space, before_children);
            }
            assert_eq!(cursor(&store, "rebind"), (Some(p.clone()), Some(p), None));
            assert_eq!(assets(&store.db), before_assets);
            let after = children(&store.db);
            drop(store);
            let store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(children(&store.db), after);
        }
    }
}

#[test]
fn space_rebinding_preservation_does_not_admit_contradictory_active_pin_or_raw_parent_owners() {
    for sql in [
        "UPDATE tab_rows SET profile_id='Other' WHERE local_id='rebind-pin'",
        "UPDATE tab_rows SET profile_id='Other' WHERE local_id='rebind-unknown'",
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
            &[payload("rebind", "account-default", "Space", "V", 10)],
        );
        let space = local(&store, "rebind");
        add_profile(&mut store, "Other", "other-profile");
        seed(&mut store, 2, &space);
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(matches!(
            Store::open(&mut control, &f.path),
            Err(Error::InvalidData)
        ));
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn space_rebinding_preserved_foreign_profile_tags_remain_in_the_exact_space_delete_domain() {
    use crate::data::space_deletion::{self as deletion, local};
    for scope in [0, 1, 2] {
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
            &[
                payload("rebind", "account-default", "Space", "V", 10),
                payload("spare", "account-default", "Spare", "W", 10),
            ],
        );
        let space = self::local(&store, "rebind");
        add_profile(&mut store, "Other", "other-profile");
        seed(&mut store, scope, &space);
        rebind(&mut store, &private, &proof, 2).unwrap();
        let outside = rows(
            &store.db,
            "SELECT * FROM tab_rows WHERE local_id NOT LIKE 'rebind-%' ORDER BY local_id",
        );
        let id = LocalSpaceId::new(space).unwrap();
        let op = OperationId::from_bytes([210; 16]);
        let local::Start::Review(a) = store
            .request_local_space_deletion(store.token(), op, id.clone(), 0)
            .unwrap()
        else {
            panic!("new local deletion");
        };
        let local::Decision::Dispatch(a) = store
            .finish_local_space_deletion_review(
                a,
                deletion::Observation::Present {
                    local: id,
                    importing: false,
                },
                0,
            )
            .unwrap()
        else {
            panic!("another visible Space remains");
        };
        store
            .finish_local_space_deletion(
                a,
                deletion::Outcome::Hidden,
                0,
                LocalTimestamp::from_unix_milliseconds(100),
            )
            .unwrap();
        assert!(children(&store.db).is_empty());
        assert!(assets(&store.db).is_empty());
        assert_eq!(
            rows(
                &store.db,
                "SELECT * FROM tab_rows WHERE local_id NOT LIKE 'rebind-%' ORDER BY local_id"
            ),
            outside
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store
                .lookup_local_space_deletion(store.token(), op, 0)
                .unwrap(),
            local::Work::Done(_)
        ));
        assert!(children(&store.db).is_empty());
        assert!(assets(&store.db).is_empty());
    }
}
