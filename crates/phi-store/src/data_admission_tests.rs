use super::*;

#[test]
fn version_six_without_local_metadata_state_is_preserved_and_refused() {
    let fixture = Fixture::new();
    let path = fixture.dir.join("version-six.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v6.sql"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',6,6,NULL,0,1,NULL,1,7,1)",
        [&[2u8; 16][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO legacy_extensions VALUES('synthetic',x'01','future',1,1,1,x'ff0001')",
        [],
    )
    .unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

#[test]
fn version_seven_without_reserved_rule_target_is_preserved_and_refused() {
    let fixture = Fixture::new();
    let path = fixture.dir.join("version-seven.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v7.sql"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',7,7,NULL,0,1,NULL,1,7,1)",
        [&[2u8; 16][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO legacy_extensions VALUES('synthetic',x'01','future',1,1,1,x'ff0001')",
        [],
    )
    .unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

#[test]
fn version_eight_without_bookmark_origin_is_preserved_and_refused() {
    let fixture = Fixture::new();
    let path = fixture.dir.join("version-eight.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v8.sql"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',8,8,NULL,0,1,NULL,1,7,1)",
        [&[2u8; 16][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO legacy_extensions VALUES('synthetic',x'01','future',1,1,1,x'ff0001')",
        [],
    )
    .unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

/// Version 10 only adds the `lifecycle_kind` index. A version-9 file, even with
/// a matching version-9 schema history, is refused unchanged: there is no
/// in-place upgrade (docs/data-schema.md).
#[test]
fn version_nine_without_lifecycle_kind_index_is_preserved_and_refused() {
    let fixture = Fixture::new();
    let path = fixture.dir.join("version-nine.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v9.sql"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',9,9,NULL,0,1,NULL,1,7,1)",
        [&[2u8; 16][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO schema_history VALUES(9,x'f73b79de8088ffa8f191aa0d55e3c5bd9b1bd99da3ac3d9098e938a07021cb14',0)",
        [],
    )
    .unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

/// The version-10 DDL: the version-9 fixture plus exactly the version-10
/// delta (`docs/data-schema.md`): the `lifecycle_kind` index and the
/// `store_meta` version CHECK. Tables and columns are those of version 9.
pub(super) fn version_ten_schema() -> String {
    let v9 = include_str!("../../../compatibility/store/core-schema-v9.sql");
    assert_eq!(
        v9.matches("CHECK(schema_version=9 AND minimum_reader=9)")
            .count(),
        1
    );
    assert_eq!(v9.matches("PRAGMA user_version=9;").count(), 1);
    v9.replace(
        "CHECK(schema_version=9 AND minimum_reader=9)",
        "CHECK(schema_version=10 AND minimum_reader=10)",
    )
    .replace(
        "PRAGMA user_version=9;",
        "CREATE INDEX lifecycle_kind ON lifecycle_journals(kind,format_version);\nPRAGMA user_version=10;",
    )
}

/// Version 11 appends the wider-split columns to `tab_rows`. A version-10
/// file, even with a matching version-10 schema history, is refused unchanged
/// with the reason of every older version: no in-place upgrade, and no decoder
/// of version-9 row images (docs/data-schema.md).
#[test]
fn version_ten_without_wide_split_columns_is_preserved_and_refused() {
    let fixture = Fixture::new();
    let path = fixture.dir.join("version-ten.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(&version_ten_schema()).unwrap();
    assert!(
        !db.query_row(
            "SELECT sql FROM sqlite_schema WHERE name='tab_rows'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap()
        .contains("split_anchor")
    );
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',10,10,NULL,0,1,NULL,1,7,1)",
        [&[2u8; 16][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO schema_history VALUES(10,x'95555e51c4fc45076a938890c71490ecfc9d824753c65443dfd07920a3ec05c8',0)",
        [],
    )
    .unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

/// Version 12 appends `sync_state.inbound_acceptance_version` (M5 W8). A
/// populated version-11 file (the independently serialized version-11 DDL,
/// its schema history, a Profile, a Space, a rule and a drained `sync_state`
/// row whose marker stands past entities) is refused unchanged, whether
/// control still names schema 11 or was forged to 12: there is no in-place
/// upgrade (docs/data-schema.md), so no version-11 row is read as 0.
#[test]
fn version_eleven_without_acceptance_version_is_preserved_and_refused() {
    for control_schema in [11, 12] {
        let fixture = Fixture::new();
        let path = fixture.dir.join("version-eleven.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(include_str!(
            "../../../compatibility/store/core-schema-v11.sql"
        ))
        .unwrap();
        db.execute_batch(
            "INSERT INTO store_meta VALUES(1,x'02020202020202020202020202020202','backend','account',11,11,NULL,0,1,NULL,1,7,1);
             INSERT INTO schema_history VALUES(11,x'b77a16197cdac649a1dd4699efc6fe2fcb2423dcfaecc196d48f86d7ab29466e',0);
             INSERT INTO profiles VALUES('Default','profile-guid',NULL,NULL,NULL,0,0);
             INSERT INTO spaces VALUES('space','Default','Space','#123456','circle',0,0,x'01',x'01',0,0);
             INSERT INTO url_rules(local_id,host,target_kind,ask,sort_order,created_at,pending_local_edit,revision) VALUES('r','app:com.example.mail',3,0,0,x'01',0,0);
             INSERT INTO sync_state VALUES(1,x'763131323030307c35','birthday',0,1,x'01',0,1,2,0,0,NULL);",
        )
        .unwrap();
        drop(db);
        let control_db = Connection::open(fixture.dir.join("control.sqlite")).unwrap();
        control_db
            .execute(
                "UPDATE control_meta SET data_schema=? WHERE singleton=1",
                [control_schema],
            )
            .unwrap();
        drop(control_db);
        let before = std::fs::read(&path).unwrap();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(matches!(
            Store::open(&mut control, &path),
            Err(Error::RecoveryRequired)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
    }
}

#[test]
fn profile_intent_without_native_receipt_counterpart_remains_unsupported() {
    use crate::values::MetadataIntentValue;
    use phi_core::metadata_intent::{Field, Intents, Kind};
    {
        let (table, id, kind) = ("profile_local_state", "Default", Kind::Profile);
        let fixture = Fixture::new();
        let db = fixture.connection();
        let mut intent = Intents::new(kind);
        intent
            .edit(Field::Name, wire::Scalar::String("name".into()), 90, None)
            .unwrap();
        db.execute(
            &format!("INSERT INTO {table} VALUES(?,?,NULL,0)"),
            params![id, MetadataIntentValue(intent)],
        )
        .unwrap();
        db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
            .unwrap();
        drop(db);
        let before = fixture.scan();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert!(matches!(
            Store::open(&mut control, &fixture.path),
            Err(Error::UnsupportedState)
        ));
        assert_eq!(fixture.scan(), before);
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
    }
}

#[test]
fn wrong_known_scalar_never_becomes_an_empty_bookmark_value_on_mount() {
    for column in ["server_payload", "reconciled_payload", "pending_outbound"] {
        for field in 0..7 {
            for scalar in [wire::Scalar::Bool(false), wire::Scalar::Int(0)] {
                let fixture = Fixture::new();
                let db = fixture.connection();
                let bytes: Vec<u8> = db
                    .query_row("SELECT server_payload FROM entity_cursors", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                let mut payload = wire::PhiEntity::decode(&bytes).unwrap();
                let Some(wire::EntityKind::Bookmark(bookmark)) = &mut payload.kind else {
                    panic!()
                };
                let target = match field {
                    0 => &mut bookmark.space_uuid,
                    1 => &mut bookmark.parent_uuid,
                    2 => &mut bookmark.rank,
                    3 => &mut bookmark.title,
                    4 => &mut bookmark.url,
                    5 => &mut bookmark.secondary_url,
                    _ => &mut bookmark.secondary_title,
                };
                target.get_or_insert_default().value = Some(scalar.clone());
                db.execute(
                    &format!("UPDATE entity_cursors SET {column}=?"),
                    [payload.encode()],
                )
                .unwrap();
                // Reproduce the dangerous default-getter match: the live row
                // is empty in exactly the field whose wire scalar is wrong.
                if column != "server_payload" && (field == 3 || field == 4) {
                    let name = if field == 3 { "title" } else { "url" };
                    db.execute(
                        &format!("UPDATE tab_rows SET {name}='' WHERE local_id='a'"),
                        [],
                    )
                    .unwrap();
                }
                db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
                    .unwrap();
                drop(db);
                let before = fixture.scan().digest();
                let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
                let clock = control.state().unwrap();
                let checkpoint = control.checkpoint().unwrap();
                assert!(
                    matches!(
                        Store::open(&mut control, &fixture.path),
                        Err(Error::UnsupportedState)
                    ),
                    "{column}/{field}/{scalar:?}"
                );
                assert_eq!(control.state().unwrap(), clock);
                assert_eq!(control.checkpoint().unwrap(), checkpoint);
                assert_eq!(fixture.scan().digest(), before);
            }
        }
    }
}

#[test]
fn absent_values_and_unknown_carriers_survive_mount_and_an_unrelated_edit() {
    let fixture = Fixture::new();
    let db = fixture.connection();
    let bytes: Vec<u8> = db
        .query_row("SELECT server_payload FROM entity_cursors", [], |r| {
            r.get(0)
        })
        .unwrap();
    let mut payload = wire::PhiEntity::decode(&bytes).unwrap();
    let Some(wire::EntityKind::Bookmark(bookmark)) = &mut payload.kind else {
        panic!()
    };
    bookmark.secondary_title = Some(wire::SettingValue {
        updated_at_ms: 900,
        value: None,
        unknown: vec![0x78, 23],
    });
    bookmark.source = i32::MIN;
    let bytes = payload.encode();
    db.execute(
        "UPDATE entity_cursors SET server_payload=?,reconciled_payload=?",
        params![bytes, bytes],
    )
    .unwrap();
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(store.control.state().unwrap().high_water, 900);
    store
        .execute_at(store.token(), &request(40, "new"), date())
        .unwrap();
    let pending: Vec<u8> = store
        .db
        .query_row("SELECT pending_outbound FROM entity_cursors", [], |r| {
            r.get(0)
        })
        .unwrap();
    let pending = wire::PhiEntity::decode(&pending).unwrap();
    let Some(wire::EntityKind::Bookmark(after)) = pending.kind else {
        panic!()
    };
    let Some(wire::EntityKind::Bookmark(before)) = payload.kind else {
        panic!()
    };
    assert_eq!(after.secondary_title, before.secondary_title);
    assert_eq!(after.source, i32::MIN);
    assert_eq!(after.space_uuid, None);
    assert_eq!(after.parent_uuid, None);
    assert_eq!(after.secondary_url, None);
}
#[test]
fn version_one_store_and_unhandled_local_intent_refuse_without_rewriting_evidence() {
    use phi_core::local_intent::{Field, Intents};
    let fixture = Fixture::new();
    let old_path = fixture.dir.join("version-one.sqlite");
    let db = Connection::open(&old_path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v1.sql"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',1,1,NULL,0,1,NULL,1,7,1)",
        [&[2_u8; 16][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO allocator_state VALUES('preserved-v1-evidence',7)",
        [],
    )
    .unwrap();
    drop(db);
    let original = std::fs::read(&old_path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &old_path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&old_path).unwrap(), original);
    let mut intent = Intents::default();
    intent.edit(Field::Title, "é".into(), 80, None).unwrap();
    fixture
        .connection()
        .execute(
            "UPDATE tab_rows SET content_intent=? WHERE local_id='a'",
            [intent.encode().unwrap()],
        )
        .unwrap();
    fixture
        .connection()
        .execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    let before = fixture.scan().digest();
    assert!(matches!(
        Store::open(&mut control, &fixture.path),
        Err(Error::UnsupportedState)
    ));
    assert_eq!(fixture.scan().digest(), before);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

#[test]
fn version_two_packed_identity_store_is_refused_without_reinterpreting_or_rewriting() {
    let fixture = Fixture::new();
    let old_path = fixture.dir.join("version-two.sqlite");
    let db = Connection::open(&old_path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v2.sql"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',2,2,NULL,0,1,NULL,1,7,1)",
        [&[2_u8; 16][..]],
    )
    .unwrap();
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) VALUES('old-pin',3,1,'old','https://old.test/',0,?,?,0,'default',0,0,0,x'0102030405060708090a0b0c0d0e0fff',0,0,'',0)",params![date,date]).unwrap();
    drop(db);
    let original = std::fs::read(&old_path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &old_path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&old_path).unwrap(), original);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

#[test]
fn version_three_store_without_projection_seeds_is_refused_without_rewriting() {
    let fixture = Fixture::new();
    let old_path = fixture.dir.join("version-three.sqlite");
    let db = Connection::open(&old_path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v3.sql"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',3,3,NULL,0,1,NULL,1,7,1)",
        [&[2_u8; 16][..]],
    )
    .unwrap();
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) VALUES('old-pin',3,1,'old','https://old.test/',0,?,?,0,'default',0,0,0,CAST('Legacy-ǅ' AS BLOB),0,0,'',0)",params![date,date]).unwrap();
    drop(db);
    let original = std::fs::read(&old_path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &old_path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&old_path).unwrap(), original);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

#[test]
fn version_four_store_without_complete_repair_records_is_preserved_and_refused() {
    let fixture = Fixture::new();
    let old_path = fixture.dir.join("version-four.sqlite");
    let db = Connection::open(&old_path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v4.sql"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',4,4,NULL,0,1,NULL,1,7,1)",
        [&[2u8; 16][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO pin_identity_repairs VALUES(zeroblob(16),0,1,0,zeroblob(32),NULL,NULL,1)",
        [],
    )
    .unwrap();
    drop(db);
    let original = std::fs::read(&old_path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &old_path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&old_path).unwrap(), original);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

#[test]
fn version_five_without_immutable_split_lineage_is_preserved_and_refused() {
    let fixture = Fixture::new();
    let old_path = fixture.dir.join("version-five.sqlite");
    let db = Connection::open(&old_path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v5.sql"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO store_meta VALUES(1,?,'backend','account',5,5,NULL,0,1,NULL,1,7,1)",
        [&[2u8; 16][..]],
    )
    .unwrap();
    db.execute("INSERT INTO prepared_batches VALUES(zeroblob(16),zeroblob(16),'birthday',x'0102',zeroblob(32),3,1,0,1,x'04',NULL)",[]).unwrap();
    drop(db);
    let original = std::fs::read(&old_path).unwrap();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &old_path),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(std::fs::read(&old_path).unwrap(), original);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

#[test]
fn opaque_bookmark_names_survive_edit_delete_receipts_and_full_reopening() {
    use phi_core::bookmarks::{
        deletion::DeleteRequest,
        movement::{Owner, Selection},
    };
    for name in ["old-guid", "1234567890abcdef", "a\0b", "é", "e\u{301}", "ǅ"] {
        let fixture = Fixture::new();
        let db = fixture.connection();
        let bytes: Vec<u8> = db
            .query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=3",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut baseline = wire::PhiEntity::decode(&bytes).unwrap();
        let Some(wire::EntityKind::Bookmark(b)) = &mut baseline.kind else {
            panic!()
        };
        b.bookmark_uuid = name.into();
        db.execute(
            "UPDATE tab_rows SET sync_uuid=? WHERE local_id='a'",
            [name.as_bytes()],
        )
        .unwrap();
        db.execute("UPDATE entity_cursors SET identity=?,server_payload=?,reconciled_payload=? WHERE kind=3",params![name.as_bytes(),baseline.encode(),baseline.encode()]).unwrap();
        db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
            .unwrap();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        store
            .execute_at(store.token(), &request(150, "new title"), date())
            .unwrap();
        let bytes: Vec<u8> = store
            .db
            .query_row(
                "SELECT pending_outbound FROM entity_cursors WHERE identity=?",
                [name.as_bytes()],
                |r| r.get(0),
            )
            .unwrap();
        let pending = wire::PhiEntity::decode(&bytes).unwrap();
        let Some(wire::EntityKind::Bookmark(b)) = pending.kind else {
            panic!()
        };
        assert_eq!(b.bookmark_uuid, name);
        assert_eq!(b.title.as_ref().unwrap().updated_at_ms, 1123);
        assert_eq!(b.title.as_ref().unwrap().unknown, vec![0x78, 9]);
        let mut command = request(151, "");
        command.expected_revision = None;
        command.command = Command::DeleteBookmarks(DeleteRequest {
            selection: Selection::new(vec![LocalTabId::new("a".into()).unwrap()]).unwrap(),
            owner: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
        });
        let outcome = store.execute_at(store.token(), &command, date()).unwrap();
        let row:(Vec<u8>,Vec<u8>,String,i64,bool)=store.db.query_row("SELECT identity,server_payload,server_id,server_version,pending_delete FROM entity_cursors WHERE kind=3",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        assert_eq!(
            row,
            (
                name.as_bytes().to_vec(),
                baseline.encode(),
                "server-a".into(),
                1,
                true
            )
        );
        let digest = fixture.scan().digest();
        drop(store);
        drop(control);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        assert_eq!(fixture.scan().digest(), digest);
        assert_eq!(
            store.execute_at(store.token(), &command, date()).unwrap(),
            outcome
        );
    }
}
