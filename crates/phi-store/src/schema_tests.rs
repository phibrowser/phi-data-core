use super::*;
use rusqlite::Connection;
use std::collections::BTreeSet;

#[test]
fn schema_thirteen_definition_and_registry_ids_are_frozen() {
    // Independent Python struct/SHA-256 serialization of the reviewed schema
    // contract; not a client oracle. Changes require an explicit schema review.
    let expected = "e6046362c67806e7a45f4e71b32a27465e03274591ee02319680d0db3de0604b";
    let actual: String = definition_digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn data_schema_covers_every_designed_table_and_uses_no_implicit_allocator() {
    let mut db = Connection::open_in_memory().unwrap();
    create_data(&mut db).unwrap();
    verify_data(&db).unwrap();
    let expected = [
        "store_meta",
        "schema_history",
        "allocator_state",
        "profiles",
        "spaces",
        "tab_rows",
        "tab_assets",
        "bookmark_roots",
        "url_rules",
        "data_settings",
        "setting_values",
        "space_preferences",
        "profile_mappings",
        "space_mappings",
        "entity_cursors",
        "live_rejections",
        "pin_identity_repairs",
        "pin_repair_candidates",
        "pin_repair_references",
        "sync_state",
        "kind_sync_state",
        "unreadable_arrivals",
        "unmatched_tombstones",
        "lifecycle_journals",
        "prepared_batches",
        "prepared_commits",
        "prepared_dependencies",
        "host_effects",
        "import_staging",
        "import_chunks",
        "command_receipts",
        "legacy_extensions",
        "profile_local_state",
        "space_local_state",
    ];
    let actual: BTreeSet<String> = db
        .prepare("SELECT name FROM sqlite_schema WHERE type='table'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(actual, expected.into_iter().map(str::to_owned).collect());
    let tables = data_tables();
    assert_eq!(tables.len(), 34);
    let origin = tables
        .iter()
        .find(|t| t.id == 6)
        .unwrap()
        .columns
        .iter()
        .find(|c| c.id == 37)
        .unwrap();
    assert_eq!(
        (origin.name.as_str(), origin.kind, origin.nullable),
        ("bookmark_adoption_manifest", ValueType::Blob, true)
    );
    assert_eq!(
        tables
            .iter()
            .map(|table| table.columns.len())
            .sum::<usize>(),
        354
    );
    let acceptance = tables
        .iter()
        .find(|t| t.id == 20)
        .unwrap()
        .columns
        .iter()
        .find(|c| c.id == 13)
        .unwrap();
    assert_eq!(
        (
            acceptance.name.as_str(),
            acceptance.kind,
            acceptance.nullable
        ),
        ("inbound_acceptance_version", ValueType::Integer, false)
    );
    let intent = tables
        .iter()
        .find(|table| table.id == 6)
        .unwrap()
        .columns
        .iter()
        .find(|column| column.id == 35)
        .unwrap();
    assert_eq!(
        (
            intent.id,
            intent.name.as_str(),
            intent.kind,
            intent.nullable
        ),
        (35, "content_intent", ValueType::Blob, true)
    );
    let seed = tables
        .iter()
        .find(|t| t.id == 6)
        .unwrap()
        .columns
        .iter()
        .find(|c| c.id == 36)
        .unwrap();
    assert_eq!(
        (seed.name.as_str(), seed.kind, seed.nullable),
        ("pin_projection_seed", ValueType::Blob, true)
    );
    let record = tables
        .iter()
        .find(|t| t.id == 17)
        .unwrap()
        .columns
        .iter()
        .find(|c| c.id == 9)
        .unwrap();
    assert_eq!(
        (record.name.as_str(), record.kind, record.nullable),
        ("case_record", ValueType::Blob, false)
    );
    assert_eq!(
        tables
            .iter()
            .map(|table| table.id)
            .collect::<BTreeSet<_>>()
            .len(),
        tables.len()
    );
    for table in tables {
        assert!(!table.primary_key.is_empty());
        let flags: (i64, i64) = db
            .query_row(
                "SELECT wr,strict FROM pragma_table_list WHERE name=?",
                [&table.name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(flags, (1, 1));
    }
    data_manifest().unwrap();
}

#[test]
fn altered_constraints_indexes_defaults_and_extra_objects_are_refused() {
    for change in [
        "PRAGMA user_version=1",
        "PRAGMA user_version=2",
        "PRAGMA user_version=3",
        "PRAGMA user_version=5",
        "PRAGMA user_version=6",
        "PRAGMA user_version=7",
        "PRAGMA user_version=8",
        "PRAGMA user_version=9",
        "PRAGMA user_version=10",
        "PRAGMA user_version=11",
        "PRAGMA user_version=12",
        "PRAGMA user_version=14",
        "PRAGMA application_id=0",
        "CREATE TABLE extra(id INTEGER PRIMARY KEY) STRICT",
        "CREATE INDEX extra_index ON profiles(local_id)",
        "CREATE TRIGGER extra_trigger AFTER INSERT ON profiles BEGIN SELECT 1; END",
        "DROP INDEX live_pin_identity",
        "DROP INDEX lifecycle_kind",
        "DROP INDEX pin_split_slot",
        "PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql=replace(sql,'split_slot BETWEEN 0 AND 3','split_slot BETWEEN 0 AND 4') WHERE name='tab_rows'; PRAGMA writable_schema=OFF",
        "PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql=replace(sql,'CHECK(singleton=1)','CHECK(singleton>=1)') WHERE name='store_meta'; PRAGMA writable_schema=OFF",
        "PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql=replace(sql,'REFERENCES profiles(local_id)','REFERENCES profiles(guid)') WHERE name='spaces'; PRAGMA writable_schema=OFF",
        "PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql=replace(sql,'name TEXT NOT NULL','name TEXT NOT NULL DEFAULT 0') WHERE name='spaces'; PRAGMA writable_schema=OFF",
        "PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql=replace(sql,'CHECK(inbound_acceptance_version>=0)','CHECK(inbound_acceptance_version>=-1)') WHERE name='sync_state'; PRAGMA writable_schema=OFF",
        "PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql=replace(sql,'CHECK(scope IN (0,1))','CHECK(scope IN (0,1,2))') WHERE name='profiles'; PRAGMA writable_schema=OFF",
    ] {
        let mut db = Connection::open_in_memory().unwrap();
        create_data(&mut db).unwrap();
        db.execute_batch(change).unwrap();
        assert!(verify_data(&db).is_err(), "{change}");
    }
}

#[test]
fn schema_creation_refuses_nonempty_databases_without_mutating_them() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE unrelated(value TEXT); INSERT INTO unrelated VALUES('keep'); PRAGMA user_version=99;").unwrap();
    assert!(create_data(&mut db).is_err());
    assert_eq!(
        db.query_row("SELECT value FROM unrelated", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "keep"
    );
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        99
    );
}

#[test]
fn legacy_v13_property_names_have_explicit_common_storage_dispositions() {
    // Independent inventory check: changing a legacy property cannot silently
    // leave the common schema contract behind. Relationship arrays are derived.
    let tables = data_tables();
    for (table, columns) in [
        (
            "profiles",
            vec![
                "local_id",
                "guid",
                "display_name",
                "sync_uuid",
                "created_at",
            ],
        ),
        (
            "spaces",
            vec![
                "local_id",
                "profile_id",
                "name",
                "color_hex",
                "icon_name",
                "sort_order",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "tab_rows",
            vec![
                "local_id",
                "row_kind",
                "source_type",
                "title",
                "url",
                "override_title",
                "local_index",
                "created_at",
                "updated_at",
                "source",
                "icon",
                "is_opened",
                "created_by_chromium",
                "needs_metadata",
                "profile_id",
                "space_id",
                "secondary_url",
                "secondary_title",
                "layout",
                "split_partner",
                "last_seen",
                "pin_lineage",
                "pin_dormant",
                "sync_uuid",
                "content_edited_at",
                "location_edited_at",
                "parent_id",
            ],
        ),
        (
            "tab_assets",
            vec!["tab_id", "pane", "format", "bytes", "width", "height"],
        ),
        (
            "url_rules",
            vec![
                "local_id",
                "host",
                "path_prefix",
                "target_kind",
                "space_id",
                "ask",
                "sort_order",
                "created_at",
                "sync_uuid",
                "content_edited_at",
                "target_edited_at",
                "deleted_at",
                "pending_local_edit",
                "merge_partner_uuid",
            ],
        ),
        (
            "space_preferences",
            vec!["space_id", "key", "text_value", "raw_number"],
        ),
    ] {
        let actual = tables.iter().find(|t| t.name == table).unwrap();
        for column in columns {
            assert!(
                actual.columns.iter().any(|c| c.name == column),
                "{table}.{column}"
            );
        }
    }
}

fn local_rows(db: &Connection) {
    db.execute_batch("PRAGMA foreign_keys=ON;
        INSERT INTO profiles VALUES('Default','guid',NULL,NULL,NULL,0,0,0);
        INSERT INTO spaces VALUES('space','Default','Name','#000','icon',0,0,x'01010000000000000000',x'01010000000000000000',0,0);").unwrap();
}

fn pin(
    db: &Connection,
    id: &str,
    owner_kind: i64,
    owner: &str,
    dormant: i64,
) -> rusqlite::Result<usize> {
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) VALUES(?,3,1,'','https://example.test',0,x'01010000000000000000',x'01010000000000000000',0,'',0,0,0,zeroblob(16),?,?,?,0)",rusqlite::params![id,dormant,owner_kind,owner])
}

#[test]
fn pin_uniqueness_includes_owner_and_dormant_rows_are_explicit() {
    let mut db = Connection::open_in_memory().unwrap();
    create_data(&mut db).unwrap();
    local_rows(&db);
    pin(&db, "app", 0, "", 0).unwrap();
    assert!(pin(&db, "duplicate", 0, "", 0).is_err());
    pin(&db, "profile", 1, "Default", 0).unwrap();
    pin(&db, "space", 2, "space", 0).unwrap();
    pin(&db, "dormant", 0, "", 1).unwrap();
    assert!(
        db.execute(
            "UPDATE tab_rows SET pin_dormant=0 WHERE local_id='dormant'",
            []
        )
        .is_err()
    );
    assert!(pin(&db, "bad-app-owner", 0, "Default", 0).is_err());
    assert!(
        db.execute(
            "UPDATE tab_rows SET pin_owner_kind=NULL WHERE local_id='app'",
            []
        )
        .is_err()
    );
    // SQL CHECK must evaluate false, not NULL, for malformed tagged references.
    assert!(
        db.execute(
            "UPDATE tab_rows SET space_id='space',space_ref_kind=NULL WHERE local_id='app'",
            []
        )
        .is_err()
    );
}

#[test]
fn deferred_foreign_keys_enforce_whole_transaction_and_do_not_cascade() {
    let mut db = Connection::open_in_memory().unwrap();
    create_data(&mut db).unwrap();
    local_rows(&db);
    let tx = db.transaction().unwrap();
    tx.execute("UPDATE spaces SET profile_id='not-created'", [])
        .unwrap();
    assert!(tx.commit().is_err());
    assert_eq!(
        db.query_row("SELECT profile_id FROM spaces", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "Default"
    );
    assert!(db.execute("DELETE FROM profiles", []).is_err());
    // Tampered writers bypassing FK enforcement are detected before admission.
    db.execute_batch("PRAGMA foreign_keys=OFF; UPDATE spaces SET profile_id='missing';")
        .unwrap();
    assert!(verify_data(&db).is_err());
}

#[test]
fn typed_nullable_settings_and_metadata_constraints_reject_invalid_states() {
    let mut db = Connection::open_in_memory().unwrap();
    create_data(&mut db).unwrap();
    for sql in [
        "INSERT INTO store_meta VALUES(2,zeroblob(16),'backend','account',13,13,NULL,0,0,NULL,1,0,0)",
        "INSERT INTO command_receipts VALUES(zeroblob(16),zeroblob(32),1,1,x'',0,0)",
        "INSERT INTO live_rejections VALUES(1,x'01',0,zeroblob(32),4,NULL,0)",
        "INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(1,x'01',1,1,0,0,0,0,0,0,0,0,0)",
        "INSERT INTO setting_values(key,value_kind,stamp,applicability,adoption_state,revision) VALUES('invalid-bool',1,0,0,0,0)",
        "INSERT INTO setting_values(key,value_kind,bool_value,integer_value,stamp,applicability,adoption_state,revision) VALUES('two-values',1,1,0,0,0,0,0)",
        "INSERT INTO space_preferences VALUES('default-space','theme',NULL,NULL)",
        // The acceptance version has no default and no negative value.
        "INSERT INTO sync_state(singleton,reconfiguration_required,enrollment_epoch,replay_in_progress,full_replay_complete,replay_generation,settings_heal_rounds,cursor_loss) VALUES(1,0,0,0,0,0,0,0)",
        "INSERT INTO sync_state VALUES(1,NULL,NULL,0,0,NULL,0,0,0,0,0,NULL,-1)",
    ] {
        assert!(db.execute_batch(sql).is_err(), "{sql}");
    }
    db.execute_batch("INSERT INTO setting_values(key,value_kind,stamp,applicability,adoption_state,revision) VALUES('none',0,0,0,0,0);").unwrap();
    verify_data(&db).unwrap();
}

#[test]
fn generic_incognito_rule_target_has_no_persisted_space_foreign_key() {
    let mut db = Connection::open_in_memory().unwrap();
    create_data(&mut db).unwrap();
    db.execute("INSERT INTO url_rules(local_id,host,target_kind,ask,sort_order,created_at,pending_local_edit,revision) VALUES('r','example.test',3,0,0,x'01',0,0)",[]).unwrap();
    assert!(
        db.execute("UPDATE url_rules SET space_id='runtime-private-space'", [])
            .is_err()
    );
    assert!(
        db.execute("UPDATE url_rules SET target_kind=4", [])
            .is_err()
    );
    assert_eq!(
        db.query_row("SELECT target_kind FROM url_rules", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        3
    );
}

/// A version-10 schema (the version-9 fixture plus the documented version-10
/// delta, as `data_admission_tests.rs` builds it) is refused by schema
/// verification, both as written and with its user version forged to the
/// current one: there is no in-place upgrade and no reader of the older layout.
#[test]
fn version_ten_schema_is_refused_by_verification() {
    let v9 = include_str!("../../../compatibility/store/core-schema-v9.sql");
    let v10 = v9
        .replace(
            "CHECK(schema_version=9 AND minimum_reader=9)",
            "CHECK(schema_version=10 AND minimum_reader=10)",
        )
        .replace(
            "PRAGMA user_version=9;",
            "CREATE INDEX lifecycle_kind ON lifecycle_journals(kind,format_version);\nPRAGMA user_version=10;",
        );
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(&v10).unwrap();
    assert!(matches!(verify_data(&db), Err(Error::SchemaMismatch)));
    db.execute_batch(&format!("PRAGMA user_version={DATA_VERSION}"))
        .unwrap();
    assert!(matches!(verify_data(&db), Err(Error::SchemaMismatch)));
}

/// The independently serialized version-11 schema (`core-schema-v11.sql`,
/// from `2e4b164`) is refused by verification as written and with its user
/// version forged to the current one: there is no in-place upgrade of
/// version 11.
#[test]
fn version_eleven_schema_is_refused_by_verification() {
    let v11 = include_str!("../../../compatibility/store/core-schema-v11.sql");
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(v11).unwrap();
    assert!(matches!(verify_data(&db), Err(Error::SchemaMismatch)));
    db.execute_batch(&format!("PRAGMA user_version={DATA_VERSION}"))
        .unwrap();
    assert!(matches!(verify_data(&db), Err(Error::SchemaMismatch)));
}

/// The independently serialized version-12 schema (`core-schema-v12.sql`,
/// from `a2c912a`) is refused by verification as written and with its user
/// version forged to 13: only the mount's in-place migration
/// (`migration_v13`) turns a version-12 store into a version-13 one.
#[test]
fn version_twelve_schema_is_refused_by_verification() {
    let v12 = include_str!("../../../compatibility/store/core-schema-v12.sql");
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(v12).unwrap();
    assert!(matches!(verify_data(&db), Err(Error::SchemaMismatch)));
    db.execute_batch("PRAGMA user_version=13").unwrap();
    assert!(matches!(verify_data(&db), Err(Error::SchemaMismatch)));
}

/// Embedded row images keep `ROW_IMAGE_VERSION` while the layout of every
/// imaged table is unchanged. Version 10 only added the `lifecycle_kind` index
/// and the `store_meta` version CHECK (store metadata is never imaged), and
/// kept version-9 images. Version 11 appends the `tab_rows` columns 38–43 of
/// the wider splits, their CHECKs and FK, and the `pin_split_slot` index, so
/// images move to version 10. Version 12 appends only
/// `sync_state.inbound_acceptance_version` and its CHECK (no image describes
/// `sync_state`) and the `store_meta` version CHECK, so images stay version 10.
/// Version 13 appends only `profiles.scope` and its CHECK (no image describes
/// `profiles`) and the `store_meta` version CHECK, so images stay version 10.
/// Every other table must still match the independently serialized version-9
/// DDL exactly; `tab_rows` must equal it plus exactly the appended columns and
/// constraints, `sync_state` must equal the independently serialized
/// version-11 DDL plus exactly the version-12 delta, and `profiles` and
/// `store_meta` the independently serialized version-12 DDL plus exactly the
/// version-13 delta.
#[test]
fn row_image_version_names_the_table_layout() {
    assert_eq!((DATA_VERSION, ROW_IMAGE_VERSION), (13, 10));
    let v9 = Connection::open_in_memory().unwrap();
    v9.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v9.sql"
    ))
    .unwrap();
    let v11 = Connection::open_in_memory().unwrap();
    v11.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v11.sql"
    ))
    .unwrap();
    let v12 = Connection::open_in_memory().unwrap();
    v12.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v12.sql"
    ))
    .unwrap();
    let mut current = Connection::open_in_memory().unwrap();
    create_data(&mut current).unwrap();
    let tables = |db: &Connection| -> Vec<(String, String)> {
        db.prepare("SELECT name,sql FROM sqlite_schema WHERE type='table' AND name NOT IN ('store_meta','tab_rows','sync_state','profiles') ORDER BY name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(tables(&v9).len(), 30);
    assert_eq!(tables(&v9), tables(&current));
    assert_eq!(tables(&v11), tables(&current));
    assert_eq!(tables(&v12), tables(&current));
    let table = |db: &Connection, name: &str| -> String {
        db.query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?",
            [name],
            |r| r.get(0),
        )
        .unwrap()
    };
    let expected = table(&v9, "tab_rows")
        .replace(
            "bookmark_adoption_manifest BLOB, PRIMARY KEY(local_id)",
            "bookmark_adoption_manifest BLOB, split_anchor TEXT, split_slot INTEGER, pane3_url TEXT, pane3_title TEXT, pane4_url TEXT, pane4_title TEXT, PRIMARY KEY(local_id)",
        )
        .replace(
            "FOREIGN KEY(split_partner) REFERENCES tab_rows(local_id) DEFERRABLE INITIALLY DEFERRED) STRICT",
            "FOREIGN KEY(split_partner) REFERENCES tab_rows(local_id) DEFERRABLE INITIALLY DEFERRED, \
             CHECK((split_anchor IS NULL)=(split_slot IS NULL)), \
             CHECK(split_slot IS NULL OR (row_kind=3 AND split_partner IS NULL AND split_slot BETWEEN 0 AND 3 AND (split_slot=0)=(split_anchor=local_id))), \
             CHECK(pane3_url IS NOT NULL OR (pane3_title IS NULL AND pane4_url IS NULL)), \
             CHECK(pane4_url IS NOT NULL OR pane4_title IS NULL), \
             CHECK(pane3_url IS NULL OR (row_kind=1 AND secondary_url IS NOT NULL)), \
             CHECK(coalesce(pane3_url,'x')<>'' AND coalesce(pane3_title,'x')<>'' AND coalesce(pane4_url,'x')<>'' AND coalesce(pane4_title,'x')<>''), \
             FOREIGN KEY(split_anchor) REFERENCES tab_rows(local_id) DEFERRABLE INITIALLY DEFERRED) STRICT",
        );
    assert_eq!(table(&current, "tab_rows"), expected);
    assert_eq!(table(&v11, "tab_rows"), expected);
    assert_eq!(table(&v9, "sync_state"), table(&v11, "sync_state"));
    assert_eq!(
        table(&current, "sync_state"),
        table(&v11, "sync_state")
            .replace(
                "imported_format_versions BLOB, PRIMARY KEY(singleton)",
                "imported_format_versions BLOB, inbound_acceptance_version INTEGER NOT NULL, PRIMARY KEY(singleton)",
            )
            .replace(
                "settings_heal_rounds>=0)) STRICT",
                "settings_heal_rounds>=0), CHECK(inbound_acceptance_version>=0)) STRICT",
            )
    );
    assert_eq!(table(&v12, "sync_state"), table(&current, "sync_state"));
    assert_eq!(table(&v12, "tab_rows"), table(&current, "tab_rows"));
    assert_eq!(table(&v9, "profiles"), table(&v12, "profiles"));
    assert_eq!(
        table(&current, "profiles"),
        table(&v12, "profiles")
            .replace(
                "revision INTEGER NOT NULL, PRIMARY KEY(local_id)",
                "revision INTEGER NOT NULL, scope INTEGER NOT NULL, PRIMARY KEY(local_id)",
            )
            .replace(
                "CHECK(revision>=0)) STRICT",
                "CHECK(revision>=0), CHECK(scope IN (0,1))) STRICT",
            )
    );
    assert_eq!(
        table(&v12, "store_meta"),
        table(&v11, "store_meta").replace(
            "CHECK(schema_version=11 AND minimum_reader=11)",
            "CHECK(schema_version=12 AND minimum_reader=12)",
        )
    );
    assert_eq!(
        table(&current, "store_meta"),
        table(&v12, "store_meta").replace(
            "CHECK(schema_version=12 AND minimum_reader=12)",
            "CHECK(schema_version=13 AND minimum_reader=13)",
        )
    );
    let indexes = |db: &Connection| -> BTreeSet<(String, Option<String>)> {
        db.prepare("SELECT name,sql FROM sqlite_schema WHERE type='index'")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(indexes(&v11), indexes(&current));
    assert_eq!(indexes(&v12), indexes(&current));
    let mut added: BTreeSet<String> = indexes(&current)
        .into_iter()
        .filter(|(_, sql)| sql.is_some())
        .map(|(name, _)| name)
        .collect();
    for (name, sql) in indexes(&v9) {
        if sql.is_some() {
            assert!(added.remove(&name), "{name}");
        }
    }
    assert_eq!(
        added,
        BTreeSet::from(["lifecycle_kind".to_owned(), "pin_split_slot".to_owned()])
    );
}

/// Five live App Pins, a bookmark with a second pane, one without, a folder.
fn wide_rows() -> Connection {
    let mut db = Connection::open_in_memory().unwrap();
    create_data(&mut db).unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    for (index, id) in ["a", "b", "c", "d", "e"].into_iter().enumerate() {
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) VALUES(?1,3,1,'','https://example.test',?2,x'01010000000000000000',x'01010000000000000000',0,'',0,0,0,CAST(?1 AS BLOB),0,0,'',0)",rusqlite::params![id,index as i64]).unwrap();
    }
    for (id, kind, secondary) in [
        ("split", 1, Some("https://two.test")),
        ("plain", 1, None),
        ("folder", 2, Some("https://two.test")),
    ] {
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_dormant,revision,secondary_url) VALUES(?,?,1,'','https://one.test',0,x'01010000000000000000',x'01010000000000000000',0,'',0,0,0,0,0,?)",rusqlite::params![id,kind,secondary]).unwrap();
    }
    db
}
/// Writes the given (row, anchor, slot) memberships in one transaction.
fn wide_unit(db: &mut Connection, members: &[(&str, &str, i64)]) -> rusqlite::Result<()> {
    let tx = db.transaction()?;
    for (id, anchor, slot) in members {
        tx.execute(
            "UPDATE tab_rows SET split_anchor=?,split_slot=? WHERE local_id=?",
            rusqlite::params![anchor, slot, id],
        )?;
    }
    tx.commit()
}

type ShapeRow = (String, Option<String>, Option<i64>, Option<String>);
type Shape = (
    &'static str,
    &'static [(&'static str, &'static str, i64)],
    &'static str,
);
/// Each illegal shape on a fresh store: the unit it starts from, then the change.
const ILLEGAL_SHAPES: &[Shape] = &[
    (
        "slot without anchor",
        &[],
        "UPDATE tab_rows SET split_slot=0 WHERE local_id='a'",
    ),
    (
        "anchor without slot",
        &[],
        "UPDATE tab_rows SET split_anchor='a' WHERE local_id='a'",
    ),
    (
        "a fifth pane in slot 4",
        &[("a", "a", 0), ("b", "a", 1), ("c", "a", 2), ("d", "a", 3)],
        "UPDATE tab_rows SET split_anchor='a',split_slot=4 WHERE local_id='e'",
    ),
    (
        "a fifth pane in a taken slot",
        &[("a", "a", 0), ("b", "a", 1), ("c", "a", 2), ("d", "a", 3)],
        "UPDATE tab_rows SET split_anchor='a',split_slot=3 WHERE local_id='e'",
    ),
    (
        "duplicate slot",
        &[("a", "a", 0), ("b", "a", 1)],
        "UPDATE tab_rows SET split_anchor='a',split_slot=1 WHERE local_id='c'",
    ),
    (
        "anchor outside slot 0",
        &[],
        "UPDATE tab_rows SET split_anchor='a',split_slot=1 WHERE local_id='a'",
    ),
    (
        "slot 0 on a non-anchor",
        &[("a", "a", 0)],
        "UPDATE tab_rows SET split_anchor='a',split_slot=0 WHERE local_id='b'",
    ),
    (
        "member with a partner link",
        &[("a", "a", 0), ("b", "a", 1), ("c", "a", 2)],
        "UPDATE tab_rows SET split_partner='d' WHERE local_id='b'",
    ),
    (
        "unit on a bookmark",
        &[],
        "UPDATE tab_rows SET split_anchor='split',split_slot=0 WHERE local_id='split'",
    ),
    (
        "dangling anchor",
        &[],
        "BEGIN; UPDATE tab_rows SET split_anchor='gone',split_slot=1 WHERE local_id='b'; COMMIT",
    ),
    (
        "pane 4 without pane 3",
        &[],
        "UPDATE tab_rows SET pane4_url='https://four.test' WHERE local_id='split'",
    ),
    (
        "pane 3 title without its URL",
        &[],
        "UPDATE tab_rows SET pane3_title='Three' WHERE local_id='split'",
    ),
    (
        "pane 4 title without its URL",
        &[],
        "UPDATE tab_rows SET pane3_url='https://three.test',pane4_title='Four' WHERE local_id='split'",
    ),
    (
        "pane 3 without a second pane",
        &[],
        "UPDATE tab_rows SET pane3_url='https://three.test' WHERE local_id='plain'",
    ),
    (
        "pane 3 on a folder",
        &[],
        "UPDATE tab_rows SET pane3_url='https://three.test' WHERE local_id='folder'",
    ),
    (
        "pane 3 on a Pin",
        &[],
        "UPDATE tab_rows SET secondary_url='https://two.test',pane3_url='https://three.test' WHERE local_id='e'",
    ),
    (
        "empty pane 3 title",
        &[],
        "UPDATE tab_rows SET pane3_url='https://three.test',pane3_title='' WHERE local_id='split'",
    ),
    (
        "empty pane 3 URL",
        &[],
        "UPDATE tab_rows SET pane3_url='' WHERE local_id='split'",
    ),
    (
        "empty pane 4 title",
        &[],
        "UPDATE tab_rows SET pane3_url='https://three.test',pane4_url='https://four.test',pane4_title='' WHERE local_id='split'",
    ),
];

/// Schema 11 (wider splits): SQL refuses every unit and pane shape it can
/// express; admission refuses the rest at mount (`data_pin_wide_tests.rs`).
#[test]
fn wide_split_columns_refuse_illegal_shapes_in_sql() {
    // Legal: units of three and four Pins, a split bookmark with panes 3 and 4.
    let mut db = wide_rows();
    wide_unit(&mut db, &[("a", "a", 0), ("b", "a", 1), ("c", "a", 2)]).unwrap();
    wide_unit(&mut db, &[("d", "a", 3)]).unwrap();
    db.execute("UPDATE tab_rows SET pane3_url='https://three.test',pane3_title='Three',pane4_url='https://four.test',pane4_title='Four' WHERE local_id='split'",[]).unwrap();
    verify_data(&db).unwrap();
    db.execute(
        "UPDATE tab_rows SET pane4_url=NULL,pane4_title=NULL WHERE local_id='split'",
        [],
    )
    .unwrap();
    verify_data(&db).unwrap();
    for (name, unit, change) in ILLEGAL_SHAPES {
        let mut db = wide_rows();
        wide_unit(&mut db, unit).unwrap();
        let shape = |db: &Connection| -> Vec<ShapeRow> {
            db.prepare(
                "SELECT local_id,split_anchor,split_slot,pane3_url FROM tab_rows ORDER BY local_id",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        };
        let before = shape(&db);
        assert!(db.execute_batch(change).is_err(), "{name}");
        let _ = db.execute_batch("ROLLBACK");
        assert_eq!(shape(&db), before, "{name}");
    }
}
