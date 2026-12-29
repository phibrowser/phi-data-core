//! Witnesses of the in-place migration of a version-12 data file
//! (`migration_v13`, `docs/data-schema.md` "In-place migrations").
//!
//! Two sources of a version-12 file: a store that the version-12 build wrote
//! (`tests/fixtures/schema-12-store`, recorded at `a2c912a` from two enrolled
//! replicas that synced, by a test of that build that is not kept), and a
//! fixture store rewritten
//! into the independently serialized version-12 DDL
//! (`compatibility/store/core-schema-v12.sql`) with its rows.
use super::*;
use crate::data::migration_v13::{self, interruption};
use rusqlite::types::Value;

/// The store that the version-12 build wrote: its control and data files.
const RECORDED: [(&str, &[u8]); 2] = [
    (
        "control.sqlite",
        include_bytes!("../tests/fixtures/schema-12-store/control.sqlite"),
    ),
    (
        "data.sqlite",
        include_bytes!("../tests/fixtures/schema-12-store/data.sqlite"),
    ),
];

/// A fixture whose files are the recorded version-12 store.
pub(super) fn recorded() -> Fixture {
    let f = Fixture::new_replica("account", [111; 16]);
    for (name, bytes) in RECORDED {
        fs::write(f.dir.join(name), bytes).unwrap();
    }
    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(f.dir.join(format!("control.sqlite{suffix}")));
        let _ = fs::remove_file(f.dir.join(format!("data.sqlite{suffix}")));
    }
    f
}

/// A fixture whose data file is rewritten into the version-12 DDL with its
/// rows, under a control at schema 12 with the file's checkpoint.
fn synthetic() -> Fixture {
    let f = Fixture::new();
    {
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        // A device-only row cannot exist at 12; a second ordinary Profile and
        // a Space give the Profile table more than one row.
        store
            .commit_lifecycle(|db| {
                let rev = header(db)?.0 + 1;
                db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Work','work-guid','Work',0,?,0)", [rev])?;
                Ok(())
            })
            .unwrap();
        store.close(&snapshot::Control::default(), |_| {}).unwrap();
    }
    let older = f.dir.join("older.sqlite");
    let db = Connection::open(&older).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v12.sql"
    ))
    .unwrap();
    db.execute("ATTACH ? AS current", [f.path.to_str().unwrap()])
        .unwrap();
    for table in crate::schema::data_tables() {
        let sql = match table.name.as_str() {
            "profiles" => "INSERT INTO main.profiles SELECT local_id,guid,display_name,sync_uuid,created_at,availability,revision FROM current.profiles".to_owned(),
            "store_meta" => "INSERT INTO main.store_meta SELECT singleton,store_uuid,backend_identity,account_storage_id,12,12,migration_uuid,view_revision,storage_commit_sequence,imported_manifest_digest,hash_format,activation_sequence,state FROM current.store_meta".to_owned(),
            "schema_history" => continue,
            name => format!("INSERT INTO main.{name} SELECT * FROM current.{name}"),
        };
        db.execute(&sql, []).unwrap();
    }
    db.execute(
        "INSERT INTO schema_history SELECT 12,?,0",
        [&migration_v13_digest()[..]],
    )
    .unwrap();
    db.execute("DETACH current", []).unwrap();
    drop(db);
    fs::rename(&older, &f.path).unwrap();
    let _ = fs::remove_file(f.dir.join("data.sqlite-wal"));
    let _ = fs::remove_file(f.dir.join("data.sqlite-shm"));
    let observed = verification::scan_as(
        &f.path,
        &migration_v13::from_layout().unwrap(),
        &snapshot::Control::default(),
        |_| {},
    )
    .unwrap();
    let control = Connection::open(f.dir.join("control.sqlite")).unwrap();
    control
        .execute("UPDATE control_meta SET data_schema=12", [])
        .unwrap();
    control
        .execute(
            "UPDATE verified_checkpoint SET storage_commit_sequence=?,digest=?",
            params![observed.storage_commit_sequence(), &observed.digest()[..]],
        )
        .unwrap();
    f
}

/// The definition digest of version 12, as the frozen fixture names it.
fn migration_v13_digest() -> [u8; 32] {
    let line = include_str!("../../../compatibility/store/core-schema-v12.sql")
        .lines()
        .next()
        .unwrap();
    let hex = line.rsplit(' ').next().unwrap();
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// Every row of every table but the three that the migration rewrites, and
/// the Profile rows' version-12 columns.
fn rows(path: &Path) -> Vec<(String, Vec<Vec<Value>>)> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut out = Vec::new();
    for table in crate::schema::data_tables() {
        let sql = match table.name.as_str() {
            "store_meta" => "SELECT singleton,store_uuid,backend_identity,account_storage_id,migration_uuid,view_revision,imported_manifest_digest,hash_format,activation_sequence,state FROM store_meta".to_owned(),
            "schema_history" => continue,
            "profiles" => "SELECT local_id,guid,display_name,sync_uuid,created_at,availability,revision FROM profiles ORDER BY local_id".to_owned(),
            name => format!("SELECT * FROM {name}"),
        };
        let mut q = db.prepare(&sql).unwrap();
        let n = q.column_count();
        let values = q
            .query_map([], |r| (0..n).map(|i| r.get::<_, Value>(i)).collect())
            .unwrap()
            .collect::<Result<Vec<Vec<Value>>, _>>()
            .unwrap();
        out.push((table.name.clone(), values));
    }
    out
}

/// What the migration wrote beyond the rows.
/// The header's versions and sequence, the history, the Profile rows that are
/// not ordinary, and the user version.
type Header = (i64, i64, i64, Vec<(i64, Vec<u8>, i64)>, i64, i64);
fn migrated_header(path: &Path) -> Header {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (version, reader, sequence) = db
        .query_row(
            "SELECT schema_version,minimum_reader,storage_commit_sequence FROM store_meta",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let history = db
        .prepare("SELECT version,definition_digest,applied_sequence FROM schema_history")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let unscoped: i64 = db
        .query_row("SELECT count(*) FROM profiles WHERE scope<>0", [], |r| {
            r.get(0)
        })
        .unwrap();
    let user: i64 = db
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    (version, reader, sequence, history, unscoped, user)
}

fn data_schema(f: &Fixture) -> u32 {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let control = ControlStore::open(&mut lock, &f.identity).unwrap();
    match control.state().unwrap().authority {
        control::Authority::Core { schema, .. } => schema,
        other => panic!("{other:?}"),
    }
}

fn sequence(path: &Path) -> i64 {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row("SELECT storage_commit_sequence FROM store_meta", [], |r| {
            r.get(0)
        })
        .unwrap()
}

/// Mounts, closes cleanly and returns the logical digest of the result.
fn mount(f: &Fixture) -> [u8; 32] {
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let store = Store::open(&mut control, &f.path).unwrap();
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    f.scan().digest()
}

/// The migration of the store that the version-12 build wrote: every row
/// stays, each Profile row gains `scope=0`, the header steps to 13 with one
/// more storage commit, the one history row is version 13's, the control
/// names 13, and the store mounts, takes a command and mounts again.
#[test]
fn the_recorded_version_twelve_store_is_migrated_with_every_row() {
    let f = recorded();
    let before = rows(&f.path);
    let old_sequence = sequence(&f.path);
    assert!(before.iter().any(|(t, r)| t == "profiles" && r.len() >= 2));
    assert!(before.iter().any(|(t, r)| t == "tab_rows" && !r.is_empty()));
    assert!(
        before
            .iter()
            .any(|(t, r)| t == "entity_cursors" && !r.is_empty())
    );
    assert_eq!(data_schema(&f), 12);
    let digest = mount(&f);
    assert_eq!(data_schema(&f), 13);
    assert_eq!(rows(&f.path), before);
    assert_eq!(
        migrated_header(&f.path),
        (
            13,
            13,
            old_sequence + 1,
            vec![(
                13,
                crate::schema::definition_digest().to_vec(),
                old_sequence + 1
            )],
            0,
            13
        )
    );
    // A second mount changes nothing; a command commits.
    assert_eq!(mount(&f), digest);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let outcome = store
        .execute_at(
            store.token(),
            &Request {
                store: store.token().store(),
                operation: OperationId::from_bytes([0x13; 16]),
                expected_revision: None,
                command: Command::CreateSpace(phi_core::commands::CreateSpace {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    name: "After".into(),
                    color_hex: "#123456".into(),
                    icon_name: "phi:work".into(),
                    root_title: "Bookmarks".into(),
                    after: None,
                }),
            },
            date(),
        )
        .unwrap();
    assert!(
        matches!(outcome, Outcome::SpaceCreated { .. }),
        "{outcome:?}"
    );
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    drop(control);
    drop(lock);
    mount(&f);
}

/// A migrated store and a fresh version-13 store that holds the same rows
/// have the same logical digest, and both pass the DDL validation.
#[test]
fn a_migrated_store_equals_a_fresh_version_thirteen_store_with_its_rows() {
    for f in [recorded(), synthetic()] {
        let migrated = mount(&f);
        let fresh = f.dir.join("fresh.sqlite");
        let mut db = Connection::open(&fresh).unwrap();
        crate::schema::create_data(&mut db).unwrap();
        db.execute("ATTACH ? AS migrated", [f.path.to_str().unwrap()])
            .unwrap();
        for table in crate::schema::data_tables() {
            db.execute(
                &format!(
                    "INSERT INTO main.{0} SELECT * FROM migrated.{0}",
                    table.name
                ),
                [],
            )
            .unwrap();
        }
        db.execute("DETACH migrated", []).unwrap();
        drop(db);
        let scan =
            |path: &Path| verification::scan(path, &snapshot::Control::default(), |_| {}).unwrap();
        assert_eq!(scan(&fresh).digest(), migrated);
        assert_eq!(scan(&fresh), scan(&f.path));
    }
}

/// Files copied while the migration stands at a point: what a process that
/// ends there leaves on disk.
fn copy_at(from: &Path, into: &Path) {
    for name in [
        "control.sqlite",
        "control.sqlite-wal",
        "data.sqlite",
        "data.sqlite-wal",
        "data.sqlite-journal",
    ] {
        let source = from.join(name);
        if source.exists() {
            fs::copy(&source, into.join(name)).unwrap();
        }
    }
}

/// An interruption between every two statements of both halves, and between
/// the halves: the files that a process ending there leaves mount as the
/// uninterrupted migration's store, and so does the store whose mount failed
/// there and is mounted again.
#[test]
fn an_interruption_at_every_point_is_finished_by_the_next_mount() {
    for source in [recorded as fn() -> Fixture, synthetic] {
        let expected = mount(&source());
        for point in 0..=11 {
            let f = source();
            let killed = Fixture::new_replica("account", [111; 16]);
            for name in ["control.sqlite", "data.sqlite"] {
                fs::remove_file(killed.dir.join(name)).unwrap();
            }
            let (into, from) = (killed.dir.clone(), f.dir.clone());
            let mut hit = false;
            interruption::set(Some(Box::new(move |at| {
                if at != point {
                    return false;
                }
                copy_at(&from, &into);
                true
            })));
            {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                if let Err(error) = Store::open(&mut control, &f.path) {
                    assert_eq!(error, Error::RecoveryRequired, "point {point}");
                    hit = true;
                }
            }
            interruption::set(None);
            assert!(hit, "point {point} was reached");
            assert_eq!(mount(&killed), expected, "killed at {point}");
            assert_eq!(mount(&f), expected, "failed at {point}");
            assert_eq!(data_schema(&killed), 13);
        }
    }
}

/// What is refused, unchanged: a control at schema 12 over a file of another
/// version or with altered version-12 DDL, a file whose content the checkpoint
/// does not know, and a control at any other older or newer schema.
#[test]
fn only_an_exact_version_twelve_file_under_its_control_is_migrated() {
    let untouched = |f: &Fixture, schema: Option<u32>, label: &str| {
        let data = fs::read(&f.path).unwrap();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        assert_eq!(
            Store::open(&mut control, &f.path).err(),
            Some(Error::RecoveryRequired),
            "{label}"
        );
        assert_eq!(fs::read(&f.path).unwrap(), data, "{label}");
        assert_eq!(control.state().unwrap(), state, "{label}");
        assert_eq!(control.checkpoint().unwrap(), checkpoint, "{label}");
        if let Some(schema) = schema {
            drop(control);
            drop(lock);
            assert_eq!(data_schema(f), schema, "{label}");
        }
    };
    let set_control = |f: &Fixture, schema: u32| {
        Connection::open(f.dir.join("control.sqlite"))
            .unwrap()
            .execute("UPDATE control_meta SET data_schema=?", [schema])
            .unwrap();
    };
    // Altered version-12 DDL: one more index.
    let f = synthetic();
    Connection::open(&f.path)
        .unwrap()
        .execute_batch("CREATE INDEX extra ON spaces(name)")
        .unwrap();
    untouched(&f, Some(12), "extra index");
    // Content the checkpoint does not know.
    let f = synthetic();
    Connection::open(&f.path)
        .unwrap()
        .execute(
            "UPDATE profiles SET guid='other-guid' WHERE local_id='Work'",
            [],
        )
        .unwrap();
    untouched(&f, Some(12), "content mismatch");
    // A control at another schema over the version-12 file.
    for schema in [11, 14] {
        let f = synthetic();
        set_control(&f, schema);
        untouched(&f, Some(schema), "other control schema");
    }
    // A control at 13 over the version-12 file: no migration, refused.
    let f = synthetic();
    set_control(&f, 13);
    untouched(&f, Some(13), "control ahead of the file");
    // A control at 12 over a version-11 file.
    let f = Fixture::new();
    let path = f.dir.join("data.sqlite");
    fs::remove_file(&path).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(include_str!(
        "../../../compatibility/store/core-schema-v11.sql"
    ))
    .unwrap();
    db.execute_batch(
        "INSERT INTO store_meta VALUES(1,x'02020202020202020202020202020202','backend','account',11,11,NULL,0,1,NULL,1,7,1);
         INSERT INTO schema_history VALUES(11,x'b77a16197cdac649a1dd4699efc6fe2fcb2423dcfaecc196d48f86d7ab29466e',0);",
    )
    .unwrap();
    drop(db);
    set_control(&f, 12);
    untouched(&f, Some(12), "version-11 file");
}
