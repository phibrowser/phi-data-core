//! Synthetic SQLite stores checked against the existing independent byte vectors.
use phi_store::{
    digest::ValueType,
    snapshot::{self, Column, Control, Error, Incomplete, Manifest, Progress, Table},
};
use rusqlite::{Connection, params};
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

struct Store {
    directory: PathBuf,
    path: PathBuf,
    db: Connection,
}

impl Store {
    fn new(sql: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-snapshot-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("synthetic.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA user_version = 1;").unwrap();
        db.execute_batch(sql).unwrap();
        Self {
            directory,
            path,
            db,
        }
    }

    fn scan(&self, manifest: &Manifest) -> snapshot::SnapshotDigest {
        snapshot::scan(&self.path, manifest, &Control::default(), |_| {}).unwrap()
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // Close before deleting on Windows as well as macOS.
        let db = std::mem::replace(&mut self.db, Connection::open_in_memory().unwrap());
        db.close().unwrap();
        std::fs::remove_dir_all(&self.directory).unwrap();
    }
}

fn column(id: u32, name: &str, kind: ValueType, nullable: bool) -> Column {
    Column {
        id,
        name: name.into(),
        kind,
        nullable,
    }
}

fn table(id: u32, name: &str, columns: Vec<Column>, primary_key: Vec<u32>) -> Table {
    Table {
        id,
        name: name.into(),
        columns,
        primary_key,
        without_rowid: false,
    }
}

fn integers() -> Manifest {
    Manifest::new(
        1,
        vec![table(
            1,
            "items",
            vec![column(1, "id", ValueType::Integer, false)],
            vec![1],
        )],
    )
    .unwrap()
}

fn assert_golden(name: &str, actual: &snapshot::SnapshotDigest) {
    let fixtures: Value =
        serde_json::from_str(include_str!("fixtures/logical_digest_v1.json")).unwrap();
    let expected = fixtures["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == name)
        .unwrap();
    let hash = actual
        .sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(hash, expected["sha256"].as_str().unwrap(), "{name}");
    let byte_count = expected["segments_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            x.as_str()
                .unwrap()
                .chars()
                .filter(|c| !c.is_whitespace())
                .count()
                / 2
        })
        .sum::<usize>();
    assert_eq!(actual.byte_count, byte_count as u64);
}

#[test]
fn empty_registry_and_empty_table_match_independent_vectors() {
    let store = Store::new("");
    assert_golden(
        "empty_schema",
        &store.scan(&Manifest::new(1, vec![]).unwrap()),
    );
    store
        .db
        .execute_batch("CREATE TABLE items (id INTEGER PRIMARY KEY) STRICT;")
        .unwrap();
    let manifest = Manifest::new(
        1,
        vec![table(
            3,
            "items",
            vec![column(2, "id", ValueType::Integer, false)],
            vec![2],
        )],
    )
    .unwrap();
    assert_golden("empty_table", &store.scan(&manifest));
}

#[test]
fn mixed_cells_preserve_bytes_presence_and_canonical_signed_integer_order() {
    // Physical column order deliberately differs from digest column ID order.
    let store = Store::new(
        "CREATE TABLE items (optional TEXT, raw BLOB NOT NULL, title TEXT NOT NULL, number REAL NOT NULL, int_value INTEGER NOT NULL, id INTEGER PRIMARY KEY) STRICT;",
    );
    let mut insert = store
        .db
        .prepare("INSERT INTO items (id,int_value,number,title,raw,optional) VALUES (?,?,?,?,?,?)")
        .unwrap();
    insert
        .execute(params![
            -1,
            -2,
            f64::from_bits(1),
            "e\u{301}",
            &[] as &[u8],
            None::<String>
        ])
        .unwrap();
    insert
        .execute(params![
            1,
            i64::MAX,
            1.5,
            "",
            &[0x7f_u8, 0xf8, 0, 0, 0, 0, 0, 1][..],
            Some("")
        ])
        .unwrap();
    insert
        .execute(params![
            0,
            i64::MIN,
            -0.0,
            "a\0é",
            &[0_u8, 255, 128][..],
            None::<String>
        ])
        .unwrap();
    let manifest = Manifest::new(
        1,
        vec![table(
            7,
            "items",
            vec![
                column(6, "optional", ValueType::Text, true),
                column(5, "raw", ValueType::Blob, false),
                column(4, "title", ValueType::Text, false),
                column(3, "number", ValueType::Real, false),
                column(2, "int_value", ValueType::Integer, false),
                column(1, "id", ValueType::Integer, false),
            ],
            vec![1],
        )],
    )
    .unwrap();
    assert_golden("mixed_cells", &store.scan(&manifest));
}

#[test]
fn composite_keys_are_sorted_by_encoded_bytes_for_both_table_layouts() {
    for without_rowid in [false, true] {
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let store = Store::new(&format!(
                "PRAGMA user_version=2; CREATE TABLE items (name TEXT NOT NULL COLLATE NOCASE, owner INTEGER NOT NULL, raw BLOB, PRIMARY KEY(owner,name)) STRICT{};",
                if without_rowid { ", WITHOUT ROWID" } else { "" }
            ));
            let rows = [
                ("z", 0, None),
                ("aa", 0, Some(&[][..])),
                ("a", -1, Some(&[128_u8, 255][..])),
            ];
            for i in order {
                store
                    .db
                    .execute(
                        "INSERT INTO items VALUES (?,?,?)",
                        params![rows[i].0, rows[i].1, rows[i].2],
                    )
                    .unwrap();
            }
            let mut definition = table(
                9,
                "items",
                vec![
                    column(9, "raw", ValueType::Blob, true),
                    column(1, "name", ValueType::Text, false),
                    column(7, "owner", ValueType::Integer, false),
                ],
                vec![7, 1],
            );
            definition.without_rowid = without_rowid;
            assert_golden(
                "composite_key",
                &store.scan(&Manifest::new(2, vec![definition]).unwrap()),
            );
        }
    }
}

#[test]
fn all_registered_tables_including_empty_ones_are_hashed_in_id_order() {
    let store = Store::new(
        "CREATE TABLE z_rows(id INTEGER PRIMARY KEY) STRICT; CREATE TABLE a_empty(raw BLOB PRIMARY KEY) STRICT; INSERT INTO z_rows VALUES(-1),(0);",
    );
    let manifest = Manifest::new(
        1,
        vec![
            table(
                10,
                "a_empty",
                vec![column(5, "raw", ValueType::Blob, false)],
                vec![5],
            ),
            table(
                1,
                "z_rows",
                vec![column(1, "id", ValueType::Integer, false)],
                vec![1],
            ),
        ],
    )
    .unwrap();
    assert_golden("two_tables", &store.scan(&manifest));
}

fn real_manifest(nullable: bool) -> Manifest {
    Manifest::new(
        1,
        vec![table(
            1,
            "items",
            vec![
                column(1, "id", ValueType::Integer, false),
                column(2, "value", ValueType::Real, nullable),
            ],
            vec![1],
        )],
    )
    .unwrap()
}

#[test]
fn real_values_include_integral_storage_optimization_and_subnormals() {
    let store =
        Store::new("CREATE TABLE items(id INTEGER PRIMARY KEY, value REAL NOT NULL) STRICT;");
    for (id, value) in [
        f64::MAX,
        -f64::MAX,
        f64::MIN_POSITIVE,
        -f64::from_bits(1),
        42.0,
    ]
    .into_iter()
    .enumerate()
    {
        store
            .db
            .execute("INSERT INTO items VALUES(?,?)", params![id as i64, value])
            .unwrap();
    }
    assert_golden("finite_reals", &store.scan(&real_manifest(false)));
}

#[test]
fn manifest_rejects_bad_names_aliases_keys_and_versions() {
    for name in [
        "",
        "a\"; DROP TABLE items;--",
        "a.b",
        "sqlite_sequence",
        "Items",
        "a\0b",
    ] {
        assert!(
            Manifest::new(
                1,
                vec![table(
                    1,
                    name,
                    vec![column(1, "id", ValueType::Integer, false)],
                    vec![1]
                )]
            )
            .is_err()
        );
    }
    let a = table(
        1,
        "items",
        vec![column(1, "id", ValueType::Integer, false)],
        vec![1],
    );
    let mut b = a.clone();
    b.id = 2;
    assert!(Manifest::new(1, vec![a.clone(), b]).is_err());
    let mut bad_column = a.clone();
    bad_column
        .columns
        .push(column(2, "id", ValueType::Text, true));
    assert!(Manifest::new(1, vec![bad_column]).is_err());
    let mut bad_key = a.clone();
    bad_key.primary_key = vec![2];
    assert!(Manifest::new(1, vec![bad_key]).is_err());
    assert!(Manifest::new(u32::MAX, vec![a]).is_err());
}

#[test]
fn complete_schema_validation_refuses_unknown_or_changed_objects() {
    for sql in [
        "CREATE TABLE items(id INTEGER PRIMARY KEY);",
        "CREATE TABLE items(id ANY PRIMARY KEY) STRICT;",
        "CREATE TABLE items(id TEXT PRIMARY KEY) STRICT;",
        "CREATE TABLE items(id INTEGER NOT NULL) STRICT;",
        "CREATE TABLE items(id INTEGER PRIMARY KEY, extra BLOB) STRICT;",
        "CREATE TABLE items(other INTEGER PRIMARY KEY) STRICT;",
        "CREATE TABLE items(id INTEGER PRIMARY KEY) STRICT, WITHOUT ROWID;",
        "CREATE TABLE items(id INTEGER PRIMARY KEY, derived INTEGER GENERATED ALWAYS AS (id+1)) STRICT;",
        "CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT) STRICT;",
        "CREATE TABLE items(id INTEGER PRIMARY KEY) STRICT; CREATE TABLE unknown(x BLOB);",
        "CREATE TABLE items(id INTEGER PRIMARY KEY) STRICT; CREATE VIEW hidden AS SELECT * FROM items;",
        "CREATE TABLE items(id INTEGER PRIMARY KEY) STRICT; CREATE TRIGGER hidden AFTER INSERT ON items BEGIN SELECT 1; END;",
        "CREATE VIEW items AS SELECT 1 AS id;",
        "CREATE TABLE items(id INTEGER PRIMARY KEY) STRICT; PRAGMA user_version=2;",
        "",
    ] {
        let store = Store::new(sql);
        assert!(
            matches!(
                snapshot::scan(&store.path, &integers(), &Control::default(), |_| {}),
                Err(Error::SchemaMismatch { .. })
            ),
            "{sql}"
        );
    }
    let store = Store::new("CREATE TABLE items(id INTEGER PRIMARY KEY, value REAL) STRICT;");
    assert!(matches!(
        snapshot::scan(
            &store.path,
            &real_manifest(false),
            &Control::default(),
            |_| {}
        ),
        Err(Error::SchemaMismatch { .. })
    ));
}

#[test]
fn read_classes_are_checked_without_casting_even_if_strict_metadata_was_forged() {
    // Corrupt-but-openable fixture: insert forbidden values under ANY and then
    // replace ONLY the DDL declaration. New connections see a STRICT REAL schema.
    for value in ["'secret-text'", "x'0102'"] {
        let store = Store::new(&format!(
            "CREATE TABLE items(id INTEGER PRIMARY KEY, value ANY) STRICT; INSERT INTO items VALUES(1,{value}); PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql='CREATE TABLE items(id INTEGER PRIMARY KEY, value REAL) STRICT' WHERE name='items'; PRAGMA writable_schema=OFF; PRAGMA schema_version=99;"
        ));
        let error = snapshot::scan(
            &store.path,
            &real_manifest(true),
            &Control::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                Error::Digest(phi_store::digest::Error::CellType { .. })
            ),
            "{error:?}"
        );
        assert!(!format!("{error:?}").contains("secret-text"));
    }
}

#[test]
fn invalid_utf8_null_and_infinite_real_are_refused() {
    let store = Store::new(
        "CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT NOT NULL) STRICT; INSERT INTO items VALUES(1,CAST(x'80ff' AS TEXT));",
    );
    let manifest = Manifest::new(
        1,
        vec![table(
            1,
            "items",
            vec![
                column(1, "id", ValueType::Integer, false),
                column(2, "value", ValueType::Text, false),
            ],
            vec![1],
        )],
    )
    .unwrap();
    assert!(matches!(
        snapshot::scan(&store.path, &manifest, &Control::default(), |_| {}),
        Err(Error::InvalidText { .. })
    ));
    let store = Store::new(
        "CREATE TABLE items(id INTEGER PRIMARY KEY, value REAL) STRICT; INSERT INTO items VALUES(1,NULL); PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql='CREATE TABLE items(id INTEGER PRIMARY KEY, value REAL NOT NULL) STRICT' WHERE name='items'; PRAGMA writable_schema=OFF; PRAGMA schema_version=99;",
    );
    assert!(matches!(
        snapshot::scan(
            &store.path,
            &real_manifest(false),
            &Control::default(),
            |_| {}
        ),
        Err(Error::Digest(
            phi_store::digest::Error::NullNotAllowed { .. }
        ))
    ));
    for value in [f64::INFINITY, f64::NEG_INFINITY] {
        let store = Store::new("CREATE TABLE items(id INTEGER PRIMARY KEY, value REAL) STRICT;");
        store
            .db
            .execute("INSERT INTO items VALUES(1,?)", [value])
            .unwrap();
        assert!(matches!(
            snapshot::scan(
                &store.path,
                &real_manifest(true),
                &Control::default(),
                |_| {}
            ),
            Err(Error::Digest(
                phi_store::digest::Error::NonFiniteReal { .. }
            ))
        ));
    }
}

fn sequence_manifest() -> Manifest {
    Manifest::new(
        1,
        vec![
            table(
                1,
                "meta",
                vec![
                    column(1, "id", ValueType::Integer, false),
                    column(2, "sequence", ValueType::Integer, false),
                ],
                vec![1],
            ),
            table(
                2,
                "items",
                vec![
                    column(1, "id", ValueType::Integer, false),
                    column(2, "raw", ValueType::Blob, false),
                ],
                vec![1],
            ),
        ],
    )
    .unwrap()
}

#[test]
fn wal_writer_cannot_mix_schema_metadata_counts_or_payload_snapshots() {
    let store = Store::new(
        "PRAGMA journal_mode=WAL; CREATE TABLE meta(id INTEGER PRIMARY KEY, sequence INTEGER NOT NULL) STRICT; CREATE TABLE items(id INTEGER PRIMARY KEY, raw BLOB NOT NULL) STRICT; INSERT INTO meta VALUES(1,7); INSERT INTO items VALUES(1,x'01');",
    );
    let manifest = sequence_manifest();
    let before = store.scan(&manifest);
    let mut changed = false;
    let during = snapshot::scan(&store.path,&manifest,&Control::default(),|progress| {
        if matches!(progress,Progress::TableStarted { table: 2, .. }) {
            store.db.execute_batch("BEGIN; UPDATE meta SET sequence=8; UPDATE items SET raw=x'0203'; INSERT INTO items VALUES(2,x'04'); CREATE TABLE unexpected(x INTEGER) STRICT; COMMIT;").unwrap();
            changed = true;
        }
    }).unwrap();
    assert!(changed);
    assert_eq!(during, before);
    assert!(matches!(
        snapshot::scan(&store.path, &manifest, &Control::default(), |_| {}),
        Err(Error::SchemaMismatch { .. })
    ));
    store.db.execute_batch("DROP TABLE unexpected;").unwrap();
    assert_ne!(store.scan(&manifest), before);
}

#[test]
fn cancellation_deadline_and_busy_are_incomplete_and_retry_starts_fresh() {
    let store = Store::new(
        "CREATE TABLE items(id INTEGER PRIMARY KEY) STRICT; INSERT INTO items VALUES(0),(-1);",
    );
    let manifest = integers();
    let before = store.scan(&manifest);
    let control = Control::default();
    control.cancel();
    assert!(matches!(
        snapshot::scan(&store.path, &manifest, &control, |_| {}),
        Err(Error::Incomplete(Incomplete::Cancelled))
    ));
    let expired = Control::with_deadline(Instant::now());
    assert!(matches!(
        snapshot::scan(&store.path, &manifest, &expired, |_| {}),
        Err(Error::Incomplete(Incomplete::Deadline))
    ));
    let control = Control::default();
    assert!(matches!(
        snapshot::scan(&store.path, &manifest, &control, |p| {
            if matches!(p, Progress::RowScanned { .. }) {
                control.cancel();
            }
        }),
        Err(Error::Incomplete(Incomplete::Cancelled))
    ));
    store.db.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    assert!(matches!(
        snapshot::scan(&store.path, &manifest, &Control::default(), |_| {}),
        Err(Error::Incomplete(Incomplete::Busy))
    ));
    store.db.execute_batch("ROLLBACK;").unwrap();
    assert_eq!(store.scan(&manifest), before);
    store.db.execute("INSERT INTO items VALUES(1)", []).unwrap();
    assert_ne!(store.scan(&manifest), before);
}

#[test]
fn missing_unreadable_or_corrupt_input_never_produces_a_digest_or_creates_a_store() {
    let store = Store::new("");
    let missing = store.directory.join("missing.sqlite");
    assert!(matches!(
        snapshot::scan(&missing, &integers(), &Control::default(), |_| {}),
        Err(Error::Incomplete(Incomplete::Read))
    ));
    assert!(!missing.exists());
    let corrupt = store.directory.join("corrupt.sqlite");
    std::fs::write(&corrupt, b"not a SQLite database").unwrap();
    assert!(matches!(
        snapshot::scan(&corrupt, &integers(), &Control::default(), |_| {}),
        Err(Error::InvalidDatabase { .. })
    ));
}

#[test]
fn layout_indexes_and_vacuum_do_not_change_digest_or_allow_data_writes() {
    let store = Store::new(
        "CREATE TABLE items(id INTEGER PRIMARY KEY) STRICT; INSERT INTO items VALUES(-1),(0);",
    );
    let before_file = std::fs::read(&store.path).unwrap();
    let before = store.scan(&integers());
    assert_eq!(std::fs::read(&store.path).unwrap(), before_file);
    store
        .db
        .execute_batch("CREATE INDEX redundant ON items(id DESC); ANALYZE; VACUUM;")
        .unwrap();
    assert_eq!(store.scan(&integers()), before);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM items", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
}

#[test]
fn assets_and_metadata_changes_are_detected_without_a_sequence_increment() {
    let store = Store::new(
        "CREATE TABLE meta(id INTEGER PRIMARY KEY, sequence INTEGER NOT NULL) STRICT; CREATE TABLE items(id INTEGER PRIMARY KEY, raw BLOB NOT NULL) STRICT; INSERT INTO meta VALUES(1,7);",
    );
    let mut asset = vec![42_u8; 1024 * 1024 + 17];
    for id in 0..8 {
        store
            .db
            .execute("INSERT INTO items VALUES(?,?)", params![id, &asset])
            .unwrap();
    }
    let manifest = sequence_manifest();
    let before = store.scan(&manifest);
    asset[1024 * 1024] ^= 1;
    store
        .db
        .execute("UPDATE items SET raw=? WHERE id=7", [&asset])
        .unwrap();
    let changed = store.scan(&manifest);
    assert_ne!(changed, before);
    store.db.execute("UPDATE meta SET sequence=8", []).unwrap();
    assert_ne!(store.scan(&manifest), changed);
}

#[test]
fn key_function_preserves_typed_errors_instead_of_generic_sql_errors() {
    let manifest = Manifest::new(
        1,
        vec![table(
            1,
            "items",
            vec![column(1, "id", ValueType::Text, false)],
            vec![1],
        )],
    )
    .unwrap();
    let store = Store::new(
        "CREATE TABLE items(id TEXT PRIMARY KEY) STRICT; INSERT INTO items VALUES(CAST(x'80ff' AS TEXT));",
    );
    assert!(matches!(
        snapshot::scan(&store.path, &manifest, &Control::default(), |_| {}),
        Err(Error::InvalidText {
            table: 1,
            column: 1
        })
    ));
    let store = Store::new(
        "CREATE TABLE items(id ANY PRIMARY KEY) STRICT; INSERT INTO items VALUES(x'0102'); PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql='CREATE TABLE items(id TEXT PRIMARY KEY) STRICT' WHERE name='items'; PRAGMA writable_schema=OFF; PRAGMA schema_version=99;",
    );
    assert!(matches!(
        snapshot::scan(&store.path, &manifest, &Control::default(), |_| {}),
        Err(Error::Digest(phi_store::digest::Error::CellType { .. }))
    ));
}

#[test]
fn real_and_blob_keys_use_canonical_order_without_losing_key_types() {
    use phi_store::digest::{
        Cell, Column as DigestColumn, Encoder, Registry, Table as DigestTable,
    };
    for kind in [ValueType::Real, ValueType::Blob] {
        let store = Store::new(match kind {
            ValueType::Real => {
                "CREATE TABLE items(id REAL PRIMARY KEY) STRICT; INSERT INTO items VALUES(-2.0),(1.5),(0.0);"
            }
            _ => {
                "CREATE TABLE items(id BLOB PRIMARY KEY) STRICT; INSERT INTO items VALUES(x'0000'),(x'ff'),(x'');"
            }
        });
        let manifest = Manifest::new(
            1,
            vec![table(
                1,
                "items",
                vec![column(1, "id", kind, false)],
                vec![1],
            )],
        )
        .unwrap();
        let registry = Registry::new(
            1,
            vec![DigestTable {
                id: 1,
                columns: vec![DigestColumn {
                    id: 1,
                    kind,
                    nullable: false,
                }],
                primary_key: vec![1],
            }],
        )
        .unwrap();
        let mut encoder = Encoder::new(&registry, std::io::sink()).unwrap();
        encoder.begin_table(1, 3).unwrap();
        let rows = match kind {
            ValueType::Real => [Cell::Real(0.0), Cell::Real(1.5), Cell::Real(-2.0)],
            _ => [Cell::Blob(&[]), Cell::Blob(&[255]), Cell::Blob(&[0, 0])],
        };
        for cell in rows {
            encoder.row(&[cell]).unwrap();
        }
        assert_eq!(
            store.scan(&manifest).sha256,
            encoder.finish().unwrap().sha256
        );
    }
}

#[test]
fn cancellation_at_every_published_boundary_discards_scan_and_releases_locks() {
    let store = Store::new(
        "CREATE TABLE meta(id INTEGER PRIMARY KEY, sequence INTEGER NOT NULL) STRICT; CREATE TABLE items(id INTEGER PRIMARY KEY, raw BLOB NOT NULL) STRICT; INSERT INTO meta VALUES(1,7); INSERT INTO items VALUES(1,x'01'),(2,x'02');",
    );
    let manifest = sequence_manifest();
    let mut events = Vec::new();
    let before = snapshot::scan(&store.path, &manifest, &Control::default(), |p| {
        events.push(p)
    })
    .unwrap();
    for stop in 0..events.len() {
        let control = Control::default();
        let mut visited = 0;
        let result = snapshot::scan(&store.path, &manifest, &control, |_| {
            if visited == stop {
                control.cancel();
            }
            visited += 1;
        });
        assert!(
            matches!(result, Err(Error::Incomplete(Incomplete::Cancelled))),
            "boundary {stop}: {result:?}"
        );
        store
            .db
            .execute_batch("BEGIN EXCLUSIVE; ROLLBACK;")
            .unwrap();
        assert_eq!(store.scan(&manifest), before);
    }
}

#[test]
fn every_sqlite_read_class_and_nullability_combination_is_checked() {
    let kinds = [
        (ValueType::Integer, "INTEGER"),
        (ValueType::Real, "REAL"),
        (ValueType::Text, "TEXT"),
        (ValueType::Blob, "BLOB"),
    ];
    let stored = [
        (None, "NULL"),
        (Some(ValueType::Integer), "42"),
        (Some(ValueType::Real), "1.5"),
        (Some(ValueType::Text), "'42'"),
        (Some(ValueType::Blob), "x'3432'"),
    ];
    for (expected, declared) in kinds {
        for nullable in [false, true] {
            for (actual, value) in stored {
                let nullability = if nullable { "" } else { " NOT NULL" };
                let store = Store::new(&format!(
                    "CREATE TABLE items(id INTEGER PRIMARY KEY, value ANY) STRICT; INSERT INTO items VALUES(1,{value}); PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql='CREATE TABLE items(id INTEGER PRIMARY KEY, value {declared}{nullability}) STRICT' WHERE name='items'; PRAGMA writable_schema=OFF; PRAGMA schema_version=99;"
                ));
                let manifest = Manifest::new(
                    1,
                    vec![table(
                        1,
                        "items",
                        vec![
                            column(1, "id", ValueType::Integer, false),
                            column(2, "value", expected, nullable),
                        ],
                        vec![1],
                    )],
                )
                .unwrap();
                let result = snapshot::scan(&store.path, &manifest, &Control::default(), |_| {});
                // SQLite's REAL affinity returns integral physical storage as
                // logical REAL. The scanner must not reject this optimization.
                let accepted = actual.map_or(nullable, |kind| {
                    kind == expected || (kind == ValueType::Integer && expected == ValueType::Real)
                });
                assert_eq!(
                    result.is_ok(),
                    accepted,
                    "expected {expected:?}, nullable {nullable}, stored {actual:?}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn unsupported_text_encoding_is_not_silently_transcoded() {
    let store = Store::new(
        "PRAGMA encoding='UTF-16le'; CREATE TABLE items(id INTEGER PRIMARY KEY) STRICT;",
    );
    assert_eq!(
        store
            .db
            .query_row("PRAGMA encoding", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "UTF-16le"
    );
    assert!(matches!(
        snapshot::scan(&store.path, &integers(), &Control::default(), |_| {}),
        Err(Error::SchemaMismatch { .. })
    ));
}
