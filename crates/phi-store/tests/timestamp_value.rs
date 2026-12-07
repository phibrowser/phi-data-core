use phi_core::timestamp::{LocalTimestamp, Parts};
use phi_store::values::TimestampValue;
use rusqlite::{Connection, params, types::Value};

#[test]
fn typed_timestamp_binding_preserves_blob_bytes_and_optional_absence() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE dates(id INTEGER PRIMARY KEY, value BLOB) STRICT;")
        .unwrap();
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../phi-core/tests/fixtures/local_timestamp_v1.json"
    ))
    .unwrap();
    for (id, case) in fixture["cases"].as_array().unwrap().iter().enumerate() {
        let hex = case["hex"].as_str().unwrap();
        let bytes: Vec<_> = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        let value = TimestampValue(LocalTimestamp::decode(&bytes).unwrap());
        db.execute(
            "INSERT INTO dates VALUES(?,?)",
            params![id as i64, Some(value)],
        )
        .unwrap();
        let (kind, actual, decoded): (String, Vec<u8>, Option<TimestampValue>) = db
            .query_row(
                "SELECT typeof(value),value,value FROM dates WHERE id=?",
                [id as i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(kind, "blob");
        assert_eq!(actual, bytes);
        assert_eq!(decoded, Some(value));
    }
    db.execute("INSERT INTO dates VALUES(99,?)", [None::<TimestampValue>])
        .unwrap();
    assert_eq!(
        db.query_row("SELECT value FROM dates WHERE id=99", [], |row| row
            .get::<_, Option<TimestampValue>>(0))
            .unwrap(),
        None
    );
    assert!(
        db.query_row("SELECT value FROM dates WHERE id=99", [], |row| {
            row.get::<_, TimestampValue>(0)
        })
        .is_err()
    );
    assert_eq!(
        db.query_row("SELECT value FROM dates WHERE id=0", [], |row| {
            row.get::<_, TimestampValue>(0)
        })
        .unwrap()
        .0
        .parts(),
        Parts::UnixMilliseconds(0)
    );
}

#[test]
fn sql_timestamp_reader_refuses_wrong_classes_and_invalid_blobs_without_coercion() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE evidence(value ANY) STRICT;")
        .unwrap();
    let mut invalid = vec![
        Value::Integer(0),
        Value::Real(0.0),
        Value::Text("01010000000000000000".into()),
        Value::Blob(vec![]),
        Value::Blob(vec![1, 1]),
        Value::Blob(vec![2, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
        Value::Blob(vec![1, 4, 0, 0, 0, 0, 0, 0, 0, 0]),
    ];
    for bits in [
        0x7ff0000000000000_u64,
        0x7ff8000000000001,
        0xfff0000000000000,
    ] {
        let mut bytes = vec![1, 2];
        bytes.extend_from_slice(&bits.to_be_bytes());
        invalid.push(Value::Blob(bytes));
    }
    let mut bad_nanos = vec![1, 3];
    bad_nanos.extend_from_slice(&0_i64.to_be_bytes());
    bad_nanos.extend_from_slice(&1000000000_u32.to_be_bytes());
    invalid.push(Value::Blob(bad_nanos));
    for value in invalid {
        db.execute("DELETE FROM evidence", []).unwrap();
        db.execute("INSERT INTO evidence VALUES(?)", [&value])
            .unwrap();
        assert!(
            db.query_row("SELECT value FROM evidence", [], |row| row
                .get::<_, TimestampValue>(0))
                .is_err()
        );
        assert!(
            db.query_row("SELECT value FROM evidence", [], |row| row
                .get::<_, Option<TimestampValue>>(0))
                .is_err()
        );
        assert_eq!(
            db.query_row("SELECT value FROM evidence", [], |row| row
                .get::<_, Value>(0))
                .unwrap(),
            value
        );
    }
    // A refusal does not replace evidence or poison the next valid read.
    let valid = TimestampValue(LocalTimestamp::from_unix_milliseconds(i64::MAX));
    assert_eq!(
        db.query_row("SELECT ?", [valid], |row| row.get::<_, TimestampValue>(0))
            .unwrap(),
        valid
    );
}

#[test]
fn strict_blob_columns_reject_legacy_numeric_bindings_instead_of_converting() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE dates(value BLOB NOT NULL) STRICT;")
        .unwrap();
    for value in [
        Value::Integer(0),
        Value::Real(0.0),
        Value::Text("0".into()),
        Value::Null,
    ] {
        assert!(db.execute("INSERT INTO dates VALUES(?)", [value]).is_err());
    }
    assert_eq!(
        db.query_row("SELECT count(*) FROM dates", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn digest_retains_signed_zero_and_representation_changes_in_timestamp_blobs() {
    use phi_store::digest::{Cell, Column, Encoder, Registry, Table, ValueType};
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE dates(id INTEGER PRIMARY KEY, value BLOB NOT NULL) STRICT;")
        .unwrap();
    let registry = Registry::new(
        1,
        vec![Table {
            id: 1,
            columns: vec![
                Column {
                    id: 1,
                    kind: ValueType::Integer,
                    nullable: false,
                },
                Column {
                    id: 2,
                    kind: ValueType::Blob,
                    nullable: false,
                },
            ],
            primary_key: vec![1],
        }],
    )
    .unwrap();
    let mut hashes = std::collections::BTreeSet::new();
    for value in [
        LocalTimestamp::from_apple_reference_bits(0).unwrap(),
        LocalTimestamp::from_apple_reference_bits(1 << 63).unwrap(),
        LocalTimestamp::from_unix_milliseconds(978307200000),
        LocalTimestamp::from_unix_seconds_and_nanoseconds(978307200, 0).unwrap(),
    ] {
        db.execute("DELETE FROM dates", []).unwrap();
        db.execute("INSERT INTO dates VALUES(1,?)", [TimestampValue(value)])
            .unwrap();
        let bytes: Vec<u8> = db
            .query_row("SELECT value FROM dates", [], |row| row.get(0))
            .unwrap();
        let mut encoder = Encoder::new(&registry, std::io::sink()).unwrap();
        encoder.begin_table(1, 1).unwrap();
        encoder
            .row(&[Cell::Integer(1), Cell::Blob(&bytes)])
            .unwrap();
        hashes.insert(encoder.finish().unwrap().sha256);
    }
    assert_eq!(hashes.len(), 4);
}
