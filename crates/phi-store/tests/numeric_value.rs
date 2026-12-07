use phi_core::numeric::{FiniteReal, RawNumber};
use phi_store::values::{RawNumberValue, RealValue};
use rusqlite::{Connection, types::Value};

#[test]
fn raw_numbers_roundtrip_without_sqlite_nan_or_signed_zero_loss() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE numbers(value BLOB) STRICT;")
        .unwrap();
    for number in [
        RawNumber::Integer(i64::MAX),
        RawNumber::Binary64(0x8000000000000000),
        RawNumber::Binary64(0x7ff8000000000042),
        RawNumber::Binary32(0x7f800000),
    ] {
        let value = RawNumberValue(number);
        db.execute("INSERT INTO numbers VALUES(?)", [value])
            .unwrap();
        assert_eq!(
            db.query_row(
                "SELECT value FROM numbers ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get::<_, RawNumberValue>(0)
            )
            .unwrap(),
            value
        );
    }
    assert_eq!(
        db.query_row("SELECT ?", [None::<RawNumberValue>], |row| row
            .get::<_, Option<RawNumberValue>>(0))
            .unwrap(),
        None
    );
    for value in [
        Value::Integer(0),
        Value::Real(0.0),
        Value::Text("0".into()),
        Value::Blob(vec![]),
        Value::Blob(vec![1, 4, 0, 0, 0, 0, 0, 0, 0, 0]),
    ] {
        assert!(
            db.query_row("SELECT ?", [value], |row| row
                .get::<_, Option<RawNumberValue>>(0))
                .is_err()
        );
    }
}

#[test]
fn operational_real_cannot_bind_nan_as_null_or_coerce_wrong_read_classes() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE numbers(value REAL) STRICT;")
        .unwrap();
    for value in [0.0, -0.0, 1.0, f64::MIN_POSITIVE, f64::MAX] {
        let typed = RealValue(FiniteReal::new(value).unwrap());
        db.execute("INSERT INTO numbers VALUES(?)", [typed])
            .unwrap();
        assert_eq!(
            db.query_row(
                "SELECT value FROM numbers ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get::<_, RealValue>(0)
            )
            .unwrap(),
            typed
        );
    }
    for value in [
        Value::Integer(1),
        Value::Text("1".into()),
        Value::Blob(vec![1]),
        Value::Real(f64::INFINITY),
        Value::Real(f64::NEG_INFINITY),
    ] {
        assert!(
            db.query_row("SELECT ?", [value], |row| row.get::<_, RealValue>(0))
                .is_err()
        );
    }
    // SQLite itself converts a raw bound NaN into NULL. The checked constructor
    // is required BEFORE binding, especially for nullable columns.
    assert_eq!(
        db.query_row("SELECT typeof(?)", [f64::NAN], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "null"
    );
    assert!(FiniteReal::new(f64::NAN).is_err());
}
