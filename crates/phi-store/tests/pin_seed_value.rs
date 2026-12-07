use phi_core::pin_identity::Seed;
use phi_store::values::PinSeedValue;
use rusqlite::{Connection, params};

#[test]
fn sql_seed_preserves_exact_bytes_and_distinguishes_absence_from_invalid_values() {
    let db = Connection::open_in_memory().unwrap();
    db.execute("CREATE TABLE seeds(value BLOB) STRICT", [])
        .unwrap();
    let raw = vec![0x78, 7, 0x22, 8, 0x1a, 1, b'o', 0x0a, 1, b'a', 0x78, 9];
    let seed = PinSeedValue(Seed::new(raw.clone()).unwrap());
    db.execute("INSERT INTO seeds VALUES(?)", params![seed])
        .unwrap();
    let stored: (String, PinSeedValue) = db
        .query_row("SELECT typeof(value),value FROM seeds", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(stored, ("blob".into(), seed));
    assert_eq!(stored.1.0.payload(), raw);
    for bytes in [vec![], vec![1], vec![2], vec![1, 0x22, 0], vec![1, 0x12, 0]] {
        db.execute("UPDATE seeds SET value=?", [&bytes]).unwrap();
        assert!(
            db.query_row("SELECT value FROM seeds", [], |r| r
                .get::<_, Option<PinSeedValue>>(0))
                .is_err()
        );
        assert_eq!(
            db.query_row("SELECT value FROM seeds", [], |r| r.get::<_, Vec<u8>>(0))
                .unwrap(),
            bytes
        );
    }
    for sql in ["SELECT 1", "SELECT 1.0", "SELECT '0100'"] {
        assert!(
            db.query_row(sql, [], |r| r.get::<_, PinSeedValue>(0))
                .is_err()
        );
    }
    assert_eq!(
        db.query_row("SELECT NULL", [], |r| r.get::<_, Option<PinSeedValue>>(0))
            .unwrap(),
        None
    );
}
