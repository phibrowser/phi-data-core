use phi_core::ids::AccountName;
use phi_store::values::AccountNameValue;
use rusqlite::{Connection, params};

#[test]
fn account_name_blobs_preserve_exact_bytes_and_reject_invalid_optional_values() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE names(value BLOB) STRICT")
        .unwrap();
    for input in [
        "old-guid",
        "1234567890abcdef",
        "a\0b",
        "é",
        "e\u{301}",
        "ǅ",
        "ABC",
    ] {
        let value = AccountNameValue(AccountName::new(input.into()).unwrap());
        db.execute("INSERT INTO names VALUES(?)", [&value]).unwrap();
        let (kind, bytes, read): (String, Vec<u8>, AccountNameValue) = db
            .query_row(
                "SELECT typeof(value),value,value FROM names ORDER BY rowid DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(kind, "blob");
        assert_eq!(bytes, input.as_bytes());
        assert_eq!(read, value);
    }
    for invalid in [vec![], vec![0xff_u8], vec![0xc0, 0x80], vec![0xe2, 0x82]] {
        db.execute("INSERT INTO names VALUES(?)", params![invalid])
            .unwrap();
        assert!(
            db.query_row(
                "SELECT value FROM names ORDER BY rowid DESC LIMIT 1",
                [],
                |r| r.get::<_, Option<AccountNameValue>>(0)
            )
            .is_err()
        );
    }
    assert!(
        db.query_row("SELECT 'text'", [], |r| r.get::<_, AccountNameValue>(0))
            .is_err()
    );
    assert_eq!(
        db.query_row("SELECT NULL", [], |r| r
            .get::<_, Option<AccountNameValue>>(0))
            .unwrap(),
        None
    );
}
