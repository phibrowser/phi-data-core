use phi_core::{
    local_intent::{Field, Intents},
    wire::SettingValue,
};
use phi_store::values::ContentIntentValue;
use rusqlite::{Connection, params};

#[test]
fn sql_binding_preserves_complete_intent_and_never_coerces_invalid_data_to_absence() {
    let db = Connection::open_in_memory().unwrap();
    db.execute("CREATE TABLE values_test(value BLOB) STRICT", [])
        .unwrap();
    let carrier = SettingValue {
        unknown: vec![0x78, 9],
        ..Default::default()
    };
    let mut intent = Intents::default();
    intent
        .edit(Field::Title, "é\0end".into(), 80, Some(&carrier))
        .unwrap();
    let value = ContentIntentValue(intent);
    db.execute("INSERT INTO values_test VALUES(?)", params![value])
        .unwrap();
    let stored: (String, ContentIntentValue) = db
        .query_row("SELECT typeof(value),value FROM values_test", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(stored, ("blob".into(), value));
    for bytes in [vec![], vec![2, 0], vec![1, 1, 1, 255, 255, 255, 255]] {
        db.execute("UPDATE values_test SET value=?", [&bytes])
            .unwrap();
        assert!(
            db.query_row("SELECT value FROM values_test", [], |r| r
                .get::<_, Option<ContentIntentValue>>(0))
                .is_err()
        );
        assert_eq!(
            db.query_row("SELECT value FROM values_test", [], |r| r
                .get::<_, Vec<u8>>(0))
                .unwrap(),
            bytes
        );
    }
    for sql in ["SELECT 1", "SELECT 1.0", "SELECT '0100'"] {
        assert!(
            db.query_row(sql, [], |r| r.get::<_, ContentIntentValue>(0))
                .is_err()
        );
    }
    assert_eq!(
        db.query_row("SELECT NULL", [], |r| r
            .get::<_, Option<ContentIntentValue>>(0))
            .unwrap(),
        None
    );
    assert!(
        db.query_row("SELECT x'0100'", [], |r| r.get::<_, ContentIntentValue>(0))
            .unwrap()
            .0
            .is_empty()
    );
}
