use phi_core::{rank::StoredRank, wire::SettingValue};
use phi_store::values::RankValue;
use rusqlite::{Connection, params};
#[test]
fn stored_ranks_require_versioned_blobs_and_preserve_noncanonical_evidence() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE values_table(rank BLOB) STRICT")
        .unwrap();
    let rank = RankValue(StoredRank::from_wire(SettingValue::string("a0", i64::MAX)));
    db.execute("INSERT INTO values_table VALUES(?)", params![rank])
        .unwrap();
    assert_eq!(
        db.query_row("SELECT rank FROM values_table", [], |r| r
            .get::<_, RankValue>(0))
            .unwrap(),
        rank
    );
    for query in ["SELECT 1", "SELECT 'a'", "SELECT x'02'", "SELECT x'01ff'"] {
        assert!(
            db.query_row(query, [], |r| r.get::<_, RankValue>(0))
                .is_err()
        );
    }
}
