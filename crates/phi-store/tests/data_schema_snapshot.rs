use phi_store::{schema, snapshot};
use rusqlite::Connection;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct File(std::path::PathBuf);
impl File {
    fn new() -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap();
        Self(root.join(format!(
            "phi-schema-{}-{}.sqlite",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }
}
impl Drop for File {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn production_manifest_scans_full_schema_and_accounts_for_durable_metadata() {
    let file = File::new();
    let mut db = Connection::open(&file.0).unwrap();
    schema::create_data(&mut db).unwrap();
    schema::verify_data(&db).unwrap();
    let scan = || {
        snapshot::scan(
            &file.0,
            &schema::data_manifest().unwrap(),
            &snapshot::Control::default(),
            |_| {},
        )
        .unwrap()
    };
    let empty = scan();
    // These exact synthetic records model a repair, retry receipt and pending
    // request; none contains secrets or personal browser content.
    let statements = [
        "INSERT INTO store_meta VALUES(1,zeroblob(16),'backend','account',13,13,NULL,0,0,NULL,1,0,0)",
        "INSERT INTO schema_history VALUES(13,zeroblob(32),0)",
        "INSERT INTO allocator_state VALUES('repair',1)",
        "INSERT INTO command_receipts VALUES(zeroblob(16),zeroblob(32),1,1,x'0100',0,1)",
        "INSERT INTO pin_identity_repairs VALUES(zeroblob(16),1,0,0,zeroblob(32),NULL,NULL,1,x'01')",
        "INSERT INTO pin_repair_candidates VALUES(zeroblob(16),x'01',0,x'01',NULL,NULL,zeroblob(32),NULL,x'010203',NULL,x'04',x'05',0,NULL,NULL,0)",
        "INSERT INTO pin_repair_references VALUES(zeroblob(16),x'01',x'01',0,x'06',x'070809',0)",
        "INSERT INTO prepared_batches VALUES(zeroblob(16),zeroblob(16),'birthday',x'010203',zeroblob(32),0,0,0,0,NULL,NULL,NULL)",
        "INSERT INTO prepared_commits VALUES(zeroblob(16),1,x'01',0,NULL,x'0102',x'0304',x'05',0,NULL,0,NULL,0,zeroblob(32),0)",
        "INSERT INTO prepared_dependencies VALUES(zeroblob(16),1,x'01',2,x'02')",
        "INSERT INTO unreadable_arrivals VALUES('birthday','tag',1,'server',x'0102',1,0,NULL,'build',0,0,0,NULL)",
        "INSERT INTO unmatched_tombstones VALUES('birthday','other-tag','server',2,0,0,0)",
        "INSERT INTO lifecycle_journals VALUES(zeroblob(16),1,1,0,0,0,NULL,NULL,NULL,NULL,'os-reference',x'01',NULL,0,NULL)",
        "INSERT INTO host_effects VALUES(zeroblob(16),zeroblob(16),1,1,x'01',0,0,0,NULL,NULL,0,x'02',0,0,NULL)",
        "INSERT INTO import_staging VALUES(zeroblob(16),x'01',zeroblob(32),x'02',0,1,NULL,NULL)",
        "INSERT INTO import_chunks VALUES(zeroblob(16),0,zeroblob(32),x'0304',1)",
        "INSERT INTO legacy_extensions VALUES('mac',x'01','future',13,1,1,x'010203')",
    ];
    db.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    let mut previous = empty.sha256;
    for statement in statements {
        db.execute_batch(statement).unwrap();
        schema::verify_data(&db).unwrap();
        let current = scan();
        assert_ne!(previous, current.sha256, "{statement}");
        previous = current.sha256;
    }
    // Same sequence but changed request/evidence bytes must be detected.
    db.execute_batch("UPDATE pin_repair_references SET asset_bytes=x'000000';")
        .unwrap();
    let altered = scan();
    assert_ne!(altered.sha256, previous);
    db.execute_batch("VACUUM; ANALYZE;").unwrap();
    schema::verify_data(&db).unwrap();
    assert_eq!(scan(), altered);
    db.execute_batch("CREATE TABLE omitted(id TEXT PRIMARY KEY NOT NULL) STRICT, WITHOUT ROWID;")
        .unwrap();
    assert!(
        snapshot::scan(
            &file.0,
            &schema::data_manifest().unwrap(),
            &snapshot::Control::default(),
            |_| {}
        )
        .is_err()
    );
}
