use phi_core::{
    metadata_intent::{Field, Intents, Kind, Seed},
    timestamp::LocalTimestamp,
    wire::Scalar,
};
use phi_store::{
    schema,
    snapshot::Control,
    values::{MetadataIntentValue, MetadataSeedValue, TimestampValue},
    verification,
};
use rusqlite::{Connection, params};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct File(PathBuf);
impl File {
    fn new() -> (Self, Connection) {
        let file = Self(std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-metadata-state-{}-{}.sqlite",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        let mut db = Connection::open(&file.0).unwrap();
        schema::create_data(&mut db).unwrap();
        db.execute("INSERT INTO store_meta VALUES(1,zeroblob(16),'backend','account',13,13,NULL,0,1,NULL,1,7,1)",[]).unwrap();
        db.execute(
            "INSERT INTO schema_history VALUES(13,?,0)",
            [schema::definition_digest()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO profiles VALUES('p','guid',NULL,NULL,NULL,0,0,0)",
            [],
        )
        .unwrap();
        let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
        db.execute(
            "INSERT INTO spaces VALUES('s','p','Space','#fff','icon',0,0,?,?,0,0)",
            params![date, date],
        )
        .unwrap();
        (file, db)
    }
    fn digest(&self) -> [u8; 32] {
        verification::scan(&self.0, &Control::default(), |_| {})
            .unwrap()
            .digest()
    }
}
impl Drop for File {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn records(kind: Kind) -> (MetadataIntentValue, MetadataSeedValue) {
    let mut intent = Intents::new(kind);
    intent
        .edit(
            Field::Name,
            Scalar::String("e\u{301}\0local".into()),
            99,
            None,
        )
        .unwrap();
    let tag = if kind == Kind::Profile { 0x32 } else { 0x12 };
    let seed = Seed::from_payload(&[0x78, 7, tag, 3, 0x0a, 1, b'p']).unwrap();
    (MetadataIntentValue(intent), MetadataSeedValue(seed))
}
#[test]
fn metadata_state_fields_roundtrip_and_participate_in_the_full_same_sequence_digest() {
    let (file, db) = File::new();
    let mut previous = file.digest();
    for (table, id, kind) in [
        ("profile_local_state", "p", Kind::Profile),
        ("space_local_state", "s", Kind::Space),
    ] {
        let (intent, seed) = records(kind);
        db.execute(
            &format!("INSERT INTO {table} VALUES(?,?,NULL,0)"),
            params![id, intent],
        )
        .unwrap();
        let digest = file.digest();
        assert_ne!(digest, previous);
        previous = digest;
        db.execute(
            &format!("UPDATE {table} SET projection_seed=?"),
            params![seed],
        )
        .unwrap();
        let digest = file.digest();
        assert_ne!(digest, previous);
        previous = digest;
        let got = db
            .query_row(
                &format!("SELECT intent,projection_seed FROM {table}"),
                [],
                |r| {
                    Ok((
                        r.get::<_, MetadataIntentValue>(0)?,
                        r.get::<_, MetadataSeedValue>(1)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(got, (intent, seed));
        db.execute(&format!("UPDATE {table} SET revision=1"), [])
            .unwrap();
        let digest = file.digest();
        assert_ne!(digest, previous);
        previous = digest;
        db.execute(&format!("UPDATE {table} SET intent=NULL"), [])
            .unwrap();
        let digest = file.digest();
        assert_ne!(digest, previous);
        previous = digest;
        assert_eq!(
            db.query_row(&format!("SELECT intent FROM {table}"), [], |r| r
                .get::<_, Option<MetadataIntentValue>>(0))
                .unwrap(),
            None
        );
    }
    drop(db);
    assert_eq!(file.digest(), previous);
}
#[test]
fn invalid_metadata_state_kind_and_framing_are_refused_at_the_exact_column_without_rewrite() {
    use phi_store::snapshot::Error;
    for (table, id, kind, table_id) in [
        ("profile_local_state", "p", Kind::Profile, 33),
        ("space_local_state", "s", Kind::Space, 34),
    ] {
        let (file, db) = File::new();
        let (intent, seed) = records(kind);
        db.execute(
            &format!("INSERT INTO {table} VALUES(?,?,?,0)"),
            params![id, intent, seed],
        )
        .unwrap();
        let valid = file.digest();
        let wrong = records(if kind == Kind::Profile {
            Kind::Space
        } else {
            Kind::Profile
        });
        for (column, column_id, original, wrong_kind) in [
            (
                "intent",
                2,
                intent.0.encode().unwrap(),
                wrong.0.0.encode().unwrap(),
            ),
            ("projection_seed", 3, seed.0.encode(), wrong.1.0.encode()),
        ] {
            let mut future = original.clone();
            future[0] = 2;
            for bytes in [vec![1], future, wrong_kind, vec![1, 1, 255, 255, 255, 255]] {
                db.execute(&format!("UPDATE {table} SET {column}=?"), [&bytes])
                    .unwrap();
                assert!(
                    matches!(verification::scan(&file.0,&Control::default(),|_|{}),Err(Error::InvalidRecord{table,column:Some(column)}) if table==table_id && column==column_id)
                );
                assert_eq!(
                    db.query_row(&format!("SELECT {column} FROM {table}"), [], |r| r
                        .get::<_, Vec<u8>>(0))
                        .unwrap(),
                    bytes
                );
            }
            db.execute(&format!("UPDATE {table} SET {column}=?"), [original])
                .unwrap();
            assert_eq!(file.digest(), valid);
        }
        for sql in ["SELECT 1", "SELECT 1.0", "SELECT '010100'"] {
            assert!(
                db.query_row(sql, [], |r| r.get::<_, MetadataIntentValue>(0))
                    .is_err()
            );
            assert!(
                db.query_row(sql, [], |r| r.get::<_, MetadataSeedValue>(0))
                    .is_err()
            );
        }
    }
}
#[test]
fn metadata_state_fk_and_nullability_require_explicit_whole_domain_deletion() {
    let (_file, mut db) = File::new();
    db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    for (table, id, model, kind) in [
        ("profile_local_state", "p", "profiles", Kind::Profile),
        ("space_local_state", "s", "spaces", Kind::Space),
    ] {
        let (intent, _) = records(kind);
        assert!(
            db.execute(
                &format!("INSERT INTO {table} VALUES('missing',?,NULL,0)"),
                params![intent]
            )
            .is_err()
        );
        assert!(
            db.execute(&format!("INSERT INTO {table} VALUES(?,NULL,NULL,0)"), [id])
                .is_err()
        );
        assert!(
            db.execute(
                &format!("INSERT INTO {table} VALUES(?,?,NULL,-1)"),
                params![id, intent]
            )
            .is_err()
        );
        db.execute(
            &format!("INSERT INTO {table} VALUES(?,?,NULL,0)"),
            params![id, intent],
        )
        .unwrap();
        assert!(
            db.execute(&format!("DELETE FROM {model} WHERE local_id=?"), [id])
                .is_err()
        );
    }
    let tx = db.transaction().unwrap();
    tx.execute("DELETE FROM space_local_state", []).unwrap();
    tx.execute("DELETE FROM spaces", []).unwrap();
    tx.execute("DELETE FROM profile_local_state", []).unwrap();
    tx.execute("DELETE FROM profiles", []).unwrap();
    tx.commit().unwrap();
}
