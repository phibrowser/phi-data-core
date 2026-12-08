use phi_store::{
    schema,
    snapshot::{Control, Progress},
    verification::{self, Checkpoint, Comparison},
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
            "phi-checkpoint-{}-{}.sqlite",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        let mut db = Connection::open(&file.0).unwrap();
        schema::create_data(&mut db).unwrap();
        db.execute(
            "INSERT INTO store_meta VALUES(1,?,'backend','account',13,13,NULL,0,1,NULL,1,7,1)",
            [&[1_u8; 16][..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO schema_history VALUES(13,?,0)",
            [&schema::definition_digest()[..]],
        )
        .unwrap();
        (file, db)
    }
    fn scan(&self) -> verification::StoreSnapshot {
        verification::scan(&self.0, &Control::default(), |_| {}).unwrap()
    }
}
impl Drop for File {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}

#[test]
fn opaque_identity_columns_preserve_bytes_and_refuse_invalid_utf8_at_the_correct_field() {
    use phi_store::snapshot::Error;
    let (file, db) = File::new();
    db.execute_batch(
        "INSERT INTO profiles VALUES('p','guid',NULL,NULL,NULL,0,0,0);
         INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_dormant,revision)
         VALUES('tab',1,1,'title','https://example.test',0,x'0101000000000000000a',x'0101000000000000000a',0,'',0,0,0,0,0);
         INSERT INTO url_rules(local_id,host,target_kind,ask,sort_order,created_at,pending_local_edit,revision)
         VALUES('rule','example.test',0,0,0,x'0101000000000000000a',0,0);
         INSERT INTO data_settings VALUES(1,0,0,0,0,NULL,NULL);
         INSERT INTO profile_mappings VALUES('p',x'70',0,0);
         INSERT INTO space_mappings VALUES(0,'',x'73',0,0);
         INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish)
         VALUES(3,x'6964',0,1,0,0,0,0,0,0,0,0,0);
         INSERT INTO pin_identity_repairs(operation_uuid,scope_generation,reason,status,evidence_digest,created_sequence,case_record)
         VALUES(zeroblob(16),0,0,0,zeroblob(32),0,x'01');
         INSERT INTO pin_repair_candidates(operation_uuid,candidate_id,provenance,source_identity,source_row_digest,publication_state,disposition)
         VALUES(zeroblob(16),x'01',0,x'02',zeroblob(32),0,0);",
    )
    .unwrap();
    for (table, column, table_id, column_id) in [
        ("profiles", "sync_uuid", 4, 4),
        ("tab_rows", "pin_lineage", 6, 23),
        ("tab_rows", "sync_uuid", 6, 25),
        ("url_rules", "sync_uuid", 9, 9),
        ("url_rules", "merge_partner_uuid", 9, 17),
        ("data_settings", "default_space_uuid", 10, 6),
        ("profile_mappings", "global_uuid", 13, 2),
        ("space_mappings", "global_uuid", 14, 3),
        ("entity_cursors", "owner_uuid", 15, 13),
        ("entity_cursors", "pending_owner_uuid", 15, 14),
        ("entity_cursors", "pending_partner_lineage", 15, 15),
        ("entity_cursors", "held_global_profile", 15, 22),
        ("pin_repair_candidates", "proposed_lineage", 18, 6),
        ("entity_cursors", "identity", 15, 2),
    ] {
        let update = format!("UPDATE {table} SET {column}=?");
        let read = format!("SELECT {column} FROM {table}");
        let mut digests = Vec::new();
        for name in [
            "legacy-name",
            "1234567890abcdef",
            "a\0b",
            "ǅ",
            "é",
            "e\u{301}",
        ] {
            db.execute(&update, [name.as_bytes()]).unwrap();
            digests.push(file.scan().digest());
            assert_eq!(
                db.query_row(&read, [], |r| r.get::<_, Vec<u8>>(0)).unwrap(),
                name.as_bytes()
            );
        }
        assert_ne!(digests[1], digests[0]);
        assert_ne!(digests[4], digests[5]);
        for bytes in [&[0xff][..], &[0xc0, 0x80], &[0xe2, 0x82]] {
            db.execute(&update, [bytes]).unwrap();
            assert!(
                matches!(verification::scan(&file.0, &Control::default(), |_| {}),
                    Err(Error::InvalidRecord { table, column: Some(column) })
                    if table == table_id && column == column_id),
                "{table}.{column}"
            );
            assert_eq!(
                db.query_row(&read, [], |r| r.get::<_, Vec<u8>>(0)).unwrap(),
                bytes
            );
        }
        db.execute(&update, ["e\u{301}".as_bytes()]).unwrap();
        assert_eq!(file.scan().digest(), digests[5]);
    }
    // Rule cursor keys obey the same name representation; pins have a distinct
    // versioned tuple and cannot reinterpret an arbitrary identity BLOB.
    db.execute("UPDATE entity_cursors SET kind=5,identity=x'ff'", [])
        .unwrap();
    assert!(matches!(
        verification::scan(&file.0, &Control::default(), |_| {}),
        Err(Error::InvalidRecord {
            table: 15,
            column: Some(2)
        })
    ));
    db.execute("UPDATE entity_cursors SET kind=4", []).unwrap();
    assert!(verification::scan(&file.0, &Control::default(), |_| {}).is_err());
    let key =
        phi_core::pin_identity::Key::new("ǅ".into(), phi_core::wire::PinOwner::Space("é".into()))
            .unwrap();
    db.execute("UPDATE entity_cursors SET identity=?", [key.encode()])
        .unwrap();
    let digest = file.scan().digest();
    drop(db);
    assert_eq!(file.scan().digest(), digest);
}

#[test]
fn pending_field_values_are_hashed_and_malformed_or_future_intent_blocks_verification() {
    use phi_core::{
        local_intent::{Field, Intents},
        timestamp::LocalTimestamp,
    };
    use phi_store::values::TimestampValue;
    let (file, db) = File::new();
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) VALUES('pin',3,1,'local','https://example.test',0,?,?,0,'',0,0,0,zeroblob(16),0,0,'',0)",params![date,date]).unwrap();
    let before = file.scan().digest();
    let mut intent = Intents::default();
    intent
        .edit(Field::Title, "local".into(), 100, None)
        .unwrap();
    let valid = intent.encode().unwrap();
    db.execute("UPDATE tab_rows SET content_intent=?", [&valid])
        .unwrap();
    let after = file.scan().digest();
    assert_ne!(after, before);
    let mut wrong = valid.clone();
    wrong[0] = 2;
    for bytes in [vec![], vec![1], wrong, vec![1, 1, 1, 255, 255, 255, 255]] {
        db.execute("UPDATE tab_rows SET content_intent=?", [&bytes])
            .unwrap();
        assert!(verification::scan(&file.0, &Control::default(), |_| {}).is_err());
        assert_eq!(
            db.query_row("SELECT content_intent FROM tab_rows", [], |row| row
                .get::<_, Vec<u8>>(0))
                .unwrap(),
            bytes
        );
    }
    db.execute("UPDATE tab_rows SET content_intent=?", [&valid])
        .unwrap();
    drop(db);
    assert_eq!(file.scan().digest(), after);
}

#[test]
fn projection_seed_bytes_are_hashed_and_malformed_or_future_seeds_block_verification() {
    use phi_core::{pin_identity::Seed, timestamp::LocalTimestamp};
    use phi_store::values::TimestampValue;
    let (file, db) = File::new();
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(10));
    db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) VALUES('pin',3,1,'local','https://example.test',0,?,?,0,'',0,0,0,zeroblob(16),0,0,'',0)",params![date,date]).unwrap();
    let before = file.scan().digest();
    let valid = Seed::new(vec![
        0x78, 7, 0x22, 8, 0x1a, 1, b'o', 0x0a, 1, b'a', 0x78, 9,
    ])
    .unwrap()
    .encode();
    db.execute("UPDATE tab_rows SET pin_projection_seed=?", [&valid])
        .unwrap();
    let after = file.scan().digest();
    assert_ne!(after, before);
    let mut wrong = valid.clone();
    wrong[0] = 2;
    for bytes in [vec![], vec![1], wrong, vec![1, 1, 1, 255, 255, 255, 255]] {
        db.execute("UPDATE tab_rows SET pin_projection_seed=?", [&bytes])
            .unwrap();
        assert!(verification::scan(&file.0, &Control::default(), |_| {}).is_err());
        assert_eq!(
            db.query_row("SELECT pin_projection_seed FROM tab_rows", [], |row| row
                .get::<_, Vec<u8>>(0))
                .unwrap(),
            bytes
        );
    }
    db.execute("UPDATE tab_rows SET pin_projection_seed=?", [&valid])
        .unwrap();
    drop(db);
    assert_eq!(file.scan().digest(), after);
}

#[test]
fn checkpoint_compares_identity_activation_sequence_and_actual_content() {
    let (file, db) = File::new();
    let initial = file.scan();
    let checkpoint = Checkpoint::from_snapshot(&initial);
    assert_eq!(checkpoint.compare(&initial), Comparison::Equal);
    db.execute("INSERT INTO allocator_state VALUES('test',1)", [])
        .unwrap();
    assert_eq!(
        checkpoint.compare(&file.scan()),
        Comparison::ContentMismatch
    );
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    assert_eq!(checkpoint.compare(&file.scan()), Comparison::DataAhead);
    db.execute("UPDATE store_meta SET storage_commit_sequence=0", [])
        .unwrap();
    assert_eq!(
        checkpoint.compare(&file.scan()),
        Comparison::SequenceRollback
    );
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=1,activation_sequence=8",
        [],
    )
    .unwrap();
    assert_eq!(
        checkpoint.compare(&file.scan()),
        Comparison::DifferentActivation
    );
    db.execute(
        "UPDATE store_meta SET activation_sequence=7,store_uuid=?",
        [&[2_u8; 16][..]],
    )
    .unwrap();
    assert_eq!(checkpoint.compare(&file.scan()), Comparison::DifferentStore);
    db.execute(
        "UPDATE store_meta SET store_uuid=?,account_storage_id='other'",
        [&[1_u8; 16][..]],
    )
    .unwrap();
    assert_eq!(
        checkpoint.compare(&file.scan()),
        Comparison::DifferentAccount
    );
    // Unknown checkpoint formats cannot silently compare equal or be rewritten.
    let mut unknown = checkpoint;
    unknown.hash_format = 2;
    assert_eq!(unknown.compare(&initial), Comparison::UnsupportedHashFormat);
    unknown.hash_format = 1;
    unknown.storage_commit_sequence = -1;
    assert_eq!(unknown.compare(&initial), Comparison::InvalidCheckpoint);
}

#[test]
fn header_states_remain_explicit_and_abandoned_targets_never_match() {
    let (file, db) = File::new();
    db.execute("UPDATE store_meta SET state=0", []).unwrap();
    let prepared = file.scan();
    assert_eq!(prepared.state(), verification::DataState::Prepared);
    // Prepared is useful evidence for activation; equal never means admitted.
    assert_eq!(
        Checkpoint::from_snapshot(&prepared).compare(&prepared),
        Comparison::Equal
    );
    db.execute("UPDATE store_meta SET state=2", []).unwrap();
    let abandoned = file.scan();
    assert_eq!(
        Checkpoint::from_snapshot(&abandoned).compare(&abandoned),
        Comparison::Abandoned
    );
}

#[test]
fn wal_header_sequence_and_digest_are_captured_from_one_snapshot() {
    let (file, db) = File::new();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    let initial = file.scan();
    let mut wrote = false;
    let during=verification::scan(&file.0,&Control::default(),|progress| {
        if matches!(progress,Progress::SchemaValidated) && !wrote {
            db.execute_batch("BEGIN IMMEDIATE; UPDATE store_meta SET storage_commit_sequence=2; INSERT INTO allocator_state VALUES('new',1); COMMIT;").unwrap();
            wrote=true;
        }
    }).unwrap();
    assert!(wrote);
    assert_eq!(during, initial);
    let after = file.scan();
    assert_eq!(after.storage_commit_sequence(), 2);
    assert_ne!(after.digest(), initial.digest());
}

#[test]
fn missing_headers_unknown_history_and_bad_dates_refuse_a_checkpoint() {
    for sql in [
        "DELETE FROM store_meta",
        "DELETE FROM schema_history",
        "UPDATE schema_history SET definition_digest=zeroblob(32)",
        "INSERT INTO profiles VALUES('Default','guid',NULL,NULL,x'0101',0,0,0)",
        "INSERT INTO space_preferences VALUES('default-space','opacity',NULL,x'0104')",
    ] {
        let (file, db) = File::new();
        db.execute_batch(sql).unwrap();
        assert!(
            verification::scan(&file.0, &Control::default(), |_| {}).is_err(),
            "{sql}"
        );
    }
}

#[test]
fn cancellation_never_returns_a_checkpoint_and_retry_rescans_current_data() {
    let (file, db) = File::new();
    let control = Control::default();
    let result = verification::scan(&file.0, &control, |progress| {
        if matches!(progress, Progress::SchemaValidated) {
            control.cancel();
        }
    });
    assert!(matches!(
        result,
        Err(phi_store::snapshot::Error::Incomplete(_))
    ));
    db.execute(
        "UPDATE store_meta SET storage_commit_sequence=?",
        params![2],
    )
    .unwrap();
    assert_eq!(file.scan().storage_commit_sequence(), 2);
}
