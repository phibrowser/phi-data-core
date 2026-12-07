//! Synthetic admitted-worker transactions, not a native ChangePinScope producer.
use super::*;
use crate::data::{Error as DataError, pin_allocation as journal};

fn saved(db: &mut Connection) -> AllocationRecord {
    let (component, evidence) = allocation(db, false);
    make(component, evidence).unwrap()
}
fn write(db: &Connection, record: &AllocationRecord) -> Result<(), DataError> {
    let a = &record.component().pins[0].allocation;
    let table = crate::schema::data_tables()
        .into_iter()
        .find(|t| t.id == 6)
        .unwrap();
    let columns = table
        .columns
        .iter()
        .map(|c| c.name.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let values = table
        .columns
        .iter()
        .map(|c| match c.name.as_str() {
            "local_id" => "?1",
            "pin_lineage" => "?2",
            "revision" => "1",
            "local_index" => "1",
            name => name,
        })
        .collect::<Vec<_>>()
        .join(",");
    db.execute(
        &format!("INSERT INTO tab_rows({columns}) SELECT {values} FROM tab_rows WHERE local_id=?3"),
        params![
            a.row.as_str(),
            a.target.lineage().as_bytes(),
            a.source_row.as_str()
        ],
    )?;
    db.execute("INSERT INTO tab_assets SELECT ?1,pane,format,bytes,width,height FROM tab_assets WHERE tab_id=?2",params![a.row.as_str(),a.source_row.as_str()])?;
    db.execute(
        "UPDATE store_meta SET view_revision=1,storage_commit_sequence=3",
        [],
    )?;
    db.execute(
        "INSERT INTO command_receipts VALUES(?, ?,1,1,?,1,3)",
        params![
            record.context().operation.as_bytes().as_slice(),
            [42u8; 32].as_slice(),
            Outcome::Changed(StoreRevision::new(1).unwrap()).encode()
        ],
    )?;
    Ok(())
}
fn commit(db: &mut Connection, record: &AllocationRecord) -> journal::Completion {
    let mut tx = db.transaction().unwrap();
    let done = journal::record_local_command(&mut tx, record, |db| write(db, record)).unwrap();
    tx.commit().unwrap();
    done
}

#[test]
fn local_allocation_journal_commits_rows_assets_receipt_and_history_and_replays_after_edits() {
    let f = fixture(0);
    let mut db = f.connection();
    let record = saved(&mut db);
    let done = commit(&mut db, &record);
    assert_eq!(done.record(), &record);
    assert_eq!(done.revision().get(), 1);
    assert_eq!(done.sequence(), 3);
    assert_eq!(done.rows().len(), 1);
    assert_eq!(journal::read(&db, record.id()).unwrap(), Some(done.clone()));
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut edit = super::super::super::edit(0, 81, Some("later"), None);
    let Command::EditPin(p) = &mut edit.command else {
        unreachable!()
    };
    p.id = LocalTabId::new("scope-copy".into()).unwrap();
    let token = store.token();
    assert!(matches!(
        store.execute(token, &edit),
        Ok(Outcome::Changed(_))
    ));
    drop(store);
    let mut db = f.connection();
    let mut tx = db.transaction().unwrap();
    assert_eq!(
        journal::record_local_command(&mut tx, &record, |_| panic!(
            "replay must not invoke the writer"
        ))
        .unwrap(),
        done
    );
    tx.commit().unwrap();
    assert_eq!(journal::validate(&db).unwrap(), 80);
    let mut changed = record.component().clone();
    changed.pins[0].allocation.context.evidence_digest = [7; 32];
    let changed = make(changed, record.evidence().to_vec()).unwrap();
    let mut tx = db.transaction().unwrap();
    assert!(matches!(
        journal::record_local_command(&mut tx, &changed, |_| panic!()),
        Err(DataError::OperationIdConflict)
    ));
}

#[test]
fn allocation_savepoint_reverts_failed_writer_missing_proofs_and_journal_insert() {
    for mode in 0..10 {
        let f = fixture(0);
        let mut db = f.connection();
        let record = saved(&mut db);
        if mode == 9 {
            db.execute_batch("CREATE TEMP TRIGGER fail_allocation BEFORE INSERT ON lifecycle_journals WHEN NEW.kind=30 BEGIN SELECT RAISE(ABORT,'injected allocation journal failure'); END;").unwrap();
        }
        let before = f.scan();
        let mut tx = db.transaction().unwrap();
        let result = journal::record_local_command(&mut tx, &record, |db| {
            write(db, &record)?;
            match mode {
                0 => return Err(DataError::Storage(None)),
                1 => {
                    db.execute("DELETE FROM command_receipts", [])?;
                }
                2 => {
                    db.execute("UPDATE command_receipts SET committed_sequence=2", [])?;
                }
                3 => {
                    db.execute(
                        "UPDATE tab_assets SET bytes=x'ff' WHERE tab_id='scope-copy'",
                        [],
                    )?;
                }
                4 => {
                    db.execute(
                        "UPDATE tab_rows SET override_title='lost' WHERE local_id='scope-copy'",
                        [],
                    )?;
                }
                5 => {
                    db.execute(
                        "UPDATE tab_rows SET title='unrecorded source edit' WHERE local_id='pin-a'",
                        [],
                    )?;
                }
                6 => {
                    db.execute("UPDATE tab_rows SET pin_lineage=CAST('another-identity' AS BLOB) WHERE local_id='scope-copy'",[])?;
                }
                7 => {
                    db.execute("UPDATE store_meta SET storage_commit_sequence=4", [])?;
                }
                8 => {
                    db.execute(
                        "UPDATE data_settings SET actual_pin_scope=1,desired_pin_scope=1",
                        [],
                    )?;
                }
                _ => {}
            }
            Ok(())
        });
        assert!(result.is_err(), "mode {mode}: {result:?}");
        // Even an outer COMMIT after an error must not retain partial allocation.
        tx.commit().unwrap();
        assert_eq!(f.scan().digest(), before.digest(), "mode {mode}");
    }
}

#[test]
fn allocation_admission_refuses_stale_sources_occupied_rows_aliases_and_incoming_merges() {
    for mode in 0..7 {
        let f = fixture(0);
        let mut db = f.connection();
        let mut record = saved(&mut db);
        match mode {
            0 => {
                db.execute(
                    "UPDATE tab_rows SET override_title='new' WHERE local_id='pin-a'",
                    [],
                )
                .unwrap();
            }
            1 => {
                db.execute("UPDATE data_settings SET scope_generation=5", [])
                    .unwrap();
            }
            2 => {
                db.execute("UPDATE store_meta SET view_revision=1", [])
                    .unwrap();
            }
            3 => {
                db.execute(
                    "UPDATE tab_rows SET local_id='scope-copy' WHERE local_id='a'",
                    [],
                )
                .unwrap();
            }
            4 => {
                db.execute(
                    "UPDATE tab_rows SET pin_lineage=? WHERE local_id='pin-a'",
                    [record.component().pins[0]
                        .allocation
                        .target
                        .lineage()
                        .as_bytes()],
                )
                .unwrap();
            }
            5 => {
                db.execute(
                    "INSERT INTO command_receipts VALUES(?,zeroblob(32),1,1,?,0,2)",
                    params![
                        record.id().as_bytes().as_slice(),
                        Outcome::Unchanged(StoreRevision::new(0).unwrap()).encode()
                    ],
                )
                .unwrap();
            }
            6 => {
                let (c, e) = allocation(&mut db, true);
                record = make(c, e).unwrap();
            }
            _ => unreachable!(),
        }
        let before = f.scan();
        let mut tx = db.transaction().unwrap();
        assert!(
            journal::record_local_command(&mut tx, &record, |_| panic!(
                "invalid admission invoked writer"
            ))
            .is_err(),
            "mode {mode}"
        );
        tx.commit().unwrap();
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn allocation_history_mount_rejects_tampered_header_evidence_or_receipt_without_writes() {
    for sql in [
        "UPDATE lifecycle_journals SET stage=100 WHERE kind=30",
        "UPDATE lifecycle_journals SET enrollment_epoch=1 WHERE kind=30",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=30",
        "UPDATE lifecycle_journals SET evidence=x'00' WHERE kind=30",
        "UPDATE lifecycle_journals SET target_identity=zeroblob(16) WHERE kind=30",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=30",
        "UPDATE command_receipts SET command_digest=zeroblob(32)",
        "UPDATE command_receipts SET committed_sequence=2",
        "DELETE FROM command_receipts",
    ] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = saved(&mut db);
        commit(&mut db, &record);
        db.execute(sql, []).unwrap();
        let before = f.scan();
        assert!(journal::read(&db, record.id()).is_err(), "{sql}");
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn allocation_crash_child() {
    let Some(path) = std::env::var_os("PHI_ALLOCATION_CRASH_DATA") else {
        return;
    };
    let phase = std::env::var("PHI_ALLOCATION_CRASH_PHASE").unwrap();
    let mut db = Connection::open(path).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON")
        .unwrap();
    let record = saved(&mut db);
    let mut tx = db.transaction().unwrap();
    journal::record_local_command(&mut tx, &record, |db| {
        write(db, &record)?;
        if phase == "before-journal" {
            std::process::exit(71);
        }
        Ok(())
    })
    .unwrap();
    if phase == "committed" {
        tx.commit().unwrap();
        std::process::exit(72);
    }
    std::process::exit(71);
}

#[test]
fn local_allocation_history_allows_initial_enrollment_without_becoming_an_enrollment_record() {
    let f = fixture(0);
    let mut db = f.connection();
    let record = saved(&mut db);
    let done = commit(&mut db, &record);
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = phi_core::keys::DevicePrivateKey::from_bytes(&[91; 32]).unwrap();
    let (draft, _) =
        phi_core::keys::bootstrap::Draft::generate(private.public_key().unwrap()).unwrap();
    store
        .stage_bootstrap(store.token(), OperationId::from_bytes([190; 16]), &draft)
        .unwrap();
    assert_eq!(
        journal::read(&store.db, record.id()).unwrap(),
        Some(done.clone())
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(journal::read(&store.db, record.id()).unwrap(), Some(done));
}

#[test]
fn allocation_admission_detects_independent_target_aliases_and_incoming_physical_links() {
    for alias in [false, true] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = saved(&mut db);
        let lineage = if alias {
            record.component().pins[0]
                .allocation
                .target
                .lineage()
                .to_uppercase()
        } else {
            "other".into()
        };
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision,split_partner) SELECT 'other',3,1,title,url,1,created_at,updated_at,0,'',0,0,0,?,0,0,'',0,? FROM tab_rows WHERE local_id='pin-a'",params![lineage.as_bytes(),if alias {None}else{Some("pin-a")}]).unwrap();
        let before = f.scan();
        let mut tx = db.transaction().unwrap();
        assert!(
            journal::record_local_command(&mut tx, &record, |_| panic!(
                "occupied allocation invoked writer"
            ))
            .is_err()
        );
        tx.commit().unwrap();
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn allocation_process_exit_keeps_history_and_data_together_before_and_after_commit() {
    for phase in ["before-journal", "uncommitted", "committed"] {
        let f = fixture(0);
        let mut db = f.connection();
        let record = saved(&mut db);
        let before = f.scan();
        drop(db);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("data::tests::pins::repairs::allocations::journal::allocation_crash_child")
            .arg("--nocapture")
            .env("PHI_ALLOCATION_CRASH_DATA", &f.path)
            .env("PHI_ALLOCATION_CRASH_PHASE", phase)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(if phase == "committed" { 72 } else { 71 }),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut db = f.connection();
        if phase == "committed" {
            let original = journal::read(&db, record.id()).unwrap().unwrap();
            let mut tx = db.transaction().unwrap();
            assert_eq!(
                journal::record_local_command(&mut tx, &record, |_| panic!(
                    "lost-ACK retry executed twice"
                ))
                .unwrap(),
                original
            );
            tx.commit().unwrap();
        } else {
            assert!(journal::read(&db, record.id()).unwrap().is_none());
            assert_eq!(f.scan().digest(), before.digest());
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        Store::open(&mut control, &f.path).unwrap();
    }
}
