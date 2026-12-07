//! Original local deletion evidence survives removal and ambiguous commit.
use super::*;
use crate::data::pins::local_deletion as decisions;

#[test]
fn each_removed_pin_keeps_one_original_decision_across_commit_retry() {
    for scope in 0..4 {
        for claimed in [false, true] {
            let f = established(scope, true);
            if !claimed {
                f.connection()
                    .execute("DELETE FROM entity_cursors WHERE kind=4", [])
                    .unwrap();
            }
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let request = deletion(scope, 171);
            store.failure = Some(Failure::Commit);
            assert_eq!(
                store.execute_at(store.token(), &request, date()),
                Err(Error::CommitOutcomeUnknown)
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let before = f.scan().digest();
            assert_eq!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Changed(StoreRevision::new(1).unwrap())
            );
            assert_eq!(f.scan().digest(), before);
            assert_eq!(store.db.query_row("SELECT count(*) FROM lifecycle_journals WHERE kind=24 AND expected_revision=1",[],|r|r.get::<_,i64>(0)).unwrap(), 2, "scope={scope}, claimed={claimed}");
            let mut q = store
                .db
                .prepare("SELECT identity FROM entity_cursors WHERE kind=4")
                .unwrap();
            for raw in q.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap() {
                let key = Key::decode(&raw.unwrap()).unwrap();
                let decision = decisions::latest(&store.db, &key).unwrap().unwrap();
                assert_eq!(decision.date, date());
                assert_eq!(decision.stamp, 1123);
                assert_eq!(decision.revision, 1);
                assert_eq!(decision.identity, key);
                assert!(matches!(decision.local.as_str(), "pin-a" | "pin-b"));
                assert_eq!(decisions::at(&store.db, &key, 1).unwrap(), Some(decision));
            }
        }
    }
}

#[test]
fn transfer_records_source_deletion_without_borrowing_target_identity() {
    for scope in [1, 2] {
        let f = transfer::fixture_target(scope, true, true);
        let old: Vec<Vec<u8>> = f
            .connection()
            .prepare("SELECT identity FROM entity_cursors WHERE kind=4 ORDER BY identity")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .execute_at(store.token(), &transfer::transfer(scope, 201), date())
            .unwrap();
        let captured: Vec<Vec<u8>> = store.db.prepare("SELECT target_identity FROM lifecycle_journals WHERE kind=24 ORDER BY target_identity").unwrap().query_map([], |r|r.get(0)).unwrap().collect::<Result<_,_>>().unwrap();
        assert_eq!(captured, old);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pin_deletion_before_first_enrollment_retains_its_local_receipt() {
    let f = established(0, true);
    // The generic pairing helper reviews the fixture's default Space only.
    f.connection()
        .execute("DELETE FROM spaces WHERE local_id='work'", [])
        .unwrap();
    f.connection()
        .execute("DELETE FROM entity_cursors WHERE kind=4", [])
        .unwrap();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let request = deletion(0, 171);
    store.execute_at(store.token(), &request, date()).unwrap();
    crate::data::tests::sync_tests::paired(&mut store);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=24 AND enrollment_epoch=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
}

#[test]
fn rehashed_pin_decisions_still_require_exact_store_incarnation_and_canonical_bytes() {
    for fault in 0..6 {
        let f = established(0, false);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .execute_at(store.token(), &deletion(0, 171), date())
            .unwrap();
        drop(store);
        let db = f.connection();
        let mut raw: Vec<u8> = db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=24",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let prefix = b"phi-pin-local-deletion-v1\0".len();
        match fault {
            0 => raw[prefix] ^= 1,
            1 => raw[prefix + 16..prefix + 24].copy_from_slice(&i64::MAX.to_be_bytes()),
            2 => raw[prefix + 24..prefix + 32].copy_from_slice(&7i64.to_be_bytes()),
            3 => raw.push(0),
            4 => raw.truncate(raw.len() - 1),
            _ => {
                let local = raw.windows(5).position(|s| s == b"pin-a").unwrap();
                raw[local + 4] = b'z';
            }
        }
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        if fault == 5 {
            db.execute("INSERT INTO lifecycle_journals SELECT ?1,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,?2,?3,attempt_count,outcome FROM lifecycle_journals WHERE kind=24",params![&digest[..16],raw,digest.as_slice()]).unwrap();
        } else {
            db.execute("UPDATE lifecycle_journals SET operation_uuid=?,evidence=?,decision_digest=? WHERE kind=24",params![&digest[..16],raw,digest.as_slice()]).unwrap();
        }
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        let before = f.scan().digest();
        assert!(
            matches!(Store::open(&mut control, &f.path), Err(Error::InvalidData)),
            "{fault}"
        );
        assert_eq!(f.scan().digest(), before, "{fault}");
    }
}

#[test]
fn malformed_pin_local_deletion_evidence_refuses_mount_without_changing_data() {
    for fault in [
        "format_version=2",
        "stage=2",
        "enrollment_epoch=1",
        "security_generation=1",
        "target_identity=x'01'",
        "expected_revision=0",
        "request_id='unexpected'",
        "public_key_identity=x'01'",
        "secret_reference='unexpected'",
        "evidence=x'01'",
        "decision_digest=zeroblob(32)",
        "attempt_count=1",
        "outcome=2",
        "operation_uuid=zeroblob(16)",
    ] {
        let f = established(0, false);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .execute_at(store.token(), &deletion(0, 171), date())
            .unwrap();
        drop(store);
        let db = f.connection();
        db.execute_batch(&format!("UPDATE lifecycle_journals SET {fault} WHERE kind=24; UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1")).unwrap();
        let before = f.scan().digest();
        assert!(
            matches!(Store::open(&mut control, &f.path), Err(Error::InvalidData)),
            "{fault}"
        );
        assert_eq!(f.scan().digest(), before, "{fault}");
    }
}

#[test]
fn retiring_sync_preserves_pin_decision_history_without_preserving_outbound_authority() {
    use crate::data::{cleanup, tests::cleanup_tests};
    let f = established(0, true);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    cleanup_tests::prepare_confirmed(&mut store);
    store
        .execute_at(store.token(), &deletion(0, 171), date())
        .unwrap();
    let saved: Vec<(Vec<u8>, Vec<u8>)> = store.db.prepare("SELECT target_identity,evidence FROM lifecycle_journals WHERE kind=24 ORDER BY target_identity").unwrap().query_map([], |r|Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
    let operation = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            operation,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, operation);
    store.failure = Some(Failure::Commit);
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), operation),
        Err(Error::CommitOutcomeUnknown)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .retire_local_sync_metadata(store.token(), operation)
            .unwrap()
            .phase,
        cleanup::Phase::LocallyRetired
    );
    let after: Vec<(Vec<u8>, Vec<u8>)> = store.db.prepare("SELECT target_identity,evidence FROM lifecycle_journals WHERE kind=24 ORDER BY target_identity").unwrap().query_map([], |r|Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
    assert_eq!(saved, after);
    assert_eq!(after.len(), 2);
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4) OR EXISTS(SELECT 1 FROM prepared_batches WHERE status IN(0,1))", [], |r|r.get::<_,bool>(0)).unwrap());
}
