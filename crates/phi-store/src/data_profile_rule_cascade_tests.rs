//! Parent removal preserves the original Rule decision, not a fabricated row.
use super::*;

fn seed_rule(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> LocalSpaceId {
    let child = live_child(store, private, proof);
    let payload = PhiEntity {
        kind: Some(EntityKind::UrlRule(wire::UrlRuleEntity {
            rule_uuid: "child-rule".into(),
            host: Some(SettingValue::string("child.test", 100)),
            path_prefix: Some(SettingValue::string("/", 100)),
            ask: Some(SettingValue {
                value: Some(wire::Scalar::Bool(false)),
                updated_at_ms: 100,
                ..Default::default()
            }),
            target_space_uuid: Some(SettingValue::string("child-space", 100)),
            rank: Some(SettingValue::string("F", 100)),
            created_at_ms: 1,
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode();
    let h = start_round(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(b"child-rule", false, &[arrival(1, &payload)]),
    )
    .unwrap();
    let local_delete::Start::Review(a) = store
        .request_local_space_deletion(
            store.token(),
            OperationId::from_bytes([246; 16]),
            child.clone(),
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    let local_delete::Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            space_delete::Observation::Present {
                local: child.clone(),
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_local_space_deletion(a, space_delete::Outcome::Hidden, 0, date())
        .unwrap();
    child
}

fn next_rule(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    op: u8,
) -> (publish::Attempt, journal::Journal) {
    for offset in 0..8 {
        let mut operation = [op + offset; 16];
        operation[15] = 77;
        let operation = OperationId::from_bytes(operation);
        let publish::Preparation::Ready(p) = store
            .prepare_sync_next(store.token(), h, operation, private)
            .unwrap()
        else {
            panic!("pending Rule deletion must remain publishable")
        };
        let a = store.issue_sync_commit(store.token(), p, private).unwrap();
        let j = store
            .db
            .prepare("SELECT batch_uuid FROM prepared_batches WHERE status=1")
            .unwrap()
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .map(|id| {
                journal::read(
                    &store.db,
                    BatchId::from_bytes(id.unwrap().try_into().unwrap()),
                )
                .unwrap()
                .unwrap()
            })
            .find(|j| j.artifact.request().body() == a.body())
            .unwrap();
        if j.artifact
            .record()
            .entries
            .iter()
            .any(|e| e.snapshot.key.kind == Kind::Rule)
        {
            return (a, j);
        }
        complete(store, a, &results(&j, 1, 2));
    }
    panic!("Rule publication must follow the preceding families")
}

#[test]
fn parent_removal_before_rule_expiry_retains_exact_delete_publication_and_three_rejections() {
    for code in [1, 4] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let child = seed_rule(&mut store, &private, &proof);
        let captured: (i64, i64, Vec<u8>) = store
            .db
            .query_row(
                "SELECT revision,delete_decided_at,deleted_at FROM url_rules",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        parent_complete(&mut store);
        assert!(sync::metadata::space_retention::absent(&store.db, child.as_str()).unwrap());
        assert!(store.db.query_row("SELECT pending_delete=1 AND delete_decided_at=? AND server_version=1 FROM entity_cursors WHERE kind=5",[captured.1],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let mut proof = fresh(&mut store, &private);
        for n in 0..if code == 4 { 3 } else { 1 } {
            let h = round(&mut store, &private, &proof);
            let (a, j) = next_rule(&mut store, &h, &private, 180 + n * 10);
            assert_eq!(j.artifact.record().entries.len(), 1);
            let s = &j.artifact.record().entries[0].snapshot;
            assert_eq!(s.key.identity, b"child-rule");
            assert!(s.deleted && s.projection.is_none() && s.dependencies.is_empty());
            assert_eq!(s.local_revision, captured.0);
            complete(&mut store, a, &results(&j, code, 2));
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            if n < 2 && code == 4 {
                proof = fresh(&mut store, &private);
            }
        }
        assert!(store.db.query_row("SELECT pending_delete=0 AND delete_rejections=? AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=5",[if code==4 {3} else {0}],|r|r.get::<_,bool>(0)).unwrap());
    }
}

#[test]
fn parent_rule_capture_and_native_completion_are_atomic_at_every_failure_boundary() {
    for n in 0..5 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let child = seed_rule(&mut store, &private, &proof);
        reserve(&mut store);
        let a = dispatch(&mut store);
        let before = f.scan();
        match n {
            0 => {
                store.db.execute_batch("CREATE TEMP TRIGGER reject_rule_capture BEFORE INSERT ON lifecycle_journals WHEN NEW.kind=17 BEGIN SELECT RAISE(ABORT,'capture fault'); END").unwrap();
            }
            1 => {
                store.db.execute_batch("CREATE TEMP TRIGGER reject_rule_removal BEFORE DELETE ON url_rules BEGIN SELECT RAISE(ABORT,'removal fault'); END").unwrap();
            }
            2 => store.failure = Some(Failure::Row),
            3 => store.failure = Some(Failure::Sequence),
            4 => store.failure = Some(Failure::Commit),
            _ => unreachable!(),
        }
        assert!(
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if n != 4 {
            assert_eq!(f.scan(), before, "boundary {n}");
            let Work::Lookup(a) = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 100)
                .unwrap();
        }
        assert!(sync::metadata::space_retention::absent(&store.db, child.as_str()).unwrap());
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=17 AND format_version=2",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        let proof = fresh(&mut store, &private);
        let h = round(&mut store, &private, &proof);
        let (a, j) = next_rule(&mut store, &h, &private, 170);
        complete(&mut store, a, &results(&j, 1, 2));
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn parent_rule_proof_requires_original_parent_and_cannot_be_deleted_or_corrupted() {
    use sha2::{Digest, Sha256};
    for n in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        seed_rule(&mut store, &private, &proof);
        parent_complete(&mut store);
        match n {
            0 => {
                store
                    .db
                    .execute("DELETE FROM lifecycle_journals WHERE kind=17", [])
                    .unwrap();
            }
            1 => {
                store
                    .db
                    .execute(
                        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=17",
                        [],
                    )
                    .unwrap();
            }
            2 => {
                let mut bytes: Vec<u8> = store
                    .db
                    .query_row(
                        "SELECT evidence FROM lifecycle_journals WHERE kind=17",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let offset = b"phi-rule-parent-removal-v1\0".len() + 32;
                let length =
                    u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap()) as usize;
                let parent = b"unrelated-parent";
                let mut replacement = (parent.len() as u64).to_be_bytes().to_vec();
                replacement.extend_from_slice(parent);
                bytes.splice(offset..offset + 8 + length, replacement);
                let digest: [u8; 32] = Sha256::digest(&bytes).into();
                store.db.execute("UPDATE lifecycle_journals SET operation_uuid=?,evidence=?,decision_digest=? WHERE kind=17",params![&digest[..16],bytes,digest.as_slice()]).unwrap();
            }
            _ => unreachable!(),
        }
        let before = f.scan();
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "corruption {n}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn parent_rule_capture_survives_actual_sync_metadata_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    seed_rule(&mut store, &private, &proof);
    parent_complete(&mut store);
    let operation = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            operation,
            OperationId::from_bytes([191; 16]),
            crate::data::cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, operation);
    store
        .retire_local_sync_metadata(store.token(), operation)
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=17 AND format_version=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn parent_rule_removal_keeps_prepared_bytes_and_defers_uncertain_publication() {
    for unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let child = seed_rule(&mut store, &private, &proof);
        let h = round(&mut store, &private, &proof);
        let mut captured = None;
        for offset in 0..8 {
            let mut bytes = [170 + offset; 16];
            bytes[15] = 78;
            let operation = OperationId::from_bytes(bytes);
            let publish::Preparation::Ready(p) = store
                .prepare_sync_next(store.token(), &h, operation, &private)
                .unwrap()
            else {
                panic!()
            };
            let j = journal::read(&store.db, BatchId::from_bytes(bytes))
                .unwrap()
                .unwrap();
            if j.artifact
                .record()
                .entries
                .iter()
                .any(|e| e.snapshot.key.kind == Kind::Rule)
            {
                if unknown {
                    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
                    store.fail_sync_commit(a).unwrap();
                }
                captured = Some(j);
                break;
            }
            let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
            complete(&mut store, a, &results(&j, 1, 2));
        }
        let original = captured.expect("Rule reservation");
        if unknown {
            assert!(matches!(
                store.request_local_profile_deletion(store.token(), op(), &local(), 0),
                Err(Error::RecoveryRequired)
            ));
            assert!(!sync::metadata::space_retention::absent(&store.db, child.as_str()).unwrap());
        } else {
            parent_complete(&mut store);
            assert!(sync::metadata::space_retention::absent(&store.db, child.as_str()).unwrap());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = round(&mut store, &private, &proof);
        let (a, j) = next_rule(&mut store, &h, &private, 180);
        assert_eq!(j.artifact.record(), original.artifact.record());
        assert_eq!(a.body(), original.artifact.request().body());
        complete(&mut store, a, &results(&j, 1, 2));
        if unknown {
            parent_complete(&mut store);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
