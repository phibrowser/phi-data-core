use super::*;

fn rejected(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> LocalRuleId {
    let local = delete_remote(store, private, proof);
    for op in [150, 155, 160] {
        let h = publication::drain(store, private, proof);
        let (a, j) = publication::issue(store, &h, private, op);
        receipt(store, a, &j, 0, 4).unwrap();
    }
    local
}

fn unpublished(store: &mut Store<'_, '_>) -> LocalRuleId {
    let id = local(store);
    change(
        store,
        234,
        rules::Request {
            deletes: vec![id.clone()],
            ..Default::default()
        },
    );
    id
}

fn cursor_count(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM entity_cursors WHERE kind=5",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

fn cursor_wall(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT max(deleted_at_ms)+? FROM entity_cursors WHERE kind=5",
            [RETENTION_MS + 1],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn rule_cursor_expiry_keeps_its_younger_soft_row_and_later_live_data_reuses_that_local_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let local = rejected(&mut store, &private, &proof);
    let original: (i64, Vec<u8>, i64) = store
        .db
        .query_row(
            "SELECT revision,deleted_at,delete_decided_at FROM url_rules",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_rule_cursor_retention(store.token(), &h, 1000 + RETENTION_MS)
            .unwrap()
            .expired,
        0
    );
    let h = publication::drain(&mut store, &private, &proof);
    let p = store
        .sweep_sync_rule_cursor_retention(store.token(), &h, 1001 + RETENTION_MS)
        .unwrap();
    assert_eq!((p.examined, p.expired, p.deferred), (1, 1, 0));
    assert_eq!(
        store
            .sweep_sync_rule_retention(store.token(), &h, 1001 + RETENTION_MS)
            .unwrap()
            .purged,
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    let unchanged: (i64, Vec<u8>, i64) = store
        .db
        .query_row(
            "SELECT revision,deleted_at,delete_decided_at FROM url_rules",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(unchanged, original);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"after-cursor-expiry",
            false,
            &[arrival(
                2,
                &rule("rule-a", "incognito-space", "restored.test", false, 1),
            )],
        ),
    )
    .unwrap();
    assert_eq!(row(&store, "rule-a"), local);
    assert!(store.db.query_row("SELECT deleted_at IS NULL AND host='restored.test' AND content_stamp=1 FROM url_rules",[],|r|r.get::<_,bool>(0)).unwrap());
    assert!(store.db.query_row("SELECT server_version=2 AND pending_delete=0 AND delete_rejections=0 AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_cursor_expiry_allows_row_purge_and_cleanup_for_both_soft_row_terminal_states() {
    for published in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        if published {
            rejected(&mut store, &private, &proof);
        } else {
            unpublished(&mut store);
        }
        // Legacy rows may have no stored rank. The absent cursor must be
        // justified even when snapshot() asks it for its effective rank.
        store
            .db
            .execute("UPDATE url_rules SET rank=NULL", [])
            .unwrap();
        let h = publication::drain(&mut store, &private, &proof);
        let wall = cursor_wall(&store).max(expired_wall());
        assert_eq!(
            store
                .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
                .unwrap()
                .expired,
            1
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = publication::drain(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_rule_retention(store.token(), &h, wall)
                .unwrap()
                .purged,
            1
        );
        assert_eq!(cursor_count(&store), 0);
        let op = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                op,
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, op);
        store.retire_local_sync_metadata(store.token(), op).unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=18",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_cursor_expiry_new_unmapped_live_arrival_parks_and_restores_the_original_row() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let local = rejected(&mut store, &private, &proof);
    let h = publication::drain(&mut store, &private, &proof);
    let wall = cursor_wall(&store);
    assert_eq!(
        store
            .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
            .unwrap()
            .expired,
        1
    );
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"parked-after-expiry",
            false,
            &[arrival(
                2,
                &rule("rule-a", "unmapped-space", "waiting.test", false, 1),
            )],
        ),
    )
    .unwrap();
    assert_eq!(row(&store, "rule-a"), local);
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL AND local_claim IS NULL AND delete_decided_at IS NULL AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=5", [], |r| r.get::<_,bool>(0)).unwrap());
    assert!(
        store
            .db
            .query_row(
                "SELECT deleted_at IS NOT NULL AND host='a.test' FROM url_rules",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"resolved-after-expiry",
            false,
            &[arrival(
                3,
                &rule("rule-a", "incognito-space", "resolved.test", false, 2),
            )],
        ),
    )
    .unwrap();
    assert_eq!(row(&store, "rule-a"), local);
    assert!(store.db.query_row("SELECT deleted_at IS NULL AND host='resolved.test' AND content_stamp=2 FROM url_rules", [], |r| r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_cursor_expiry_after_delete_ack_does_not_recreate_a_cursor_from_a_repeated_tombstone() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    delete_remote(&mut store, &private, &proof);
    let h = publication::drain(&mut store, &private, &proof);
    let (a, j) = publication::issue(&mut store, &h, &private, 150);
    receipt(&mut store, a, &j, 2, 1).unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    let wall = cursor_wall(&store);
    assert_eq!(
        store
            .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
            .unwrap()
            .expired,
        1
    );
    for entries in [vec![tomb("rule-a", 2)], vec![], vec![]] {
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"repeated-tomb", false, &entries),
        )
        .unwrap();
        assert_eq!(cursor_count(&store), 0);
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"live-again",
            false,
            &[arrival(
                3,
                &rule("rule-a", "incognito-space", "recreated.test", false, 1),
            )],
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert_eq!(cursor_count(&store), 1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_cursor_expiry_never_forgets_a_pending_deletion() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    delete_remote(&mut store, &private, &proof);
    let h = publication::drain(&mut store, &private, &proof);
    let p = store
        .sweep_sync_rule_cursor_retention(store.token(), &h, i64::MAX)
        .unwrap();
    assert_eq!((p.examined, p.expired), (0, 0));
    assert_eq!(cursor_count(&store), 1);
    let (a, j) = publication::issue(&mut store, &h, &private, 150);
    assert!(j.artifact.record().entries[0].snapshot.deleted);
    receipt(&mut store, a, &j, 2, 1).unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_cursor_expiry_and_its_proof_reopen_atomically_at_every_failure_boundary() {
    for failure in [
        Failure::SyncRuleCursorRetention(0),
        Failure::SyncRuleCursorRetention(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        unpublished(&mut store);
        let h = publication::drain(&mut store, &private, &proof);
        let wall = cursor_wall(&store);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let proofs: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=18",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            (cursor_count(&store), proofs),
            if failure == Failure::Commit {
                (0, 1)
            } else {
                (1, 0)
            }
        );
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn rule_cursor_expiry_missing_or_damaged_proof_refuses_mount_without_repair() {
    for corruption in [
        "DELETE FROM lifecycle_journals WHERE kind=18",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=18",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=18",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence || x'00' AS BLOB) WHERE kind=18",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        unpublished(&mut store);
        let h = publication::drain(&mut store, &private, &proof);
        let wall = cursor_wall(&store);
        store
            .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
            .unwrap();
        store.db.execute(corruption, []).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corruption}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn rule_cursor_expiry_defers_retained_creates_until_unsent_withdrawal_or_actual_receipt() {
    for unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let local = local(&mut store);
        let mut h = publication::drain(&mut store, &private, &proof);
        let Preparation::Ready(p) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([150; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!()
        };
        let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
        let settings = journal::read(&store.db, BatchId::from_bytes([150; 16]))
            .unwrap()
            .unwrap();
        receipt(&mut store, a, &settings, 1, 1).unwrap();
        let Preparation::Ready(p) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([151; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!()
        };
        let original = journal::read(&store.db, BatchId::from_bytes([151; 16]))
            .unwrap()
            .unwrap();
        let pending = if unknown {
            let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
            store.fail_sync_commit(a).unwrap();
            h = publication::drain(&mut store, &private, &proof);
            None
        } else {
            Some(p)
        };
        change(
            &mut store,
            234,
            rules::Request {
                deletes: vec![local],
                ..Default::default()
            },
        );
        let wall = cursor_wall(&store);
        let p = store
            .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
            .unwrap();
        assert_eq!((p.examined, p.expired, p.deferred), (1, 0, 1));
        if let Some(p) = pending {
            // It was never sent, and local deletion makes its snapshot stale.
            // The dispatcher can retire the whole reservation without sending
            // a create simply to obtain permission to delete it.
            drop(p);
            let h = publication::drain(&mut store, &private, &proof);
            assert!(matches!(
                store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([155; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::NoChange
            ));
            let j = journal::read(&store.db, BatchId::from_bytes([151; 16]))
                .unwrap()
                .unwrap();
            assert_eq!(j.status, journal::Status::WithdrawnUnsent);
            assert_eq!(j.artifact.record(), original.artifact.record());
            assert_eq!(
                store
                    .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
                    .unwrap()
                    .expired,
                1
            );
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
            continue;
        }
        let (a, j) = publication::issue(&mut store, &h, &private, 155);
        assert_eq!(j.artifact.record(), original.artifact.record());
        receipt(&mut store, a, &j, 1, 1).unwrap();
        assert!(store.db.query_row("SELECT pending_delete=1 AND deleted_before_publish=0 AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=5", [], |r| r.get::<_,bool>(0)).unwrap());
        let h = publication::drain(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
                .unwrap()
                .examined,
            0
        );
        let (a, j) = publication::issue(&mut store, &h, &private, 160);
        assert!(j.artifact.record().entries[0].snapshot.deleted);
        receipt(&mut store, a, &j, 2, 1).unwrap();
        let h = publication::drain(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
                .unwrap()
                .expired,
            1
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_cursor_expiry_is_bounded_and_finishes_once_per_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    change(
        &mut store,
        234,
        rules::Request {
            creates: (0..51)
                .map(|i| rules::Create {
                    content: Content {
                        host: format!("expiry-{i}.test"),
                        path: None,
                        ask: false,
                    },
                    target: Target::Incognito,
                    index: None,
                })
                .collect(),
            ..Default::default()
        },
    );
    let deletes = store
        .db
        .prepare("SELECT local_id FROM url_rules")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| LocalRuleId::new(r.unwrap()).unwrap())
        .collect();
    change(
        &mut store,
        235,
        rules::Request {
            deletes,
            ..Default::default()
        },
    );
    let h = publication::drain(&mut store, &private, &proof);
    let wall = cursor_wall(&store);
    for (count, more) in [(25, true), (25, true), (1, false), (0, false)] {
        let p = store
            .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
            .unwrap();
        assert_eq!((p.examined, p.expired, p.more), (count, count, more));
    }
    assert_eq!(cursor_count(&store), 0);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_cursor_expiry_rehashed_wrong_row_capture_cannot_explain_a_surviving_row() {
    use sha2::{Digest, Sha256};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    unpublished(&mut store);
    let h = publication::drain(&mut store, &private, &proof);
    let wall = cursor_wall(&store);
    store
        .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
        .unwrap();
    let mut raw: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=18",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let id_start = b"phi-rule-cursor-expiry-v1\0".len() + 48;
    let length = u64::from_be_bytes(raw[id_start..id_start + 8].try_into().unwrap()) as usize;
    let local_start = id_start + 8 + length + 1 + 8 + 1 + 8 + 1 + 1 + 1 + 8;
    raw[local_start] = b'X';
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    store.db.execute("UPDATE lifecycle_journals SET operation_uuid=?,decision_digest=?,evidence=? WHERE kind=18", params![&digest[..16],digest.as_slice(),raw]).unwrap();
    let before = f.scan();
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
    assert_eq!(f.scan(), before);
}

#[test]
fn rule_cursor_expiry_defers_a_newer_parked_payload_and_its_terminal_row() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let local = rejected(&mut store, &private, &proof);
    let h = begin(&mut store, &private, &proof);
    let parked = rule("rule-a", "unmapped-space", "parked.test", false, 1);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"parked-before-expiry", false, &[arrival(2, &parked)]),
    )
    .unwrap();
    let wall = cursor_wall(&store);
    let p = store
        .sweep_sync_rule_cursor_retention(store.token(), &h, wall)
        .unwrap();
    assert_eq!((p.examined, p.expired, p.deferred), (1, 0, 1));
    assert_eq!(row(&store, "rule-a"), local);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT pending_inbound FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        parked
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
