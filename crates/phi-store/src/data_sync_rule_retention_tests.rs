use super::*;
use phi_core::rules::retention::RETENTION_MS;
#[path = "data_sync_rule_cursor_expiry_tests.rs"]
mod expiry;

fn expired_wall() -> i64 {
    date()
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .unwrap()
        + RETENTION_MS
        + 1
}

#[test]
fn rule_retention_waits_for_an_unknown_native_space_deletion_even_while_visible() {
    use crate::data::space_deletion::{
        self, Outcome,
        local::{Decision, Start, Work},
    };
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    store
        .commit_lifecycle(|db| {
            for (index, id) in ["default-space", "retention-owner"].iter().enumerate() {
                db.execute(
                    "INSERT INTO spaces VALUES(?,'Default',?,'#fff','circle',?,?,?,?,0,?)",
                    params![
                        id,
                        id,
                        index as i64,
                        index as i64,
                        TimestampValue(date()),
                        TimestampValue(date()),
                        header(db)?.0 + 1
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let owner = LocalSpaceId::new("retention-owner".into()).unwrap();
    change(
        &mut store,
        234,
        rules::Request {
            creates: vec![rules::Create {
                content: Content {
                    host: "retained.test".into(),
                    path: None,
                    ask: false,
                },
                target: Target::Space(owner.clone()),
                index: None,
            }],
            ..Default::default()
        },
    );
    let local: String = store
        .db
        .query_row("SELECT local_id FROM url_rules", [], |r| r.get(0))
        .unwrap();
    change(
        &mut store,
        235,
        rules::Request {
            deletes: vec![LocalRuleId::new(local).unwrap()],
            ..Default::default()
        },
    );
    let operation = OperationId::from_bytes([210; 16]);
    let Start::Review(a) = store
        .request_local_space_deletion(store.token(), operation, owner.clone(), 0)
        .unwrap()
    else {
        panic!()
    };
    let Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            space_deletion::Observation::Present {
                local: owner.clone(),
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_local_space_deletion(a, Outcome::Unknown, 0, date())
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT visibility FROM spaces WHERE local_id=?",
                [owner.as_str()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    let h = publication::drain(&mut store, &private, &proof);
    let p = store
        .sweep_sync_rule_retention(store.token(), &h, expired_wall())
        .unwrap();
    assert_eq!((p.examined, p.purged, p.deferred), (1, 0, 1));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .lookup_local_space_deletion(store.token(), operation, 0)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_local_space_deletion(a, Outcome::NotHidden, 0, date())
        .unwrap();
    let proof = fresh(&mut store, &private);
    let h = publication::drain(&mut store, &private, &proof);
    let p = store
        .sweep_sync_rule_retention(store.token(), &h, expired_wall())
        .unwrap();
    assert_eq!((p.examined, p.purged, p.deferred), (1, 1, 0));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn retention_preserves_prepared_tombstone_bytes_but_defers_an_unknown_outcome() {
    for unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        delete_remote(&mut store, &private, &proof);
        let mut h = publication::drain(&mut store, &private, &proof);
        let Preparation::Ready(p) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([220; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!()
        };
        let attempt = store.issue_sync_commit(store.token(), p, &private).unwrap();
        let settings = journal::read(&store.db, BatchId::from_bytes([220; 16]))
            .unwrap()
            .unwrap();
        receipt(&mut store, attempt, &settings, 1, 1).unwrap();
        let Preparation::Ready(p) = store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([221; 16]),
                &private,
            )
            .unwrap()
        else {
            panic!()
        };
        let original = journal::read(&store.db, BatchId::from_bytes([221; 16]))
            .unwrap()
            .unwrap();
        let pending = if unknown {
            let attempt = store.issue_sync_commit(store.token(), p, &private).unwrap();
            store.fail_sync_commit(attempt).unwrap();
            h = publication::drain(&mut store, &private, &proof);
            None
        } else {
            Some(p)
        };
        let progress = store
            .sweep_sync_rule_retention(store.token(), &h, expired_wall())
            .unwrap();
        assert_eq!(progress.purged, usize::from(!unknown));
        assert_eq!(progress.deferred, usize::from(unknown));
        let (attempt, j) = if let Some(p) = pending {
            let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
            let j = journal::read(&store.db, BatchId::from_bytes([221; 16]))
                .unwrap()
                .unwrap();
            (a, j)
        } else {
            publication::issue(&mut store, &h, &private, 225)
        };
        assert_eq!(j.artifact.record(), original.artifact.record());
        receipt(&mut store, attempt, &j, 2, if unknown { 1 } else { 4 }).unwrap();
        if !unknown {
            for op in [230, 235] {
                let h = publication::drain(&mut store, &private, &proof);
                let (attempt, j) = publication::issue(&mut store, &h, &private, op);
                receipt(&mut store, attempt, &j, 0, 4).unwrap();
            }
            assert!(store.db.query_row("SELECT pending_delete=0 AND delete_rejections=3 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_retention_defers_held_remote_retarget_instead_of_removing_its_merge_source() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    delete_remote(&mut store, &private, &proof);
    let decision: i64 = store
        .db
        .query_row("SELECT delete_decided_at FROM url_rules", [], |r| r.get(0))
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"held",
            false,
            &[arrival(
                2,
                &rule("rule-a", "unmapped", "waiting.test", false, decision + 1),
            )],
        ),
    )
    .unwrap();
    let progress = store
        .sweep_sync_rule_retention(store.token(), &h, expired_wall())
        .unwrap();
    assert_eq!(
        (progress.examined, progress.purged, progress.deferred),
        (1, 0, 1)
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=5",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_retention_is_bounded_to_25_rows_and_finishes_once_per_round() {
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
                        host: format!("retention-{i}.test"),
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
    let deletes: Vec<_> = store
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
    for (count, more) in [(25, true), (25, true), (1, false), (0, false)] {
        let progress = store
            .sweep_sync_rule_retention(store.token(), &h, expired_wall())
            .unwrap();
        assert_eq!(
            (progress.examined, progress.purged, progress.more),
            (count, count, more)
        );
    }
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=17",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        51
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_retention_row_and_evidence_reopen_atomically_after_every_failure_boundary() {
    for failure in [
        Failure::SyncRuleRetention(0),
        Failure::SyncRuleRetention(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        delete_remote(&mut store, &private, &proof);
        let h = publication::drain(&mut store, &private, &proof);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .sweep_sync_rule_retention(store.token(), &h, expired_wall())
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let rows = store
            .db
            .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
            .unwrap();
        let receipts = store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=17",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap();
        if failure == Failure::Commit {
            assert_eq!((rows, receipts), (0, 1));
        } else {
            assert_eq!((rows, receipts), (1, 0));
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn corrupt_or_missing_rule_retention_evidence_refuses_mount_without_repair() {
    for corruption in [
        "DELETE FROM lifecycle_journals WHERE kind=17",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=17",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=17",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence || x'00' AS BLOB) WHERE kind=17",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        delete_remote(&mut store, &private, &proof);
        let h = publication::drain(&mut store, &private, &proof);
        store
            .sweep_sync_rule_retention(store.token(), &h, expired_wall())
            .unwrap();
        store.db.execute(corruption, []).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corruption}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn a_newer_stamp_recreates_a_retained_rule_even_when_visible_content_and_target_do_not_change() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    delete_remote(&mut store, &private, &proof);
    let decision: i64 = store
        .db
        .query_row("SELECT delete_decided_at FROM url_rules", [], |r| r.get(0))
        .unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    assert_eq!(
        store
            .sweep_sync_rule_retention(store.token(), &h, expired_wall())
            .unwrap()
            .purged,
        1
    );
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"newer-stamp",
            false,
            &[arrival(
                2,
                &rule("rule-a", "incognito-space", "a.test", false, decision + 1),
            )],
        ),
    )
    .unwrap();
    assert_eq!(count(&store), 1);
    assert!(store.db.query_row("SELECT pending_delete=0 AND delete_decided_at IS NULL AND local_claim IS NOT NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn retention_preserves_all_three_rejected_decision_receipts_and_offline_deletion_history() {
    for published in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        if published {
            delete_remote(&mut store, &private, &proof);
            for op in [150, 155, 160] {
                let h = publication::drain(&mut store, &private, &proof);
                let (attempt, j) = publication::issue(&mut store, &h, &private, op);
                receipt(&mut store, attempt, &j, 0, 4).unwrap();
            }
        } else {
            let local = local(&mut store);
            change(
                &mut store,
                234,
                rules::Request {
                    deletes: vec![local],
                    ..Default::default()
                },
            );
        }
        let h = publication::drain(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_rule_retention(store.token(), &h, expired_wall())
                .unwrap()
                .purged,
            1
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert!(store.db.query_row("SELECT pending_delete=0 AND delete_rejections=? AND deleted_before_publish=? FROM entity_cursors WHERE kind=5",params![if published{3}else{0},!published],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = publication::drain(&mut store, &private, &proof);
        assert_eq!(
            store
                .sweep_sync_rule_retention(store.token(), &h, expired_wall() + 1)
                .unwrap()
                .purged,
            0
        );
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
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=17",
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
fn expired_rule_row_is_removed_strictly_after_its_date_but_pending_tombstone_still_publishes() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    delete_remote(&mut store, &private, &proof);
    let wall = date()
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .unwrap();
    let original: (i64, Vec<u8>, i64) = store
        .db
        .query_row(
            "SELECT revision,deleted_at,delete_decided_at FROM url_rules",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    for (elapsed, expected) in [(RETENTION_MS, 0), (RETENTION_MS + 1, 1)] {
        let h = publication::drain(&mut store, &private, &proof);
        let result = store
            .sweep_sync_rule_retention(store.token(), &h, wall + elapsed)
            .unwrap();
        assert_eq!(result.purged, expected);
    }
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert!(store.db.query_row("SELECT pending_delete=1 AND delete_decided_at=? AND server_version=1 AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=5",[original.2],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=17",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    let snapshot = &j.artifact.record().entries[0].snapshot;
    assert!(snapshot.deleted);
    assert_eq!(snapshot.local_revision, original.0);
    assert_eq!(snapshot.base_server_version, 1);
    receipt(&mut store, attempt, &j, 2, 1).unwrap();
    assert!(store.db.query_row("SELECT pending_delete=0 AND server_version=2 AND deleted_at_ms=1000 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
