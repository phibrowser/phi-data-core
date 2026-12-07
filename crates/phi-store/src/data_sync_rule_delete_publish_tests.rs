use super::*;
use crate::data::sync::publish::{self, Preparation};
#[path = "data_sync_rule_delete_gate_tests.rs"]
mod gate;
#[path = "data_sync_rule_delete_recovery_tests.rs"]
mod recovery;
#[path = "data_sync_rule_retention_tests.rs"]
mod retention;

fn receipt(
    store: &mut Store<'_, '_>,
    attempt: publish::Attempt,
    j: &journal::Journal,
    version: u64,
    code: u64,
) -> Result<publish::Progress, Error> {
    let response = publication::response_code(j, version, code);
    store.finish_sync_commit(
        attempt,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 1000,
                monotonic_ms: store.sync_session.observed_time(),
            },
            status: 200,
            body: &response,
        },
    )
}

#[test]
fn uncertain_rule_tombstone_retries_exact_bytes_and_settles_with_a_parked_remote_delete() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let local = delete_remote(&mut store, &private, &proof);
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, original) = publication::issue(&mut store, &h, &private, 220);
    let bytes = attempt.body().to_vec();
    drop(attempt);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"remote-delete", false, &[tomb("rule-a", 2)]),
    )
    .unwrap();
    assert_eq!(row(&store, "rule-a"), local);
    assert!(store.db.query_row("SELECT pending_tombstone=1 AND pending_delete=1 AND server_version=1 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    let (attempt, j) = publication::issue(&mut store, &h, &private, 225);
    assert_eq!(attempt.body(), bytes);
    assert_eq!(j.artifact.record(), original.artifact.record());
    assert_eq!(j.attempt, 2);
    receipt(&mut store, attempt, &j, 2, 1).unwrap();
    let h = publication::drain(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([230; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(count(&store), 0);
    assert!(store.db.query_row("SELECT pending_tombstone=0 AND pending_delete=0 AND server_version=2 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_delete_conflict_preserves_intent_or_cancels_for_a_newer_content_decision() {
    for cancel in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let local = delete_remote(&mut store, &private, &proof);
        let decision: i64 = store
            .db
            .query_row("SELECT delete_decided_at FROM url_rules", [], |r| r.get(0))
            .unwrap();
        let h = publication::drain(&mut store, &private, &proof);
        let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
        assert_eq!(
            receipt(&mut store, attempt, &j, 7, 2).unwrap(),
            publish::Progress::PullRequired
        );
        assert!(store.db.query_row("SELECT server_version=7 AND pending_delete=1 AND server_payload IS NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"conflict",
                false,
                &[arrival(
                    7,
                    &rule(
                        "rule-a",
                        "incognito-space",
                        "a.test",
                        false,
                        if cancel { decision + 1 } else { 100 },
                    ),
                )],
            ),
        )
        .unwrap();
        assert_eq!(row(&store, "rule-a"), local);
        if cancel {
            assert!(
                store
                    .db
                    .query_row("SELECT deleted_at IS NULL FROM url_rules", [], |r| r
                        .get::<_, bool>(0))
                    .unwrap()
            );
            assert!(store.db.query_row("SELECT pending_delete=0 AND delete_decided_at IS NULL AND delete_rejections=0 FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
        } else {
            let (attempt, j) = publication::issue(&mut store, &h, &private, 225);
            assert!(j.artifact.record().entries[0].snapshot.deleted);
            assert_eq!(
                j.artifact.record().entries[0].snapshot.base_server_version,
                7
            );
            receipt(&mut store, attempt, &j, 8, 1).unwrap();
            assert_eq!(count(&store), 0);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn rule_tombstones_and_live_entries_share_the_250_dispatch_budget() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let remote: Vec<_> = (0..125)
        .map(|i| {
            arrival(
                1,
                &rule(
                    &format!("z-{i:03}"),
                    "incognito-space",
                    &format!("delete-{i}.test"),
                    false,
                    100,
                ),
            )
        })
        .collect();
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"live", false, &remote)).unwrap();
    let deletes = (0..125)
        .map(|i| row(&store, &format!("z-{i:03}")))
        .collect();
    change(
        &mut store,
        234,
        rules::Request {
            deletes,
            creates: (0..126)
                .map(|i| rules::Create {
                    content: Content {
                        host: format!("live-{i}.test"),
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
    let h = publication::drain(&mut store, &private, &proof);
    for index in 0..10 {
        let (attempt, j) = publication::issue(&mut store, &h, &private, 150 + index * 2);
        assert_eq!(j.artifact.record().entries.len(), 25);
        assert!(
            j.artifact
                .record()
                .entries
                .iter()
                .all(|e| e.snapshot.deleted == (index < 5))
        );
        receipt(&mut store, attempt, &j, 2, 1).unwrap();
    }
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM url_rules WHERE pending_local_edit=1",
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
    let (attempt, j) = publication::issue(&mut store, &h, &private, 185);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert!(!j.artifact.record().entries[0].snapshot.deleted);
    receipt(&mut store, attempt, &j, 2, 1).unwrap();
    assert_eq!(count(&store), 126);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_deletion_receipt_and_rejection_counter_are_atomic_at_every_commit_boundary() {
    for (code, prior_rejections) in [(1, 0), (4, 0), (4, 2)] {
        for failure in [
            Failure::SyncMetadataReceipt(0),
            Failure::SyncCommit(0),
            Failure::SyncCommit(1),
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
            for op in 0..prior_rejections {
                let h = publication::drain(&mut store, &private, &proof);
                let (attempt, j) = publication::issue(&mut store, &h, &private, 200 + op * 2);
                receipt(&mut store, attempt, &j, 0, 4).unwrap();
            }
            let h = publication::drain(&mut store, &private, &proof);
            let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
            let before = f.scan();
            store.failure = Some(failure);
            assert!(
                receipt(&mut store, attempt, &j, 2, code).is_err(),
                "{failure:?} code={code}"
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let restored = journal::read(&store.db, j.artifact.record().context.batch)
                .unwrap()
                .unwrap();
            assert_eq!(restored.artifact.record(), j.artifact.record());
            if failure == Failure::Commit {
                assert_eq!(restored.status, journal::Status::Processed);
                assert_eq!(
                    store
                        .db
                        .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
                        .unwrap(),
                    if code == 1 { 0 } else { 1 }
                );
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT delete_rejections FROM entity_cursors WHERE kind=5",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    if code == 4 {
                        i64::from(prior_rejections) + 1
                    } else {
                        0
                    }
                );
            } else {
                assert_eq!(restored.status, journal::Status::OutcomeUnknown);
                assert_eq!(f.scan(), before);
                let proof = fresh(&mut store, &private);
                let h = publication::drain(&mut store, &private, &proof);
                let (attempt, retry) = publication::issue(&mut store, &h, &private, 225);
                assert_eq!(retry.artifact.record(), j.artifact.record());
                receipt(&mut store, attempt, &retry, 2, code).unwrap();
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT delete_rejections FROM entity_cursors WHERE kind=5",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    if code == 4 {
                        i64::from(prior_rejections) + 1
                    } else {
                        0
                    }
                );
            }
        }
    }
}

fn delete_remote(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> LocalRuleId {
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"live",
            false,
            &[arrival(
                1,
                &rule("rule-a", "incognito-space", "a.test", false, 100),
            )],
        ),
    )
    .unwrap();
    let local = row(store, "rule-a");
    change(
        store,
        234,
        rules::Request {
            deletes: vec![local.clone()],
            ..Default::default()
        },
    );
    local
}

#[test]
fn three_invalid_rule_deletions_preserve_real_association_and_soft_row_across_restarts() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, mut proof) = paired(&mut store);
    let local = delete_remote(&mut store, &private, &proof);
    let server: String = store
        .db
        .query_row(
            "SELECT server_id FROM entity_cursors WHERE kind=5",
            [],
            |r| r.get(0),
        )
        .unwrap();
    for index in 0..3 {
        let h = publication::drain(&mut store, &private, &proof);
        let (attempt, j) = publication::issue(&mut store, &h, &private, 150 + index * 2);
        assert!(j.artifact.record().entries[0].snapshot.deleted);
        let response = publication::response_code(&j, 0, 4);
        assert_eq!(
            store
                .finish_sync_commit(
                    attempt,
                    HttpResponse {
                        headers: &[],
                        received: ReceivedAt {
                            wall_ms: 1000 + i64::from(index),
                            monotonic_ms: store.sync_session.observed_time()
                        },
                        status: 200,
                        body: &response
                    }
                )
                .unwrap(),
            publish::Progress::RetryLater
        );
        let (id, version, pending, rejections, deleted): (String,i64,bool,i64,Option<i64>) = store.db.query_row("SELECT server_id,server_version,pending_delete,delete_rejections,deleted_at_ms FROM entity_cursors WHERE kind=5",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        assert_eq!((id, version), (server.clone(), 1));
        assert_eq!(pending, index < 2);
        assert_eq!(rejections, i64::from(index) + 1);
        assert_eq!(deleted, (index == 2).then_some(1002));
        assert_eq!(row(&store, "rule-a"), local);
        assert!(
            store
                .db
                .query_row("SELECT deleted_at IS NOT NULL FROM url_rules", [], |r| r
                    .get::<_, bool>(
                    0
                ))
                .unwrap()
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM live_rejections", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(store);
        store = Store::open(&mut control, &f.path).unwrap();
        proof = fresh(&mut store, &private);
    }
    let h = publication::drain(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert!(store.db.query_row("SELECT server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NULL AND local_claim IS NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    // A same-version live replay is not resurrection authority, even with a
    // later field stamp. A strictly newer server version can restore the row.
    for (version, stamp) in [(1, i64::MAX / 2), (2, 10)] {
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"after-give-up",
                false,
                &[arrival(
                    version,
                    &rule("rule-a", "incognito-space", "a.test", false, stamp),
                )],
            ),
        )
        .unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT deleted_at IS NULL FROM url_rules", [], |r| r
                    .get::<_, bool>(0))
                .unwrap(),
            version == 2
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT delete_rejections FROM entity_cursors WHERE kind=5",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            if version == 1 { 3 } else { 0 }
        );
        assert_eq!(row(&store, "rule-a"), local);
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn local_rule_deletion_publishes_exact_tombstone_and_removes_row_only_after_ack() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"live",
            false,
            &[arrival(
                1,
                &rule("rule-a", "incognito-space", "a.test", false, 100),
            )],
        ),
    )
    .unwrap();
    let local = row(&store, "rule-a");
    change(
        &mut store,
        234,
        rules::Request {
            deletes: vec![local.clone()],
            ..Default::default()
        },
    );
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    let sent = &j.artifact.record().entries[0].snapshot;
    assert!(sent.deleted);
    assert_eq!(sent.projection, None);
    assert_eq!(sent.local_claim, None);
    assert_eq!(sent.base_server_version, 1);
    assert_eq!(row(&store, "rule-a"), local);
    publication::complete(&mut store, attempt, &j, 2).unwrap();
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM url_rules", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert!(store.db.query_row("SELECT pending_delete=0 AND server_version=2 AND server_payload IS NULL AND reconciled_payload IS NULL AND local_claim IS NULL AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=5",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn rule_deletions_precede_lexically_earlier_live_edits_and_use_separate_captures() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"live",
            false,
            &[
                arrival(1, &rule("a-live", "incognito-space", "a.test", false, 100)),
                arrival(
                    1,
                    &rule("z-delete", "incognito-space", "z.test", false, 100),
                ),
            ],
        ),
    )
    .unwrap();
    let live = row(&store, "a-live");
    let deleted = row(&store, "z-delete");
    publication::edit(&mut store, &live);
    change(
        &mut store,
        234,
        rules::Request {
            deletes: vec![deleted],
            ..Default::default()
        },
    );
    let h = publication::drain(&mut store, &private, &proof);
    let (attempt, j) = publication::issue(&mut store, &h, &private, 220);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert!(j.artifact.record().entries[0].snapshot.deleted);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"z-delete"
    );
    publication::complete(&mut store, attempt, &j, 2).unwrap();
    let (attempt, j) = publication::issue(&mut store, &h, &private, 225);
    assert_eq!(j.artifact.record().entries.len(), 1);
    assert!(!j.artifact.record().entries[0].snapshot.deleted);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"a-live"
    );
    publication::complete(&mut store, attempt, &j, 2).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind IN (15,16)",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
