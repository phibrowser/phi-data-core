use super::*;
use crate::data::sync::rebatch;

fn rejection() -> Vec<u8> {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../compatibility/sync-transport.json")).unwrap();
    serde_json::to_vec(
        &fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["case"] == "gzip-over")
            .unwrap()["response"],
    )
    .unwrap()
}
fn reject(
    store: &mut Store<'_, '_>,
    attempt: publish::Attempt,
    body: &[u8],
) -> Result<publish::Progress, Error> {
    store.finish_sync_commit(
        attempt,
        HttpResponse {
            headers: &[],
            received: ReceivedAt::default(),
            status: 413,
            body,
        },
    )
}
fn children(store: &Store<'_, '_>, parent: BatchId) -> Vec<journal::Journal> {
    let root = journal::read(&store.db, parent).unwrap().unwrap();
    let ids: Vec<Vec<u8>> = store
        .db
        .prepare("SELECT batch_uuid FROM prepared_batches WHERE parent_batch_uuid=?")
        .unwrap()
        .query_map([parent.as_bytes().as_slice()], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut children: Vec<_> = ids
        .into_iter()
        .map(|id| {
            journal::read(&store.db, BatchId::from_bytes(id.try_into().unwrap()))
                .unwrap()
                .unwrap()
        })
        .collect();
    children.sort_by_key(|j| {
        root.artifact
            .record()
            .entries
            .iter()
            .position(|e| e.snapshot.key == j.artifact.record().entries[0].snapshot.key)
            .unwrap()
    });
    children
}
fn resume(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"resume", false, &[])).unwrap();
    while store
        .materialize_sync_spaces(store.token(), &h, 1000)
        .unwrap()
        .more
    {}
    h
}

#[test]
fn whole_unsent_child_withdrawal_releases_sibling_but_preserves_each_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 4);
    let attempt = issue(&mut store, &h, &private, 180);
    reject(&mut store, attempt, &rejection()).unwrap();
    let root = retained(&store, 180).artifact.into_record();
    let split = children(&store, root.context.batch);
    assert!(!rebatch::ordered(&store.db, &split[1]).unwrap());
    let left = split[0].artifact.record().context.batch;
    store
        .commit_lifecycle(|db| journal::withdraw_unsent(db, left, |_| Ok(())))
        .unwrap();
    assert!(rebatch::ordered(&store.db, &split[1]).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = resume(&mut store, &private, &proof);
    let attempt = issue(&mut store, &h, &private, 181);
    assert_eq!(attempt.body(), split[1].artifact.request().body());
    complete(&mut store, attempt, &results(&split[1], 1, 20));
    let h = resume(&mut store, &private, &proof);
    let replacement = prepared(&mut store, &h, &private, 182);
    let next = retained(&store, 182);
    assert_eq!(
        next.artifact.record().entries.len(),
        split[0].artifact.record().entries.len()
    );
    for (old, next) in split[0]
        .artifact
        .record()
        .entries
        .iter()
        .zip(&next.artifact.record().entries)
    {
        assert_eq!(old.snapshot, next.snapshot);
    }
    let attempt = store
        .issue_sync_commit(store.token(), replacement, &private)
        .unwrap();
    complete(&mut store, attempt, &results(&next, 1, 21));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(retained(&store, 180).artifact.record(), &root);
    let retained = children(&store, root.context.batch);
    assert_eq!(retained[0].status, journal::Status::WithdrawnUnsent);
    assert_eq!(retained[0].artifact.record(), split[0].artifact.record());
    assert_eq!(retained[1].status, journal::Status::Processed);
}

#[test]
fn first_attempt_size_rejection_preserves_exact_children_order_and_restart_evidence() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 4);
    let a = issue(&mut store, &h, &private, 180);
    let original = retained(&store, 180).artifact.into_record();
    assert_eq!(
        reject(&mut store, a, &rejection()).unwrap(),
        publish::Progress::RetryLater
    );
    let root = retained(&store, 180);
    assert_eq!(root.status, journal::Status::Rebatched);
    assert_eq!(root.artifact.record(), &original);
    assert_eq!(root.response, Some(rejection()));
    let split = children(&store, original.context.batch);
    assert_eq!(split.len(), 2);
    assert_eq!(split[0].artifact.record().entries, original.entries[..2]);
    assert_eq!(split[1].artifact.record().entries, original.entries[2..]);
    assert!(!rebatch::ordered(&store.db, &split[1]).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = resume(&mut store, &private, &proof);
    for child in split {
        let a = issue(&mut store, &h, &private, 181);
        assert_eq!(a.body(), child.artifact.request().body());
        assert_eq!(
            complete(&mut store, a, &results(&child, 1, 20)),
            publish::Progress::Accepted
        );
    }
    assert!(
        children(&store, original.context.batch)
            .iter()
            .all(|c| c.status == journal::Status::Processed)
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(retained(&store, 180).artifact.record(), &original);
}

/// Generic 413 answers of the kinds a proxy or the service's raw body limit
/// gives: no body, an HTML page, a JSON envelope with another code, and the
/// Echo limit's own envelope (`compatibility/sync-transport.json`, `raw-over`).
fn generic_rejections() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        b"<html><body><h1>413 Request Entity Too Large</h1></body></html>".to_vec(),
        br#"{"code":"payload_too_large","httpStatus":413,"message":"too large","requestId":"r"}"#
            .to_vec(),
        br#"{"message":"Request Entity Too Large"}"#.to_vec(),
    ]
}
fn generic_evidence(j: &journal::Journal, body: &[u8]) -> Vec<u8> {
    [
        b"phi-sync-rebatch-generic-413-v1\0".as_slice(),
        &j.artifact.record().request_digest,
        body,
    ]
    .concat()
}
fn answer(
    store: &mut Store<'_, '_>,
    attempt: publish::Attempt,
    status: u16,
    body: &[u8],
) -> Result<publish::Progress, Error> {
    store.finish_sync_commit(
        attempt,
        HttpResponse {
            headers: &[],
            received: ReceivedAt::default(),
            status,
            body,
        },
    )
}

#[test]
fn any_first_attempt_413_splits_and_every_entry_that_fits_is_committed() {
    for body in generic_rejections() {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 4);
        let a = issue(&mut store, &h, &private, 180);
        let original = retained(&store, 180);
        assert_eq!(
            reject(&mut store, a, &body).unwrap(),
            publish::Progress::RetryLater
        );
        let root = retained(&store, 180);
        assert_eq!(root.status, journal::Status::Rebatched);
        assert_eq!(root.artifact.record(), original.artifact.record());
        // The exact answer is kept, framed and bound to this request.
        assert_eq!(root.response, Some(generic_evidence(&original, &body)));
        let split = children(&store, original.artifact.record().context.batch);
        assert_eq!(split.len(), 2);
        let entries = &original.artifact.record().entries;
        assert_eq!(split[0].artifact.record().entries, entries[..2]);
        assert_eq!(split[1].artifact.record().entries, entries[2..]);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = resume(&mut store, &private, &proof);
        for child in &split {
            let a = issue(&mut store, &h, &private, 181);
            assert_eq!(a.body(), child.artifact.request().body());
            assert_eq!(
                complete(&mut store, a, &results(child, 1, 20)),
                publish::Progress::Accepted
            );
        }
        assert!(
            children(&store, original.artifact.record().context.batch)
                .iter()
                .all(|c| c.status == journal::Status::Processed)
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        rebatch::validate(&store.db, &retained(&store, 180)).unwrap();
    }
}

#[test]
fn a_single_entry_that_still_gets_a_413_ends_oversized_after_the_others_went_out() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 4);
    let a = issue(&mut store, &h, &private, 180);
    let root = retained(&store, 180).artifact.into_record();
    reject(&mut store, a, b"").unwrap();
    let halves = children(&store, root.context.batch);
    // The left half fits and is committed.
    let h = resume(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 181);
    assert_eq!(a.body(), halves[0].artifact.request().body());
    assert_eq!(
        complete(&mut store, a, &results(&halves[0], 1, 20)),
        publish::Progress::Accepted
    );
    // The right half does not, and splits again.
    let a = issue(&mut store, &h, &private, 182);
    assert_eq!(a.body(), halves[1].artifact.request().body());
    assert_eq!(
        reject(&mut store, a, b"<html>413</html>").unwrap(),
        publish::Progress::RetryLater
    );
    let quarters = children(&store, halves[1].artifact.record().context.batch);
    let h = resume(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 183);
    assert_eq!(a.body(), quarters[0].artifact.request().body());
    assert_eq!(
        complete(&mut store, a, &results(&quarters[0], 1, 21)),
        publish::Progress::Accepted
    );
    // A batch of one that still gets a 413 is held as before: no split, and
    // the splitting ends there.
    let a = issue(&mut store, &h, &private, 184);
    assert_eq!(a.body(), quarters[1].artifact.request().body());
    assert_eq!(
        reject(&mut store, a, b"").unwrap(),
        publish::Progress::Blocked(publish::Block::Oversized)
    );
    let last = journal::read(&store.db, quarters[1].artifact.record().context.batch)
        .unwrap()
        .unwrap();
    assert_eq!(last.status, journal::Status::Oversized);
    assert!(children(&store, last.artifact.record().context.batch).is_empty());
    let processed: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM prepared_commits c JOIN prepared_batches b USING(batch_uuid) WHERE b.status=2 AND c.kind=2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(processed, 3);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    rebatch::validate(&store.db, &retained(&store, 180)).unwrap();
    assert_eq!(
        journal::read(&store.db, quarters[1].artifact.record().context.batch)
            .unwrap()
            .unwrap()
            .status,
        journal::Status::Oversized
    );
}

#[test]
fn a_413_to_every_attempt_ends_at_a_single_held_entry_within_the_depth_bound() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (mut h, _) = setup(&mut store, &private, &proof, false, 25);
    settle_initial_settings(&mut store, &h, &private);
    let mut attempts = 0;
    loop {
        attempts += 1;
        assert!(attempts <= 6, "the splitting did not end");
        let a = issue(
            &mut store,
            &h,
            &private,
            if attempts == 1 { 180 } else { 181 },
        );
        match reject(&mut store, a, b"").unwrap() {
            publish::Progress::RetryLater => h = resume(&mut store, &private, &proof),
            publish::Progress::Blocked(publish::Block::Oversized) => break,
            other => panic!("{other:?}"),
        }
    }
    // 25, 12, 6, 3 and 1 entries, then the one entry is held.
    assert_eq!(attempts, 5);
    let count = |store: &Store<'_, '_>, status: u8| -> i64 {
        store
            .db
            .query_row(
                "SELECT count(*) FROM prepared_batches WHERE status=?",
                [status],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(count(&store, 5), 4);
    assert_eq!(count(&store, 3), 1);
    // Nothing is sent again: the held entry blocks its section, as before.
    let h = resume(&mut store, &private, &proof);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([182; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::Oversized)
    ));
}

#[test]
fn other_4xx_answers_split_nothing_and_hold_nothing() {
    for status in [400, 401, 404, 409, 411, 415, 422, 429] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 4);
        let a = issue(&mut store, &h, &private, 180);
        let progress = answer(&mut store, a, status, &rejection());
        assert!(
            matches!(progress, Ok(publish::Progress::RetryLater) | Err(_)),
            "{status}: {progress:?}"
        );
        let root = retained(&store, 180);
        assert_eq!(root.status, journal::Status::OutcomeUnknown, "{status}");
        assert!(children(&store, root.artifact.record().context.batch).is_empty());
    }
}

#[test]
fn single_entries_and_earlier_unknown_attempts_do_not_split() {
    for scenario in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(
            &mut store,
            &private,
            &proof,
            false,
            if scenario < 2 { 1 } else { 2 },
        );
        let mut a = issue(&mut store, &h, &private, 180);
        if scenario >= 2 {
            store
                .finish_sync_commit(
                    a,
                    HttpResponse {
                        headers: &[],
                        received: ReceivedAt::default(),
                        status: 500,
                        body: b"unknown",
                    },
                )
                .unwrap();
            let h = resume(&mut store, &private, &proof);
            a = issue(&mut store, &h, &private, 181);
        }
        // A typed and a generic 413 alike.
        let body = if scenario % 2 == 0 {
            rejection()
        } else {
            br#"{"message":"Request Entity Too Large"}"#.to_vec()
        };
        assert_eq!(
            reject(&mut store, a, &body).unwrap(),
            publish::Progress::Blocked(publish::Block::Oversized)
        );
        let root = retained(&store, 180);
        assert_eq!(root.status, journal::Status::Oversized);
        assert!(children(&store, root.artifact.record().context.batch).is_empty());
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(retained(&store, 180).status, journal::Status::Oversized);
    }
}

#[test]
fn recursive_splits_preserve_left_subtree_order_and_single_entry_blocks() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 4);
    let a = issue(&mut store, &h, &private, 180);
    reject(&mut store, a, &rejection()).unwrap();
    let root = retained(&store, 180);
    let halves = children(&store, root.artifact.record().context.batch);
    let h = resume(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 181);
    assert_eq!(a.body(), halves[0].artifact.request().body());
    reject(&mut store, a, &rejection()).unwrap();
    let quarters = children(&store, halves[0].artifact.record().context.batch);
    assert_eq!(quarters.len(), 2);
    assert!(!rebatch::ordered(&store.db, &halves[1]).unwrap());
    let h = resume(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 182);
    assert_eq!(a.body(), quarters[0].artifact.request().body());
    assert_eq!(
        reject(&mut store, a, &rejection()).unwrap(),
        publish::Progress::Blocked(publish::Block::Oversized)
    );
    assert!(!rebatch::ordered(&store.db, &quarters[1]).unwrap());
    assert!(!rebatch::ordered(&store.db, &halves[1]).unwrap());
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    rebatch::validate(&store.db, &retained(&store, 180)).unwrap();
}

#[test]
fn a_full_25_entry_split_tree_drains_in_original_order_with_bounded_depth() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (mut h, _) = setup(&mut store, &private, &proof, false, 25);
    settle_initial_settings(&mut store, &h, &private);
    let mut accepted = Vec::new();
    let mut splits = 0;
    for n in 0..49 {
        let a = issue(&mut store, &h, &private, if n == 0 { 180 } else { 181 });
        let batch: Vec<u8> = store
            .db
            .query_row(
                "SELECT batch_uuid FROM prepared_batches WHERE exact_request=? AND status=1",
                [a.body()],
                |r| r.get(0),
            )
            .unwrap();
        let j = journal::read(&store.db, BatchId::from_bytes(batch.try_into().unwrap()))
            .unwrap()
            .unwrap();
        if j.artifact.record().entries.len() > 1 {
            assert_eq!(
                reject(&mut store, a, &rejection()).unwrap(),
                publish::Progress::RetryLater
            );
            splits += 1;
            h = resume(&mut store, &private, &proof);
        } else {
            accepted.push(j.artifact.record().entries[0].snapshot.key.identity.clone());
            complete(&mut store, a, &results(&j, 1, 20 + accepted.len() as u64));
        }
    }
    assert_eq!(splits, 24);
    assert_eq!(
        accepted,
        (0..25)
            .map(|n| format!("space-{n:02}").into_bytes())
            .collect::<Vec<_>>()
    );
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM prepared_batches WHERE status=5",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        24
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM prepared_batches b WHERE status=2 AND EXISTS(SELECT 1 FROM prepared_commits c WHERE c.batch_uuid=b.batch_uuid AND c.kind=2)",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        25
    );
}

#[test]
fn split_parent_and_children_have_one_transaction_boundary_including_unknown_commit() {
    let failures =
        (0..11)
            .map(Failure::SyncRebatch)
            .chain([Failure::Row, Failure::Sequence, Failure::Commit]);
    for failure in failures {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 4);
        let a = issue(&mut store, &h, &private, 180);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(reject(&mut store, a, &rejection()).is_err(), "{failure:?}");
        store.failure = None;
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let root = retained(&store, 180);
        if failure == Failure::Commit {
            assert_eq!(root.status, journal::Status::Rebatched);
            assert_eq!(
                children(&store, root.artifact.record().context.batch).len(),
                2
            );
        } else {
            assert_eq!(root.status, journal::Status::OutcomeUnknown);
            assert!(children(&store, root.artifact.record().context.batch).is_empty());
        }
    }
}

#[test]
fn newer_local_intent_retires_only_unsent_children_and_keeps_their_lineage() {
    for dispatched in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 4);
        let a = issue(&mut store, &h, &private, 180);
        reject(&mut store, a, &rejection()).unwrap();
        let halves = children(&store, BatchId::from_bytes([180; 16]));
        let h = resume(&mut store, &private, &proof);
        if dispatched {
            let a = issue(&mut store, &h, &private, 181);
            assert_eq!(a.body(), halves[0].artifact.request().body());
            store
                .finish_sync_commit(
                    a,
                    HttpResponse {
                        headers: &[],
                        received: ReceivedAt::default(),
                        status: 500,
                        body: b"unknown",
                    },
                )
                .unwrap();
        }
        // Synthetic committed local command; public metadata commands are a
        // separate M4 owner. This fixture changes both the row and its intent.
        let newer = payload("space-00", "New local edit", 100);
        store.commit_lifecycle(|db|{
            db.execute("UPDATE spaces SET name='New local edit',revision=(SELECT view_revision+1 FROM store_meta) WHERE local_id=(SELECT local_claim FROM entity_cursors WHERE kind=2 AND identity=CAST('space-00' AS BLOB))",[])?;
            db.execute("UPDATE entity_cursors SET pending_outbound=? WHERE kind=2 AND identity=CAST('space-00' AS BLOB)",[&newer])?;
            Ok(())
        }).unwrap();
        let h = resume(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 182);
        let first = journal::read(&store.db, halves[0].artifact.record().context.batch)
            .unwrap()
            .unwrap();
        assert_eq!(first.artifact.record(), halves[0].artifact.record());
        if dispatched {
            assert_eq!(first.status, journal::Status::OutcomeUnknown);
            assert_eq!(a.body(), halves[0].artifact.request().body());
            complete(&mut store, a, &results(&halves[0], 1, 20));
            assert_eq!(current(&store, Kind::Space, "space-00").4, Some(newer));
        } else {
            assert_eq!(first.status, journal::Status::AbandonedUnsent);
            assert_eq!(a.body(), halves[1].artifact.request().body());
            complete(&mut store, a, &results(&halves[1], 1, 20));
            let a = issue(&mut store, &h, &private, 183);
            let j = retained(&store, 183);
            assert!(
                j.artifact
                    .record()
                    .entries
                    .iter()
                    .any(|e| e.snapshot.key.identity == b"space-00"
                        && e.snapshot.projection.as_deref() == Some(newer.as_slice()))
            );
            complete(&mut store, a, &results(&j, 1, 21));
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        rebatch::validate(&store.db, &retained(&store, 180)).unwrap();
    }
}

#[test]
fn parent_rejection_missing_siblings_and_detached_lineage_refuse_mount_without_repair() {
    for corruption in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 2);
        let a = issue(&mut store, &h, &private, 180);
        reject(&mut store, a, &rejection()).unwrap();
        let halves = children(&store, BatchId::from_bytes([180; 16]));
        let first = *halves[0].artifact.record().context.batch.as_bytes();
        drop(store);
        let db = Connection::open(&f.path).unwrap();
        match corruption {
            0 => {
                db.execute(
                    "UPDATE prepared_batches SET parent_batch_uuid=NULL WHERE batch_uuid=?",
                    [first.as_slice()],
                )
                .unwrap();
            }
            1 => {
                db.execute(
                    "UPDATE prepared_batches SET response=x'7b7d' WHERE batch_uuid=?",
                    [&[180u8; 16][..]],
                )
                .unwrap();
            }
            2 => {
                db.execute(
                    "DELETE FROM prepared_dependencies WHERE batch_uuid=?",
                    [first.as_slice()],
                )
                .unwrap();
                db.execute(
                    "DELETE FROM prepared_commits WHERE batch_uuid=?",
                    [first.as_slice()],
                )
                .unwrap();
                db.execute(
                    "DELETE FROM prepared_batches WHERE batch_uuid=?",
                    [first.as_slice()],
                )
                .unwrap();
            }
            _ => {
                db.execute(
                    "UPDATE prepared_batches SET attempt_number=2 WHERE batch_uuid=?",
                    [&[180u8; 16][..]],
                )
                .unwrap();
            }
        }
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{corruption}");
        assert_eq!(f.scan(), before, "{corruption}");
    }
}

#[test]
fn unsent_children_of_a_retired_device_are_preserved_but_rebuilt_under_current_admission() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 4);
    let _ = prepared(&mut store, &h, &private, 180);
    let original = retained(&store, 180);
    // Install a synthetic prior-process reservation and its genuine reference
    // rejection. The actual current registration proof is left unchanged.
    let artifact = phi_core::sync::prepared::Artifact::prepare(
        original.artifact.record().context,
        original
            .artifact
            .record()
            .entries
            .iter()
            .map(|e| e.snapshot.clone())
            .collect(),
        "birthday",
        "retired-device",
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
    )
    .unwrap();
    let mut old = journal::Journal::new(artifact);
    old.begin_attempt().unwrap();
    store
        .commit_lifecycle(|db| {
            for table in [
                "prepared_dependencies",
                "prepared_commits",
                "prepared_batches",
            ] {
                db.execute(
                    &format!("DELETE FROM {table} WHERE batch_uuid=?"),
                    [&[180u8; 16][..]],
                )?;
            }
            journal::insert(db, &old, |_| Ok(()))?;
            rebatch::apply(db, old, &rejection(), |_| Ok(()))
        })
        .unwrap();
    let root = retained(&store, 180).artifact.into_record();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = resume(&mut store, &private, &proof);
    let a = issue(&mut store, &h, &private, 181);
    assert_ne!(a.device_id(), "retired-device");
    assert!(
        children(&store, root.context.batch)
            .iter()
            .all(|c| c.status == journal::Status::AbandonedUnsent)
    );
    let rebuilt = retained(&store, 181);
    assert!(rebuilt.artifact.record().context.parent.is_none());
    assert_eq!(rebuilt.artifact.record().entries.len(), 4);
    complete(&mut store, a, &results(&rebuilt, 1, 20));
    assert_eq!(retained(&store, 180).artifact.record(), &root);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    rebatch::validate(&store.db, &retained(&store, 180)).unwrap();
}

/// The state that a core before the split on any 413 (2026-12-11) wrote for
/// a 413 that was not the service's typed rejection: the journal kept
/// `Oversized` with the answer, in the lifecycle transaction of the old
/// `finish_sync_commit_step`, and the round ended there.
fn held_as_before(store: &mut Store<'_, '_>, batch: BatchId, body: &[u8]) {
    let mut j = journal::read(&store.db, batch).unwrap().unwrap();
    assert_eq!(j.status, journal::Status::OutcomeUnknown);
    let attempt = j.attempt;
    j.response = Some(body.to_vec());
    j.status = journal::Status::Oversized;
    store
        .commit_lifecycle_as(
            read::Families::NONE,
            |db| journal::save(db, &j, journal::Status::OutcomeUnknown, attempt, |_| Ok(())),
            |_| Ok(()),
        )
        .unwrap();
}

/// The review of 2026-12-11: a device whose older core held a batch of four
/// after a generic 413 sent nothing again after the upgrade. The first round
/// that works on the section now splits it as a split at response time
/// would have, and all four entries go out in their order.
#[test]
fn a_batch_that_an_older_core_held_after_a_generic_413_is_split_and_sent() {
    for body in generic_rejections() {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 4);
        issue(&mut store, &h, &private, 180);
        let original = retained(&store, 180);
        let batch = original.artifact.record().context.batch;
        held_as_before(&mut store, batch, &body);
        drop(store);
        // The upgraded core mounts the old state as it is.
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(retained(&store, 180).status, journal::Status::Oversized);
        let proof = fresh(&mut store, &private);
        let h = resume(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 181);
        // Split without a request, with the evidence of a split at response
        // time, and the left half is the first request.
        let root = retained(&store, 180);
        assert_eq!(root.status, journal::Status::Rebatched);
        assert_eq!(root.artifact.record(), original.artifact.record());
        assert_eq!(root.response, Some(generic_evidence(&original, &body)));
        let split = children(&store, batch);
        assert_eq!(split.len(), 2);
        let entries = &original.artifact.record().entries;
        assert_eq!(split[0].artifact.record().entries, entries[..2]);
        assert_eq!(split[1].artifact.record().entries, entries[2..]);
        assert_eq!(a.body(), split[0].artifact.request().body());
        assert_eq!(
            complete(&mut store, a, &results(&split[0], 1, 20)),
            publish::Progress::Accepted
        );
        // A second round sends the right half.
        let h = resume(&mut store, &private, &proof);
        let a = issue(&mut store, &h, &private, 182);
        assert_eq!(a.body(), split[1].artifact.request().body());
        assert_eq!(
            complete(&mut store, a, &results(&split[1], 1, 20)),
            publish::Progress::Accepted
        );
        assert!(
            children(&store, batch)
                .iter()
                .all(|c| c.status == journal::Status::Processed)
        );
        drop(store);
        // The result mounts, and the lineage validates.
        let store = Store::open(&mut control, &f.path).unwrap();
        rebatch::validate(&store.db, &retained(&store, 180)).unwrap();
    }
}

/// What a split at response time would not split stays held after the
/// upgrade too: a batch of one, and a batch whose 413 followed an earlier
/// uncertain attempt. Nothing is split, and a remount changes nothing.
#[test]
fn an_older_hold_of_a_single_entry_or_after_an_unknown_attempt_stays_held() {
    for after_unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(
            &mut store,
            &private,
            &proof,
            false,
            if after_unknown { 2 } else { 1 },
        );
        let a = issue(&mut store, &h, &private, 180);
        if after_unknown {
            answer(&mut store, a, 500, b"unknown").unwrap();
            let h = resume(&mut store, &private, &proof);
            issue(&mut store, &h, &private, 181);
            assert_eq!(retained(&store, 180).attempt, 2);
        }
        let batch = retained(&store, 180).artifact.record().context.batch;
        held_as_before(&mut store, batch, b"<html>413</html>");
        drop(store);
        for _ in 0..2 {
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = resume(&mut store, &private, &proof);
            settle_initial_settings(&mut store, &h, &private);
            let mut blocked = None;
            for _ in 0..128 {
                match store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([182; 16]),
                        &private,
                    )
                    .unwrap()
                {
                    Preparation::Blocked(publish::Block::MetadataPending) => {
                        store
                            .materialize_sync_spaces(store.token(), &h, 1000)
                            .unwrap();
                    }
                    other => {
                        blocked = Some(other);
                        break;
                    }
                }
            }
            assert!(
                matches!(
                    blocked,
                    Some(Preparation::Blocked(publish::Block::Oversized))
                ),
                "{after_unknown}: {blocked:?}"
            );
            let root = retained(&store, 180);
            assert_eq!(root.status, journal::Status::Oversized);
            assert!(children(&store, batch).is_empty());
        }
    }
}

/// The split of an older hold has one transaction: a failure at any of its
/// writes leaves the held journal as it was, and the store mounts and
/// finishes in a later round.
#[test]
fn a_failed_split_of_an_older_hold_leaves_it_held_and_a_later_round_finishes() {
    for failure in (0..11).map(Failure::SyncRebatch) {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 4);
        issue(&mut store, &h, &private, 180);
        let batch = retained(&store, 180).artifact.record().context.batch;
        held_as_before(&mut store, batch, b"");
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = resume(&mut store, &private, &proof);
        settle_initial_settings(&mut store, &h, &private);
        store.failure = Some(failure);
        let mut failed = false;
        for _ in 0..128 {
            match store.prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private,
            ) {
                Err(_) => {
                    failed = true;
                    break;
                }
                Ok(Preparation::Blocked(publish::Block::MetadataPending)) => {
                    store
                        .materialize_sync_spaces(store.token(), &h, 1000)
                        .unwrap();
                }
                Ok(other) => panic!("{failure:?}: {other:?}"),
            }
        }
        assert!(failed, "{failure:?}");
        store.failure = None;
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(retained(&store, 180).status, journal::Status::Oversized);
        assert!(children(&store, batch).is_empty(), "{failure:?}");
        let proof = fresh(&mut store, &private);
        let h = resume(&mut store, &private, &proof);
        for op in [182, 183] {
            let a = issue(&mut store, &h, &private, op);
            let child = children(&store, batch)
                .into_iter()
                .find(|c| c.artifact.request().body() == a.body())
                .unwrap();
            assert_eq!(
                complete(&mut store, a, &results(&child, 1, 20)),
                publish::Progress::Accepted,
                "{failure:?}"
            );
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        rebatch::validate(&store.db, &retained(&store, 180)).unwrap();
        assert!(
            children(&store, batch)
                .iter()
                .all(|c| c.status == journal::Status::Processed)
        );
    }
}
