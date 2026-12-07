use super::*;
use crate::data::sync::reconcile;
use phi_core::sync::prepared::Artifact;

// Install a prior device's immutable reservation to exercise recovery without
// changing the paired account's actual device/key receipts or live credentials.
fn previous_device(store: &mut Store<'_, '_>, op: u8, unknown: bool) {
    let old = retained(store, op);
    let record = old.artifact.record();
    let artifact = Artifact::prepare(
        record.context,
        record.entries.iter().map(|e| e.snapshot.clone()).collect(),
        old.artifact.request().birthday(),
        "retired-device",
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
    )
    .unwrap();
    let mut replacement = journal::Journal::new(artifact);
    if unknown {
        replacement.begin_attempt().unwrap();
    } else if old.status == journal::Status::Oversized {
        replacement.begin_attempt().unwrap();
        replacement.status = journal::Status::Oversized;
        replacement.response = old.response.clone();
    }
    store
        .commit_lifecycle(|db| {
            for table in [
                "prepared_dependencies",
                "prepared_commits",
                "prepared_batches",
            ] {
                db.execute(
                    &format!("DELETE FROM {table} WHERE batch_uuid=?"),
                    [record.context.batch.as_bytes().as_slice()],
                )?;
            }
            journal::insert(db, &replacement, |_| Ok(()))
        })
        .unwrap();
}

#[test]
fn an_unsent_retired_context_is_rebuilt_but_unknown_context_waits_for_real_evidence() {
    for unknown in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 1);
        let _ = prepared(&mut store, &h, &private, 180);
        previous_device(&mut store, 180, unknown);
        let original = retained(&store, 180).artifact.record().clone();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"fresh", false, &[])).unwrap();
        if unknown {
            assert!(matches!(
                store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([181; 16]),
                        &private
                    )
                    .unwrap(),
                Preparation::Blocked(publish::Block::RetiredContext)
            ));
            assert_eq!(retained(&store, 180).artifact.record(), &original);
            let sent = original.entries[0].snapshot.projection.as_ref().unwrap();
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"actual-newer", false, &[arrival(3, sent)]),
            )
            .unwrap();
            assert_eq!(
                retained(&store, 180).status,
                journal::Status::SupersededByPull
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
        } else {
            let a = issue(&mut store, &h, &private, 181);
            let j = retained(&store, 181);
            assert_ne!(j.artifact.request().cache_guid(), "retired-device");
            assert_eq!(
                j.artifact.record().entries[0].snapshot,
                original.entries[0].snapshot
            );
            let retired = retained(&store, 180);
            assert_eq!(retired.status, journal::Status::WithdrawnUnsent);
            assert_eq!(retired.artifact.record(), &original);
            complete(&mut store, a, &results(&j, 1, 3));
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pull_reconciliation_requires_every_entry_and_retains_the_original_transport_evidence() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 2);
    let a = issue(&mut store, &h, &private, 180);
    let original = retained(&store, 180).artifact.record().clone();
    store
        .finish_sync_commit(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 0,
                },
                status: 500,
                body: b"unknown transaction result",
            },
        )
        .unwrap();
    let arrivals: Vec<_> = original
        .entries
        .iter()
        .map(|e| arrival(3, e.snapshot.projection.as_ref().unwrap()))
        .collect();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"one-only", false, &arrivals[..1]),
    )
    .unwrap();
    assert_eq!(
        retained(&store, 180).status,
        journal::Status::OutcomeUnknown
    );
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"both", false, &arrivals[1..]),
    )
    .unwrap();
    let mut j = retained(&store, 180);
    assert_eq!(j.status, journal::Status::SupersededByPull);
    assert_eq!(j.artifact.record(), &original);
    assert_eq!(j.entries, vec![0, 0]);
    assert_eq!(j.processed_attempt, None);
    assert_eq!(
        reconcile::proof(&j).unwrap().previous_response,
        Some(b"unknown transaction result".as_slice())
    );
    assert!(j.begin_attempt().is_err());
    for entry in &original.entries {
        assert!(!journal::has_accepted_version(&store.db, &entry.snapshot.key, 3).unwrap());
    }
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
    // Later contradictory data gates new work; it cannot erase a previously
    // observed CAS version fence or make a valid store impossible to reopen.
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"contradiction",
            false,
            &[arrival(3, &payload("space-00", "Contradiction", 99))],
        ),
    )
    .unwrap();
    assert_eq!(
        retained(&store, 180).status,
        journal::Status::SupersededByPull
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn reconciliation_cursor_and_marker_rollback_together_at_every_storage_boundary() {
    for failure in [
        Failure::SyncReconciliation(0),
        Failure::SyncReconciliation(1),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 1);
        let a = issue(&mut store, &h, &private, 180);
        store.fail_sync_commit(a).unwrap();
        let j = retained(&store, 180);
        let exact = j.artifact.record().clone();
        let old = store.sync_state(store.token()).unwrap();
        let wire = page(
            b"reconciled",
            false,
            &[arrival(
                3,
                exact.entries[0].snapshot.projection.as_ref().unwrap(),
            )],
        );
        let h = begin(&mut store, &private, &proof);
        store.failure = Some(failure);
        assert!(
            finish(&mut store, &h, &private, &wire).is_err(),
            "{failure:?}"
        );
        store.failure = None;
        if failure == Failure::Commit {
            assert!(store.sync_state(store.token()).is_err());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit {
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"reconciled".to_vec())
            );
            assert_eq!(
                retained(&store, 180).status,
                journal::Status::SupersededByPull
            );
        } else {
            assert_eq!(store.sync_state(store.token()).unwrap(), old);
            assert_eq!(
                retained(&store, 180).status,
                journal::Status::OutcomeUnknown
            );
        }
        assert_eq!(retained(&store, 180).artifact.record(), &exact);
        assert_eq!(
            current(&store, Kind::Space, "space-00").1,
            if failure == Failure::Commit { 3 } else { 2 }
        );
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &wire).unwrap();
        assert_eq!(
            retained(&store, 180).status,
            journal::Status::SupersededByPull
        );
    }
}

#[test]
fn a_newer_pull_reconciles_the_request_without_dropping_a_newer_local_metadata_edit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 1);
    let a = issue(&mut store, &h, &private, 180);
    store.fail_sync_commit(a).unwrap();
    let old = retained(&store, 180).artifact.record().clone();
    let newer = payload("space-00", "New local intent", 100);
    store.commit_lifecycle(|db|{db.execute("UPDATE spaces SET name='New local intent',revision=(SELECT view_revision+1 FROM store_meta) WHERE local_id=(SELECT local_claim FROM entity_cursors WHERE kind=2)",[])?;db.execute("UPDATE entity_cursors SET pending_outbound=? WHERE kind=2",[&newer])?;Ok(())}).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"converged-old",
            false,
            &[arrival(
                3,
                old.entries[0].snapshot.projection.as_ref().unwrap(),
            )],
        ),
    )
    .unwrap();
    assert_eq!(
        retained(&store, 180).status,
        journal::Status::SupersededByPull
    );
    let a = issue(&mut store, &h, &private, 181);
    let next = retained(&store, 181);
    let s = &next.artifact.record().entries[0].snapshot;
    assert_eq!(s.base_server_version, 3);
    let EntityKind::Space(space) = PhiEntity::decode(s.projection.as_ref().unwrap())
        .unwrap()
        .kind
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        space.name.unwrap(),
        SettingValue::string("New local intent", 100)
    );
    complete(&mut store, a, &results(&next, 1, 4));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn a_different_server_id_held_ciphertext_or_unchanged_version_cannot_fence_an_unknown_request() {
    for variant in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, old_arrivals) = setup(&mut store, &private, &proof, false, 1);
        let a = issue(&mut store, &h, &private, 180);
        store.fail_sync_commit(a).unwrap();
        let original = retained(&store, 180).artifact.record().clone();
        let s = &original.entries[0].snapshot;
        let raw = match variant {
            0 => {
                let mut raw = arrival(3, s.projection.as_ref().unwrap());
                raw.extend(bytes(1, b"different-server-id"));
                raw
            }
            1 => entity(&s.key.tag().unwrap(), 3, false, b"unreadable ciphertext"),
            _ => old_arrivals[0].clone(),
        };
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"insufficient", false, &[raw]),
        )
        .unwrap();
        assert_eq!(
            retained(&store, 180).status,
            journal::Status::OutcomeUnknown
        );
        assert_eq!(retained(&store, 180).artifact.record(), &original);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn corrupted_or_detached_reconciliation_proof_refuses_mount_without_repair() {
    for variant in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (h, _) = setup(&mut store, &private, &proof, false, 1);
        let a = issue(&mut store, &h, &private, 180);
        store.fail_sync_commit(a).unwrap();
        let original = retained(&store, 180).artifact.record().clone();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"settled",
                false,
                &[arrival(
                    3,
                    original.entries[0].snapshot.projection.as_ref().unwrap(),
                )],
            ),
        )
        .unwrap();
        let j = retained(&store, 180);
        assert_eq!(j.status, journal::Status::SupersededByPull);
        let mut evidence = j.response.clone().unwrap();
        let ack = response(&results(&j, 1, 3));
        drop(store);
        let db = Connection::open(&f.path).unwrap();
        if variant == 3 {
            db.execute("DELETE FROM unreadable_arrivals WHERE server_version=3", [])
                .unwrap();
        } else {
            match variant {
                0 => evidence[0] ^= 1,
                1 => {
                    let last = evidence.len() - 1;
                    evidence[last] ^= 1;
                }
                _ => evidence = ack,
            }
            db.execute(
                "UPDATE prepared_batches SET response=? WHERE batch_uuid=?",
                params![evidence, original.context.batch.as_bytes().as_slice()],
            )
            .unwrap();
        }
        drop(db);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn changing_device_context_does_not_rearm_an_unchanged_oversized_request() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 1);
    let a = issue(&mut store, &h, &private, 180);
    store
        .finish_sync_commit(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 0,
                },
                status: 413,
                body: b"too large",
            },
        )
        .unwrap();
    previous_device(&mut store, 180, false);
    let original = retained(&store, 180).artifact.record().clone();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"drained", false, &[])).unwrap();
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::Oversized)
    ));
    assert_eq!(retained(&store, 180).artifact.record(), &original);
    assert!(
        journal::read(&store.db, BatchId::from_bytes([181; 16]))
            .unwrap()
            .is_none()
    );
}
