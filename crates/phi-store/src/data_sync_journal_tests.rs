use super::*;
use crate::data::sync::journal::{self, Journal, Status};
use phi_core::{
    ids::BatchId,
    projection::Kind,
    sync::prepared::{Artifact, Context, EntityKey, Snapshot},
    wire::{BookmarkEntity, EntityKind, PhiEntity, ProfileEntity, SettingValue},
};

fn drained(store: &mut Store<'_, '_>) -> sync::Handle {
    let (private, proof) = paired(store);
    let handle = begin(store, &private, &proof);
    finish(store, &handle, &private, &page(b"drained", false, &[])).unwrap();
    handle
}
fn artifact(store: &Store<'_, '_>) -> Artifact {
    let state = store.sync_state(store.token()).unwrap().unwrap();
    let profile = PhiEntity {
        kind: Some(EntityKind::Profile(ProfileEntity {
            profile_uuid: "profile".into(),
            name: Some(SettingValue::string("name", 17)),
            ..Default::default()
        })),
        unknown: vec![],
    }
    .encode();
    let bookmark = PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            bookmark_uuid: "bookmark".into(),
            title: Some(SettingValue::string("sent title", 19)),
            ..Default::default()
        })),
        unknown: vec![0x98, 6, 0x81, 0],
    }
    .encode();
    let snapshots = [profile, bookmark]
        .into_iter()
        .map(|bytes| Snapshot {
            key: EntityKey::from_payload(&bytes).unwrap(),
            local_claim: None,
            projection: Some(bytes),
            local_revision: header(&store.db).unwrap().0,
            base_server_id: None,
            base_server_version: 0,
            scope_generation: None,
            deleted: false,
            dependencies: vec![EntityKey {
                kind: Kind::Space,
                identity: b"retained-dependency".to_vec(),
            }],
        })
        .collect();
    Artifact::prepare(
        Context {
            store: store.token.store,
            batch: BatchId::from_bytes([61; 16]),
            request: OperationId::from_bytes([62; 16]),
            parent: None,
            security_generation: store.token.security,
            enrollment_epoch: state.enrollment_epoch,
        },
        snapshots,
        state.birthday.as_deref().unwrap(),
        "current-device",
        &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
    )
    .unwrap()
}
fn accepted_response() -> Vec<u8> {
    let entries = (0..2)
        .flat_map(|i| {
            [
                vec![11],
                int(2, 1),
                bytes(3, format!("accepted-{i}").as_bytes()),
                int(6, 71 + i),
                vec![12],
            ]
            .concat()
        })
        .collect::<Vec<_>>();
    [bytes(1, &entries), int(4, 0), bytes(6, b"birthday")].concat()
}

#[test]
fn whole_unsent_withdrawal_retains_mixed_entries_and_rolls_back_or_reopens_atomically() {
    for failure in [
        Failure::SyncCommit(0),
        Failure::SyncCommit(1),
        Failure::SyncCommit(2),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        drained(&mut store);
        let j = Journal::new(artifact(&store));
        let record = j.artifact.record().clone();
        store
            .commit_lifecycle(|db| journal::insert(db, &j, |_| Ok(())))
            .unwrap();
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .commit_lifecycle(
                    |db| journal::withdraw_unsent(db, record.context.batch, |i| tests::fail(
                        Some(failure),
                        Failure::SyncCommit(i)
                    ))
                )
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let retained = journal::read(&store.db, record.context.batch)
            .unwrap()
            .unwrap();
        assert_eq!(retained.artifact.record(), &record);
        assert_eq!(retained.entries, [0, 0]);
        assert_eq!(retained.attempt, 0);
        assert_eq!(retained.processed_attempt, None);
        if failure == Failure::Commit {
            assert_eq!(retained.status, Status::WithdrawnUnsent);
            assert!(f.scan().storage_commit_sequence() > before.storage_commit_sequence());
        } else {
            assert_eq!(retained.status, Status::Prepared);
            assert_eq!(f.scan(), before);
            store
                .commit_lifecycle(|db| {
                    journal::withdraw_unsent(db, record.context.batch, |_| Ok(()))
                })
                .unwrap();
        }
        let mut retained = journal::read(&store.db, record.context.batch)
            .unwrap()
            .unwrap();
        assert!(retained.begin_attempt().is_err());
        let withdrawn = f.scan();
        assert!(
            store
                .commit_lifecycle(
                    |db| journal::withdraw_unsent(db, record.context.batch, |_| Ok(()))
                )
                .is_err()
        );
        assert_eq!(f.scan(), withdrawn);
        // Whole-batch retirement does not consume either member's intent.
        let replacement = Artifact::prepare(
            Context {
                batch: BatchId::from_bytes([63; 16]),
                request: OperationId::from_bytes([64; 16]),
                ..record.context
            },
            record.entries.iter().map(|e| e.snapshot.clone()).collect(),
            retained.artifact.request().birthday(),
            retained.artifact.request().cache_guid(),
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        )
        .unwrap();
        store
            .commit_lifecycle(|db| journal::insert(db, &Journal::new(replacement), |_| Ok(())))
            .unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            journal::read(&store.db, record.context.batch)
                .unwrap()
                .unwrap()
                .artifact
                .record(),
            &record
        );
        let replacement = journal::read(&store.db, BatchId::from_bytes([63; 16]))
            .unwrap()
            .unwrap();
        assert_eq!(replacement.status, Status::Prepared);
        for (before, after) in record
            .entries
            .iter()
            .zip(&replacement.artifact.record().entries)
        {
            assert_eq!(before.snapshot, after.snapshot);
        }
    }
}

#[test]
fn withdrawal_refuses_any_attempt_and_corrupt_retirement_cannot_mount() {
    for sql in [
        "UPDATE prepared_batches SET response=NULL",
        "UPDATE prepared_batches SET response=x'00'",
        "UPDATE prepared_batches SET attempt_number=1",
        "UPDATE prepared_batches SET processed_attempt=0",
        "UPDATE prepared_commits SET status=1 WHERE ordinal=0",
        "DELETE FROM prepared_dependencies",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        drained(&mut store);
        let j = Journal::new(artifact(&store));
        let batch = j.artifact.record().context.batch;
        store
            .commit_lifecycle(|db| journal::insert(db, &j, |_| Ok(())))
            .unwrap();
        store
            .commit_lifecycle(|db| journal::withdraw_unsent(db, batch, |_| Ok(())))
            .unwrap();
        store.db.execute_batch(sql).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before, "{sql}");
    }
    for processed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        drained(&mut store);
        let mut j = Journal::new(artifact(&store));
        j.begin_attempt().unwrap();
        if processed {
            j.process(accepted_response()).unwrap();
        }
        let batch = j.artifact.record().context.batch;
        store
            .commit_lifecycle(|db| journal::insert(db, &j, |_| Ok(())))
            .unwrap();
        let before = f.scan();
        assert!(
            store
                .commit_lifecycle(|db| journal::withdraw_unsent(db, batch, |_| Ok(())))
                .is_err()
        );
        assert_eq!(f.scan(), before);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn prepared_batch_rows_dependencies_and_header_commit_together() {
    for failure in [
        Failure::SyncPrepared(0),
        Failure::SyncPrepared(1),
        Failure::SyncPrepared(2),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        drained(&mut store);
        let j = Journal::new(artifact(&store));
        let record = j.artifact.record().clone();
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .commit_lifecycle(|db| journal::insert(db, &j, |i| tests::fail(
                    Some(failure),
                    Failure::SyncPrepared(i)
                )))
                .is_err()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let retained = journal::read(&store.db, record.context.batch).unwrap();
        if failure == Failure::Commit {
            assert_eq!(retained.unwrap().artifact.record(), &record);
            assert!(f.scan().storage_commit_sequence() > before.storage_commit_sequence());
        } else {
            assert!(retained.is_none());
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn unknown_attempt_malformed_response_and_processed_receipt_restore_as_evidence_only() {
    for status in [
        Status::Prepared,
        Status::OutcomeUnknown,
        Status::Processed,
        Status::Oversized,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let handle = drained(&mut store);
        let mut j = Journal::new(artifact(&store));
        j.status = status;
        if status != Status::Prepared {
            j.attempt = 3;
        }
        match status {
            Status::SupersededByPull => unreachable!("covered by actual pull reconciliation tests"),
            Status::Rebatched | Status::AbandonedUnsent | Status::WithdrawnUnsent => {
                unreachable!("covered by exact split recovery tests")
            }
            Status::Prepared => {}
            Status::OutcomeUnknown => j.response = Some(b"truncated or invalid response".to_vec()),
            Status::Oversized => j.response = Some(b"request too large".to_vec()),
            Status::Processed => {
                j.response = Some(accepted_response());
                j.processed_attempt = Some(3);
                j.entries = vec![1, 1];
            }
        }
        let record = j.artifact.record().clone();
        store
            .commit_lifecycle(|db| journal::insert(db, &j, |_| Ok(())))
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let retained = journal::read(&store.db, record.context.batch)
            .unwrap()
            .unwrap();
        assert_eq!(retained.artifact.record(), &record);
        assert_eq!(retained.status, status);
        assert_eq!(retained.attempt, j.attempt);
        assert_eq!(retained.response, j.response);
        assert_eq!(retained.entries, j.entries);
        assert!(matches!(
            store.issue_sync_pull(store.token(), &handle),
            Err(Error::StaleSession)
        ));
    }
}

#[test]
fn malformed_journal_or_partial_acknowledgement_refuses_mount_without_repair() {
    for sql in [
        "UPDATE prepared_batches SET birthday='other'",
        "UPDATE prepared_batches SET request_digest=zeroblob(32)",
        "UPDATE prepared_batches SET security_generation=999",
        "UPDATE prepared_batches SET enrollment_epoch=enrollment_epoch+1",
        "UPDATE prepared_batches SET attempt_number=0",
        "UPDATE prepared_batches SET processed_attempt=3",
        "UPDATE prepared_batches SET status=99",
        "UPDATE prepared_commits SET status=1 WHERE ordinal=0",
        "UPDATE prepared_commits SET ordinal=ordinal+10",
        "UPDATE prepared_commits SET local_claim='other'",
        "UPDATE prepared_commits SET local_revision=local_revision+1",
        "UPDATE prepared_commits SET intent_digest=zeroblob(32)",
        "DELETE FROM prepared_dependencies",
        "DELETE FROM prepared_dependencies; DELETE FROM prepared_commits WHERE ordinal=1",
        "UPDATE prepared_batches SET status=2,processed_attempt=3,response=x'00'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        drained(&mut store);
        let mut j = Journal::new(artifact(&store));
        j.status = Status::OutcomeUnknown;
        j.attempt = 3;
        store
            .commit_lifecycle(|db| journal::insert(db, &j, |_| Ok(())))
            .unwrap();
        store.db.execute_batch(sql).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before, "{sql}");
    }
}

#[test]
fn prepared_evidence_is_removed_with_sync_retirement_and_rolls_back_together() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    drained(&mut store);
    let j = Journal::new(artifact(&store));
    let batch = j.artifact.record().context.batch;
    store
        .commit_lifecycle(|db| journal::insert(db, &j, |_| Ok(())))
        .unwrap();
    let before = f.scan();
    store.failure = Some(Failure::Row);
    assert!(store.commit_lifecycle(sync::retire).is_err());
    assert_eq!(f.scan(), before);
    assert!(journal::read(&store.db, batch).unwrap().is_some());
    store.failure = None;
    // The complete cleanup owner also removes enrollment state. These are one
    // transaction here so no invalid half-retired shape is ever mounted.
    store
        .commit_lifecycle(|db| {
            journal::retire(db)?;
            journal::validate(db)?;
            Ok(())
        })
        .unwrap();
    assert!(journal::read(&store.db, batch).unwrap().is_none());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
