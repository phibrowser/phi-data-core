//! Native section 9.1 local finalization is distinct from a server deletion.
use super::*;

fn pending_missing(store: &mut Store<'_, '_>) -> (DevicePrivateKey, DeviceAuthorization) {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(
        store,
        &private,
        &proof,
        &[arrival(1, &pin("unassociated", "", "V", 100))],
    );
    edit(store, "unassociated", 230);
    let (a, j) = issue(store, &h, &private, 210);
    complete(store, a, &j, 1, 4).unwrap();
    remove(store, "unassociated", 231);
    (private, proof)
}

#[test]
fn missing_pin_association_finalization_and_its_policy_receipt_commit_together() {
    for failure in [
        Failure::SyncPinUnassociated(1),
        Failure::SyncPinUnassociated(2),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = pending_missing(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([220; 16]),
                    &private
                )
                .is_err(),
            "{failure:?}"
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit {
            assert!(store.db.query_row("SELECT pending_delete=0 AND deleted_at_ms IS NOT NULL AND server_version=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=26",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
        } else {
            assert_eq!(f.scan(), before)
        }
    }
}

#[test]
fn missing_pin_association_finalization_requires_its_exact_policy_and_original_evidence() {
    for change in [
        "DELETE FROM lifecycle_journals WHERE kind=26",
        "DELETE FROM lifecycle_journals WHERE kind=24",
        "UPDATE lifecycle_journals SET expected_revision=0 WHERE kind=26",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=26",
        "UPDATE lifecycle_journals SET enrollment_epoch=enrollment_epoch+1 WHERE kind=26",
        "UPDATE prepared_batches SET response=x'00' WHERE batch_uuid IN(SELECT batch_uuid FROM prepared_commits WHERE kind=4)",
        "UPDATE entity_cursors SET deleted_at_ms=deleted_at_ms+1 WHERE kind=4",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = pending_missing(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        drop(store);
        let db = f.connection();
        db.execute_batch(change).unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        let before = f.scan();
        assert!(
            matches!(
                Store::open(&mut control, &f.path),
                Err(Error::InvalidData | Error::RecoveryRequired)
            ),
            "{change}"
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn blocked_pin_scope_defers_local_missing_association_finalization() {
    for change in [
        "UPDATE data_settings SET desired_pin_scope=1",
        "UPDATE data_settings SET pending_scope_operation=zeroblob(16)",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = pending_missing(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        store
            .commit_lifecycle(|db| {
                db.execute(change, [])?;
                Ok(())
            })
            .unwrap();
        let result = store.prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([220; 16]),
            &private,
        );
        if change.contains("pending_scope_operation") {
            // A fabricated pointer is corrupt, not a legitimate pending choice.
            assert!(matches!(result, Err(Error::InvalidData)));
        } else {
            assert!(matches!(
                result,
                Ok(Preparation::Blocked(publish::Block::PinScope))
            ));
        }
        assert!(store.db.query_row("SELECT pending_delete=1 AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=26",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "UPDATE data_settings SET desired_pin_scope=0,pending_scope_operation=NULL",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        assert!(store.db.query_row("SELECT pending_delete=0 AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn a_real_pending_scope_choice_defers_missing_pin_finalization_until_cancelled() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = pending_missing(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    let pending = request_scope(&mut store, phi_core::pins::Scope::Profile);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([220; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::PinScope)
    ));
    assert!(store.db.query_row("SELECT pending_delete=1 AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
    cancel_scope(&mut store, &pending);
    let h = drain(&mut store, &private, &proof, &[]);
    let Preparation::Ready(prepared) = store
        .prepare_sync_settings(
            store.token(),
            &h,
            OperationId::from_bytes([218; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!("scope cancellation not ready")
    };
    let attempt = store
        .issue_sync_commit(store.token(), prepared, &private)
        .unwrap();
    let j = journal::read(&store.db, BatchId::from_bytes([218; 16]))
        .unwrap()
        .unwrap();
    // The setup already accepted Settings v2; this is a new CAS, not v2 again.
    let version = j.artifact.record().entries[0].snapshot.base_server_version as u64 + 1;
    complete(&mut store, attempt, &j, version, 1).unwrap();
    claim_tests::settle_empty(&mut store, &h, &private);
    assert!(store.db.query_row("SELECT pending_delete=0 AND deleted_at_ms IS NOT NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn cleanup_retains_missing_pin_association_history_without_current_authority() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = pending_missing(&mut store);
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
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
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind IN(24,26)",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    assert!(!store.db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4) OR EXISTS(SELECT 1 FROM prepared_commits WHERE kind=4)",[],|r|r.get::<_,bool>(0)).unwrap());
}

#[test]
fn a_retained_actual_pin_death_settles_unpin_before_missing_association_finalization() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("unassociated", "", "V", 100))],
    );
    edit(&mut store, "unassociated", 230);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[deletion_tests::death("unassociated", 2)],
    );
    let (a, j) = issue(&mut store, &h, &private, 210);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.base_server_version,
        2
    );
    complete(&mut store, a, &j, 2, 4).unwrap();
    remove(&mut store, "unassociated", 231);
    // Rejection ends the old publication round. The next pull can settle an
    // already retained actual death before the local 9.1 phase runs.
    let h = drain(&mut store, &private, &proof, &[]);
    claim_tests::settle_empty(&mut store, &h, &private);
    assert!(store.db.query_row("SELECT pending_delete=0 AND deleted_at_ms IS NOT NULL AND server_version=2 AND local_claim IS NULL AND delete_decided_at IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=26",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    drain(
        &mut store,
        &private,
        &proof,
        &[deletion_tests::death("unassociated", 2)],
    );
    assert!(store.db.query_row("SELECT server_version=2 AND deleted_at_ms IS NOT NULL AND delete_decided_at IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
    drain(
        &mut store,
        &private,
        &proof,
        &[arrival(3, &pin("unassociated", "", "V", 100))],
    );
    assert!(store.db.query_row("SELECT server_version=3 AND local_claim IS NOT NULL AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn local_pin_deletion_without_association_finishes_locally_and_preserves_recovery_origin() {
    for (late, same_version) in [(false, false), (false, true), (true, false), (true, true)] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let original = arrival(1, &pin("unassociated", "", "V", 100));
        let h = drain(
            &mut store,
            &private,
            &proof,
            std::slice::from_ref(&original),
        );
        edit(&mut store, "unassociated", 230);
        let (a, j) = issue(&mut store, &h, &private, 210);
        if late {
            remove(&mut store, "unassociated", 231);
        }
        complete(&mut store, a, &j, 1, 4).unwrap();
        if !late {
            remove(&mut store, "unassociated", 231);
        }
        assert!(store.db.query_row("SELECT pending_delete=1 AND server_id IS NULL AND server_version=0 AND reconciled_payload IS NOT NULL AND local_claim IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        assert!(store.db.query_row("SELECT pending_delete=0 AND server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NULL AND local_claim IS NULL AND deleted_at_ms IS NOT NULL AND deleted_before_publish=0 AND delete_rejections=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key("unassociated")],|r|r.get::<_,bool>(0)).unwrap(), "late={late}");
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        // An empty round cannot reactivate already consumed cached input.
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
        let actual = if same_version {
            original
        } else {
            arrival(2, &pin("unassociated", "", "V", 100))
        };
        drain(&mut store, &private, &proof, &[actual]);
        assert!(store.db.query_row("SELECT local_claim IS NOT NULL AND pending_delete=0 AND server_version=? AND deleted_at_ms IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",params![if same_version {1} else {2},key("unassociated")],|r|r.get::<_,bool>(0)).unwrap());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
