use super::*;
use sync::profiles::register::{self as register, CompletionWork, Phase};
#[path = "data_sync_mapping_evidence_tests.rs"]
mod evidence_tests;
#[path = "data_sync_profile_maintenance_tests.rs"]
mod maintenance_tests;

fn operation() -> OperationId {
    OperationId::from_bytes([171; 16])
}
fn start(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    remotes: &[&str],
) -> Handle {
    let a = store
        .begin_profile_registration_review(store.token(), domain(), proof, private, 0)
        .unwrap();
    let h = a.handle().clone();
    let a = store
        .finish_profile_registration_inventory(a, inventory(), 0)
        .unwrap();
    assert_eq!(a.path(), "/keys/v1/profiles");
    let body = serde_json::to_vec(
        &remotes
            .iter()
            .map(|r| serde_json::json!({"profile_uuid":r}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    store
        .finish_profile_registration_list(a, 200, &body, 0)
        .unwrap();
    h
}
fn next_read(store: &mut Store<'_, '_>, h: &Handle) -> register::KeyAttempt {
    let register::Work::Read(a) = store
        .next_profile_registration_review(store.token(), h, 0)
        .unwrap()
    else {
        panic!("read")
    };
    a
}
fn eligible(store: &mut Store<'_, '_>, h: &Handle) -> register::Selection {
    let register::Work::Eligible(a) = store
        .next_profile_registration_review(store.token(), h, 0)
        .unwrap()
    else {
        panic!("eligible")
    };
    a
}
fn reserve(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> (Handle, register::Operation) {
    let h = start(store, private, proof, &[]);
    let a = next_read(store, &h);
    store
        .finish_profile_registration_key(a, 404, b"", private, 0)
        .unwrap();
    let a = eligible(store, &h);
    assert_eq!(a.local().as_str(), "Default");
    assert_eq!(a.name(), "Local");
    let op = store
        .reserve_profile_registration(a, operation(), private, 0)
        .unwrap();
    (h, op)
}
fn ready_key(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    op: &register::Operation,
) -> Vec<u8> {
    let a = store
        .issue_key_read(store.token(), op.key_operation, proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, private)
        .unwrap();
    let a = store
        .issue_key_write(store.token(), op.key_operation, proof)
        .unwrap();
    let bytes = a.envelope().to_vec();
    assert_eq!(
        a.target(),
        &key_effects::Target::Profile(op.profile.clone())
    );
    assert_eq!(a.expected(), None);
    store
        .finish_key_write(a, key_effects::WriteResult::Applied)
        .unwrap();
    assert!(
        store
            .open_key_payload(store.token(), op.key_operation, proof, private)
            .is_err()
    );
    let a = store
        .issue_key_read(store.token(), op.key_operation, proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&bytes), private)
        .unwrap();
    bytes
}
fn complete(store: &mut Store<'_, '_>, private: &DevicePrivateKey, h: &Handle) -> Outcome {
    let CompletionWork::Observe(a) = store
        .issue_profile_registration_completion(store.token(), h, operation(), private, 0)
        .unwrap()
    else {
        panic!("observe")
    };
    store
        .finish_profile_registration_completion(a, inventory(), private, 0)
        .unwrap()
}

#[test]
fn registration_requires_explicit_old_key_absence_not_registry_omission_or_failed_reads() {
    for status in [404, 200, 503] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &[]);
        let before = header(&store.db).unwrap();
        let h = start(&mut store, &private, &proof, &[]);
        let a = next_read(&mut store, &h);
        assert!(!a.path().is_empty());
        let body = key(&store, &private, &proof, a.profile().as_str(), Some(true));
        store
            .finish_profile_registration_key(
                a,
                status,
                if status == 200 { &body } else { b"" },
                &private,
                0,
            )
            .unwrap();
        let w = store
            .next_profile_registration_review(store.token(), &h, 0)
            .unwrap();
        assert!(match status {
            404 => matches!(w, register::Work::Eligible(_)),
            200 => matches!(w, register::Work::Done),
            _ => matches!(w, register::Work::Blocked),
        });
        assert_eq!(header(&store.db).unwrap(), before);
    }
}

#[test]
fn registration_holds_readable_live_remotes_but_not_unreadable_or_deleted_entities() {
    for (live, status, allowed) in [
        (true, 200, false),
        (true, 404, true),
        (true, 503, false),
        (false, 200, true),
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(
            &mut store,
            &private,
            &proof,
            if live { &["remote"] } else { &[] },
        );
        let h = start(&mut store, &private, &proof, &["remote"]);
        loop {
            match store
                .next_profile_registration_review(store.token(), &h, 0)
                .unwrap()
            {
                register::Work::Read(a) => {
                    let remote = a.profile().as_str() == "remote";
                    let body = key(&store, &private, &proof, a.profile().as_str(), Some(true));
                    store
                        .finish_profile_registration_key(
                            a,
                            if remote { status } else { 404 },
                            if remote && status == 200 { &body } else { b"" },
                            &private,
                            0,
                        )
                        .unwrap();
                }
                register::Work::Eligible(_) => {
                    assert!(allowed);
                    break;
                }
                register::Work::Blocked => {
                    assert!(!allowed);
                    break;
                }
                _ => panic!("unexpected"),
            }
        }
    }
}

#[test]
fn registration_completion_preserves_pairing_history_and_has_exact_receipt_after_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &[]);
    let state = store.sync_state(store.token()).unwrap();
    let (h, op) = reserve(&mut store, &private, &proof);
    assert_eq!(op.phase, Phase::Reserved);
    assert!(
        store
            .cancel_key_operation(store.token(), op.key_operation)
            .is_err()
    );
    ready_key(&mut store, &private, &proof, &op);
    let before = header(&store.db).unwrap();
    let result = complete(&mut store, &private, &h);
    assert_eq!(header(&store.db).unwrap(), (before.0 + 1, before.1 + 1));
    assert_eq!(metadata_tests::mapped(&store).0, op.profile.as_str());
    assert_eq!(store.sync_state(store.token()).unwrap(), state);
    assert!(
        store
            .issue_key_read(store.token(), op.key_operation, &proof)
            .is_err()
    );
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(result.clone())
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .inspect_profile_registration(store.token(), operation())
            .unwrap()
            .unwrap()
            .phase,
        Phase::Completed
    );
    let CompletionWork::Completed(retry) = store
        .issue_profile_registration_completion(store.token(), &h, operation(), &private, u64::MAX)
        .unwrap()
    else {
        panic!("receipt")
    };
    assert_eq!(retry, result);
}

#[test]
fn registration_restart_reuses_exact_candidate_and_requires_fresh_review_and_key_read() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &[]);
    let (_, op) = reserve(&mut store, &private, &proof);
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, &private)
        .unwrap();
    let a = store
        .issue_key_write(store.token(), op.key_operation, &proof)
        .unwrap();
    let bytes = a.envelope().to_vec();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, &private)
        .unwrap();
    assert!(
        store
            .issue_key_write(store.token(), op.key_operation, &proof)
            .is_err()
    );
    let (h, resumed) = reserve(&mut store, &private, &proof);
    assert_eq!(resumed.profile, op.profile);
    assert_eq!(resumed.key_operation, op.key_operation);
    let a = store
        .issue_key_write(store.token(), op.key_operation, &proof)
        .unwrap();
    assert_eq!(a.envelope(), bytes);
    store
        .finish_key_write(a, key_effects::WriteResult::Unavailable)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&bytes), &private)
        .unwrap();
    complete(&mut store, &private, &h);
}

#[test]
fn registration_reservation_and_completion_faults_reopen_as_whole_states() {
    for failure in [
        Failure::SyncRegistration(0),
        Failure::SyncRegistration(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &[]);
        let h = start(&mut store, &private, &proof, &[]);
        let a = next_read(&mut store, &h);
        store
            .finish_profile_registration_key(a, 404, b"", &private, 0)
            .unwrap();
        let selection = eligible(&mut store, &h);
        store.failure = Some(failure);
        assert!(
            store
                .reserve_profile_registration(selection, operation(), &private, 0)
                .is_err()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_profile_registration(store.token(), operation())
                .unwrap()
                .is_some(),
            failure == Failure::Commit
        );
    }
    for failure in [
        Failure::SyncRegistration(4),
        Failure::SyncRegistration(5),
        Failure::SyncRegistration(6),
        Failure::Receipt,
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &[]);
        let (h, op) = reserve(&mut store, &private, &proof);
        ready_key(&mut store, &private, &proof, &op);
        let CompletionWork::Observe(a) = store
            .issue_profile_registration_completion(store.token(), &h, operation(), &private, 0)
            .unwrap()
        else {
            panic!("observe")
        };
        store.failure = Some(failure);
        assert!(
            store
                .finish_profile_registration_completion(a, inventory(), &private, 0)
                .is_err()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let committed = failure == Failure::Commit;
        assert_eq!(
            store.receipt(store.token(), operation()).unwrap().is_some(),
            committed
        );
        assert_eq!(
            store
                .inspect_profile_registration(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase,
            if committed {
                Phase::Completed
            } else {
                Phase::Reserved
            }
        );
        assert_eq!(
            metadata_tests::mapped(&store).0 == op.profile.as_str(),
            committed
        );
    }
}

#[test]
fn registration_old_callbacks_and_old_cancel_cannot_retire_new_review() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &[]);
    let old = start(&mut store, &private, &proof, &[]);
    let late = next_read(&mut store, &old);
    let h = start(&mut store, &private, &proof, &[]);
    let current = next_read(&mut store, &h);
    assert!(matches!(
        store.finish_profile_registration_key(late, 404, b"", &private, u64::MAX),
        Err(Error::StaleSession)
    ));
    assert!(matches!(
        store.cancel_profile_discovery(store.token(), &old),
        Err(Error::StaleSession)
    ));
    store
        .finish_profile_registration_key(current, 404, b"", &private, 0)
        .unwrap();
    eligible(&mut store, &h);
    store.cancel_profile_discovery(store.token(), &h).unwrap();
    assert!(
        store
            .next_profile_registration_review(store.token(), &h, 0)
            .is_err()
    );
}

#[test]
fn registration_local_incarnation_or_mapping_change_blocks_key_write_and_completion() {
    for change in [
        "UPDATE profiles SET guid='recreated' WHERE local_id='Default'",
        "UPDATE profiles SET display_name='Changed' WHERE local_id='Default'",
        "UPDATE profile_mappings SET global_uuid=CAST('replaced' AS BLOB) WHERE local_id='Default'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &[]);
        let (h, op) = reserve(&mut store, &private, &proof);
        let a = store
            .issue_key_read(store.token(), op.key_operation, &proof)
            .unwrap();
        store
            .finish_key_read(a, key_effects::ReadResult::Missing, &private)
            .unwrap();
        store.db.execute(change, []).unwrap();
        assert!(
            store
                .issue_key_write(store.token(), op.key_operation, &proof)
                .is_err()
        );
        assert!(
            store
                .issue_profile_registration_completion(store.token(), &h, operation(), &private, 0)
                .is_err()
        );
        assert!(store.receipt(store.token(), operation()).unwrap().is_none());
    }
}

#[test]
fn registration_stopped_unknown_create_must_settle_before_replacement_or_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &[]);
    let (_, op) = reserve(&mut store, &private, &proof);
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, &private)
        .unwrap();
    let old = store
        .issue_key_write(store.token(), op.key_operation, &proof)
        .unwrap();
    let bytes = old.envelope().to_vec();
    store
        .stop_profile_registration(store.token(), operation())
        .unwrap();
    assert!(
        store
            .finish_key_write(old, key_effects::WriteResult::Applied)
            .is_err()
    );
    assert_eq!(
        key_effects::require_reconciled_cleanup(&store.db),
        Err(Error::CleanupPendingKeyOperation(op.key_operation))
    );
    // The admission read of a new cleanup (finding V8) gives the same answer.
    assert_eq!(
        store.require_sync_cleanup_admissible(store.token()),
        Err(Error::CleanupPendingKeyOperation(op.key_operation))
    );
    let h = start(&mut store, &private, &proof, &[]);
    let a = next_read(&mut store, &h);
    store
        .finish_profile_registration_key(a, 404, b"", &private, 0)
        .unwrap();
    let selection = eligible(&mut store, &h);
    assert_eq!(
        store.reserve_profile_registration(
            selection,
            OperationId::from_bytes([172; 16]),
            &private,
            0
        ),
        Err(Error::CleanupPendingKeyOperation(op.key_operation))
    );
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, &private)
        .unwrap();
    assert!(
        store
            .issue_key_write(store.token(), op.key_operation, &proof)
            .is_err()
    );
    let a = store
        .retry_cancelled_key_create(store.token(), op.key_operation, &proof)
        .unwrap();
    assert_eq!(a.envelope(), bytes);
    store
        .finish_key_write(a, key_effects::WriteResult::Applied)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), op.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&bytes), &private)
        .unwrap();
    assert!(
        store
            .open_key_payload(store.token(), op.key_operation, &proof, &private)
            .is_err()
    );
    key_effects::require_reconciled_cleanup(&store.db).unwrap();
    let cleanup = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .inspect_profile_registration(store.token(), operation())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        retirement::read(&store.db, operation())
            .unwrap()
            .unwrap()
            .kind,
        12
    );
}

#[test]
fn registration_completed_and_undispatched_cleanup_keep_distinct_history() {
    for completed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &[]);
        let (h, op) = reserve(&mut store, &private, &proof);
        if completed {
            ready_key(&mut store, &private, &proof, &op);
            complete(&mut store, &private, &h);
        }
        let cleanup = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                cleanup,
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .inspect_profile_registration(store.token(), operation())
                .unwrap()
                .is_some(),
            completed
        );
        assert_eq!(
            store.receipt(store.token(), operation()).unwrap().is_some(),
            completed
        );
        assert_eq!(
            retirement::read(&store.db, op.key_operation)
                .unwrap()
                .unwrap()
                .kind,
            5
        );
    }
}

#[test]
fn registration_corrupt_child_and_completion_chain_are_refused_without_writes() {
    for change in [
        "DELETE FROM lifecycle_journals WHERE kind=12",
        "DELETE FROM command_receipts WHERE operation_uuid IN(SELECT operation_uuid FROM lifecycle_journals WHERE kind=12)",
        "UPDATE lifecycle_journals SET evidence=CAST(evidence||x'00' AS BLOB) WHERE kind=12",
        "UPDATE profile_mappings SET provenance=1",
        "UPDATE profiles SET guid='changed' WHERE local_id='Default'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &[]);
        let (h, op) = reserve(&mut store, &private, &proof);
        ready_key(&mut store, &private, &proof, &op);
        complete(&mut store, &private, &h);
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
        f.connection().execute(change, []).unwrap();
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{change}");
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn registration_new_local_without_any_prior_mapping_is_minted_after_existing_local_resolves() {
    for initial in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        if !initial {
            drain(&mut store, &private, &proof, &[]);
        }
        store.db.execute("INSERT INTO profiles(local_id,guid,display_name,created_at,availability,revision,scope) SELECT 'Work','work-guid','Work',created_at,0,revision,0 FROM profiles WHERE local_id='Default'",[]).unwrap();
        let InventoryResult::Observed(mut rows) = inventory() else {
            panic!("inventory")
        };
        rows.push(NativeProfile {
            id: LocalProfileId::new("Work".into()).unwrap(),
            name: "Work".into(),
            device_only: false,
        });
        let a = store
            .begin_profile_registration_review(store.token(), domain(), &proof, &private, 0)
            .unwrap();
        let h = a.handle().clone();
        let a = store
            .finish_profile_registration_inventory(a, InventoryResult::Observed(rows.clone()), 0)
            .unwrap();
        store
            .finish_profile_registration_list(a, 200, b"[]", 0)
            .unwrap();
        let a = next_read(&mut store, &h);
        let body = key(&store, &private, &proof, a.profile().as_str(), Some(true));
        store
            .finish_profile_registration_key(a, 200, &body, &private, 0)
            .unwrap();
        let selection = eligible(&mut store, &h);
        assert_eq!(selection.local().as_str(), "Work");
        let op = store
            .reserve_profile_registration(selection, operation(), &private, 0)
            .unwrap();
        ready_key(&mut store, &private, &proof, &op);
        assert_eq!(
            store
                .open_key_payload(store.token(), op.key_operation, &proof, &private)
                .unwrap()
                .is_default(),
            Some(false)
        );
        let CompletionWork::Observe(a) = store
            .issue_profile_registration_completion(store.token(), &h, operation(), &private, 0)
            .unwrap()
        else {
            panic!("observe")
        };
        store
            .finish_profile_registration_completion(
                a,
                InventoryResult::Observed(rows.clone()),
                &private,
                0,
            )
            .unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM profile_mappings", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
        if initial {
            let state = store.sync_state(store.token()).unwrap().unwrap();
            assert!(state.replay_in_progress);
            assert!(!state.full_replay_complete);
            let a = store
                .begin_sync_round(store.token(), domain(), &proof, &private, 0)
                .unwrap();
            store
                .finish_sync_inventory(a, InventoryResult::Observed(rows))
                .unwrap();
        }
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
    }
}

#[test]
fn registration_stop_faults_are_atomic_and_never_leave_an_old_callback_live() {
    for failure in [
        Failure::SyncRegistration(2),
        Failure::SyncRegistration(3),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &[]);
        let (_, op) = reserve(&mut store, &private, &proof);
        let a = store
            .issue_key_read(store.token(), op.key_operation, &proof)
            .unwrap();
        store.failure = Some(failure);
        assert!(
            store
                .stop_profile_registration(store.token(), operation())
                .is_err()
        );
        store.failure = None;
        assert!(
            store
                .finish_key_read(a, key_effects::ReadResult::Missing, &private)
                .is_err()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        let committed = failure == Failure::Commit;
        assert_eq!(
            store
                .inspect_profile_registration(store.token(), operation())
                .unwrap()
                .unwrap()
                .phase,
            if committed {
                Phase::Stopped
            } else {
                Phase::Reserved
            }
        );
        assert_eq!(
            store
                .inspect_key_operation(store.token(), op.key_operation)
                .unwrap()
                .unwrap()
                .cancelled,
            committed
        );
    }
}

#[test]
fn registration_read_width_and_final_native_observation_are_fenced() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    drain(&mut store, &private, &proof, &["a", "b", "c", "d"]);
    let h = start(&mut store, &private, &proof, &["a", "b", "c", "d"]);
    let mut pending = Vec::new();
    for _ in 0..3 {
        pending.push(next_read(&mut store, &h));
    }
    assert!(matches!(
        store
            .next_profile_registration_review(store.token(), &h, 0)
            .unwrap(),
        register::Work::Wait
    ));
    let first = pending.remove(0);
    store
        .finish_profile_registration_key(first, 404, b"", &private, 0)
        .unwrap();
    pending.push(next_read(&mut store, &h));
    for a in pending {
        store
            .finish_profile_registration_key(a, 404, b"", &private, 0)
            .unwrap();
    }
    let a = next_read(&mut store, &h);
    store
        .finish_profile_registration_key(a, 404, b"", &private, 0)
        .unwrap();
    let s = eligible(&mut store, &h);
    let op = store
        .reserve_profile_registration(s, operation(), &private, 0)
        .unwrap();
    ready_key(&mut store, &private, &proof, &op);
    let CompletionWork::Observe(a) = store
        .issue_profile_registration_completion(store.token(), &h, operation(), &private, 0)
        .unwrap()
    else {
        panic!("observe")
    };
    assert!(
        store
            .finish_profile_registration_completion(
                a,
                InventoryResult::Observed(vec![]),
                &private,
                0
            )
            .is_err()
    );
    assert!(store.receipt(store.token(), operation()).unwrap().is_none());
}

#[test]
fn a_reserved_registration_is_found_by_its_local_profile_until_it_ends() {
    let default = LocalProfileId::new("Default".into()).unwrap();
    let other = LocalProfileId::new("Profile 1".into()).unwrap();
    for stopped in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        drain(&mut store, &private, &proof, &[]);
        let token = store.token();
        assert_eq!(
            store
                .reserved_profile_registration(token, &default)
                .unwrap(),
            None
        );
        let (h, op) = reserve(&mut store, &private, &proof);
        assert_eq!(
            store
                .reserved_profile_registration(token, &default)
                .unwrap(),
            Some(op.clone())
        );
        assert_eq!(
            store.reserved_profile_registration(token, &other).unwrap(),
            None
        );
        // A registration that was completed or stopped is none to continue.
        if stopped {
            store
                .stop_profile_registration(token, op.operation)
                .unwrap();
        } else {
            ready_key(&mut store, &private, &proof, &op);
            complete(&mut store, &private, &h);
        }
        assert_eq!(
            store
                .reserved_profile_registration(token, &default)
                .unwrap(),
            None,
            "{stopped}"
        );
    }
}
