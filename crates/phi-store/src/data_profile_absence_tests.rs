use super::*;

fn absent() -> Observation {
    Observation::Absent {
        local: local(),
        guid: "ordinary-guid".into(),
        incarnation: [8; 32],
    }
}
fn initial(store: &mut Store<'_, '_>) -> deletion::ReviewAttempt {
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), op(), &local(), 0)
        .unwrap()
    else {
        panic!("fresh review")
    };
    assert_eq!(a.guid(), "ordinary-guid");
    a
}
fn attempts(store: &Store<'_, '_>) -> (i64, i64) {
    store.db.query_row("SELECT j.attempt_count,h.attempt_count FROM lifecycle_journals j JOIN host_effects h ON h.operation_uuid=j.operation_uuid WHERE j.operation_uuid=?",[op().as_bytes().as_slice()],|r|Ok((r.get(0)?,r.get(1)?))).unwrap()
}
fn remote_review(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> deletion::remote::Review {
    let key = EntityKey::from_payload(&profile("ordinary", "Work", 1)).unwrap();
    let h = mapped_children::start_round(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(
            b"absence-remote",
            false,
            &[entity(&key.tag().unwrap(), 2, true, &[])],
        ),
    )
    .unwrap();
    store
        .begin_sync_profile_deletion(
            store.token(),
            &h,
            op(),
            phi_core::ids::ProfileUuid::new("ordinary".into()).unwrap(),
            0,
        )
        .unwrap()
}

#[test]
fn profile_absence_initial_mapped_cleanup_does_not_invent_a_native_dispatch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let pins = profile_pins(&mut store);
    let a = initial(&mut store);
    let done = store
        .finish_profile_deletion_review_at(a, absent(), 0, 1000)
        .unwrap();
    assert_eq!(done.stage, Stage::Completed);
    assert_eq!(attempts(&store), (0, 0));
    assert_eq!(state(&store), (true, None, 0, None));
    assert_profile_pin_history(&store, &pins);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(attempts(&store), (0, 0));
    let Work::Done(again) = store
        .issue_profile_deletion(store.token(), op(), 0)
        .unwrap()
    else {
        panic!("terminal absence")
    };
    assert_eq!(again, done);
    assert_profile_pin_history(&store, &pins);
}

#[test]
fn profile_absence_prepared_and_unknown_keep_the_actual_dispatch_count_after_reopen() {
    for dispatched in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        reserve(&mut store);
        if dispatched {
            let _attempt = dispatch(&mut store);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let work = store
            .issue_profile_deletion(store.token(), op(), 0)
            .unwrap();
        assert_eq!(matches!(work, Work::Lookup(_)), dispatched);
        let done = store
            .finish_profile_deletion_absence(work, absent(), 0, 1000)
            .unwrap();
        assert_eq!(done.stage, Stage::Completed);
        assert_eq!(
            attempts(&store),
            (i64::from(dispatched), i64::from(dispatched))
        );
        assert_eq!(state(&store), (true, None, 0, None));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap(),
            Work::Done(_)
        ));
    }
}

#[test]
fn profile_absence_remote_tombstone_finishes_without_dispatch_or_refusal_budget() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let a = remote_review(&mut store, &private, &proof);
    assert_eq!(a.guid(), "ordinary-guid");
    let deletion::remote::Work::Completed(done) = store
        .finish_sync_profile_deletion_review(a, absent(), 0, 3000)
        .unwrap()
    else {
        panic!("absence needs no physical dispatch")
    };
    assert_eq!(done.stage, Stage::Completed);
    assert_eq!(state(&store), (false, Some(3000), 0, None));
    assert_eq!(attempts(&store), (0, 0));
    let response: Vec<u8> = store
        .db
        .query_row("SELECT response FROM host_effects WHERE kind=4", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(response, [5]);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .issue_profile_deletion(store.token(), op(), 0)
            .unwrap(),
        Work::Done(_)
    ));
}

#[test]
fn profile_absence_initial_cleanup_faults_preserve_the_complete_domain_and_receipt() {
    for remote in [false, true] {
        for failure in [
            Some(Failure::Row),
            Some(Failure::Sequence),
            Some(Failure::Commit),
            None,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            mapped_ordinary(&mut store, &private, &proof);
            let pins = profile_pins(&mut store);
            let local_a = (!remote).then(|| initial(&mut store));
            let remote_a = remote.then(|| remote_review(&mut store, &private, &proof));
            let before = f.scan();
            store.failure = failure;
            if failure.is_none() {
                store.db.execute_batch("CREATE TEMP TRIGGER absent_abort BEFORE DELETE ON profiles BEGIN SELECT RAISE(ABORT,'synthetic after-cascade refusal'); END").unwrap();
            }
            let result = if let Some(a) = local_a {
                store
                    .finish_profile_deletion_review_at(a, absent(), 0, 3000)
                    .map(|_| ())
            } else {
                store
                    .finish_sync_profile_deletion_review(remote_a.unwrap(), absent(), 0, 3000)
                    .map(|_| ())
            };
            assert!(result.is_err());
            if failure != Some(Failure::Commit) {
                assert_eq!(before, f.scan());
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if failure == Some(Failure::Commit) {
                assert_eq!(attempts(&store), (0, 0));
                assert_profile_pin_history(&store, &pins);
                assert!(matches!(
                    store
                        .issue_profile_deletion(store.token(), op(), 0)
                        .unwrap(),
                    Work::Done(_)
                ));
            } else {
                assert!(
                    store
                        .issue_profile_deletion(store.token(), op(), 0)
                        .is_err()
                );
                assert_eq!(state(&store).3, Some("Ordinary".into()));
                let proof = fresh(&mut store, &private);
                if remote {
                    let a = remote_review(&mut store, &private, &proof);
                    assert!(matches!(
                        store
                            .finish_sync_profile_deletion_review(a, absent(), 0, 3000)
                            .unwrap(),
                        deletion::remote::Work::Completed(_)
                    ));
                } else {
                    let a = initial(&mut store);
                    store
                        .finish_profile_deletion_review_at(a, absent(), 0, 3000)
                        .unwrap();
                }
                assert_profile_pin_history(&store, &pins);
            }
        }
    }
}

#[test]
fn profile_absence_unknown_remote_effect_reconciles_current_tombstone_without_second_dispatch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let a = remote_review(&mut store, &private, &proof);
    let deletion::remote::Work::Delete(a) = store
        .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    let request = a.request().clone();
    store
        .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 1000)
        .unwrap();
    let key = EntityKey::from_payload(&profile("ordinary", "Work", 1)).unwrap();
    let h = mapped_children::start_round(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"absence-new-tombstone",
            false,
            &[entity(&key.tag().unwrap(), 3, true, &[])],
        ),
    )
    .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let work = store
        .issue_profile_deletion(store.token(), op(), 0)
        .unwrap();
    assert!(matches!(&work,Work::Lookup(a) if a.request()==&request));
    store
        .finish_profile_deletion_absence(work, absent(), 0, 4000)
        .unwrap();
    assert_eq!(state(&store), (false, Some(4000), 0, None));
    assert_eq!(attempts(&store), (1, 1));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn profile_absence_full_child_domain_composes_with_zero_and_one_dispatch_receipts() {
    for mode in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        remote_children::populated_child(&mut store, &private, &proof);
        remote_children::hidden(&mut store, &private, &proof, true);
        match mode {
            0 => {
                let a = initial(&mut store);
                store
                    .finish_profile_deletion_review_at(a, absent(), 0, 4000)
                    .unwrap();
            }
            1 => {
                let a = remote_review(&mut store, &private, &proof);
                assert!(matches!(
                    store
                        .finish_sync_profile_deletion_review(a, absent(), 0, 4000)
                        .unwrap(),
                    deletion::remote::Work::Completed(_)
                ));
            }
            _ => {
                reserve(&mut store);
                if mode == 3 {
                    let _attempt = dispatch(&mut store);
                }
                drop(store);
                store = Store::open(&mut control, &f.path).unwrap();
                let work = store
                    .issue_profile_deletion(store.token(), op(), 0)
                    .unwrap();
                store
                    .finish_profile_deletion_absence(work, absent(), 0, 4000)
                    .unwrap();
            }
        }
        assert_eq!(
            attempts(&store),
            (i64::from(mode == 3), i64::from(mode == 3))
        );
        remote_children::native_survivors(&store);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        remote_children::native_survivors(&store);
    }
}

#[test]
fn profile_absence_pending_completion_faults_keep_the_original_observation_or_lookup() {
    for dispatched in [false, true] {
        for failure in [
            Some(Failure::Row),
            Some(Failure::Sequence),
            Some(Failure::Commit),
            None,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            mapped_ordinary(&mut store, &private, &proof);
            reserve(&mut store);
            if dispatched {
                let _attempt = dispatch(&mut store);
            }
            let work = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap();
            let before = f.scan();
            store.failure = failure;
            if failure.is_none() {
                store.db.execute_batch("CREATE TEMP TRIGGER absent_abort BEFORE DELETE ON profiles BEGIN SELECT RAISE(ABORT,'synthetic absence refusal'); END").unwrap();
            }
            assert!(
                store
                    .finish_profile_deletion_absence(work, absent(), 0, 3000)
                    .is_err()
            );
            if failure != Some(Failure::Commit) {
                assert_eq!(before, f.scan());
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let work = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap();
            if failure == Some(Failure::Commit) {
                assert!(matches!(work, Work::Done(_)));
            } else {
                assert_eq!(matches!(work, Work::Lookup(_)), dispatched);
                store
                    .finish_profile_deletion_absence(work, absent(), 0, 3000)
                    .unwrap();
            }
            assert_eq!(
                attempts(&store),
                (i64::from(dispatched), i64::from(dispatched))
            );
            drop(store);
            assert!(Store::open(&mut control, &f.path).is_ok());
        }
    }
}

#[test]
fn profile_absence_corrupted_terminal_proof_refuses_mount_without_rewriting_evidence() {
    for sql in [
        "UPDATE host_effects SET response=x'01' WHERE kind=4",
        "UPDATE lifecycle_journals SET attempt_count=1 WHERE kind=13; UPDATE host_effects SET attempt_count=1 WHERE kind=4",
        "UPDATE lifecycle_journals SET evidence=substr(evidence,1,length(evidence)-1) WHERE kind=13",
        "DELETE FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",
        "DELETE FROM host_effects WHERE kind=4",
        "INSERT INTO profiles(local_id,guid,availability,revision,scope) SELECT 'Ordinary','replacement-guid',0,view_revision,0 FROM store_meta",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        let a = initial(&mut store);
        store
            .finish_profile_deletion_review_at(a, absent(), 0, 3000)
            .unwrap();
        store.db.execute_batch(sql).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(before, f.scan());
    }
}

#[test]
fn profile_absence_initial_unmapped_and_changed_model_review_keep_identity_boundaries() {
    for changed in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store.commit_lifecycle(|db| {
            db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Ordinary','ordinary-guid','Work',0,?,0)",[header(db)?.0+1])?;Ok(())
        }).unwrap();
        let a = initial(&mut store);
        if changed {
            store
                .commit_lifecycle(|db| {
                    db.execute(
                        "UPDATE profiles SET guid='new-guid',revision=? WHERE local_id='Ordinary'",
                        [header(db)?.0 + 1],
                    )?;
                    Ok(())
                })
                .unwrap();
            let before = f.scan();
            assert!(matches!(
                store.finish_profile_deletion_review(a, absent(), 0),
                Err(Error::StaleSession)
            ));
            assert_eq!(before, f.scan());
        } else {
            assert_eq!(
                store
                    .finish_profile_deletion_review(a, absent(), 0)
                    .unwrap()
                    .stage,
                Stage::Completed
            );
            assert_eq!(attempts(&store), (0, 0));
        }
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn profile_absence_remote_receipt_survives_completed_account_retirement() {
    use crate::data::cleanup::{Artifact, ArtifactResult, ArtifactState, Mode};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let a = remote_review(&mut store, &private, &proof);
    let deletion::remote::Work::Completed(done) = store
        .finish_sync_profile_deletion_review(a, absent(), 0, 3000)
        .unwrap()
    else {
        panic!()
    };
    let cleanup = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    let a = store
        .issue_cleanup_artifact_lookup(store.token(), cleanup)
        .unwrap();
    let c = a.cleanup();
    let mut host = ArtifactState {
        reference: c.host_reference.clone().unwrap(),
        enrollment_epoch: c.enrollment_epoch,
        retired_revision: c.retired_revision.unwrap(),
        manifest_version: 1,
        quiesced: true,
        receipt: false,
        removed: vec![],
    };
    store
        .finish_cleanup_artifacts(a, ArtifactResult::State(host.clone()))
        .unwrap();
    let a = store
        .issue_cleanup_artifact_removal(store.token(), cleanup)
        .unwrap();
    host.removed = Artifact::ALL.to_vec();
    host.receipt = true;
    store
        .finish_cleanup_artifacts(a, ArtifactResult::State(host))
        .unwrap();
    store.complete_sync_cleanup(store.token(), cleanup).unwrap();
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM unreadable_arrivals", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Done(again) = store
        .issue_profile_deletion(store.token(), op(), 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(done, again);
    assert_eq!(attempts(&store), (0, 0));
}

#[test]
fn profile_absence_newer_live_succession_preserves_the_original_incarnation_proof() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let a = remote_review(&mut store, &private, &proof);
    let deletion::remote::Work::Completed(done) = store
        .finish_sync_profile_deletion_review(a, absent(), 0, 3000)
        .unwrap()
    else {
        panic!()
    };
    let h = mapped_children::start_round(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"absence-new-live",
            false,
            &[arrival(3, &profile("ordinary", "New incarnation", 10))],
        ),
    )
    .unwrap();
    assert!(
        deletion::disposition(&store.db, b"ordinary")
            .unwrap()
            .is_none()
    );
    assert_eq!(state(&store), (false, None, 0, None));
    assert_eq!(attempts(&store), (0, 0));
    let body: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=13",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(body.starts_with(b"phi-profile-absence-v7\0"));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Done(again) = store
        .issue_profile_deletion(store.token(), op(), 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(again, done);
    assert_eq!(
        deletion::reserved_local_ids(&store.db).unwrap(),
        ["Ordinary"]
    );
}

#[test]
fn profile_absence_fresh_observation_rejects_wrong_identity_and_failed_or_stale_reads() {
    for case in 0..8 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        reserve(&mut store);
        let _attempt = dispatch(&mut store);
        let work = store
            .issue_profile_deletion(store.token(), op(), 0)
            .unwrap();
        let obs = match case {
            0 => Observation::Unavailable,
            1 => observed(),
            2 => Observation::Absent {
                local: LocalProfileId::new("Other".into()).unwrap(),
                guid: "ordinary-guid".into(),
                incarnation: [8; 32],
            },
            3 => Observation::Absent {
                local: local(),
                guid: "new-model".into(),
                incarnation: [8; 32],
            },
            4 => Observation::Absent {
                local: local(),
                guid: "ordinary-guid".into(),
                incarnation: [9; 32],
            },
            _ => absent(),
        };
        if case == 6 {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
        }
        if case == 7 {
            let _new_owner = store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap();
        }
        assert!(
            store
                .finish_profile_deletion_absence(
                    work,
                    obs,
                    if case == 5 { 120000 } else { 0 },
                    1000
                )
                .is_err(),
            "case {case}"
        );
        assert_eq!(state(&store).3, Some("Ordinary".into()));
        assert_eq!(attempts(&store), (1, 1));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store
                .issue_profile_deletion(store.token(), op(), 0)
                .unwrap(),
            Work::Lookup(_)
        ));
    }
}
