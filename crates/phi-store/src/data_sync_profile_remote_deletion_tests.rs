use super::*;
use crate::data::profile_deletion::{NativeBlockers, Observation, remote};

fn remote_review(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    operation: u8,
) -> remote::Review {
    let h = begin(store, private, proof);
    finish(store, &h, private, &page(b"remote-review", false, &[])).unwrap();
    store
        .begin_sync_profile_deletion(
            store.token(),
            &h,
            OperationId::from_bytes([operation; 16]),
            phi_core::ids::ProfileUuid::new("ordinary".into()).unwrap(),
            0,
        )
        .unwrap()
}

#[test]
fn profile_pin_cascade_remote_tombstone_uses_same_exact_effect_and_preserves_child_history() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let originals = profile_pins(&mut store);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    let a = remote_review(&mut store, &private, &proof, 180);
    let remote::Work::Delete(a) = store
        .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
        .unwrap()
    else {
        panic!()
    };
    let request = a.request().clone();
    store
        .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 1000)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), request.operation, 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(a.request(), &request);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 2000)
        .unwrap();
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (2, false, false, Some(2000), 0)
    );
    assert_profile_pin_history(&store, &originals);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_profile_pin_history(&store, &originals);
}

#[test]
fn remote_empty_profile_deletion_dispatches_once_and_reconciles_exact_receipt_after_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    let a = remote_review(&mut store, &private, &proof, 180);
    let remote::Work::Delete(a) = store
        .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
        .unwrap()
    else {
        panic!("one exact dispatch")
    };
    assert!(!a.is_lookup());
    let request = a.request().clone();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT availability FROM profiles WHERE local_id='Ordinary'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    store
        .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 1000)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), request.operation, 0)
        .unwrap()
    else {
        panic!("lookup only")
    };
    assert_eq!(a.request(), &request);
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 2000)
        .unwrap();
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (2, false, false, Some(2000), 0)
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM profiles WHERE local_id='Ordinary'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .issue_profile_deletion(store.token(), request.operation, 0)
            .unwrap(),
        Work::Done(_)
    ));
}

#[test]
fn remote_temporary_blockers_preserve_first_defer_time_and_protect_after_two_hours() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    let observed = || Observation::Present {
        local: local(),
        incarnation: [8; 32],
        blockers: NativeBlockers {
            importing: true,
            ..Default::default()
        },
    };
    for (n, now) in [
        1000,
        100,
        1000 + phi_core::sync::profile_deletion::DEFER_LIMIT_MS - 1,
    ]
    .into_iter()
    .enumerate()
    {
        let a = remote_review(&mut store, &private, &proof, 180 + n as u8);
        assert!(matches!(
            store
                .finish_sync_profile_deletion_review(a, observed(), 0, now)
                .unwrap(),
            remote::Work::Deferred(_)
        ));
        assert_eq!(store.db.query_row("SELECT first_deferred_at_ms FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",[],|r|r.get::<_,i64>(0)).unwrap(),1000);
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (2, true, false, None, 0)
        );
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let a = remote_review(&mut store, &private, &proof, 184);
    assert!(matches!(
        store
            .finish_sync_profile_deletion_review(
                a,
                observed(),
                0,
                1000 + phi_core::sync::profile_deletion::DEFER_LIMIT_MS
            )
            .unwrap(),
        remote::Work::Protected(_)
    ));
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (2, false, false, None, 0)
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT availability FROM profiles WHERE local_id='Ordinary'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn pending_deletions_list_the_profiles_that_a_pull_left_and_the_deletions_without_an_answer() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    let ordinary = phi_core::ids::ProfileUuid::new("ordinary".into()).unwrap();
    assert_eq!(
        store.pending_sync_profile_deletions(store.token()).unwrap(),
        remote::PendingDeletions::default()
    );
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    // The pull left the deletion for the host. Reading that writes nothing.
    let before = f.scan();
    let pending = store.pending_sync_profile_deletions(store.token()).unwrap();
    assert_eq!(f.scan(), before);
    assert!(pending.unanswered.is_empty());
    assert_eq!(pending.profiles, [ordinary]);
    // A deletion that was dispatched and has no answer is listed by its
    // operation, also after a restart, and its Profile is not listed again.
    let a = remote_review(&mut store, &private, &proof, 240);
    let remote::Work::Delete(a) = store
        .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
        .unwrap()
    else {
        panic!("delete")
    };
    let operation = a.request().operation;
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let pending = store.pending_sync_profile_deletions(store.token()).unwrap();
    assert_eq!(pending.unanswered, [operation]);
    assert!(pending.profiles.is_empty());
    // The answer of a lookup settles it, and nothing waits any more.
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), operation, 0)
        .unwrap()
    else {
        panic!("lookup")
    };
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 2000)
        .unwrap();
    assert_eq!(
        store.pending_sync_profile_deletions(store.token()).unwrap(),
        remote::PendingDeletions::default()
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn repeated_deferred_reviews_of_one_tombstone_keep_one_journal() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    let journals = |store: &Store<'_, '_>| -> i64 {
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=13",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    let importing = || Observation::Present {
        local: local(),
        incarnation: [8; 32],
        blockers: NativeBlockers {
            importing: true,
            ..Default::default()
        },
    };
    // An import runs at every review, one round after the other: the first
    // deferral is recorded, and the later ones change nothing.
    for (n, now) in [1000, 61_000, 121_000].into_iter().enumerate() {
        let a = remote_review(&mut store, &private, &proof, 220 + n as u8);
        assert!(matches!(
            store
                .finish_sync_profile_deletion_review(a, importing(), 0, now)
                .unwrap(),
            remote::Work::Deferred(_)
        ));
        assert_eq!(journals(&store), 1, "review {n}");
    }
    assert_eq!(store.db.query_row("SELECT first_deferred_at_ms FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",[],|r|r.get::<_,i64>(0)).unwrap(),1000);
    // Once the import is over, the Profile is deleted as before.
    let a = remote_review(&mut store, &private, &proof, 230);
    let remote::Work::Delete(a) = store
        .finish_sync_profile_deletion_review(a, observed(), 0, 181_000)
        .unwrap()
    else {
        panic!("delete")
    };
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 181_001)
        .unwrap();
    assert_eq!(journals(&store), 2);
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn only_three_exact_native_refusals_protect_remote_profile_and_unknown_does_not_spend_budget() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    for n in 0..3 {
        let a = remote_review(&mut store, &private, &proof, 180 + n);
        let remote::Work::Delete(a) = store
            .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
            .unwrap()
        else {
            panic!("delete")
        };
        let op = a.request().operation;
        store
            .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 1000)
            .unwrap();
        assert_eq!(deletion_cursor(&store, "ordinary").4, i64::from(n));
        let Work::Lookup(a) = store.issue_profile_deletion(store.token(), op, 0).unwrap() else {
            panic!("lookup")
        };
        store
            .finish_profile_deletion_at(a, NativeResult::NotDeleted, 0, 1001)
            .unwrap();
        assert_eq!(
            deletion_cursor(&store, "ordinary").4,
            if n == 2 { 0 } else { i64::from(n) + 1 }
        );
        assert_eq!(deletion_cursor(&store, "ordinary").1, n < 2);
    }
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn remote_profile_review_has_no_authority_after_new_live_data_or_an_unavailable_native_observation()
{
    for newer in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        let a = remote_review(&mut store, &private, &proof, 180);
        if newer {
            pull(
                &mut store,
                &private,
                &proof,
                &[arrival(3, &profile("ordinary", "New", 3))],
            );
        }
        let before = f.scan();
        assert!(
            store
                .finish_sync_profile_deletion_review(
                    a,
                    if newer {
                        observed()
                    } else {
                        Observation::Unavailable
                    },
                    0,
                    1000
                )
                .is_err()
        );
        assert_eq!(f.scan(), before);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM host_effects WHERE kind=4", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn protected_profile_keeps_versioned_undelete_through_restart_and_full_replay() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    let a = remote_review(&mut store, &private, &proof, 180);
    let result = store
        .finish_sync_profile_deletion_review(
            a,
            Observation::Present {
                local: local(),
                incarnation: [8; 32],
                blockers: NativeBlockers {
                    persistent_agent: true,
                    ..Default::default()
                },
            },
            0,
            1000,
        )
        .unwrap();
    assert!(matches!(result, remote::Work::Protected(_)));
    assert!(
        store
            .request_local_profile_deletion(
                store.token(),
                OperationId::from_bytes([180; 16]),
                &local(),
                0
            )
            .is_err()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE sync_state SET full_replay_complete=0,replay_in_progress=1,marker=NULL",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"protected-replay", false, &[tombstone("ordinary", 2)]),
    )
    .unwrap();
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (2, false, false, None, 0)
    );
    let a = issue(&mut store, &h, &private, 218);
    let sent = retained(&store, 218);
    assert_eq!(sent.artifact.record().entries.len(), 1);
    let snap = &sent.artifact.record().entries[0].snapshot;
    assert!(!snap.deleted);
    assert_eq!(snap.key.identity, b"ordinary");
    assert_eq!(snap.base_server_version, 2);
    assert!(snap.base_server_id.is_some());
    assert_eq!(
        snap.projection.as_deref(),
        Some(profile("ordinary", "Work", 1).as_slice())
    );
    complete(&mut store, a, &results(&sent, 1, 3));
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (3, false, false, None, 0)
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn newer_live_is_held_until_remote_native_result_then_replayed_without_a_new_marker() {
    for result in [NativeResult::Deleted, NativeResult::NotDeleted] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        let a = remote_review(&mut store, &private, &proof, 180);
        let remote::Work::Delete(a) = store
            .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
            .unwrap()
        else {
            panic!("delete")
        };
        let operation = a.request().operation;
        store
            .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 1000)
            .unwrap();
        pull(
            &mut store,
            &private,
            &proof,
            &[arrival(3, &profile("ordinary", "New", 3))],
        );
        assert_eq!(deletion_cursor(&store, "ordinary").0, 2);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM unreadable_arrivals WHERE reason=3 AND disposition=0",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let Work::Lookup(a) = store
            .issue_profile_deletion(store.token(), operation, 0)
            .unwrap()
        else {
            panic!("lookup")
        };
        store
            .finish_profile_deletion_at(a, result, 0, 2000)
            .unwrap();
        let proof = fresh(&mut store, &private);
        pull(&mut store, &private, &proof, &[]);
        assert_eq!(
            deletion_cursor(&store, "ordinary"),
            (3, false, false, None, 0)
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM unreadable_arrivals WHERE reason=3 AND disposition=0",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        let attached=store.db.query_row("SELECT local_claim FROM entity_cursors WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",[],|r|r.get::<_,Option<String>>(0)).unwrap();
        assert_eq!(
            attached,
            if result == NativeResult::Deleted {
                None
            } else {
                Some("Ordinary".into())
            }
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn newer_tombstone_while_native_unknown_is_retained_in_exact_terminal_evidence() {
    for result in [NativeResult::Deleted, NativeResult::NotDeleted] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        let a = remote_review(&mut store, &private, &proof, 180);
        let remote::Work::Delete(a) = store
            .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
            .unwrap()
        else {
            panic!("delete")
        };
        let op = a.request().operation;
        store
            .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 1000)
            .unwrap();
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 4)]);
        let Work::Lookup(a) = store.issue_profile_deletion(store.token(), op, 0).unwrap() else {
            panic!("lookup")
        };
        store
            .finish_profile_deletion_at(a, result, 0, 2000)
            .unwrap();
        assert_eq!(deletion_cursor(&store, "ordinary").0, 4);
        assert_eq!(
            deletion_cursor(&store, "ordinary").4,
            i64::from(result == NativeResult::NotDeleted)
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn remote_decision_and_terminal_receipt_are_atomic_at_every_storage_boundary() {
    for phase in 0..3 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            mapped_ordinary(&mut store, &private, &proof);
            pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
            let a = remote_review(&mut store, &private, &proof, 180);
            let op = OperationId::from_bytes([180; 16]);
            if phase == 0 {
                store.failure = Some(failure);
                assert!(
                    store
                        .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
                        .is_err()
                );
            } else {
                let remote::Work::Delete(a) = store
                    .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
                    .unwrap()
                else {
                    panic!("delete")
                };
                store.failure = Some(failure);
                assert!(
                    store
                        .finish_profile_deletion_at(
                            a,
                            if phase == 1 {
                                NativeResult::Deleted
                            } else {
                                NativeResult::NotDeleted
                            },
                            0,
                            2000
                        )
                        .is_err()
                );
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if phase == 0 && failure != Failure::Commit {
                assert_eq!(
                    store
                        .db
                        .query_row("SELECT count(*) FROM host_effects WHERE kind=4", [], |r| {
                            r.get::<_, i64>(0)
                        })
                        .unwrap(),
                    0
                );
                assert_eq!(
                    deletion_cursor(&store, "ordinary"),
                    (2, true, false, None, 0)
                );
            } else {
                let work = store.issue_profile_deletion(store.token(), op, 0).unwrap();
                if phase > 0 && failure == Failure::Commit {
                    let Work::Done(done) = work else {
                        panic!("terminal")
                    };
                    assert_eq!(
                        done.stage,
                        if phase == 1 {
                            Stage::Completed
                        } else {
                            Stage::Refused
                        }
                    );
                    assert_eq!(deletion_cursor(&store, "ordinary").4, i64::from(phase == 2));
                } else {
                    assert!(matches!(work, Work::Lookup(_)));
                }
            }
        }
    }
}

#[test]
fn default_and_live_unmapped_space_protect_while_agent_import_work_defers_without_dispatch() {
    for case in 0..6 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        if case > 0 {
            store.commit_lifecycle(|db|{
                db.execute("INSERT INTO spaces VALUES(?,'Ordinary',?,?,?,0,0,x'01010000000000000000',x'01010000000000000000',0,?)",params![if case==5 {"space.incognito.example"}else{"dependent"},if case==3 {"R1"}else{"Work"},if case==2 {"#5856D6"}else{"#8E8E93"},if (2..5).contains(&case) {"emoji:1F916"}else{""},header(db)?.0+1])?;
                Ok(())
            }).unwrap();
        }
        let remote = if case == 0 {
            "account-default"
        } else {
            "ordinary"
        };
        pull(&mut store, &private, &proof, &[tombstone(remote, 2)]);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"blockers", false, &[])).unwrap();
        let a = store
            .begin_sync_profile_deletion(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                phi_core::ids::ProfileUuid::new(remote.into()).unwrap(),
                0,
            )
            .unwrap();
        let observation = Observation::Present {
            local: a.local().clone(),
            incarnation: [8; 32],
            blockers: NativeBlockers {
                importing: case == 4,
                ..Default::default()
            },
        };
        let result = store.finish_sync_profile_deletion_review(a, observation, 0, 1000);
        if case == 5 {
            // Incognito local IDs are excluded from user-Space blockers. The
            // current populated-owner fence still refuses physical dispatch;
            // do not turn that refusal into an account undelete decision.
            assert!(result.is_err());
            assert_eq!(deletion_cursor(&store, remote), (2, true, false, None, 0));
            continue;
        }
        let result = result.unwrap();
        // Case 4 has an ordinary live unmapped Space: protection dominates import.
        assert_eq!(matches!(result, remote::Work::Deferred(_)), case == 3);
        assert_eq!(matches!(result, remote::Work::Protected(_)), case != 3);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT sum(attempt_count) FROM host_effects WHERE kind=4",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn equal_version_quarantine_cannot_stop_settling_an_already_dispatched_native_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    let a = remote_review(&mut store, &private, &proof, 180);
    let remote::Work::Delete(a) = store
        .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
        .unwrap()
    else {
        panic!("delete")
    };
    let op = a.request().operation;
    store
        .finish_profile_deletion_at(a, NativeResult::Unknown, 0, 1000)
        .unwrap();
    pull(
        &mut store,
        &private,
        &proof,
        &[arrival(2, &profile("ordinary", "Conflicting", 2))],
    );
    let Work::Lookup(a) = store.issue_profile_deletion(store.token(), op, 0).unwrap() else {
        panic!("lookup")
    };
    store
        .finish_profile_deletion_at(a, NativeResult::Deleted, 0, 2000)
        .unwrap();
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (2, false, false, Some(2000), 0)
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn remote_refusal_counter_cannot_be_rewritten_or_erased_without_a_new_decision() {
    for count in [0, 2, 3] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        let a = remote_review(&mut store, &private, &proof, 180);
        let remote::Work::Delete(a) = store
            .finish_sync_profile_deletion_review(a, observed(), 0, 1000)
            .unwrap()
        else {
            panic!("delete")
        };
        store
            .finish_profile_deletion_at(a, NativeResult::NotDeleted, 0, 2000)
            .unwrap();
        store.db.execute("UPDATE entity_cursors SET defer_count=? WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",[count]).unwrap();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}

#[test]
fn remote_dispatch_waits_for_exact_unknown_live_publication_to_settle() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    mapped_ordinary(&mut store, &private, &proof);
    store.commit_lifecycle(|db|{db.execute("UPDATE entity_cursors SET pending_outbound=? WHERE kind=6 AND identity=CAST('ordinary' AS BLOB)",[profile("ordinary","Local",10)])?;Ok(())}).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"publish", false, &[])).unwrap();
    let a = issue(&mut store, &h, &private, 218);
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"dispatch-blocked", false, &[]),
    )
    .unwrap();
    let before = f.scan();
    assert!(
        store
            .begin_sync_profile_deletion(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                phi_core::ids::ProfileUuid::new("ordinary".into()).unwrap(),
                0
            )
            .is_err()
    );
    assert_eq!(f.scan(), before);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects WHERE kind=4", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
    let a = issue(&mut store, &h, &private, 218);
    let sent = retained(&store, 218);
    complete(&mut store, a, &results(&sent, 1, 3));
    assert_eq!(
        deletion_cursor(&store, "ordinary"),
        (3, false, false, None, 0)
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn remote_terminal_decision_histories_survive_account_metadata_retirement() {
    for mode in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        let a = remote_review(&mut store, &private, &proof, 180);
        let result = store
            .finish_sync_profile_deletion_review(
                a,
                Observation::Present {
                    local: local(),
                    incarnation: [8; 32],
                    blockers: NativeBlockers {
                        importing: mode == 2,
                        persistent_agent: mode == 3,
                        ..Default::default()
                    },
                },
                0,
                1000,
            )
            .unwrap();
        if let remote::Work::Delete(a) = result {
            store
                .finish_profile_deletion_at(
                    a,
                    if mode == 0 {
                        NativeResult::Deleted
                    } else {
                        NativeResult::NotDeleted
                    },
                    0,
                    2000,
                )
                .unwrap();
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
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store
                .issue_profile_deletion(store.token(), OperationId::from_bytes([180; 16]), 0)
                .unwrap(),
            Work::Done(_)
        ));
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM unreadable_arrivals", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[test]
fn expired_or_reauthorized_remote_review_cannot_dispatch_or_change_the_store() {
    for reauthorize in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        mapped_ordinary(&mut store, &private, &proof);
        pull(&mut store, &private, &proof, &[tombstone("ordinary", 2)]);
        let a = remote_review(&mut store, &private, &proof, 180);
        if reauthorize {
            let _ = fresh(&mut store, &private);
        }
        let before = f.scan();
        assert!(
            store
                .finish_sync_profile_deletion_review(
                    a,
                    observed(),
                    if reauthorize { 0 } else { 120000 },
                    1000
                )
                .is_err()
        );
        assert_eq!(f.scan(), before);
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_ok());
    }
}

#[test]
fn protected_first_arrival_tombstone_seeds_native_projection_without_losing_server_version() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    pull(
        &mut store,
        &private,
        &proof,
        &[tombstone("account-default", 2)],
    );
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"first-tombstone", false, &[]),
    )
    .unwrap();
    let a = store
        .begin_sync_profile_deletion(
            store.token(),
            &h,
            OperationId::from_bytes([180; 16]),
            phi_core::ids::ProfileUuid::new("account-default".into()).unwrap(),
            0,
        )
        .unwrap();
    let observation = Observation::Present {
        local: a.local().clone(),
        incarnation: [8; 32],
        blockers: NativeBlockers::default(),
    };
    assert!(matches!(
        store
            .finish_sync_profile_deletion_review(a, observation, 0, 1000)
            .unwrap(),
        remote::Work::Protected(_)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"first-protected", false, &[]),
    )
    .unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let op = OperationId::from_bytes([218; 16]);
    let Preparation::ObserveProfiles(a) = store
        .prepare_sync_next(store.token(), &h, op, &private)
        .unwrap()
    else {
        panic!("fresh native name needed")
    };
    store
        .finish_sync_profile_inventory(
            a,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Native Name".into(),
                device_only: false,
            }]),
        )
        .unwrap();
    let a = issue(&mut store, &h, &private, 218);
    let sent = retained(&store, 218);
    let snap = &sent.artifact.record().entries[0].snapshot;
    assert_eq!(snap.base_server_version, 2);
    assert!(snap.base_server_id.is_some());
    let Some(EntityKind::Profile(payload)) = PhiEntity::decode(snap.projection.as_deref().unwrap())
        .unwrap()
        .kind
    else {
        panic!("profile")
    };
    assert_eq!(wire::value(&payload.name).str(), "Native Name");
    assert_eq!(wire::value(&payload.name).updated_at_ms, 0);
    complete(&mut store, a, &results(&sent, 1, 3));
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}
