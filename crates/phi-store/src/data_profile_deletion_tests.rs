use super::*;
use crate::data::profile_deletion::{NativeBlockers, NativeResult, Observation, Stage, Work};
#[path = "data_profile_hidden_space_tests.rs"]
mod hidden_spaces;
#[path = "data_profile_pin_cascade_tests.rs"]
pub(super) mod populated;
#[path = "data_profile_user_deletion_tests.rs"]
mod user;

fn local() -> LocalProfileId {
    LocalProfileId::new("Ordinary".into()).unwrap()
}
fn operation() -> OperationId {
    OperationId::from_bytes([155; 16])
}
fn observation(identity: u8) -> Observation {
    Observation::Present {
        local: local(),
        incarnation: [identity; 32],
        blockers: NativeBlockers::default(),
    }
}
fn ordinary(store: &mut Store<'_, '_>) {
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES('Ordinary','ordinary-guid','Work',0,?,0)",[header(db)?.0+1])?;
        Ok(())
    }).unwrap();
}
fn reserve(store: &mut Store<'_, '_>) {
    let a = store
        .begin_local_profile_deletion(store.token(), operation(), &local(), 0)
        .unwrap();
    let op = store
        .finish_profile_deletion_review(a, observation(7), 0)
        .unwrap();
    assert_eq!(op.stage, Stage::Prepared);
}

#[test]
fn profile_content_deletion_binds_retained_seed_and_removes_it_with_exact_native_receipt() {
    use crate::values::MetadataSeedValue;
    use phi_core::metadata_intent::Seed;
    for fail in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        ordinary(&mut store);
        let payload = wire::PhiEntity {
            kind: Some(wire::EntityKind::Profile(wire::ProfileEntity {
                profile_uuid: "previous-account".into(),
                name: Some(wire::SettingValue::string("Account", 9000)),
                ..Default::default()
            })),
            ..Default::default()
        }
        .encode();
        let original = MetadataSeedValue(Seed::from_payload(&payload).unwrap());
        store
            .commit_lifecycle(|db| {
                let revision = header(db)?.0 + 1;
                db.execute(
                    "UPDATE profiles SET revision=? WHERE local_id='Ordinary'",
                    [revision],
                )?;
                db.execute(
                    "INSERT INTO profile_local_state VALUES('Ordinary',NULL,?,?)",
                    params![original, revision],
                )?;
                Ok(())
            })
            .unwrap();
        reserve(&mut store);
        // A valid replacement encoding still changes the reserved evidence.
        let mut changed = wire::PhiEntity::decode(&payload).unwrap();
        let Some(wire::EntityKind::Profile(p)) = &mut changed.kind else {
            panic!()
        };
        p.name = Some(wire::SettingValue::string("Changed", 9000));
        store
            .db
            .execute(
                "UPDATE profile_local_state SET projection_seed=? WHERE local_id='Ordinary'",
                [MetadataSeedValue(
                    Seed::from_payload(&changed.encode()).unwrap(),
                )],
            )
            .unwrap();
        assert!(
            store
                .issue_profile_deletion(store.token(), operation(), 0)
                .is_err()
        );
        store
            .db
            .execute(
                "UPDATE profile_local_state SET projection_seed=? WHERE local_id='Ordinary'",
                [original],
            )
            .unwrap();
        let Work::Observe(a) = store
            .issue_profile_deletion(store.token(), operation(), 0)
            .unwrap()
        else {
            panic!()
        };
        let a = store
            .finish_profile_deletion_check(a, observation(7), 0)
            .unwrap();
        if fail {
            let before = f.scan();
            store.db.execute_batch("CREATE TEMP TRIGGER reject_profile_content BEFORE DELETE ON profile_local_state BEGIN SELECT RAISE(ABORT,'content fault'); END").unwrap();
            assert!(
                store
                    .finish_profile_deletion(a, NativeResult::Deleted, 0)
                    .is_err()
            );
            assert_eq!(f.scan(), before);
            store
                .db
                .execute_batch("DROP TRIGGER reject_profile_content")
                .unwrap();
            let Work::Lookup(a) = store
                .issue_profile_deletion(store.token(), operation(), 0)
                .unwrap()
            else {
                panic!()
            };
            store
                .finish_profile_deletion(a, NativeResult::Deleted, 0)
                .unwrap();
        } else {
            store
                .finish_profile_deletion(a, NativeResult::Deleted, 0)
                .unwrap();
        }
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM profile_local_state WHERE local_id='Ordinary'",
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
                .issue_profile_deletion(store.token(), operation(), 0)
                .unwrap(),
            Work::Done(_)
        ));
    }
}

#[test]
fn local_deletion_requires_fresh_exact_incarnation_and_commits_unavailability_before_dispatch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    assert!(
        store
            .begin_local_profile_deletion(
                store.token(),
                OperationId::from_bytes([156; 16]),
                &LocalProfileId::new("Default".into()).unwrap(),
                0
            )
            .is_err()
    );
    reserve(&mut store);
    let availability: i64 = store
        .db
        .query_row(
            "SELECT availability FROM profiles WHERE local_id='Ordinary'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(availability, 1);
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("fresh preflight")
    };
    assert!(
        store
            .finish_profile_deletion_check(a, observation(8), 0)
            .is_err()
    );
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("old incarnation remains bound")
    };
    let a = store
        .finish_profile_deletion_check(a, observation(7), 0)
        .unwrap();
    assert_eq!(a.request().local, local());
    assert_eq!(a.request().incarnation, [7; 32]);
    assert!(!a.is_lookup());
    let op = store
        .finish_profile_deletion(a, NativeResult::Deleted, 0)
        .unwrap();
    assert_eq!(op.stage, Stage::Completed);
    assert!(matches!(
        store
            .issue_profile_deletion(store.token(), operation(), 0)
            .unwrap(),
        Work::Done(_)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .issue_profile_deletion(store.token(), operation(), 0)
            .unwrap(),
        Work::Done(_)
    ));
}

#[test]
fn abandoned_native_deletion_reopens_lookup_only_and_ignores_an_old_mount_reply() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    reserve(&mut store);
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("fresh check")
    };
    let old = store
        .finish_profile_deletion_check(a, observation(7), 0)
        .unwrap();
    let request = old.request().clone();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("lookup only")
    };
    assert!(a.is_lookup());
    assert_eq!(a.request(), &request);
    assert!(matches!(
        store.finish_profile_deletion(old, NativeResult::Deleted, u64::MAX),
        Err(Error::StaleSession)
    ));
    assert_eq!(
        store
            .finish_profile_deletion(a, NativeResult::Unknown, 0)
            .unwrap()
            .stage,
        Stage::Unknown
    );
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("missing receipt remains unknown")
    };
    assert_eq!(a.request(), &request);
    assert_eq!(
        store
            .finish_profile_deletion(a, NativeResult::NotDeleted, 0)
            .unwrap()
            .stage,
        Stage::Refused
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
fn review_cannot_overwrite_an_operation_receipt_created_while_native_observation_waited() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    let a = store
        .begin_local_profile_deletion(store.token(), operation(), &local(), 0)
        .unwrap();
    let mut edit = request(155, "Later edit");
    edit.expected_revision = None;
    let receipt = store.execute(store.token(), &edit).unwrap();
    assert!(matches!(
        store.finish_profile_deletion_review(a, observation(7), 0),
        Err(Error::OperationIdConflict)
    ));
    assert_eq!(
        store.receipt(store.token(), operation()).unwrap(),
        Some(receipt)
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
}

#[test]
fn every_transaction_boundary_reopens_as_prepared_lookup_or_one_terminal_result() {
    for phase in 0..3 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            ordinary(&mut store);
            if phase == 0 {
                let a = store
                    .begin_local_profile_deletion(store.token(), operation(), &local(), 0)
                    .unwrap();
                store.failure = Some(failure);
                assert!(
                    store
                        .finish_profile_deletion_review(a, observation(7), 0)
                        .is_err()
                );
            } else {
                reserve(&mut store);
                let Work::Observe(a) = store
                    .issue_profile_deletion(store.token(), operation(), 0)
                    .unwrap()
                else {
                    panic!("observe")
                };
                if phase == 1 {
                    store.failure = Some(failure);
                    assert!(
                        store
                            .finish_profile_deletion_check(a, observation(7), 0)
                            .is_err()
                    );
                } else {
                    let a = store
                        .finish_profile_deletion_check(a, observation(7), 0)
                        .unwrap();
                    store.failure = Some(failure);
                    assert!(
                        store
                            .finish_profile_deletion(a, NativeResult::Deleted, 0)
                            .is_err()
                    );
                }
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if phase == 0 && failure != Failure::Commit {
                assert_eq!(
                    store
                        .db
                        .query_row(
                            "SELECT count(*) FROM lifecycle_journals WHERE kind=13",
                            [],
                            |r| r.get::<_, i64>(0)
                        )
                        .unwrap(),
                    0
                );
                reserve(&mut store);
            }
            let work = store
                .issue_profile_deletion(store.token(), operation(), 0)
                .unwrap();
            match (phase, failure, work) {
                (0, _, Work::Observe(_))
                | (1, Failure::Row | Failure::Sequence, Work::Observe(_)) => {}
                (1, Failure::Commit, Work::Lookup(a))
                | (2, Failure::Row | Failure::Sequence, Work::Lookup(a)) => {
                    assert_eq!(
                        store
                            .finish_profile_deletion(a, NativeResult::NotDeleted, 0)
                            .unwrap()
                            .stage,
                        Stage::Refused
                    );
                }
                (2, Failure::Commit, Work::Done(op)) => assert_eq!(op.stage, Stage::Completed),
                _ => panic!("incorrect recovery at {phase}/{failure:?}"),
            }
        }
    }
}

#[test]
fn prepared_cancellation_retires_old_checks_and_unknown_dispatch_cannot_be_cancelled() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    reserve(&mut store);
    let Work::Observe(old) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("observe")
    };
    let done = store
        .cancel_profile_deletion(store.token(), operation())
        .unwrap();
    assert_eq!(done.stage, Stage::Cancelled);
    assert!(matches!(
        store.finish_profile_deletion_check(old, observation(7), u64::MAX),
        Err(Error::StaleSession)
    ));
    assert_eq!(
        store
            .cancel_profile_deletion(store.token(), operation())
            .unwrap(),
        done
    );
    let other = OperationId::from_bytes([157; 16]);
    let a = store
        .begin_local_profile_deletion(store.token(), other, &local(), 0)
        .unwrap();
    store
        .finish_profile_deletion_review(a, observation(7), 0)
        .unwrap();
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), other, 0)
        .unwrap()
    else {
        panic!("observe")
    };
    let a = store
        .finish_profile_deletion_check(a, observation(7), 0)
        .unwrap();
    assert!(store.cancel_profile_deletion(store.token(), other).is_err());
    assert_eq!(
        store
            .finish_profile_deletion(a, NativeResult::Deleted, 0)
            .unwrap()
            .stage,
        Stage::Completed
    );
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_ok());
}

#[test]
fn populated_mapped_and_native_busy_profiles_remain_closed_and_failed_enumeration_is_not_absence() {
    for case in 0..6 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        ordinary(&mut store);
        if case == 5 {
            store.db.execute("INSERT INTO spaces VALUES('dependent','Ordinary','Work','','',0,0,x'01010000000000000000',x'01010000000000000000',0,0)",[]).unwrap();
            assert!(matches!(
                store.begin_local_profile_deletion(store.token(), operation(), &local(), 0),
                Err(Error::RecoveryRequired)
            ));
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=13",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            );
            continue;
        }
        if case == 0 {
            store
                .db
                .execute(
                    "INSERT INTO profile_mappings VALUES('Ordinary',CAST('mapped' AS BLOB),0,0)",
                    [],
                )
                .unwrap();
            assert!(
                store
                    .begin_local_profile_deletion(store.token(), operation(), &local(), 0)
                    .is_err()
            );
            continue;
        }
        let a = store
            .begin_local_profile_deletion(store.token(), operation(), &local(), 0)
            .unwrap();
        let observation = if case == 1 {
            Observation::Unavailable
        } else {
            Observation::Present {
                local: local(),
                incarnation: [7; 32],
                blockers: NativeBlockers {
                    importing: case == 2,
                    running_agent: case == 3,
                    persistent_agent: case == 4,
                },
            }
        };
        assert!(
            store
                .finish_profile_deletion_review(a, observation, 0)
                .is_err()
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
    }
}

#[test]
fn detached_or_corrupt_native_deletion_journals_refuse_mount_without_repair() {
    for sql in [
        "DELETE FROM host_effects WHERE kind=4",
        "DELETE FROM lifecycle_journals WHERE kind=13",
        "UPDATE lifecycle_journals SET decision_digest=zeroblob(32) WHERE kind=13",
        "UPDATE lifecycle_journals SET request_id='not-part-of-format' WHERE kind=13",
        "UPDATE host_effects SET target_identity=CAST('another' AS BLOB) WHERE kind=4",
        "UPDATE host_effects SET response=x'01' WHERE kind=4",
        "UPDATE profiles SET guid='replacement' WHERE local_id='Ordinary'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        ordinary(&mut store);
        reserve(&mut store);
        drop(store);
        let db = f.connection();
        db.execute_batch(sql).unwrap();
        db.execute(
            "UPDATE store_meta SET storage_commit_sequence=storage_commit_sequence+1",
            [],
        )
        .unwrap();
        drop(db);
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
    }
}

#[test]
fn native_row_write_abort_rolls_back_intent_and_profile_while_receipt_abort_keeps_lookup_only() {
    for completion in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        ordinary(&mut store);
        if completion {
            reserve(&mut store);
            let Work::Observe(a) = store
                .issue_profile_deletion(store.token(), operation(), 0)
                .unwrap()
            else {
                panic!("check")
            };
            let a = store
                .finish_profile_deletion_check(a, observation(7), 0)
                .unwrap();
            store.db.execute_batch("CREATE TRIGGER reject_native_delete BEFORE UPDATE ON host_effects WHEN NEW.kind=4 BEGIN SELECT RAISE(ABORT,'synthetic receipt refusal'); END").unwrap();
            assert!(
                store
                    .finish_profile_deletion(a, NativeResult::Deleted, 0)
                    .is_err()
            );
        } else {
            let a = store
                .begin_local_profile_deletion(store.token(), operation(), &local(), 0)
                .unwrap();
            store.db.execute_batch("CREATE TRIGGER reject_native_delete BEFORE INSERT ON host_effects WHEN NEW.kind=4 BEGIN SELECT RAISE(ABORT,'synthetic intent refusal'); END").unwrap();
            assert!(
                store
                    .finish_profile_deletion_review(a, observation(7), 0)
                    .is_err()
            );
        }
        store
            .db
            .execute_batch("DROP TRIGGER reject_native_delete")
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if completion {
            let Work::Lookup(a) = store
                .issue_profile_deletion(store.token(), operation(), 0)
                .unwrap()
            else {
                panic!("lookup after receipt abort")
            };
            store
                .finish_profile_deletion(a, NativeResult::Deleted, 0)
                .unwrap();
            assert_eq!(
                crate::data::profile_deletion::reserved_local_ids(&store.db).unwrap(),
                vec!["Ordinary"]
            );
        } else {
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM lifecycle_journals WHERE kind=13",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            );
            reserve(&mut store);
        }
    }
}

#[test]
fn cleanup_waits_for_prepared_or_unknown_deletion_and_terminal_evidence_survives_sync_retirement() {
    for dispatched in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = pairing_completion_tests::prepared(&mut store);
        store
            .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
            .unwrap();
        ordinary(&mut store);
        reserve(&mut store);
        let native = if dispatched {
            let Work::Observe(a) = store
                .issue_profile_deletion(store.token(), operation(), 0)
                .unwrap()
            else {
                panic!("observe")
            };
            Some(
                store
                    .finish_profile_deletion_check(a, observation(7), 0)
                    .unwrap(),
            )
        } else {
            None
        };
        let cleanup = OperationId::from_bytes([233; 16]);
        store
            .stage_legacy_sync_cleanup(
                store.token(),
                cleanup,
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, cleanup);
        assert!(matches!(
            store.retire_local_sync_metadata(store.token(), cleanup),
            Err(Error::CleanupPendingNativeEffects)
        ));
        if let Some(a) = native {
            store
                .finish_profile_deletion(a, NativeResult::Deleted, 0)
                .unwrap();
        } else {
            store
                .cancel_profile_deletion(store.token(), operation())
                .unwrap();
        }
        cleanup_tests::quiesce(&mut store, cleanup);
        store
            .retire_local_sync_metadata(store.token(), cleanup)
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let Work::Done(op) = store
            .issue_profile_deletion(store.token(), operation(), 0)
            .unwrap()
        else {
            panic!("terminal evidence")
        };
        assert_eq!(
            op.stage,
            if dispatched {
                Stage::Completed
            } else {
                Stage::Cancelled
            }
        );
    }
}

#[test]
fn expired_or_replaced_native_handles_cannot_consume_the_current_lookup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    reserve(&mut store);
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("check")
    };
    assert!(matches!(
        store.finish_profile_deletion_check(a, observation(7), 120000),
        Err(Error::StaleSession)
    ));
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 120000)
        .unwrap()
    else {
        panic!("fresh check")
    };
    let old = store
        .finish_profile_deletion_check(a, observation(7), 120000)
        .unwrap();
    let Work::Lookup(current) = store
        .issue_profile_deletion(store.token(), operation(), 120001)
        .unwrap()
    else {
        panic!("lookup")
    };
    assert!(matches!(
        store.finish_profile_deletion(old, NativeResult::Deleted, u64::MAX),
        Err(Error::StaleSession)
    ));
    assert_eq!(
        store
            .finish_profile_deletion(current, NativeResult::NotDeleted, 120001)
            .unwrap()
            .stage,
        Stage::Refused
    );
}

#[test]
fn repeating_the_public_request_returns_original_progress_or_terminal_receipt_without_a_second_effect()
 {
    use crate::data::profile_deletion::Start;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    let Start::Review(a) = store
        .request_local_profile_deletion(store.token(), operation(), &local(), 0)
        .unwrap()
    else {
        panic!("new review")
    };
    let prepared = store
        .finish_profile_deletion_review(a, observation(7), 0)
        .unwrap();
    let Start::Existing(retry) = store
        .request_local_profile_deletion(store.token(), operation(), &local(), 0)
        .unwrap()
    else {
        panic!("retained intent")
    };
    assert_eq!(retry, prepared);
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("check")
    };
    let a = store
        .finish_profile_deletion_check(a, observation(7), 0)
        .unwrap();
    let done = store
        .finish_profile_deletion(a, NativeResult::Deleted, 0)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Start::Existing(retry) = store
        .request_local_profile_deletion(store.token(), operation(), &local(), 0)
        .unwrap()
    else {
        panic!("stable receipt")
    };
    assert_eq!(retry, done);
    assert!(matches!(
        store.request_local_profile_deletion(
            store.token(),
            operation(),
            &LocalProfileId::new("different".into()).unwrap(),
            0
        ),
        Err(Error::OperationIdConflict)
    ));
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects WHERE kind=4", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
}

#[test]
fn local_profile_rename_unknown_blocks_deletion_and_completed_intent_is_bound_and_removed() {
    use crate::data::profile_rename as rename;
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    let op = OperationId::from_bytes([201; 16]);
    let rename::Start::Check(q) = store
        .begin_profile_rename(store.token(), op, local(), "Renamed".into())
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_profile_rename_check_at(
            q,
            Some(rename::Observation {
                local: local(),
                guid: "ordinary-guid".into(),
                incarnation: [7; 32],
                native: vec![
                    pairing_review::NativeProfile {
                        id: LocalProfileId::new("Default".into()).unwrap(),
                        name: "Local".into(),
                        device_only: false,
                    },
                    pairing_review::NativeProfile {
                        id: local(),
                        name: "Work".into(),
                        device_only: false,
                    },
                ],
                unavailable: false,
            }),
            100,
        )
        .unwrap();
    let a = store.issue_profile_rename(store.token(), op).unwrap();
    assert!(
        store
            .begin_local_profile_deletion(store.token(), operation(), &local(), 0)
            .is_err()
    );
    store
        .finish_profile_rename(
            a,
            rename::Outcome::Applied {
                local: local(),
                guid: "ordinary-guid".into(),
                incarnation: [7; 32],
                name: "Renamed".into(),
            },
        )
        .unwrap();
    reserve(&mut store);
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!()
    };
    assert!(
        store
            .finish_profile_deletion_check(a, observation(8), 0)
            .is_err()
    );
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!()
    };
    let a = store
        .finish_profile_deletion_check(a, observation(7), 0)
        .unwrap();
    store
        .finish_profile_deletion(a, NativeResult::Deleted, 0)
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM profile_local_state WHERE local_id='Ordinary'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM host_effects WHERE kind=7 AND stage=3",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .begin_profile_rename(store.token(), op, local(), "Renamed".into())
            .unwrap(),
        rename::Start::Existing(_)
    ));
}
