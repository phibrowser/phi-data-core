use super::*;
use crate::data::profile_creation::{self as creation, Stage};
use phi_core::ids::OperationId;
fn op(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
fn local() -> LocalProfileId {
    LocalProfileId::new("Created locally".into()).unwrap()
}
fn inventory(store: &Store<'_, '_>, extra: bool) -> Vec<pairing_review::NativeProfile> {
    let mut rows:Vec<_>=store.db.prepare("SELECT local_id,coalesce(display_name,'Local') FROM profiles WHERE availability=0 ORDER BY local_id").unwrap().query_map([],|r|Ok(pairing_review::NativeProfile{id:LocalProfileId::new(r.get(0)?).unwrap(),name:r.get(1)?,device_only:false})).unwrap().map(Result::unwrap).collect();
    if extra {
        rows.push(pairing_review::NativeProfile {
            id: local(),
            name: "Actual native name".into(),
            device_only: false,
        })
    }
    rows
}
fn prepare(store: &mut Store<'_, '_>, n: u8) -> creation::Operation {
    let creation::Start::Check(q) = store
        .begin_profile_creation(store.token(), op(n), " \u{200b}Work\n".into())
        .unwrap()
    else {
        panic!()
    };
    let native = inventory(store, false);
    store
        .finish_profile_creation_check(
            q,
            Some(creation::Names {
                native,
                unavailable: false,
            }),
        )
        .unwrap()
        .unwrap()
}
fn created(store: &mut Store<'_, '_>, n: u8) -> creation::Operation {
    let a = store.issue_profile_creation(store.token(), op(n)).unwrap();
    assert!(!a.is_lookup());
    store
        .finish_profile_creation(
            a,
            creation::Outcome::Created {
                local: local(),
                incarnation: [31; 32],
            },
        )
        .unwrap()
}
fn complete(store: &mut Store<'_, '_>, n: u8) -> creation::Operation {
    let a = store
        .observe_profile_creation(store.token(), op(n))
        .unwrap();
    let native = inventory(store, true);
    store
        .complete_profile_creation(
            a,
            creation::Observation {
                local: local(),
                incarnation: [31; 32],
                native,
            },
        )
        .unwrap()
}
#[test]
fn local_profile_creation_receipts_precede_materialization_and_retries_never_create_again() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let high = store.control.state().unwrap().high_water;
    let r = prepare(&mut store, 211);
    assert_eq!(r.stage, Stage::Prepared);
    assert_eq!(r.request.name, "Work");
    assert_eq!(created(&mut store, 211).stage, Stage::Created);
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=?)",
                [local().as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(
        store
            .issue_profile_creation(store.token(), op(211))
            .is_err()
    );
    let lookup = store
        .lookup_profile_creation(store.token(), op(211))
        .unwrap();
    assert!(lookup.is_lookup());
    store
        .finish_profile_creation(
            lookup,
            creation::Outcome::Created {
                local: local(),
                incarnation: [31; 32],
            },
        )
        .unwrap();
    let pending = store
        .pending_profile_creations(store.token(), None)
        .unwrap()
        .operations;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].stage, Stage::Created);
    assert_eq!(pending[0].request, r.request);
    let done = complete(&mut store, 211);
    assert_eq!(done.stage, Stage::Completed);
    assert!(
        store
            .pending_profile_creations(store.token(), None)
            .unwrap()
            .operations
            .is_empty()
    );
    let row: (String, String, Option<Vec<u8>>, TimestampValue) = store
        .db
        .query_row(
            "SELECT guid,display_name,sync_uuid,created_at FROM profiles WHERE local_id=?",
            [local().as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(row.0, r.request.guid);
    assert_eq!(row.1, "Actual native name");
    assert!(row.2.is_none());
    assert_eq!(row.3.0, r.request.created_at);
    assert_eq!(store.control.state().unwrap().high_water, high);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profile_local_state", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let creation::Start::Existing(old) = store
        .begin_profile_creation(store.token(), op(211), "Work".into())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(old, done);
    assert!(matches!(
        store.begin_profile_creation(store.token(), op(211), "Other".into()),
        Err(Error::OperationIdConflict)
    ));
}
#[test]
fn local_profile_creation_failed_or_occupied_name_checks_do_not_write() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for failed in [false, true] {
        let before = header(&store.db).unwrap();
        let creation::Start::Check(q) = store
            .begin_profile_creation(store.token(), op(212), "Work".into())
            .unwrap()
        else {
            panic!()
        };
        let native = inventory(&store, false);
        assert!(
            store
                .finish_profile_creation_check(
                    q,
                    (!failed).then_some(creation::Names {
                        native,
                        unavailable: true
                    })
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(header(&store.db).unwrap(), before);
    }
    assert!(matches!(
        store.begin_profile_creation(store.token(), op(212), " \n".into()),
        Err(Error::InvalidData)
    ));
}
fn recover_created(store: &mut Store<'_, '_>, n: u8) {
    let a = store.lookup_profile_creation(store.token(), op(n)).unwrap();
    store
        .finish_profile_creation(
            a,
            creation::Outcome::Created {
                local: local(),
                incarnation: [31; 32],
            },
        )
        .unwrap();
}
#[test]
fn local_profile_creation_transaction_faults_recover_every_boundary_without_duplicate_dispatch() {
    for phase in 0..4 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let before = store.control.state().unwrap().high_water;
            let result = if phase == 0 {
                let creation::Start::Check(q) = store
                    .begin_profile_creation(store.token(), op(213), "Work".into())
                    .unwrap()
                else {
                    panic!()
                };
                let native = inventory(&store, false);
                store.failure = Some(failure);
                store
                    .finish_profile_creation_check(
                        q,
                        Some(creation::Names {
                            native,
                            unavailable: false,
                        }),
                    )
                    .map(|_| ())
            } else {
                prepare(&mut store, 213);
                if phase == 1 {
                    store.failure = Some(failure);
                    store
                        .issue_profile_creation(store.token(), op(213))
                        .map(|_| ())
                } else {
                    let a = store
                        .issue_profile_creation(store.token(), op(213))
                        .unwrap();
                    if phase == 2 {
                        store.failure = Some(failure);
                        store
                            .finish_profile_creation(
                                a,
                                creation::Outcome::Created {
                                    local: local(),
                                    incarnation: [31; 32],
                                },
                            )
                            .map(|_| ())
                    } else {
                        store
                            .finish_profile_creation(
                                a,
                                creation::Outcome::Created {
                                    local: local(),
                                    incarnation: [31; 32],
                                },
                            )
                            .unwrap();
                        let a = store
                            .observe_profile_creation(store.token(), op(213))
                            .unwrap();
                        let native = inventory(&store, true);
                        store.failure = Some(failure);
                        store
                            .complete_profile_creation(
                                a,
                                creation::Observation {
                                    local: local(),
                                    incarnation: [31; 32],
                                    native,
                                },
                            )
                            .map(|_| ())
                    }
                }
            };
            assert!(result.is_err(), "{phase} {failure:?}");
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let start = store
                .begin_profile_creation(store.token(), op(213), "Work".into())
                .unwrap();
            let stage = match start {
                creation::Start::Check(q) => {
                    let native = inventory(&store, false);
                    store
                        .finish_profile_creation_check(
                            q,
                            Some(creation::Names {
                                native,
                                unavailable: false,
                            }),
                        )
                        .unwrap()
                        .unwrap()
                        .stage
                }
                creation::Start::Existing(r) => r.stage,
            };
            let expected = if failure == Failure::Commit {
                [
                    Stage::Prepared,
                    Stage::Unknown,
                    Stage::Created,
                    Stage::Completed,
                ][phase]
            } else {
                [
                    Stage::Prepared,
                    Stage::Prepared,
                    Stage::Unknown,
                    Stage::Created,
                ][phase]
            };
            assert_eq!(stage, expected, "{phase} {failure:?}");
            if stage == Stage::Prepared {
                created(&mut store, 213);
            } else if matches!(stage, Stage::Unknown | Stage::Created) {
                recover_created(&mut store, 213)
            }
            if stage != Stage::Completed {
                complete(&mut store, 213);
            }
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM profiles WHERE local_id=?",
                        [local().as_str()],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
            assert_eq!(store.control.state().unwrap().high_water, before);
        }
    }
}
#[test]
fn local_profile_creation_completion_rolls_back_model_when_receipt_write_fails() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    prepare(&mut store, 214);
    created(&mut store, 214);
    let a = store
        .observe_profile_creation(store.token(), op(214))
        .unwrap();
    let native = inventory(&store, true);
    let before = f.scan();
    store.db.execute_batch("CREATE TEMP TRIGGER refuse_creation_completion BEFORE UPDATE ON host_effects WHEN NEW.kind=8 AND NEW.stage=4 BEGIN SELECT RAISE(ABORT,'synthetic receipt fault'); END").unwrap();
    assert!(
        store
            .complete_profile_creation(
                a,
                creation::Observation {
                    local: local(),
                    incarnation: [31; 32],
                    native
                }
            )
            .is_err()
    );
    assert_eq!(f.scan(), before);
    store
        .db
        .execute_batch("DROP TRIGGER refuse_creation_completion")
        .unwrap();
    complete(&mut store, 214);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn local_profile_creation_unknown_restart_and_stale_callbacks_never_repeat_dispatch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    prepare(&mut store, 215);
    let old = store
        .issue_profile_creation(store.token(), op(215))
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store.finish_profile_creation(old, creation::Outcome::NotCreated),
        Err(Error::StaleSession)
    ));
    assert!(
        store
            .issue_profile_creation(store.token(), op(215))
            .is_err()
    );
    recover_created(&mut store, 215);
    let old = store
        .observe_profile_creation(store.token(), op(215))
        .unwrap();
    let a = store
        .lookup_profile_creation(store.token(), op(215))
        .unwrap();
    assert!(matches!(
        store.observe_profile_creation(store.token(), op(215)),
        Err(Error::RecoveryRequired)
    ));
    store
        .finish_profile_creation(a, creation::Outcome::Unresolved)
        .unwrap();
    assert!(matches!(
        store.observe_profile_creation(store.token(), op(215)),
        Err(Error::RecoveryRequired)
    ));
    recover_created(&mut store, 215);
    let native = inventory(&store, true);
    assert!(matches!(
        store.complete_profile_creation(
            old,
            creation::Observation {
                local: local(),
                incarnation: [31; 32],
                native
            }
        ),
        Err(Error::StaleSession)
    ));
    complete(&mut store, 215);
}
#[test]
fn local_profile_creation_identity_aliases_wrong_receipts_and_partial_inventory_are_refused() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    prepare(&mut store, 216);
    let a = store
        .issue_profile_creation(store.token(), op(216))
        .unwrap();
    assert!(
        store
            .finish_profile_creation(
                a,
                creation::Outcome::Created {
                    local: LocalProfileId::new("Default".into()).unwrap(),
                    incarnation: [31; 32]
                }
            )
            .is_err()
    );
    recover_created(&mut store, 216);
    for id in [30, 32] {
        let a = store
            .lookup_profile_creation(store.token(), op(216))
            .unwrap();
        assert!(
            store
                .finish_profile_creation(
                    a,
                    creation::Outcome::Created {
                        local: local(),
                        incarnation: [id; 32]
                    }
                )
                .is_err()
        );
    }
    recover_created(&mut store, 216);
    // Before open point 21 a partial or extended inventory was refused too
    // (mode 0 lacked Default, mode 1 had an unknown directory). The store now
    // follows a valid complete list; only an invalid list (a duplicate) and a
    // wrong incarnation are refused.
    for mode in 2..4 {
        let a = store
            .observe_profile_creation(store.token(), op(216))
            .unwrap();
        let mut native = inventory(&store, true);
        if mode == 2 {
            native.push(native[0].clone());
        }
        let result = store.complete_profile_creation(
            a,
            creation::Observation {
                local: local(),
                incarnation: if mode == 3 { [99; 32] } else { [31; 32] },
                native,
            },
        );
        assert!(result.is_err(), "{mode}");
    }
    // The completion with the old modes 0 and 1 together: Default is marked
    // absent, the unknown directory is taken in, and the creation completes.
    let a = store
        .observe_profile_creation(store.token(), op(216))
        .unwrap();
    let mut native = inventory(&store, true);
    native.remove(0);
    native.push(NativeProfile {
        id: LocalProfileId::new("Unknown directory".into()).unwrap(),
        name: "Other".into(),
        device_only: false,
    });
    store
        .complete_profile_creation(
            a,
            creation::Observation {
                local: local(),
                incarnation: [31; 32],
                native,
            },
        )
        .unwrap();
    let availability = |id: &str| -> i64 {
        store
            .db
            .query_row(
                "SELECT availability FROM profiles WHERE local_id=?",
                [id],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(availability("Default"), 2);
    assert_eq!(availability("Unknown directory"), 0);
    assert_eq!(availability(local().as_str()), 0);
    // A canonical alias of an existing unavailable model is still occupied.
    store.commit_lifecycle(|db|{db.execute("INSERT INTO profiles(local_id,guid,availability,revision,scope) VALUES('café','unavailable-guid',1,?,0)",[header(db)?.0+1])?;Ok(())}).unwrap();
    prepare(&mut store, 217);
    let a = store
        .issue_profile_creation(store.token(), op(217))
        .unwrap();
    assert!(
        store
            .finish_profile_creation(
                a,
                creation::Outcome::Created {
                    local: LocalProfileId::new("cafe\u{301}".into()).unwrap(),
                    incarnation: [55; 32]
                }
            )
            .is_err()
    );
}
#[test]
fn local_profile_creation_gone_retains_old_identity_but_allows_a_fresh_incarnation() {
    for gone in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        prepare(&mut store, 218);
        let a = store
            .issue_profile_creation(store.token(), op(218))
            .unwrap();
        let outcome = if gone {
            creation::Outcome::Gone {
                local: local(),
                incarnation: [31; 32],
            }
        } else {
            creation::Outcome::NotCreated
        };
        let done = store.finish_profile_creation(a, outcome).unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let creation::Start::Existing(old) = store
            .begin_profile_creation(store.token(), op(218), "Work".into())
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(old, done);
        assert!(
            store
                .lookup_profile_creation(store.token(), op(218))
                .is_err()
        );
        if gone {
            prepare(&mut store, 219);
            let a = store
                .issue_profile_creation(store.token(), op(219))
                .unwrap();
            assert!(
                store
                    .finish_profile_creation(
                        a,
                        creation::Outcome::Created {
                            local: local(),
                            incarnation: [31; 32]
                        }
                    )
                    .is_err()
            );
            let a = store
                .lookup_profile_creation(store.token(), op(219))
                .unwrap();
            store
                .finish_profile_creation(
                    a,
                    creation::Outcome::Created {
                        local: local(),
                        incarnation: [32; 32],
                    },
                )
                .unwrap();
            let a = store
                .observe_profile_creation(store.token(), op(219))
                .unwrap();
            let native = inventory(&store, true);
            store
                .complete_profile_creation(
                    a,
                    creation::Observation {
                        local: local(),
                        incarnation: [32; 32],
                        native,
                    },
                )
                .unwrap();
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}
#[test]
fn local_profile_creation_corrupt_future_records_preserve_mount_evidence() {
    for sql in [
        "UPDATE host_effects SET format_version=2 WHERE kind=8",
        "UPDATE host_effects SET enrollment_epoch=1 WHERE kind=8",
        "UPDATE host_effects SET mapping_revision=0 WHERE kind=8",
        "UPDATE host_effects SET scope_generation=0 WHERE kind=8",
        "UPDATE host_effects SET stage=99 WHERE kind=8",
        "UPDATE host_effects SET target_identity=x'00' WHERE kind=8",
        "UPDATE host_effects SET request=substr(request,1,length(request)-1) WHERE kind=8",
        "UPDATE host_effects SET response=x'00' WHERE kind=8",
        "UPDATE host_effects SET attempt_count=0 WHERE kind=8",
        "UPDATE host_effects SET security_generation=security_generation+1 WHERE kind=8",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        prepare(&mut store, 220);
        created(&mut store, 220);
        store.db.execute_batch(sql).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before);
    }
}
#[test]
fn local_profile_creation_cleanup_waits_for_unknown_and_created_then_retains_offline_model() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 0);
    prepare(&mut store, 211);
    let late = store
        .issue_profile_creation(store.token(), op(211))
        .unwrap();
    store
        .stage_sync_cleanup(store.token(), op(233), op(191), cleanup::Mode::Reconfigure)
        .unwrap();
    cleanup_tests::quiesce(&mut store, op(233));
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), op(233)),
        Err(Error::CleanupPendingNativeEffects)
    ));
    assert!(matches!(
        store.finish_profile_creation(late, creation::Outcome::NotCreated),
        Err(Error::StaleSession)
    ));
    assert!(
        store
            .begin_profile_creation(store.token(), op(212), "Other".into())
            .is_err()
    );
    recover_created(&mut store, 211);
    cleanup_tests::quiesce(&mut store, op(233));
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), op(233)),
        Err(Error::CleanupPendingNativeEffects)
    ));
    let done = complete(&mut store, 211);
    cleanup_tests::quiesce(&mut store, op(233));
    store
        .retire_local_sync_metadata(store.token(), op(233))
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let creation::Start::Existing(old) = store
        .begin_profile_creation(store.token(), op(211), "Work".into())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(old, done);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT display_name FROM profiles WHERE local_id=?",
                [local().as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "Actual native name"
    );
}
#[test]
fn local_profile_creation_rename_delete_and_new_incarnation_share_exact_identity_provenance() {
    use crate::data::{profile_deletion as deletion, profile_rename as rename};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    prepare(&mut store, 211);
    created(&mut store, 211);
    let first = complete(&mut store, 211);
    for identity in [32, 31] {
        let rename::Start::Check(q) = store
            .begin_profile_rename(store.token(), op(212), local(), "Renamed".into())
            .unwrap()
        else {
            panic!()
        };
        let observed = rename::Observation {
            local: local(),
            guid: q.guid().into(),
            incarnation: [identity; 32],
            native: inventory(&store, false),
            unavailable: false,
        };
        let result = store.finish_profile_rename_check(q, Some(observed));
        if identity == 32 {
            assert!(result.is_err())
        } else {
            result.unwrap();
        }
    }
    let a = store.issue_profile_rename(store.token(), op(212)).unwrap();
    let req = a.request().clone();
    store
        .finish_profile_rename(
            a,
            rename::Outcome::Applied {
                local: req.local,
                guid: req.guid,
                incarnation: req.incarnation,
                name: "Renamed".into(),
            },
        )
        .unwrap();
    // Prepare the replacement while the old physical model still exists. Its
    // name guard is repeated after deletion before the sole native dispatch.
    prepare(&mut store, 214);
    let obs = || deletion::Observation::Present {
        local: local(),
        incarnation: [31; 32],
        blockers: deletion::NativeBlockers::default(),
    };
    let a = store
        .begin_local_profile_deletion(store.token(), op(213), &local(), 0)
        .unwrap();
    store.finish_profile_deletion_review(a, obs(), 0).unwrap();
    let deletion::Work::Observe(a) = store
        .issue_profile_deletion(store.token(), op(213), 0)
        .unwrap()
    else {
        panic!()
    };
    let a = store.finish_profile_deletion_check(a, obs(), 0).unwrap();
    store
        .finish_profile_deletion(a, deletion::NativeResult::Deleted, 0)
        .unwrap();
    // A new command and incarnation may reuse the basename; old GUID receipts
    // remain historical and cannot dispatch or rename this replacement.
    prepare(&mut store, 214);
    let a = store
        .issue_profile_creation(store.token(), op(214))
        .unwrap();
    assert!(
        store
            .finish_profile_creation(
                a,
                creation::Outcome::Created {
                    local: local(),
                    incarnation: [31; 32]
                }
            )
            .is_err()
    );
    let a = store
        .lookup_profile_creation(store.token(), op(214))
        .unwrap();
    store
        .finish_profile_creation(
            a,
            creation::Outcome::Created {
                local: local(),
                incarnation: [32; 32],
            },
        )
        .unwrap();
    let a = store
        .observe_profile_creation(store.token(), op(214))
        .unwrap();
    let native = inventory(&store, true);
    let second = store
        .complete_profile_creation(
            a,
            creation::Observation {
                local: local(),
                incarnation: [32; 32],
                native,
            },
        )
        .unwrap();
    assert_ne!(first.request.guid, second.request.guid);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let creation::Start::Existing(old) = store
        .begin_profile_creation(store.token(), op(211), "Work".into())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(old, first);
    assert!(
        store
            .issue_profile_creation(store.token(), op(211))
            .is_err()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT guid FROM profiles WHERE local_id=?",
                [local().as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        second.request.guid
    );
}
#[test]
fn local_profile_creation_registration_then_initial_publication_keeps_native_name_at_zero() {
    use base64::Engine;
    use sync::profiles::register::{CompletionWork, Work};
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
        &page(b"local-create-drained", false, &[]),
    )
    .unwrap();
    store.end_sync_round(store.token(), &h, 0).unwrap();
    let request = prepare(&mut store, 211).request;
    created(&mut store, 211);
    complete(&mut store, 211);
    let a = store
        .begin_profile_registration_review(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let r = a.handle().clone();
    let native = inventory(&store, false);
    let a = store
        .finish_profile_registration_inventory(a, InventoryResult::Observed(native.clone()), 0)
        .unwrap();
    store
        .finish_profile_registration_list(a, 200, br#"[{"profile_uuid":"account-default"}]"#, 0)
        .unwrap();
    let Work::Read(a) = store
        .next_profile_registration_review(store.token(), &r, 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(a.profile().as_str(), "account-default");
    let ark = store
        .open_authorized_ark(store.token(), &proof, &private)
        .unwrap();
    let envelope = profiles::seal(
        &SymmetricKey::from_bytes(&[72; 32]).unwrap(),
        "Default",
        Some(true),
        &ark,
    )
    .unwrap();
    let body=serde_json::to_vec(&serde_json::json!({"profile_uuid":"account-default","profile_key_envelope":base64::engine::general_purpose::STANDARD.encode(envelope)})).unwrap();
    store
        .finish_profile_registration_key(a, 200, &body, &private, 0)
        .unwrap();
    let Work::Eligible(s) = store
        .next_profile_registration_review(store.token(), &r, 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(s.local(), &local());
    let registered = store
        .reserve_profile_registration(s, op(171), &private, 0)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), registered.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Missing, &private)
        .unwrap();
    let a = store
        .issue_key_write(store.token(), registered.key_operation, &proof)
        .unwrap();
    let envelope = a.envelope().to_vec();
    store
        .finish_key_write(a, key_effects::WriteResult::Applied)
        .unwrap();
    let a = store
        .issue_key_read(store.token(), registered.key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(a, key_effects::ReadResult::Envelope(&envelope), &private)
        .unwrap();
    let CompletionWork::Observe(a) = store
        .issue_profile_registration_completion(store.token(), &r, op(171), &private, 0)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_profile_registration_completion(
            a,
            InventoryResult::Observed(native.clone()),
            &private,
            0,
        )
        .unwrap();
    store
        .request_sync(store.token(), 0, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let a = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    store
        .finish_sync_inventory(a, InventoryResult::Observed(native.clone()))
        .unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(b"registered-local", false, &[]),
    )
    .unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let Preparation::ObserveProfiles(a) = store
        .prepare_sync_next(store.token(), &h, op(180), &private)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_profile_inventory(a, InventoryResult::Observed(native))
        .unwrap();
    let p = prepared(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    let snapshot = j
        .artifact
        .record()
        .entries
        .iter()
        .find(|e| e.snapshot.key.identity == registered.profile.as_bytes())
        .unwrap();
    let Some(EntityKind::Profile(value)) =
        PhiEntity::decode(snapshot.snapshot.projection.as_ref().unwrap())
            .unwrap()
            .kind
    else {
        panic!()
    };
    assert_eq!(
        value.name,
        Some(SettingValue::string("Actual native name", 0))
    );
    assert_eq!(
        value.created_at_ms,
        request
            .created_at
            .to_wire_milliseconds(phi_core::timestamp::MillisecondRounding::TowardZero)
            .unwrap()
    );
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    super::complete(&mut store, a, &results(&j, 1, 1));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn local_profile_creation_operation_namespace_and_nochange_receipts_fence_query_and_dispatch() {
    for phase in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let creation::Start::Check(q) = store
            .begin_profile_creation(store.token(), op(211), "Work".into())
            .unwrap()
        else {
            panic!()
        };
        let native = inventory(&store, false);
        let query = if phase > 0 {
            store
                .finish_profile_creation_check(
                    q,
                    Some(creation::Names {
                        native,
                        unavailable: false,
                    }),
                )
                .unwrap();
            None
        } else {
            Some((q, native))
        };
        let r = crate::data::Request {
            store: store.token.store,
            operation: if phase == 2 { op(211) } else { op(212) },
            expected_revision: None,
            command: Command::EditSetting {
                key: phi_core::settings::Key::SelectionTint,
                value: Scalar::Bool(true),
            },
        };
        let before = header(&store.db).unwrap();
        let result = store.execute_at(store.token(), &r, date());
        if phase == 2 {
            assert!(matches!(result, Err(Error::OperationIdConflict)));
            assert_eq!(header(&store.db).unwrap(), before)
        } else {
            result.unwrap();
            let after = header(&store.db).unwrap();
            assert_eq!(after.0, before.0);
            assert!(after.1 > before.1);
            if let Some((q, native)) = query {
                assert!(matches!(
                    store.finish_profile_creation_check(
                        q,
                        Some(creation::Names {
                            native,
                            unavailable: false
                        })
                    ),
                    Err(Error::StaleSession)
                ))
            } else {
                assert!(matches!(
                    store.issue_profile_creation(store.token(), op(211)),
                    Err(Error::StaleSession)
                ))
            }
        }
    }
}

#[test]
fn local_profile_creation_recovery_inventory_is_paged_without_granting_dispatch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for n in 120..146 {
        prepare(&mut store, n);
    }
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let first = store
        .pending_profile_creations(store.token(), None)
        .unwrap();
    assert_eq!(first.operations.len(), 25);
    assert_eq!(first.next, Some(op(144)));
    assert!(
        store
            .issue_profile_creation(store.token(), op(120))
            .is_err()
    );
    let last = store
        .pending_profile_creations(store.token(), first.next)
        .unwrap();
    assert_eq!(last.operations.len(), 1);
    assert_eq!(last.operations[0].request.operation, op(145));
    assert_eq!(last.next, None);
}

#[test]
fn local_profile_creation_late_gone_does_not_block_or_replace_a_newer_model_with_same_basename() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    prepare(&mut store, 211);
    let late = store
        .issue_profile_creation(store.token(), op(211))
        .unwrap();
    // The first physical instance disappeared before its receipt reached Core;
    // a different user command has since created a new physical instance.
    prepare(&mut store, 212);
    created(&mut store, 212);
    let current = complete(&mut store, 212);
    let settled = store
        .finish_profile_creation(
            late,
            creation::Outcome::Gone {
                local: local(),
                incarnation: [30; 32],
            },
        )
        .unwrap();
    assert_eq!(settled.stage, Stage::Gone);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT guid FROM profiles WHERE local_id=?",
                [local().as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        current.request.guid
    );
    assert!(
        store
            .pending_profile_creations(store.token(), None)
            .unwrap()
            .operations
            .is_empty()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let creation::Start::Existing(old) = store
        .begin_profile_creation(store.token(), op(211), "Work".into())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(old, settled);
}
