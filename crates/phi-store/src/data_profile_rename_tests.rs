use super::*;
use crate::data::profile_rename::{self as rename, Stage};
use phi_core::ids::OperationId;
fn op(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
fn local() -> LocalProfileId {
    LocalProfileId::new("Default".into()).unwrap()
}
fn observe(store: &Store<'_, '_>, check: &rename::Check, unavailable: bool) -> rename::Observation {
    let native=store.db.prepare("SELECT local_id,coalesce(display_name,'Local') FROM profiles WHERE availability=0 ORDER BY local_id").unwrap()
        .query_map([],|r|Ok(pairing_review::NativeProfile{id:LocalProfileId::new(r.get(0)?).unwrap(),name:r.get(1)?,device_only:false})).unwrap().map(Result::unwrap).collect();
    rename::Observation {
        local: local(),
        guid: check.guid().into(),
        incarnation: [42; 32],
        native,
        unavailable,
    }
}
fn prepare(store: &mut Store<'_, '_>, n: u8, name: &str) -> rename::Operation {
    let rename::Start::Check(q) = store
        .begin_profile_rename(store.token(), op(n), local(), name.into())
        .unwrap()
    else {
        panic!("new check expected")
    };
    let result = observe(store, &q, false);
    store
        .finish_profile_rename_check_at(q, Some(result), 100)
        .unwrap()
        .unwrap()
}
fn applied(store: &mut Store<'_, '_>, attempt: rename::Attempt, actual: &str) -> rename::Operation {
    let r = attempt.request().clone();
    store
        .finish_profile_rename(
            attempt,
            rename::Outcome::Applied {
                local: r.local,
                guid: r.guid,
                incarnation: r.incarnation,
                name: actual.into(),
            },
        )
        .unwrap()
}
#[test]
fn local_profile_rename_completes_offline_only_after_native_receipt_and_survives_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before: Option<String> = store
        .db
        .query_row(
            "SELECT display_name FROM profiles WHERE local_id='Default'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let e = prepare(&mut store, 201, " \u{200b}Renamed\n");
    assert_eq!(e.request.name, "Renamed");
    assert_eq!(e.stage, Stage::Prepared);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT display_name FROM profiles WHERE local_id='Default'",
                [],
                |r| r.get::<_, Option<String>>(0)
            )
            .unwrap(),
        before
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profile_local_state", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let stamp = store.control.state().unwrap().high_water;
    let a = store.issue_profile_rename(store.token(), op(201)).unwrap();
    assert!(!a.is_lookup());
    let done = applied(&mut store, a, "Renamed (2)");
    assert_eq!(done.stage, Stage::Applied);
    let state: crate::values::MetadataIntentValue = store
        .db
        .query_row(
            "SELECT intent FROM profile_local_state WHERE local_id='Default'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        state
            .0
            .get(phi_core::metadata_intent::Field::Name)
            .unwrap()
            .str(),
        "Renamed"
    );
    assert_eq!(state.0.native_name(), Some("Renamed (2)"));
    assert_eq!(store.control.state().unwrap().high_water, stamp);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let rename::Start::Existing(old) = store
        .begin_profile_rename(store.token(), op(201), local(), "Renamed".into())
        .unwrap()
    else {
        panic!("receipt expected")
    };
    assert_eq!(old, done);
    assert!(matches!(
        store.begin_profile_rename(store.token(), op(201), local(), "Other".into()),
        Err(Error::OperationIdConflict)
    ));
}
#[test]
fn local_profile_rename_unavailable_failed_empty_and_stale_checks_never_reserve_or_write() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for failed in [false, true] {
        let before = (
            header(&store.db).unwrap(),
            store.control.state().unwrap().high_water,
        );
        let rename::Start::Check(q) = store
            .begin_profile_rename(store.token(), op(202), local(), "New".into())
            .unwrap()
        else {
            panic!()
        };
        let result = (!failed).then(|| observe(&store, &q, true));
        assert!(
            store
                .finish_profile_rename_check_at(q, result, 100)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            (
                header(&store.db).unwrap(),
                store.control.state().unwrap().high_water
            ),
            before
        );
    }
    assert!(matches!(
        store.begin_profile_rename(store.token(), op(202), local(), " \u{200b}\n".into()),
        Err(Error::InvalidData)
    ));
    let rename::Start::Check(q) = store
        .begin_profile_rename(store.token(), op(202), local(), "New".into())
        .unwrap()
    else {
        panic!()
    };
    let result = observe(&store, &q, false);
    store.commit_lifecycle(|_| Ok(())).unwrap();
    assert!(matches!(
        store.finish_profile_rename_check_at(q, Some(result), 100),
        Err(Error::StaleSession)
    ));
}
#[test]
fn local_profile_rename_prepared_rechecks_and_unknown_only_looks_up_after_restart() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let e = prepare(&mut store, 203, "New");
    let clock = store.control.state().unwrap().high_water;
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store.issue_profile_rename(store.token(), op(203)),
        Err(Error::StaleSession)
    ));
    let repeated = prepare(&mut store, 203, "New");
    assert_eq!(repeated.request, e.request);
    assert_eq!(store.control.state().unwrap().high_water, clock);
    let a = store.issue_profile_rename(store.token(), op(203)).unwrap();
    let sent = a.request().clone();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(store.issue_profile_rename(store.token(), op(203)).is_err());
    let a = store.lookup_profile_rename(store.token(), op(203)).unwrap();
    assert!(a.is_lookup());
    assert_eq!(*a.request(), sent);
    applied(&mut store, a, "New");
    assert_eq!(store.control.state().unwrap().high_water, clock);
}

fn name_intent(store: &Store<'_, '_>) -> Option<crate::values::MetadataIntentValue> {
    store
        .db
        .query_row(
            "SELECT intent FROM profile_local_state WHERE local_id='Default'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
        .flatten()
}
fn raw_name(store: &Store<'_, '_>) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT display_name FROM profiles WHERE local_id='Default'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn wire_name(bytes: &[u8]) -> SettingValue {
    let Some(EntityKind::Profile(p)) = PhiEntity::decode(bytes).unwrap().kind else {
        panic!("Profile expected")
    };
    p.name.unwrap()
}
#[test]
fn local_profile_rename_publishes_account_intent_and_exact_ack_preserves_a_newer_native_edit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 0);
    prepare(&mut store, 201, "First");
    let a = store.issue_profile_rename(store.token(), op(201)).unwrap();
    applied(&mut store, a, "First (2)");
    let a = issue(&mut store, &h, &private, 210);
    let sent = retained(&store, 210);
    let snapshot = &sent.artifact.record().entries[0].snapshot;
    assert_eq!(
        wire_name(snapshot.projection.as_deref().unwrap()).str(),
        "First"
    );
    prepare(&mut store, 202, "Later");
    let native = store.issue_profile_rename(store.token(), op(202)).unwrap();
    applied(&mut store, native, "Later");
    let latest = name_intent(&store).unwrap();
    complete(&mut store, a, &results(&sent, 1, 2));
    assert_eq!(name_intent(&store).unwrap(), latest);
    assert_eq!(raw_name(&store).as_deref(), Some("Later"));
    let h = profile_convergence::round(&mut store, &private, &proof, &[]);
    let a = issue(&mut store, &h, &private, 211);
    let sent = retained(&store, 211);
    assert_eq!(
        wire_name(
            sent.artifact.record().entries[0]
                .snapshot
                .projection
                .as_deref()
                .unwrap()
        )
        .str(),
        "Later"
    );
    complete(&mut store, a, &results(&sent, 1, 3));
    assert!(name_intent(&store).is_none());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn local_profile_rename_late_newer_remote_name_waits_for_a_separate_native_correction() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 0);
    prepare(&mut store, 201, "Local edit");
    let a = store.issue_profile_rename(store.token(), op(201)).unwrap();
    let h = begin(&mut store, &private, &proof);
    let newer = store.control.state().unwrap().high_water + 1000;
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"newer",
            false,
            &[arrival(
                2,
                &profile("account-default", "Newer remote", newer),
            )],
        ),
    )
    .unwrap();
    applied(&mut store, a, "Local edit");
    assert_eq!(raw_name(&store).as_deref(), Some("Local edit"));
    let pending: Vec<u8> = store
        .db
        .query_row(
            "SELECT pending_inbound FROM entity_cursors WHERE kind=6",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(wire_name(&pending).str(), "Newer remote");
    assert!(name_intent(&store).is_some());
    let effect = op(202);
    store
        .prepare_sync_profile_name(
            store.token(),
            &h,
            effect,
            phi_core::ids::ProfileUuid::new("account-default".into()).unwrap(),
        )
        .unwrap();
    let a = store
        .issue_sync_profile_name(store.token(), &h, effect)
        .unwrap();
    store
        .finish_sync_profile_name(
            a,
            sync::metadata::names::Outcome::Applied {
                local: local(),
                name: "Newer remote (2)".into(),
            },
        )
        .unwrap();
    assert!(name_intent(&store).is_none());
    assert_eq!(raw_name(&store).as_deref(), Some("Newer remote (2)"));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn local_profile_rename_does_not_rewrite_an_uncertain_initial_create_or_its_origin() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"empty", false, &[])).unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let Preparation::ObserveProfiles(a) = store
        .prepare_sync_next(store.token(), &h, op(210), &private)
        .unwrap()
    else {
        panic!("inventory expected")
    };
    store
        .finish_sync_profile_inventory(
            a,
            pairing_review::InventoryResult::Observed(vec![pairing_review::NativeProfile {
                id: local(),
                name: "Local".into(),
                device_only: false,
            }]),
        )
        .unwrap();
    let a = issue(&mut store, &h, &private, 210);
    let old = retained(&store, 210);
    let origin = old.artifact.record().entries[0]
        .snapshot
        .projection
        .clone()
        .unwrap();
    prepare(&mut store, 201, "Offline change");
    let native = store.issue_profile_rename(store.token(), op(201)).unwrap();
    applied(&mut store, native, "Offline change");
    let seed: crate::values::MetadataSeedValue = store
        .db
        .query_row("SELECT projection_seed FROM profile_local_state", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(seed.0.payload(), origin);
    assert_eq!(
        retained(&store, 210).artifact.request().body(),
        old.artifact.request().body()
    );
    drop(a);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(name_intent(&store).is_some());
    // New round recovers the exact transport before publishing the newer edit.
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"restart", false, &[])).unwrap();
    let p = prepared(&mut store, &h, &private, 210);
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    assert_eq!(
        retained(&store, 210).artifact.request().body(),
        old.artifact.request().body()
    );
    complete(&mut store, a, &results(&old, 1, 1));
    assert!(name_intent(&store).is_some());
    let a = issue(&mut store, &h, &private, 211);
    let new = retained(&store, 211);
    assert_eq!(
        wire_name(
            new.artifact.record().entries[0]
                .snapshot
                .projection
                .as_deref()
                .unwrap()
        )
        .str(),
        "Offline change"
    );
    complete(&mut store, a, &results(&new, 1, 2));
    assert!(name_intent(&store).is_none());
}
#[test]
fn local_profile_rename_transaction_failures_preserve_exact_prepared_unknown_and_applied_states() {
    for phase in 0..3 {
        for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let before = raw_name(&store);
            let old_clock = store.control.state().unwrap().high_water;
            let result = if phase == 0 {
                let rename::Start::Check(q) = store
                    .begin_profile_rename(store.token(), op(201), local(), "New".into())
                    .unwrap()
                else {
                    panic!()
                };
                let observed = observe(&store, &q, false);
                store.failure = Some(failure);
                store
                    .finish_profile_rename_check_at(q, Some(observed), 100)
                    .map(|_| ())
            } else {
                prepare(&mut store, 201, "New");
                if phase == 1 {
                    store.failure = Some(failure);
                    store
                        .issue_profile_rename(store.token(), op(201))
                        .map(|_| ())
                } else {
                    let a = store.issue_profile_rename(store.token(), op(201)).unwrap();
                    let r = a.request().clone();
                    store.failure = Some(failure);
                    store
                        .finish_profile_rename(
                            a,
                            rename::Outcome::Applied {
                                local: r.local,
                                guid: r.guid,
                                incarnation: r.incarnation,
                                name: "New".into(),
                            },
                        )
                        .map(|_| ())
                }
            };
            assert!(result.is_err(), "phase {phase} {failure:?}");
            let clock = store.control.state().unwrap().high_water;
            assert!(clock > old_clock);
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if phase == 2 && failure == Failure::Commit {
                assert_eq!(raw_name(&store).as_deref(), Some("New"));
                assert!(name_intent(&store).is_some());
            } else {
                assert_eq!(raw_name(&store), before);
                assert!(name_intent(&store).is_none());
            }
            if phase == 0 && failure != Failure::Commit {
                assert_eq!(
                    store
                        .db
                        .query_row("SELECT count(*) FROM host_effects WHERE kind=7", [], |r| {
                            r.get::<_, i64>(0)
                        })
                        .unwrap(),
                    0
                );
            } else if phase == 2 || (phase == 1 && failure == Failure::Commit) {
                if !(phase == 2 && failure == Failure::Commit) {
                    let a = store.lookup_profile_rename(store.token(), op(201)).unwrap();
                    applied(&mut store, a, "New");
                }
            } else {
                prepare(&mut store, 201, "New");
                let a = store.issue_profile_rename(store.token(), op(201)).unwrap();
                applied(&mut store, a, "New");
            }
            assert_eq!(store.control.state().unwrap().high_water, clock);
        }
    }
}

#[test]
fn local_profile_rename_noop_wrong_identity_and_late_receipts_cannot_author_an_edit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = (
        header(&store.db).unwrap(),
        store.control.state().unwrap().high_water,
    );
    let rename::Start::Check(q) = store
        .begin_profile_rename(store.token(), op(201), local(), " Local ".into())
        .unwrap()
    else {
        panic!()
    };
    let observed = observe(&store, &q, false);
    let nochange = store
        .finish_profile_rename_check_at(q, Some(observed), 100)
        .unwrap()
        .unwrap();
    assert_eq!(nochange.stage, Stage::Unchanged);
    assert_eq!(store.control.state().unwrap().high_water, before.1);
    assert!(name_intent(&store).is_none());
    assert!(store.issue_profile_rename(store.token(), op(201)).is_err());
    assert!(
        matches!(store.begin_profile_rename(store.token(),op(201),local(),"Local".into()).unwrap(),rename::Start::Existing(ref r) if *r==nochange)
    );
    prepare(&mut store, 203, "New");
    let late = store.issue_profile_rename(store.token(), op(203)).unwrap();
    let fresh = store.lookup_profile_rename(store.token(), op(203)).unwrap();
    assert!(matches!(
        store.finish_profile_rename(late, rename::Outcome::Refused),
        Err(Error::StaleSession)
    ));
    let r = fresh.request().clone();
    assert!(matches!(
        store.finish_profile_rename(
            fresh,
            rename::Outcome::Applied {
                local: r.local,
                guid: r.guid,
                incarnation: [43; 32],
                name: "New".into()
            }
        ),
        Err(Error::InvalidData)
    ));
    assert!(name_intent(&store).is_none());
    let a = store.lookup_profile_rename(store.token(), op(203)).unwrap();
    assert_eq!(
        store
            .finish_profile_rename(a, rename::Outcome::Unresolved)
            .unwrap()
            .stage,
        Stage::Unknown
    );
    assert!(matches!(
        store.begin_profile_rename(store.token(), op(202), local(), "Another".into()),
        Err(Error::Busy)
    ));
    let a = store.lookup_profile_rename(store.token(), op(203)).unwrap();
    assert_eq!(
        store
            .finish_profile_rename(a, rename::Outcome::Refused)
            .unwrap()
            .stage,
        Stage::Refused
    );
    assert!(name_intent(&store).is_none());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn local_profile_rename_cleanup_waits_for_native_receipt_and_retains_offline_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 0);
    prepare(&mut store, 201, "Local edit");
    let late = store.issue_profile_rename(store.token(), op(201)).unwrap();
    store
        .stage_sync_cleanup(store.token(), op(233), op(191), cleanup::Mode::Reconfigure)
        .unwrap();
    cleanup_tests::quiesce(&mut store, op(233));
    assert!(matches!(
        store.retire_local_sync_metadata(store.token(), op(233)),
        Err(Error::CleanupPendingNativeEffects)
    ));
    assert!(matches!(
        store.finish_profile_rename(late, rename::Outcome::Refused),
        Err(Error::StaleSession)
    ));
    let a = store.lookup_profile_rename(store.token(), op(201)).unwrap();
    let done = applied(&mut store, a, "Local edit (2)");
    let before = name_intent(&store).unwrap();
    cleanup_tests::quiesce(&mut store, op(233));
    store
        .retire_local_sync_metadata(store.token(), op(233))
        .unwrap();
    assert_eq!(name_intent(&store).unwrap(), before);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM profile_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let rename::Start::Existing(old) = store
        .begin_profile_rename(store.token(), op(201), local(), "Local edit".into())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(old, done);
    let e = profile_content::initial_projection(
        &store.db,
        "Default",
        "new-account",
        "Local edit (2)",
        0,
    )
    .unwrap();
    assert_eq!(wire_name(&e.encode()).str(), "Local edit");
    assert_eq!(
        wire_name(&e.encode()).updated_at_ms,
        before
            .0
            .get(phi_core::metadata_intent::Field::Name)
            .unwrap()
            .updated_at_ms
    );
}
#[test]
fn local_profile_rename_sql_abort_after_raw_name_write_rolls_back_intent_and_receipt_together() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    prepare(&mut store, 201, "New");
    let a = store.issue_profile_rename(store.token(), op(201)).unwrap();
    let r = a.request().clone();
    let before = raw_name(&store);
    store.db.execute_batch("CREATE TEMP TRIGGER refuse_profile_intent BEFORE INSERT ON profile_local_state BEGIN SELECT RAISE(ABORT,'synthetic intent write failure'); END").unwrap();
    assert!(
        store
            .finish_profile_rename(
                a,
                rename::Outcome::Applied {
                    local: r.local,
                    guid: r.guid,
                    incarnation: r.incarnation,
                    name: "New".into()
                }
            )
            .is_err()
    );
    assert_eq!(raw_name(&store), before);
    assert!(name_intent(&store).is_none());
    store
        .db
        .execute_batch("DROP TRIGGER refuse_profile_intent")
        .unwrap();
    let a = store.lookup_profile_rename(store.token(), op(201)).unwrap();
    applied(&mut store, a, "New");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn local_profile_rename_corrupt_or_future_records_refuse_mount_without_erasing_evidence() {
    for sql in [
        "UPDATE host_effects SET format_version=2 WHERE kind=7",
        "UPDATE host_effects SET enrollment_epoch=1 WHERE kind=7",
        "UPDATE host_effects SET mapping_revision=0 WHERE kind=7",
        "UPDATE host_effects SET target_identity=CAST('other' AS BLOB) WHERE kind=7",
        "UPDATE host_effects SET request=substr(request,1,length(request)-1) WHERE kind=7",
        "UPDATE host_effects SET response=x'00' WHERE kind=7",
        "UPDATE host_effects SET attempt_count=1 WHERE kind=7",
        "UPDATE host_effects SET security_generation=security_generation+1 WHERE kind=7",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        prepare(&mut store, 201, "New");
        store.db.execute_batch(sql).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        let after = f.scan();
        assert_eq!(after, before);
    }
}

#[test]
fn local_profile_rename_operation_namespace_and_nochange_receipts_fence_query_and_dispatch() {
    for phase in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let rename::Start::Check(q) = store
            .begin_profile_rename(store.token(), op(201), local(), "New".into())
            .unwrap()
        else {
            panic!()
        };
        let observed = observe(&store, &q, false);
        let query = if phase > 0 {
            store
                .finish_profile_rename_check_at(q, Some(observed), 100)
                .unwrap();
            None
        } else {
            Some((q, observed))
        };
        let r = crate::data::Request {
            store: store.token.store,
            operation: if phase == 2 { op(201) } else { op(202) },
            expected_revision: None,
            command: Command::EditSetting {
                key: phi_core::settings::Key::SelectionTint,
                value: Scalar::Bool(true),
            },
        };
        let before = header(&store.db).unwrap();
        let outcome = store.execute_at(store.token(), &r, date());
        if phase == 2 {
            assert!(matches!(outcome, Err(Error::OperationIdConflict)));
            assert_eq!(header(&store.db).unwrap(), before);
        } else {
            outcome.unwrap();
            let after = header(&store.db).unwrap();
            assert_eq!(after.0, before.0);
            assert!(after.1 > before.1);
            if let Some((q, observed)) = query {
                assert!(matches!(
                    store.finish_profile_rename_check_at(q, Some(observed), 100),
                    Err(Error::StaleSession)
                ));
            } else {
                assert!(matches!(
                    store.issue_profile_rename(store.token(), op(201)),
                    Err(Error::StaleSession)
                ));
            }
        }
        assert!(name_intent(&store).is_none());
    }
}
#[test]
fn local_profile_rename_retains_unknown_name_bytes_and_refuses_a_losing_saturated_clock_edit() {
    for saturated in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let mut entity = PhiEntity::decode(&profile(
            "account-default",
            "Old",
            if saturated { i64::MAX } else { 9000 },
        ))
        .unwrap();
        let Some(EntityKind::Profile(p)) = &mut entity.kind else {
            panic!()
        };
        p.name.as_mut().unwrap().unknown = vec![0x78, 9];
        finish(
            &mut store,
            &h,
            &private,
            &page(b"name-unknowns", false, &[arrival(1, &entity.encode())]),
        )
        .unwrap();
        // A shorter value loses the frozen encoded-value comparison at MAX.
        let desired = if saturated { "A" } else { "New" };
        let rename::Start::Check(q) = store
            .begin_profile_rename(store.token(), op(201), local(), desired.into())
            .unwrap()
        else {
            panic!()
        };
        let observed = observe(&store, &q, false);
        let result = store.finish_profile_rename_check_at(q, Some(observed), 100);
        if saturated {
            assert!(matches!(result, Err(Error::Exhausted)));
            assert_eq!(
                store
                    .db
                    .query_row("SELECT count(*) FROM host_effects WHERE kind=7", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .unwrap(),
                0
            );
        } else {
            result.unwrap();
            let a = store.issue_profile_rename(store.token(), op(201)).unwrap();
            applied(&mut store, a, "New");
            let intent = name_intent(&store).unwrap();
            let name = intent
                .0
                .get(phi_core::metadata_intent::Field::Name)
                .unwrap();
            assert_eq!(name.unknown, vec![0x78, 9]);
            assert!(name.updated_at_ms > 9000);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn local_profile_rename_late_empty_account_winner_retires_obsolete_intent_without_erasing_native_name()
 {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 0);
    prepare(&mut store, 201, "Local edit");
    let a = store.issue_profile_rename(store.token(), op(201)).unwrap();
    let newer = store.control.state().unwrap().high_water + 1000;
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"empty-name",
            false,
            &[arrival(2, &profile("account-default", "", newer))],
        ),
    )
    .unwrap();
    applied(&mut store, a, "Local edit");
    assert!(name_intent(&store).is_none());
    assert_eq!(raw_name(&store).as_deref(), Some("Local edit"));
    let (pending, reconciled): (Option<Vec<u8>>, Vec<u8>) = store
        .db
        .query_row(
            "SELECT pending_inbound,reconciled_payload FROM entity_cursors WHERE kind=6",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(pending.is_none());
    assert_eq!(wire_name(&reconciled).str(), "");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
#[test]
fn local_profile_rename_listing_reads_only_open_records_in_bounded_pages() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let listed = |store: &Store<'_, '_>, after: Option<OperationId>| {
        let page = store.pending_profile_renames(store.token(), after).unwrap();
        let operations: Vec<(u8, Stage)> = page
            .operations
            .iter()
            .map(|o| (o.request.operation.as_bytes()[0], o.stage))
            .collect();
        (operations, page.next.map(|n| n.as_bytes()[0]))
    };
    assert_eq!(listed(&store, None), (vec![], None));
    // A terminal no-op and a terminal applied rename are not open.
    // The observation names the Profile as the store does ("Local").
    let current = raw_name(&store).unwrap_or_else(|| "Local".into());
    let unchanged = prepare(&mut store, 1, &current);
    assert_eq!(unchanged.stage, Stage::Unchanged);
    prepare(&mut store, 2, "Done");
    let a = store.issue_profile_rename(store.token(), op(2)).unwrap();
    applied(&mut store, a, "Done");
    assert_eq!(listed(&store, None), (vec![], None));
    // 25 prepared renames and one dispatched rename: two pages. A dispatched
    // rename makes the Profile busy for a new one, so it comes last.
    for n in 10..35 {
        assert_eq!(prepare(&mut store, n, "Later").stage, Stage::Prepared);
    }
    prepare(&mut store, 3, "Sent");
    store.issue_profile_rename(store.token(), op(3)).unwrap();
    assert!(matches!(
        store.begin_profile_rename(store.token(), op(40), local(), "More".into()),
        Err(Error::Busy)
    ));
    let before = (
        header(&store.db).unwrap(),
        store.control.state().unwrap().high_water,
    );
    let (first, next) = listed(&store, None);
    assert_eq!(first.len(), 25);
    assert_eq!(first[0], (3, Stage::Unknown));
    assert!(
        first[1..]
            .iter()
            .all(|(_, stage)| *stage == Stage::Prepared)
    );
    assert_eq!(next, Some(33));
    let (second, next) = listed(&store, Some(op(33)));
    assert_eq!((second, next), (vec![(34, Stage::Prepared)], None));
    // Listing writes nothing and survives a restart.
    assert_eq!(
        (
            header(&store.db).unwrap(),
            store.control.state().unwrap().high_water
        ),
        before
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(listed(&store, None).0[0], (3, Stage::Unknown));
}
