use super::*;
use crate::data::space_deletion::{
    Outcome as NativeOutcome, Stage,
    local::{Decision, Operation, Start, Work},
};
use phi_core::sync::space_deletion::RETENTION_MS;
#[path = "data_local_space_retirement_tests.rs"]
mod retirement;

#[test]
fn local_space_delete_after_completed_cleanup_is_new_offline_work_not_retired_history() {
    use crate::data::cleanup::{Artifact, ArtifactResult, ArtifactState};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = pairing_completion_tests::prepared(&mut store);
    store
        .complete_pairing(store.token(), op(229), &private)
        .unwrap();
    let cleanup = op(233);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            op(191),
            crate::data::cleanup::Mode::Reconfigure,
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
    seed(&mut store, &["default-space", "other"]);
    let a = issue(&mut store, 201, "default-space");
    assert!(a.request().space.is_none());
    store
        .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1124)
            .unwrap()
            .purged,
        1
    );
    assert!(sync::metadata::space_retention::absent(&store.db, "default-space").unwrap());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn local_space_delete_nonzero_unpaired_epoch_does_not_grant_reserved_account_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let _private = pairing_completion_tests::prepared(&mut store);
    // Synthetic unpaired reset state: an epoch counter alone is no enrollment.
    store
        .db
        .execute(
            "INSERT INTO sync_state VALUES(1,NULL,NULL,1,1,NULL,0,0,0,0,0,NULL,1)",
            [],
        )
        .unwrap();
    seed(&mut store, &["default-space", "other"]);
    assert!(
        sync::read_state(&store.db)
            .unwrap()
            .is_some_and(|s| s.enrollment_epoch > 0 && s.enrollment_token.is_none())
    );
    let a = issue(&mut store, 201, "default-space");
    assert!(a.request().space.is_none());
    store
        .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn local_space_delete_offline_retention_keeps_unknown_and_purges_completed_receipt_atomically() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    seed(&mut store, &["default-space", "other"]);
    select(&mut store, 200, "default-space");
    let a = issue(&mut store, 201, "default-space");
    assert_eq!(
        store
            .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1124)
            .unwrap()
            .purged,
        0
    );
    store
        .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
        .unwrap();
    assert_eq!(
        store
            .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1123)
            .unwrap()
            .purged,
        0
    );
    assert_eq!(
        store
            .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1124)
            .unwrap()
            .purged,
        1
    );
    assert!(sync::metadata::space_retention::absent(&store.db, "default-space").unwrap());
    assert_eq!(
        store.current_default_space(store.token()).unwrap(),
        space("other")
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .lookup_local_space_deletion(store.token(), op(201), 0)
            .unwrap(),
        Work::Done(Operation {
            stage: Stage::Applied,
            ..
        })
    ));
    assert_eq!(
        store
            .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1125)
            .unwrap()
            .purged,
        0
    );
}

#[test]
fn local_space_delete_offline_retention_failure_preserves_hidden_shell_and_original_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    seed(&mut store, &["default-space", "other"]);
    let a = issue(&mut store, 201, "default-space");
    store
        .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
        .unwrap();
    store.db.execute_batch("CREATE TEMP TRIGGER reject_space_retention BEFORE DELETE ON spaces BEGIN SELECT RAISE(ABORT,'retention fault'); END;").unwrap();
    assert!(
        store
            .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1124)
            .is_err()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT format_version FROM host_effects WHERE kind=6",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(!sync::metadata::space_retention::absent(&store.db, "default-space").unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1124)
            .unwrap()
            .purged,
        1
    );
}

fn space(id: &str) -> LocalSpaceId {
    LocalSpaceId::new(id.into()).unwrap()
}
fn op(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
fn seed(store: &mut Store<'_, '_>, ids: &[&str]) {
    store
        .commit_lifecycle(|db| {
            for (i, id) in ids.iter().enumerate() {
                db.execute(
                    "INSERT INTO spaces VALUES(?,'Default',?,'#fff','circle',?,?,?, ?,0,?)",
                    params![
                        id,
                        id,
                        i as i64,
                        i as i64,
                        TimestampValue(date()),
                        TimestampValue(date()),
                        header(db)?.0 + 1
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
}
fn select(store: &mut Store<'_, '_>, n: u8, id: &str) {
    let request = Request {
        store: store.token().store,
        operation: op(n),
        expected_revision: None,
        command: Command::SetDefaultSpace(space(id)),
    };
    store.execute_at(store.token(), &request, date()).unwrap();
}
fn issue(
    store: &mut Store<'_, '_>,
    n: u8,
    id: &str,
) -> crate::data::space_deletion::local::Attempt {
    let Start::Review(a) = store
        .request_local_space_deletion(store.token(), op(n), space(id), 0)
        .unwrap()
    else {
        panic!("new review")
    };
    let observation = crate::data::space_deletion::Observation::Present {
        local: space(id),
        importing: false,
    };
    let Decision::Dispatch(a) = store
        .finish_local_space_deletion_review(a, observation, 0)
        .unwrap()
    else {
        panic!("eligible")
    };
    a
}

#[test]
fn local_space_delete_unknown_reopens_lookup_only_and_hands_off_role_with_cascade() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    seed(&mut store, &["default-space", "other"]);
    select(&mut store, 200, "default-space");
    let a = issue(&mut store, 201, "default-space");
    let exact = a.request().clone();
    assert!(!a.is_lookup());
    assert!(!space_deletion::writable(&store.db, "default-space").unwrap());
    assert_eq!(
        store
            .finish_local_space_deletion(a, NativeOutcome::Unknown, 0, date())
            .unwrap()
            .stage,
        Stage::Unknown
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .lookup_local_space_deletion(store.token(), op(201), 0)
        .unwrap()
    else {
        panic!("lookup")
    };
    assert_eq!(a.request(), &exact);
    assert!(a.is_lookup());
    let receipt = store
        .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
        .unwrap();
    assert_eq!(receipt.stage, Stage::Applied);
    assert_eq!(
        store.current_default_space(store.token()).unwrap(),
        space("other")
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM bookmark_roots", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    // A hidden relational shell preserves deleted rule targets until retention;
    // it is not a selectable or writable Space.
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT visibility FROM spaces WHERE local_id='default-space'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(matches!(
        store
            .request_local_space_deletion(store.token(), op(201), space("default-space"), 0)
            .unwrap(),
        Start::Existing(_)
    ));
    assert!(matches!(
        store.request_local_space_deletion(store.token(), op(201), space("other"), 0),
        Err(Error::OperationIdConflict)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store
            .lookup_local_space_deletion(store.token(), op(201), 0)
            .unwrap(),
        Work::Done(_)
    ));
}

#[test]
fn local_space_delete_reserves_last_user_and_preserves_a_newer_explicit_role() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    seed(&mut store, &["a-space", "b-space", "c-space"]);
    select(&mut store, 200, "a-space");
    let a = issue(&mut store, 201, "a-space");
    let b = issue(&mut store, 202, "b-space");
    let Start::Review(review) = store
        .request_local_space_deletion(store.token(), op(203), space("c-space"), 0)
        .unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        store
            .finish_local_space_deletion_review(
                review,
                space_deletion::Observation::Present {
                    local: space("c-space"),
                    importing: false
                },
                0
            )
            .unwrap(),
        Decision::LastUserSpace
    ));
    select(&mut store, 204, "c-space");
    store
        .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
        .unwrap();
    assert_eq!(
        store.current_default_space(store.token()).unwrap(),
        space("c-space")
    );
    store
        .finish_local_space_deletion(b, NativeOutcome::NotHidden, 0, date())
        .unwrap();
    assert!(space_deletion::writable(&store.db, "b-space").unwrap());
    let b = issue(&mut store, 205, "b-space");
    store
        .finish_local_space_deletion(b, NativeOutcome::Hidden, 0, date())
        .unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn local_space_delete_completion_faults_keep_whole_original_or_completed_state() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        seed(&mut store, &["default-space", "other"]);
        select(&mut store, 200, "default-space");
        let a = issue(&mut store, 201, "default-space");
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store
                .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
                .is_err(),
            "{failure:?}"
        );
        if failure != Failure::Commit {
            assert_eq!(before, f.scan());
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let work = store
            .lookup_local_space_deletion(store.token(), op(201), 0)
            .unwrap();
        if failure == Failure::Commit {
            assert!(matches!(
                work,
                Work::Done(Operation {
                    stage: Stage::Applied,
                    ..
                })
            ));
            assert_eq!(
                store.current_default_space(store.token()).unwrap(),
                space("other")
            );
            continue;
        }
        let Work::Lookup(a) = work else { panic!() };
        assert_eq!(
            store.current_default_space(store.token()).unwrap(),
            space("default-space")
        );
        store
            .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
            .unwrap();
        assert_eq!(
            store.current_default_space(store.token()).unwrap(),
            space("other")
        );
    }
}

#[test]
fn local_space_delete_review_is_fresh_exact_and_import_gated_without_durable_dispatch() {
    for mode in ["import", "wrong", "stale", "expired", "unavailable"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        seed(&mut store, &["first", "second"]);
        let Start::Review(a) = store
            .request_local_space_deletion(store.token(), op(201), space("first"), 0)
            .unwrap()
        else {
            panic!()
        };
        if mode == "stale" {
            select(&mut store, 202, "second");
        }
        let before = f.scan();
        let observation = if mode == "unavailable" {
            space_deletion::Observation::Unavailable
        } else {
            space_deletion::Observation::Present {
                local: space(if mode == "wrong" { "second" } else { "first" }),
                importing: mode == "import",
            }
        };
        let result = store.finish_local_space_deletion_review(
            a,
            observation,
            if mode == "expired" { 120000 } else { 0 },
        );
        if mode == "import" {
            assert!(matches!(result, Ok(Decision::Importing)))
        } else {
            assert!(result.is_err(), "{mode}")
        }
        assert_eq!(before, f.scan());
    }
}

#[test]
fn local_space_delete_superseded_lookup_and_old_mount_cannot_complete_or_redispatch() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    seed(&mut store, &["first", "second"]);
    let a = issue(&mut store, 201, "first");
    let Work::Lookup(b) = store
        .lookup_local_space_deletion(store.token(), op(201), 0)
        .unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        store.finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date()),
        Err(Error::StaleSession)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert!(matches!(
        store.finish_local_space_deletion(b, NativeOutcome::Hidden, 0, date()),
        Err(Error::StaleSession)
    ));
    let Work::Lookup(b) = store
        .lookup_local_space_deletion(store.token(), op(201), 0)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_local_space_deletion(b, NativeOutcome::NotHidden, 0, date())
        .unwrap();
    assert!(space_deletion::writable(&store.db, "first").unwrap());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT attempt_count FROM host_effects WHERE kind=6",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
}

#[test]
fn local_space_delete_corrupt_receipt_or_changed_incarnation_refuses_mount_without_repair() {
    for sql in [
        "UPDATE host_effects SET response=X'00' WHERE kind=6",
        "UPDATE host_effects SET attempt_count=2 WHERE kind=6",
        "UPDATE host_effects SET target_identity=X'61' WHERE kind=6",
        "UPDATE spaces SET profile_id='Other' WHERE local_id='first'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        seed(&mut store, &["first", "second"]);
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "INSERT INTO profiles VALUES('Other','other',NULL,NULL,NULL,0,0,0)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let _a = issue(&mut store, 201, "first");
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(before, f.scan());
    }
}

#[test]
fn local_space_delete_real_sql_abort_rolls_back_role_root_removal_and_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    seed(&mut store, &["default-space", "other"]);
    select(&mut store, 200, "default-space");
    let a = issue(&mut store, 201, "default-space");
    let before = f.scan();
    store.db.execute_batch("CREATE TEMP TRIGGER refuse_space_cascade BEFORE DELETE ON tab_rows BEGIN SELECT RAISE(ABORT,'synthetic local deletion failure'); END").unwrap();
    assert!(
        store
            .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
            .is_err()
    );
    assert_eq!(before, f.scan());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .lookup_local_space_deletion(store.token(), op(201), 0)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
        .unwrap();
}

#[test]
fn local_space_delete_agent_cleanup_is_not_last_user_deletion_and_incognito_is_host_only() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    seed(
        &mut store,
        &["agent", "incognito-space", "space.incognito.2"],
    );
    store.commit_lifecycle(|db|{db.execute("UPDATE spaces SET color_hex='#5856D6',icon_name='emoji:1F916' WHERE local_id='agent'",[])?;Ok(())}).unwrap();
    for id in ["incognito-space", "space.incognito.2"] {
        assert!(
            store
                .request_local_space_deletion(store.token(), op(201), space(id), 0)
                .is_err()
        );
    }
    let a = issue(&mut store, 201, "agent");
    store
        .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
        .unwrap();
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn local_space_delete_reuses_pin_tuple_history_for_published_unclaimed_and_unmapped_children() {
    for state in 0..3 {
        let f = super::pins::cursors::established(3, true);
        let db = f.connection();
        if state > 0 {
            db.execute("DELETE FROM entity_cursors WHERE kind=4", [])
                .unwrap();
        }
        if state == 2 {
            db.execute("DELETE FROM space_mappings", []).unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        seed(&mut store, &["default-space", "other"]);
        let a = issue(&mut store, 201, "default-space");
        store
            .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
            .unwrap();
        let flags=store.db.prepare("SELECT pending_delete,deleted_before_publish,local_claim FROM entity_cursors WHERE kind=4").unwrap().query_map([],|r|Ok((r.get::<_,bool>(0)?,r.get::<_,bool>(1)?,r.get::<_,Option<String>>(2)?))).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
        assert_eq!(
            flags,
            if state == 2 {
                vec![]
            } else {
                vec![(state == 0, state == 1, None); 2]
            }
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=24",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            if state == 2 { 0 } else { 2 }
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
