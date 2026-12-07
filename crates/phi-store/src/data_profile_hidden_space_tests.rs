//! Parent deletion must retain exact child hide history without pretending a
//! physical cascade before 30 days was a retention purge.
use super::*;
use crate::data::space_deletion::{
    Observation as SpaceObservation, Outcome as SpaceOutcome,
    local::{Decision as LocalDecision, Start as LocalStart},
};

fn child_operation() -> OperationId {
    OperationId::from_bytes([244; 16])
}
fn dispatch(store: &mut Store<'_, '_>) -> crate::data::profile_deletion::NativeAttempt {
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_profile_deletion_check(a, observation(7), 0)
        .unwrap()
}
fn hidden_child(store: &mut Store<'_, '_>) {
    hidden_child_with_dormancy(store, false);
}
fn hidden_child_with_dormancy(store: &mut Store<'_, '_>, dormant: bool) {
    ordinary(store);
    if dormant {
        populated::pins(store, true, true);
    }
    store
        .commit_lifecycle(|db| {
            for (id, profile) in [("default-space", "Default"), ("child", "Ordinary")] {
                db.execute(
                    "INSERT INTO spaces VALUES(?,?,?,'#fff','x',0,0,?,?,0,?)",
                    params![
                        id,
                        profile,
                        id,
                        TimestampValue(date()),
                        TimestampValue(date()),
                        header(db)?.0 + 1
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let local = LocalSpaceId::new("child".into()).unwrap();
    let mut create = request(243, "unused");
    create.expected_revision = None;
    create.command = Command::EditRules(phi_core::rules::Request {
        creates: vec![phi_core::rules::Create {
            content: phi_core::rules::Content {
                host: "retained.test".into(),
                path: Some("/".into()),
                ask: true,
            },
            target: phi_core::rules::Target::Space(local.clone()),
            index: None,
        }],
        ..Default::default()
    });
    assert!(matches!(
        store.execute_at(store.token(), &create, date()).unwrap(),
        Outcome::RulesCreated { .. }
    ));
    let LocalStart::Review(a) = store
        .request_local_space_deletion(store.token(), child_operation(), local.clone(), 0)
        .unwrap()
    else {
        panic!()
    };
    let LocalDecision::Dispatch(a) = store
        .finish_local_space_deletion_review(
            a,
            SpaceObservation::Present {
                local,
                importing: false,
            },
            0,
        )
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_local_space_deletion(a, SpaceOutcome::Hidden, 0, date())
        .unwrap();
}

#[test]
fn profile_hidden_space_completed_parent_retains_child_receipt_without_fabricating_retention() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    hidden_child(&mut store);
    let child = store
        .lookup_local_space_deletion(store.token(), child_operation(), 0)
        .unwrap();
    let crate::data::space_deletion::local::Work::Done(child) = child else {
        panic!()
    };
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion(a, NativeResult::Deleted, 0)
        .unwrap();
    assert!(sync::metadata::space_retention::absent(&store.db, "child").unwrap());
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
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let crate::data::space_deletion::local::Work::Done(after) = store
        .lookup_local_space_deletion(store.token(), child_operation(), 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(child, after);
    assert_eq!(
        store
            .sweep_local_space_retention(
                store.token(),
                None,
                phi_core::sync::space_deletion::RETENTION_MS + 1124
            )
            .unwrap()
            .purged,
        0
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn profile_hidden_space_parent_faults_keep_original_shell_rules_or_complete_both_receipts() {
    for dormant in [false, true] {
        for fault in [
            Some(Failure::Row),
            Some(Failure::Sequence),
            Some(Failure::Commit),
            None,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            hidden_child_with_dormancy(&mut store, dormant);
            reserve(&mut store);
            let a = dispatch(&mut store);
            let before = f.scan();
            if fault.is_none() {
                store.db.execute_batch("CREATE TEMP TRIGGER parent_cascade_abort BEFORE DELETE ON profiles BEGIN SELECT RAISE(ABORT,'parent cascade'); END;").unwrap();
            }
            store.failure = fault;
            assert!(
                store
                    .finish_profile_deletion(a, NativeResult::Deleted, 0)
                    .is_err()
            );
            if fault != Some(Failure::Commit) {
                assert_eq!(before, f.scan());
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let work = store
                .issue_profile_deletion(store.token(), operation(), 0)
                .unwrap();
            if fault == Some(Failure::Commit) {
                assert!(matches!(work,Work::Done(ref r) if r.stage==Stage::Completed));
            } else {
                let Work::Lookup(a) = work else { panic!() };
                store
                    .finish_profile_deletion(a, NativeResult::Deleted, 0)
                    .unwrap();
            }
            assert!(sync::metadata::space_retention::absent(&store.db, "child").unwrap());
            assert_eq!(store.db.query_row("SELECT count(*) FROM entity_cursors WHERE kind=5 AND deleted_before_publish=1 AND local_claim IS NULL",[],|r|r.get::<_,i64>(0)).unwrap(),1);
            let pins: Vec<String> = store
                .db
                .prepare("SELECT local_id FROM tab_rows WHERE row_kind=3 ORDER BY local_id")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(
                pins,
                if dormant {
                    vec!["global", "other"]
                } else {
                    vec![]
                }
            );
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}

#[test]
fn profile_hidden_space_review_and_unknown_detect_changed_full_shell_and_rule_evidence() {
    for change in [
        "UPDATE spaces SET name='changed' WHERE local_id='child'",
        "UPDATE url_rules SET host='changed.test' WHERE space_id='child'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        hidden_child(&mut store);
        let a = store
            .begin_local_profile_deletion(store.token(), operation(), &local(), 0)
            .unwrap();
        store
            .commit_lifecycle(|db| {
                db.execute_batch(change)?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            store.finish_profile_deletion_review(a, observation(7), 0),
            Err(Error::StaleSession)
        ));
        reserve(&mut store);
        let _a = dispatch(&mut store);
        store
            .db
            .execute_batch(if change.contains("spaces SET") {
                "UPDATE spaces SET name='corrupted' WHERE local_id='child'"
            } else {
                "UPDATE url_rules SET host='corrupted.test' WHERE space_id='child'"
            })
            .unwrap();
        let before = f.scan();
        drop(store);
        assert!(matches!(
            Store::open(&mut control, &f.path),
            Err(Error::StaleSession | Error::InvalidData)
        ));
        assert_eq!(before, f.scan());
    }
}

#[test]
fn profile_hidden_space_and_pin_wrappers_preserve_survivors_and_exact_unknown_native_lookup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    hidden_child(&mut store);
    populated::pins(&mut store, false, true);
    reserve(&mut store);
    let old = dispatch(&mut store);
    let exact = old.request().clone();
    let body: Vec<u8> = store
        .db
        .query_row("SELECT request FROM host_effects WHERE kind=4", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(body.starts_with(b"phi-profile-space-cascade-v6\0"));
    assert!(
        body.windows(b"phi-profile-pin-cascade-v5\0".len())
            .any(|b| b == b"phi-profile-pin-cascade-v5\0")
    );
    let mut unrelated = request(245, "unrelated");
    unrelated.expected_revision = None;
    store.execute_at(store.token(), &unrelated, date()).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(a.request(), &exact);
    assert!(matches!(
        store.finish_profile_deletion(old, NativeResult::Deleted, 0),
        Err(Error::StaleSession)
    ));
    store
        .finish_profile_deletion(a, NativeResult::Deleted, 0)
        .unwrap();
    assert!(sync::metadata::space_retention::absent(&store.db, "child").unwrap());
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_assets", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        4
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn profile_hidden_space_parent_history_requires_its_exact_child_record_after_completion() {
    for sql in [
        "DELETE FROM host_effects WHERE kind=6",
        "UPDATE host_effects SET response=x'00' WHERE kind=6",
        "UPDATE host_effects SET target_identity=CAST('another-child' AS BLOB) WHERE kind=6",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        hidden_child(&mut store);
        reserve(&mut store);
        let a = dispatch(&mut store);
        store
            .finish_profile_deletion(a, NativeResult::Deleted, 0)
            .unwrap();
        store.db.execute_batch(sql).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(before, f.scan());
    }
}

#[test]
fn profile_hidden_space_pending_parent_freezes_mechanical_order_and_refusal_releases_it() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    hidden_child(&mut store);
    store.commit_lifecycle(|db| {db.execute("UPDATE spaces SET sort_order=99,display_order=99,revision=? WHERE local_id='child'",[header(db)?.0+1])?;Ok(())}).unwrap();
    reserve(&mut store);
    let a = dispatch(&mut store);
    let state = |db: &Connection| {
        db.query_row(
            "SELECT sort_order,display_order,revision FROM spaces WHERE local_id='child'",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .unwrap()
    };
    let before = state(&store.db);
    store
        .commit_lifecycle(sync::metadata::spaces::reference_reorder)
        .unwrap();
    assert_eq!(state(&store.db), before);
    store
        .finish_profile_deletion(a, NativeResult::NotDeleted, 0)
        .unwrap();
    store
        .commit_lifecycle(sync::metadata::spaces::reference_reorder)
        .unwrap();
    assert_ne!(state(&store.db), before);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn profile_hidden_space_unknown_reserves_child_against_offline_retention_then_refusal_releases_it()
{
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    hidden_child(&mut store);
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion(a, NativeResult::Unknown, 0)
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let p = store
        .sweep_local_space_retention(
            store.token(),
            None,
            phi_core::sync::space_deletion::RETENTION_MS + 1124,
        )
        .unwrap();
    assert_eq!((p.purged, p.deferred), (0, 1));
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_profile_deletion(a, NativeResult::NotDeleted, 0)
        .unwrap();
    assert_eq!(
        store
            .sweep_local_space_retention(
                store.token(),
                None,
                phi_core::sync::space_deletion::RETENTION_MS + 1124
            )
            .unwrap()
            .purged,
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
