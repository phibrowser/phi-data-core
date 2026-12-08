use super::*;
use phi_core::{ids::Generation, pins::Owner};

pub(in crate::data::tests) fn pins(store: &mut Store<'_, '_>, dormant: bool, reciprocal: bool) {
    let time = TimestampValue(date());
    store.commit_lifecycle(|db| {
        let scope = if dormant { 2 } else { 1 };
        fixture_pin_scope(db, scope)?;
        for (id, profile, owner, partner) in [
            ("target-a",Some("Ordinary"),1,Some("target-b")),
            ("target-b",Some("Ordinary"),1,reciprocal.then_some("target-a")),
            ("other",Some("Default"),1,None),
            ("global",None,0,None),
        ] {
            db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision,split_partner) VALUES(?,3,1,?,'https://pin.test/',0,?,?,0,'',0,0,0,?,?,?,?,?,?,?)",params![id,id,time,time,profile,id.as_bytes(),dormant && profile==Some("Ordinary"),owner,profile.unwrap_or(""),header(db)?.0+1,partner])?;
            for pane in 0..2 { db.execute("INSERT INTO tab_assets VALUES(?,?,0,x'00ff0134',NULL,NULL)",params![id,pane])?; }
        }
        Ok(())
    }).unwrap();
    validate_local_subset(&store.db).unwrap();
}
fn dispatch(store: &mut Store<'_, '_>) -> crate::data::profile_deletion::NativeAttempt {
    let Work::Observe(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("fresh check")
    };
    store
        .finish_profile_deletion_check(a, observation(7), 0)
        .unwrap()
}
fn rows(store: &Store<'_, '_>) -> Vec<String> {
    store
        .db
        .prepare("SELECT local_id FROM tab_rows WHERE row_kind=3 ORDER BY local_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn edit(store: &Store<'_, '_>, target: &str, profile: &str, op: u8) -> Request {
    Request {
        store: store.token().store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::EditPin(phi_core::pins::Edit {
            id: LocalTabId::new(target.into()).unwrap(),
            owner: Owner::Profile(LocalProfileId::new(profile.into()).unwrap()),
            scope_generation: Generation::new(0).unwrap(),
            title: Some("changed".into()),
            url: None,
        }),
    }
}

#[test]
fn profile_pin_cascade_removes_exact_active_or_dormant_split_domain_and_preserves_survivors() {
    for dormant in [false, true] {
        for reciprocal in [false, true] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            ordinary(&mut store);
            pins(&mut store, dormant, reciprocal);
            reserve(&mut store);
            let a = dispatch(&mut store);
            assert_eq!(
                store
                    .finish_profile_deletion(a, NativeResult::Deleted, 0)
                    .unwrap()
                    .stage,
                Stage::Completed
            );
            assert_eq!(rows(&store), ["global", "other"]);
            assert_eq!(
                store
                    .db
                    .query_row("SELECT count(*) FROM tab_assets", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                4
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert!(matches!(
                store
                    .issue_profile_deletion(store.token(), operation(), 0)
                    .unwrap(),
                Work::Done(_)
            ));
            assert_eq!(rows(&store), ["global", "other"]);
        }
    }
}

#[test]
fn profile_pin_cascade_unknown_reopens_exact_lookup_and_only_fences_its_owner() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    pins(&mut store, false, true);
    reserve(&mut store);
    let a = dispatch(&mut store);
    let request = a.request().clone();
    let blocked = edit(&store, "target-a", "Ordinary", 191);
    assert!(matches!(
        store.execute_at(store.token(), &blocked, date()).unwrap(),
        Outcome::Rejected { .. }
    ));
    let allowed = edit(&store, "other", "Default", 192);
    assert!(matches!(
        store.execute_at(store.token(), &allowed, date()).unwrap(),
        Outcome::Changed(_)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(next) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("lookup only")
    };
    assert_eq!(next.request(), &request);
    assert!(matches!(
        store.finish_profile_deletion(a, NativeResult::Deleted, 0),
        Err(Error::StaleSession)
    ));
    store
        .finish_profile_deletion(next, NativeResult::Deleted, 0)
        .unwrap();
    assert_eq!(rows(&store), ["global", "other"]);
}

#[test]
fn profile_pin_cascade_review_rejects_changed_domain_before_reserving_native_effect() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    pins(&mut store, false, true);
    let review = store
        .begin_local_profile_deletion(store.token(), operation(), &local(), 0)
        .unwrap();
    let change = edit(&store, "target-a", "Ordinary", 191);
    assert!(matches!(
        store.execute_at(store.token(), &change, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert!(matches!(
        store.finish_profile_deletion_review(review, observation(7), 0),
        Err(Error::StaleSession)
    ));
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM host_effects WHERE kind=4", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
    reserve(&mut store);
    let a = dispatch(&mut store);
    store
        .finish_profile_deletion(a, NativeResult::Deleted, 0)
        .unwrap();
}

fn images(store: &Store<'_, '_>) -> Vec<crate::pin_evidence::Image> {
    crate::pin_evidence::capture_in_view(
        &store.db,
        store.token().store,
        StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
        &[
            LocalTabId::new("target-a".into()).unwrap(),
            LocalTabId::new("target-b".into()).unwrap(),
        ],
    )
    .unwrap()
}

#[test]
fn profile_pin_cascade_cancel_and_refusal_preserve_all_fields_then_release_future_writes() {
    for cancel in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        ordinary(&mut store);
        pins(&mut store, false, true);
        let before = images(&store);
        reserve(&mut store);
        if cancel {
            store
                .cancel_profile_deletion(store.token(), operation())
                .unwrap();
        } else {
            let a = dispatch(&mut store);
            store
                .finish_profile_deletion(a, NativeResult::NotDeleted, 0)
                .unwrap();
        }
        assert_eq!(images(&store), before);
        let change = edit(&store, "target-a", "Ordinary", 191);
        assert!(matches!(
            store.execute_at(store.token(), &change, date()).unwrap(),
            Outcome::Changed(_)
        ));
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let Work::Done(done) = store
            .issue_profile_deletion(store.token(), operation(), 0)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            done.stage,
            if cancel {
                Stage::Cancelled
            } else {
                Stage::Refused
            }
        );
        assert_ne!(images(&store), before);
    }
}

#[test]
fn profile_pin_cascade_completion_faults_preserve_unknown_or_complete_receipt_on_reopen() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        ordinary(&mut store);
        pins(&mut store, false, true);
        reserve(&mut store);
        let before = images(&store);
        let a = dispatch(&mut store);
        let exact = a.request().clone();
        store.failure = Some(failure);
        assert!(
            store
                .finish_profile_deletion(a, NativeResult::Deleted, 0)
                .is_err()
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        match store
            .issue_profile_deletion(store.token(), operation(), 0)
            .unwrap()
        {
            Work::Done(done) => {
                assert_eq!(failure, Failure::Commit);
                assert_eq!(done.stage, Stage::Completed);
            }
            Work::Lookup(a) => {
                assert_ne!(failure, Failure::Commit);
                assert_eq!(images(&store), before);
                assert_eq!(a.request(), &exact);
                store
                    .finish_profile_deletion(a, NativeResult::Deleted, 0)
                    .unwrap();
            }
            _ => panic!("must never dispatch again"),
        }
        assert_eq!(rows(&store), ["global", "other"]);
    }
}

#[test]
fn profile_pin_cascade_sql_abort_after_child_removal_rolls_back_rows_assets_and_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    pins(&mut store, false, true);
    reserve(&mut store);
    let a = dispatch(&mut store);
    let before = images(&store);
    store.db.execute_batch("CREATE TEMP TRIGGER profile_cascade_abort BEFORE DELETE ON profiles WHEN old.local_id='Ordinary' BEGIN SELECT RAISE(ABORT,'synthetic profile deletion failure'); END;").unwrap();
    assert!(
        store
            .finish_profile_deletion(a, NativeResult::Deleted, 0)
            .is_err()
    );
    assert_eq!(images(&store), before);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(images(&store), before);
    store
        .finish_profile_deletion(a, NativeResult::Deleted, 0)
        .unwrap();
}

#[test]
fn profile_pin_cascade_exact_evidence_refuses_asset_scope_and_cross_owner_edge_drift() {
    for sql in [
        "UPDATE tab_assets SET bytes=x'01ff00' WHERE tab_id='target-a' AND pane=1",
        "UPDATE data_settings SET scope_generation=scope_generation+1",
        "UPDATE tab_rows SET split_partner='target-a' WHERE local_id='global'",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        ordinary(&mut store);
        pins(&mut store, false, true);
        reserve(&mut store);
        let _a = dispatch(&mut store);
        // Simulate an inconsistent persisted writer; ordinary commands are fenced.
        store
            .commit_lifecycle(|db| {
                db.execute(sql, [])?;
                Ok(())
            })
            .unwrap();
        assert!(
            store
                .issue_profile_deletion(store.token(), operation(), 0)
                .is_err()
        );
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err());
    }
}

/// Follower category `ProfileAvailability` (owner: Profile lifecycle; resume:
/// the native deletion completes). A Profile deletion in flight holds the scope
/// conversion; its completion lets the next Wake convert (review G2-F3).
#[test]
fn follower_reports_profile_availability_until_the_deletion_completes() {
    use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    pins(&mut store, false, true);
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token().store,
        operation: OperationId::from_bytes([242; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target: phi_core::pins::Scope::App,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
    reserve(&mut store);
    let a = dispatch(&mut store);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::Waiting(wait) = progress else {
        panic!("a Profile in deletion must hold the conversion: {progress:?}")
    };
    assert!(
        wait.dependencies.contains(&Dependency::ProfileAvailability),
        "{wait:?}"
    );
    assert!(!wait.dependencies.contains(&Dependency::LocalRecovery));
    // M4 acceptance G2.12: a reopen mid-wait reconstructs the same categories
    // from durable state alone (the native deletion stays in flight).
    let scan = f.scan();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(f.scan(), scan);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::Waiting(again) = progress else {
        panic!("the reopened Store must still hold the conversion: {progress:?}")
    };
    assert_eq!(again.dependencies, wait.dependencies);
    // The in-flight native deletion is looked up again after the restart.
    let _ = a;
    let Work::Lookup(a) = store
        .issue_profile_deletion(store.token(), operation(), 0)
        .unwrap()
    else {
        panic!("the reopened deletion resumes with a native lookup")
    };
    assert_eq!(
        store
            .finish_profile_deletion(a, NativeResult::Deleted, 0)
            .unwrap()
            .stage,
        Stage::Completed
    );
    let progress = store
        .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
}

/// Marks `Ordinary` absent through the Store's own following of a native
/// list that does not hold it (open point 21).
fn absent_ordinary(store: &mut Store<'_, '_>) {
    use crate::data::{pairing_review::NativeProfile, profile_reconcile::Reconciliation};
    let listed = [NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Person 1".into(),
        device_only: false,
    }];
    let followed = store
        .reconcile_native_profiles(store.token(), &listed)
        .unwrap();
    assert!(
        matches!(followed, Reconciliation::Changed { ref changed, .. } if changed.absent == [local()]),
        "{followed:?}"
    );
}
fn change_scope(store: &mut Store<'_, '_>, target: phi_core::pins::Scope, op: u8) {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        store: store.token().store,
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
            source: state.actual,
            target,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
}
fn live_pins(store: &Store<'_, '_>) -> Vec<(String, i64, String)> {
    store
        .db
        .prepare("SELECT title,pin_owner_kind,pin_owner_id FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 ORDER BY title,pin_owner_kind,pin_owner_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// M5 slice K3, D(1) (2026-11-19). Old rule: an absent Profile
/// (`availability<>0`) held every Pin scope conversion
/// (`Dependency::ProfileAvailability`) until it returned, for good when it
/// never did. New rule: only a Profile under a deletion holds it; an absent
/// Profile's Pins are converted like any other Profile's (its row, mapping
/// and Pins stay), so a widening from Profile to App merges them into the
/// App's Pins. The last completed conversion is readable afterwards (E).
#[test]
fn a_widening_converts_the_pins_of_an_absent_profile() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    pins(&mut store, false, true);
    assert_eq!(
        store.last_pin_scope_conversion(store.token()).unwrap(),
        None
    );
    absent_ordinary(&mut store);
    change_scope(&mut store, phi_core::pins::Scope::App, 243);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::Applied { operation, .. } = progress else {
        panic!("an absent Profile must not hold the conversion: {progress:?}")
    };
    // The App holds a Pin for each, the absent Profile's pair among them;
    // the source rows stay as the conversion's backups.
    let app: Vec<_> = live_pins(&store)
        .into_iter()
        .filter(|(_, kind, _)| *kind == 0)
        .map(|(title, ..)| title)
        .collect();
    assert_eq!(app, ["other", "target-a", "target-b"]);
    assert_eq!(
        store.last_pin_scope_conversion(store.token()).unwrap(),
        Some(operation)
    );
    let changes = store
        .pin_scope_id_changes(store.token(), operation)
        .unwrap()
        .expect("the conversion's IDs");
    assert!(
        changes
            .iter()
            .any(|c| c.changes.iter().any(|(old, _)| old.as_str() == "target-a"))
    );
    // The Profile is still absent, its row kept; the store mounts again.
    let availability: i64 = store
        .db
        .query_row(
            "SELECT availability FROM profiles WHERE local_id='Ordinary'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(availability, 2);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store.last_pin_scope_conversion(store.token()).unwrap(),
        Some(operation)
    );
    // A later conversion back to Profile scope is the last one now.
    change_scope(&mut store, phi_core::pins::Scope::Profile, 245);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let Progress::Applied {
        operation: back, ..
    } = progress
    else {
        panic!("{progress:?}")
    };
    assert_ne!(back, operation);
    assert_eq!(
        store.last_pin_scope_conversion(store.token()).unwrap(),
        Some(back)
    );
}

/// M5 slice K3, D(1): a narrowing from App to Profile copies the App's Pins
/// to every Profile, the absent one included, as for an available Profile.
/// Its copies are shown and published when it returns.
#[test]
fn a_narrowing_copies_the_app_pins_to_an_absent_profile() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    ordinary(&mut store);
    let time = TimestampValue(date());
    store
        .commit_lifecycle(|db| {
            fixture_pin_scope(db, 0)?;
            db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision,split_partner) VALUES('app-pin',3,1,'app-pin','https://pin.test/',0,?,?,0,'',0,0,0,NULL,x'61',0,0,'',?,NULL)",params![time,time,header(db)?.0+1])?;
            for pane in 0..2 { db.execute("INSERT INTO tab_assets VALUES('app-pin',?,0,x'00ff0134',NULL,NULL)",[pane])?; }
            Ok(())
        })
        .unwrap();
    validate_local_subset(&store.db).unwrap();
    absent_ordinary(&mut store);
    change_scope(&mut store, phi_core::pins::Scope::Profile, 244);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(
        matches!(progress, Progress::Applied { .. }),
        "an absent Profile must not hold the conversion: {progress:?}"
    );
    let copies: Vec<_> = live_pins(&store)
        .into_iter()
        .filter(|(_, kind, _)| *kind == 1)
        .collect();
    assert_eq!(
        copies,
        [
            ("app-pin".to_owned(), 1, "Default".to_owned()),
            ("app-pin".to_owned(), 1, "Ordinary".to_owned()),
        ]
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
