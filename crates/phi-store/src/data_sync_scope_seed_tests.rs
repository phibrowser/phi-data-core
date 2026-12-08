//! First account scope seed must describe actual readable rows without a new edit.
use super::*;

fn seed_row(store: &Store<'_, '_>) -> (SettingValue, i64, bool, i64) {
    let (adoption, pending, revision) = store.db.query_row(
        "SELECT adoption_state,pending_intent IS NOT NULL,revision FROM setting_values WHERE key='PhiPinnedTabScope'",
        [], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))
    ).unwrap();
    (
        value(store, "PhiPinnedTabScope"),
        adoption,
        pending,
        revision,
    )
}

#[test]
fn native_scope_without_a_register_seeds_zero_once_and_is_publishable_after_restart() {
    for scope in [Scope::App, Scope::Profile, Scope::Space] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        // Synthetic imported physical state, with no account scope mirror yet.
        store.commit_lifecycle(|db| {
            let n=phi_core::pins::scope::scope_number(scope);
            db.execute("INSERT INTO data_settings(singleton,actual_pin_scope,desired_pin_scope,scope_generation,desired_revision) VALUES(1,?,?,7,0)",[n,n])?;
            Ok(())
        }).unwrap();
        let original = store.inspect_pin_scope(store.token()).unwrap();
        let high = store.control.state().unwrap().high_water;
        let h = begin(&mut store, &private, &proof);
        let seed = seed_row(&store);
        assert_eq!(
            seed.0,
            SettingValue::string(phi_core::settings::pin_scope::name(scope), 0)
        );
        assert_eq!((seed.1, seed.2), (0, false));
        assert_eq!(store.control.state().unwrap().high_water, high);
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), original);
        finish(&mut store, &h, &private, &page(b"seed", false, &[])).unwrap();
        let projection = crate::data::settings::sync::publication(&store.db)
            .unwrap()
            .unwrap()
            .projection
            .unwrap();
        let Some(EntityKind::Setting(settings)) = PhiEntity::decode(&projection).unwrap().kind
        else {
            panic!()
        };
        assert_eq!(settings.values["PhiPinnedTabScope"], seed.0);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let proof = fresh(&mut store, &private);
        begin(&mut store, &private, &proof);
        assert_eq!(seed_row(&store), seed);
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), original);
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
        store
            .retire_local_sync_metadata(store.token(), operation)
            .unwrap();
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(seed_row(&store), seed);
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), original);
    }
}

#[test]
fn a_native_zero_scope_seed_participates_in_the_real_settings_tie_break() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let remote = payload([("PhiPinnedTabScope", SettingValue::string("app", 0))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"zero-tie", false, &[incoming(1, &remote)]),
    )
    .unwrap();
    // Pinned native bytes for Profile sort after App at equal timestamp zero.
    assert_eq!(
        value(&store, "PhiPinnedTabScope"),
        SettingValue::string("profile", 0)
    );
    assert_eq!(cursor(&store).1, remote);
    assert!(!scope_pending(&store));
    let p = prepare(&mut store, &h, &private, 181);
    let attempt = store.issue_sync_commit(store.token(), p, &private).unwrap();
    let server: String = store
        .db
        .query_row(
            "SELECT server_id FROM entity_cursors WHERE kind=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    complete(&mut store, attempt, 1, &server, 2);
    assert_eq!(seed_row(&store).1, 2);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn scope_and_default_role_seeds_recover_as_one_inventory_transaction() {
    for failure in [Failure::Row, Failure::Sequence, Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        store
            .request_sync(store.token(), 0, phi_core::sync::schedule::Demand::User)
            .unwrap();
        let attempt = store
            .begin_sync_round(store.token(), domain(), &proof, &private, 0)
            .unwrap();
        let before = f.scan();
        let high = store.control.state().unwrap().high_water;
        store.failure = Some(failure);
        let error = store
            .finish_sync_inventory(
                attempt,
                InventoryResult::Observed(vec![NativeProfile {
                    id: LocalProfileId::new("Default".into()).unwrap(),
                    name: "Local".into(),
                    device_only: false,
                }]),
            )
            .unwrap_err();
        assert_eq!(
            error,
            if failure == Failure::Commit {
                Error::CommitOutcomeUnknown
            } else {
                Error::Storage(None)
            }
        );
        assert_eq!(store.control.state().unwrap().high_water, high);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let seeds:i64=store.db.query_row("SELECT count(*) FROM setting_values WHERE key IN ('PhiPinnedTabScope','PhiDefaultSpaceUuid') AND adoption_state=0 AND stamp=0 AND pending_intent IS NULL",[],|r|r.get(0)).unwrap();
        if failure == Failure::Commit {
            assert_eq!(seeds, 2);
        } else {
            assert_eq!(seeds, 0);
            assert_eq!(f.scan(), before);
        }
        let proof = fresh(&mut store, &private);
        begin(&mut store, &private, &proof);
        assert_eq!(seed_row(&store).0, SettingValue::string("profile", 0));
        assert_eq!(seed_row(&store).1, 0);
    }
}

#[test]
fn initialization_cannot_replace_a_pending_local_choice_or_run_before_inventory_admission() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    store
        .request_sync(store.token(), 0, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let attempt = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    assert!(
        store
            .finish_sync_inventory(attempt, InventoryResult::Observed(vec![]))
            .is_err()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM setting_values WHERE key='PhiPinnedTabScope'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    change(&mut store, Scope::App, 171);
    let state = store.inspect_pin_scope(store.token()).unwrap();
    let row = seed_row(&store);
    begin(&mut store, &private, &proof);
    assert_eq!(seed_row(&store), row);
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), state);
}

#[test]
fn malformed_or_physically_inconsistent_scope_seeds_refuse_mount_without_repair() {
    for corruption in [
        "UPDATE setting_values SET stamp=1 WHERE key='PhiPinnedTabScope'",
        "UPDATE setting_values SET stamped_signature=CAST(stamped_signature || x'980601' AS BLOB) WHERE key='PhiPinnedTabScope'",
        "UPDATE setting_values SET pending_intent=x'01' WHERE key='PhiPinnedTabScope'",
        "UPDATE data_settings SET actual_pin_scope=0,desired_pin_scope=0",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        begin(&mut store, &private, &proof);
        store.db.execute_batch(corruption).unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corruption}");
        assert_eq!(f.scan(), before);
    }
}
