use super::*;
use crate::values::MetadataSeedValue;
use phi_core::{ids::ProfileUuid, metadata_intent::Seed};

fn seed(store: &Store<'_, '_>, local: &str) -> Option<Seed> {
    store
        .db
        .query_row(
            "SELECT projection_seed FROM profile_local_state WHERE local_id=?",
            [local],
            |r| r.get::<_, MetadataSeedValue>(0),
        )
        .optional()
        .unwrap()
        .map(|s| s.0)
}
fn insert(store: &mut Store<'_, '_>, local: &str, payload: &[u8]) {
    let seed = Seed::from_payload(payload).unwrap();
    store
        .commit_lifecycle(|db| {
            let revision = header(db)?.0 + 1;
            db.execute(
                "UPDATE profiles SET revision=? WHERE local_id=?",
                params![revision, local],
            )?;
            db.execute(
                "INSERT INTO profile_local_state VALUES(?,NULL,?,?)",
                params![local, MetadataSeedValue(seed), revision],
            )?;
            Ok(())
        })
        .unwrap();
}
fn account_name(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> Vec<u8> {
    let bytes = profile("account-default", "Account", 9000);
    let h = begin(store, private, proof);
    finish(
        store,
        &h,
        private,
        &page(b"named", false, &[arrival(1, &bytes)]),
    )
    .unwrap();
    let op = OperationId::from_bytes([171; 16]);
    store
        .prepare_sync_profile_name(
            store.token(),
            &h,
            op,
            ProfileUuid::new("account-default".into()).unwrap(),
        )
        .unwrap();
    let a = store
        .issue_sync_profile_name(store.token(), &h, op)
        .unwrap();
    store
        .finish_sync_profile_name(
            a,
            sync::metadata::names::Outcome::Applied {
                local: LocalProfileId::new("Default".into()).unwrap(),
                name: "Account (2)".into(),
            },
        )
        .unwrap();
    bytes
}
#[test]
fn profile_content_cleanup_keeps_account_name_not_native_suffix_or_pending_inbound() {
    for pending in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let expected = account_name(&mut store, &private, &proof);
        if pending {
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(
                    b"later",
                    false,
                    &[arrival(2, &profile("account-default", "Unperformed", 9001))],
                ),
            )
            .unwrap();
        }
        let op = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                op,
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, op);
        store.retire_local_sync_metadata(store.token(), op).unwrap();
        assert_eq!(seed(&store, "Default").unwrap().payload(), expected);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT display_name FROM profiles WHERE local_id='Default'",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "Account (2)"
        );
        assert_eq!(store.db.query_row("SELECT (SELECT count(*) FROM profile_mappings)+(SELECT count(*) FROM entity_cursors WHERE kind=6)",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(seed(&store, "Default").unwrap().payload(), expected);
        assert!(store.control.state().unwrap().high_water >= 9000);
    }
}
#[test]
fn profile_content_initial_publication_rebinds_only_identity_and_keeps_field_provenance() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let source = profile("previous-account-id", "Account", 9000);
    insert(&mut store, "Default", &source);
    store.commit_lifecycle(|db| {
        db.execute("UPDATE profiles SET display_name='Account (2)',revision=? WHERE local_id='Default'",[header(db)?.0+1])?;Ok(())
    }).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"empty", false, &[])).unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let Preparation::ObserveProfiles(a) = store
        .prepare_sync_next(
            store.token(),
            &h,
            OperationId::from_bytes([180; 16]),
            &private,
        )
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_profile_inventory(
            a,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Account (2)".into(),
                device_only: false,
            }]),
        )
        .unwrap();
    let p = prepared(&mut store, &h, &private, 180);
    let j = retained(&store, 180);
    let entry = &j.artifact.record().entries[0].snapshot;
    let result = PhiEntity::decode(entry.projection.as_ref().unwrap()).unwrap();
    let Some(EntityKind::Profile(value)) = &result.kind else {
        panic!()
    };
    assert_eq!(value.profile_uuid, "account-default");
    assert_eq!(value.name, Some(SettingValue::string("Account", 9000)));
    assert_eq!(value.unknown, vec![0xa0, 6, 1]);
    assert_eq!(result.unknown, vec![0xa8, 6, 2]);
    assert_eq!(entry.base_server_id, None);
    assert_eq!(entry.base_server_version, 0);
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    complete(&mut store, a, &[(1, "new-profile".into(), 1)]);
    assert_eq!(seed(&store, "Default").unwrap().payload(), source);
    assert_eq!(mapped(&store).1, "Account (2)");
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
#[test]
fn profile_content_cleanup_seed_and_retirement_share_fault_boundaries() {
    for failure in [
        Failure::CleanupStage(0),
        Failure::CleanupStage(1),
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let expected = account_name(&mut store, &private, &proof);
        let op = OperationId::from_bytes([233; 16]);
        store
            .stage_sync_cleanup(
                store.token(),
                op,
                OperationId::from_bytes([191; 16]),
                cleanup::Mode::Reconfigure,
            )
            .unwrap();
        cleanup_tests::quiesce(&mut store, op);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(store.retire_local_sync_metadata(store.token(), op).is_err());
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure != Failure::Commit {
            assert!(seed(&store, "Default").is_none());
            cleanup_tests::quiesce(&mut store, op);
            store.retire_local_sync_metadata(store.token(), op).unwrap();
        }
        assert_eq!(seed(&store, "Default").unwrap().payload(), expected);
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
    }
}
#[test]
fn profile_content_corrupt_kind_revision_and_future_framing_refuse_mount_without_repairing() {
    for scenario in 0..3 {
        let f = Fixture::new();
        let db = f.connection();
        let mut payload = profile("old", "Account", 9000);
        if scenario == 0 {
            payload = space("wrong-kind");
        }
        let mut encoded = Seed::from_payload(&payload).unwrap().encode();
        if scenario == 2 {
            encoded[0] = 255;
        }
        db.execute(
            "INSERT INTO profile_local_state VALUES('Default',NULL,?,?)",
            params![encoded, if scenario == 1 { 1 } else { 0 }],
        )
        .unwrap();
        db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
            .unwrap();
        let raw: (Vec<u8>, i64) = db
            .query_row(
                "SELECT projection_seed,revision FROM profile_local_state WHERE local_id='Default'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let before = control.state().unwrap();
        assert!(Store::open(&mut control, &f.path).is_err());
        assert_eq!(control.state().unwrap(), before);
        let after: (Vec<u8>, i64) = f
            .connection()
            .query_row(
                "SELECT projection_seed,revision FROM profile_local_state WHERE local_id='Default'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(after, raw);
    }
}

#[test]
fn profile_content_maximum_seed_remains_retained_when_new_identity_exceeds_wire_budget() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    // Literal Profile(id=p) with a large unknown outer field. Rebinding to the
    // longer authorized account-default ID exceeds the wire limit by 13 bytes.
    let mut source = vec![0x32, 3, 0x0a, 1, b'p', 0x7a];
    let mut n = wire::MAX_MESSAGE_BYTES - 10;
    while n >= 128 {
        source.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    source.push(n as u8);
    assert_eq!(source.len(), 10);
    source.resize(wire::MAX_MESSAGE_BYTES, 0);
    insert(&mut store, "Default", &source);
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE profiles SET display_name='Native',revision=? WHERE local_id='Default'",
                [header(db)?.0 + 1],
            )?;
            Ok(())
        })
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"large-profile", false, &[]),
    )
    .unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let op = OperationId::from_bytes([180; 16]);
    let Preparation::ObserveProfiles(a) = store
        .prepare_sync_next(store.token(), &h, op, &private)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_profile_inventory(
            a,
            InventoryResult::Observed(vec![NativeProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Native".into(),
                device_only: false,
            }]),
        )
        .unwrap();
    let before = f.scan();
    for _ in 0..2 {
        assert!(matches!(
            store
                .prepare_sync_next(store.token(), &h, op, &private)
                .unwrap(),
            Preparation::Blocked(publish::Block::Oversized)
        ));
        assert_eq!(f.scan(), before);
    }
    assert_eq!(seed(&store, "Default").unwrap().payload(), source);
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn profile_content_initialization_byte_budget_revisits_the_first_unprocessed_identity() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let mut natives = vec![NativeProfile {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Local".into(),
        device_only: false,
    }];
    for i in 0..2 {
        let local = format!("Large-{i}");
        let global = format!("profile-{i}");
        store.db.execute("INSERT INTO profiles(local_id,guid,display_name,availability,revision,scope) VALUES(?,?,?,0,0,0)",params![local,format!("guid-{i}"),local]).unwrap();
        store
            .db
            .execute(
                "INSERT INTO profile_mappings VALUES(?,?,0,0)",
                params![local, global.as_bytes()],
            )
            .unwrap();
        let mut source = profile("old", "Account", 9000);
        source.push(0x7a);
        let mut length = 9 * 1024 * 1024;
        while length >= 128 {
            source.push((length as u8 & 0x7f) | 0x80);
            length >>= 7;
        }
        source.push(length as u8);
        source.resize(source.len() + 9 * 1024 * 1024, 0);
        insert(&mut store, &local, &source);
        natives.push(NativeProfile {
            id: LocalProfileId::new(local.clone()).unwrap(),
            name: local,
            device_only: false,
        });
    }
    let a = store
        .begin_sync_round(store.token(), domain(), &proof, &private, 0)
        .unwrap();
    let h = a.handle().clone();
    store
        .finish_sync_inventory(a, InventoryResult::Observed(natives.clone()))
        .unwrap();
    finish(
        &mut store,
        &h,
        &private,
        &page(b"large-profiles", false, &[]),
    )
    .unwrap();
    settle_initial_settings(&mut store, &h, &private);
    let op = OperationId::from_bytes([180; 16]);
    let Preparation::ObserveProfiles(a) = store
        .prepare_sync_next(store.token(), &h, op, &private)
        .unwrap()
    else {
        panic!()
    };
    store
        .finish_sync_profile_inventory(a, InventoryResult::Observed(natives))
        .unwrap();
    let Preparation::Ready(p) = store
        .prepare_sync_next(store.token(), &h, op, &private)
        .unwrap()
    else {
        panic!()
    };
    // Default plus the first large seed fit one initialization transaction;
    // the second large seed is still absent, not accidentally skipped forever.
    let count = |s: &Store<'_, '_>| {
        s.db.query_row(
            "SELECT count(*) FROM entity_cursors WHERE kind=6",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    };
    assert_eq!(count(&store), 2);
    let a = store.issue_sync_commit(store.token(), p, &private).unwrap();
    complete(&mut store, a, &[(1, "default-server".into(), 1)]);
    let mut blocked = false;
    for _ in 0..8 {
        match store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private,
            )
            .unwrap()
        {
            Preparation::Blocked(publish::Block::MetadataPending) => {}
            Preparation::Blocked(publish::Block::Oversized) => {
                blocked = true;
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    // The later journal's framing budget is independent of seed preservation.
    assert!(blocked);
    assert_eq!(count(&store), 3);
    for i in 0..2 {
        assert!(seed(&store, &format!("Large-{i}")).is_some());
    }
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
