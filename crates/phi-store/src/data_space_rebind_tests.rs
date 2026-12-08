//! Local binding intent composes with exact native child ownership and sync.
use super::*;
use phi_core::{commands::RebindSpace, metadata_intent::Field as MetadataField};

fn request(local: &str, owner: &str, operation: u8) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::RebindSpace(RebindSpace {
            id: LocalSpaceId::new(local.into()).unwrap(),
            profile: LocalProfileId::new(owner.into()).unwrap(),
        }),
    }
}
fn intent(store: &Store<'_, '_>, local: &str) -> phi_core::metadata_intent::Intents {
    store
        .db
        .query_row(
            "SELECT intent FROM space_local_state WHERE local_id=?",
            [local],
            |r| r.get::<_, Option<crate::values::MetadataIntentValue>>(0),
        )
        .unwrap()
        .map(|v| v.0)
        .unwrap_or_else(|| {
            phi_core::metadata_intent::Intents::new(phi_core::metadata_intent::Kind::Space)
        })
}
fn execute(store: &mut Store<'_, '_>, request: &Request) -> Outcome {
    store.execute_at(store.token(), request, date()).unwrap()
}

#[test]
fn local_space_rebind_preserves_exact_native_children_in_all_three_pin_scopes() {
    for scope in [0, 1, 2] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        land(
            &mut store,
            &private,
            &proof,
            1,
            &[payload("rebind", "account-default", "Space", "V", 10)],
        );
        let local = local(&store, "rebind");
        add_profile(&mut store, "Other", "other-profile");
        seed(&mut store, scope, &local);
        let before = children(&store.db);
        let before_assets = assets(&store.db);
        let prior_cursor = cursor(&store, "rebind");
        let command = request(&local, "Other", 91);
        let result = execute(&mut store, &command);
        assert!(matches!(result, Outcome::Changed(_)));
        assert_rebound(&store.db, scope, &local, before);
        assert_eq!(assets(&store.db), before_assets);
        assert_eq!(
            cursor(&store, "rebind"),
            prior_cursor,
            "request history is not a local edit buffer"
        );
        assert_eq!(
            intent(&store, &local).get(MetadataField::LocalProfile),
            Some(&SettingValue::string("Other", 1123))
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT updated_at FROM spaces WHERE local_id=?",
                    [&local],
                    |r| r.get::<_, TimestampValue>(0)
                )
                .unwrap(),
            TimestampValue(date())
        );
        let stable = f.scan();
        assert_eq!(execute(&mut store, &command), result);
        assert_eq!(f.scan(), stable);
        let stable_children = children(&store.db);
        let clock = store.control.state().unwrap().high_water;
        assert!(matches!(
            execute(&mut store, &request(&local, "Other", 92)),
            Outcome::Unchanged(_)
        ));
        assert_eq!(children(&store.db), stable_children);
        assert_eq!(store.control.state().unwrap().high_water, clock);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(children(&store.db), stable_children);
        assert_eq!(execute(&mut store, &command), result);
    }
}

#[test]
fn local_space_rebind_rolls_back_rows_aliases_intent_and_receipt_at_every_boundary() {
    for scope in [0, 2] {
        for point in [
            Some(Failure::Reservation),
            Some(Failure::Row),
            Some(Failure::Intent),
            Some(Failure::Sequence),
            Some(Failure::Receipt),
            Some(Failure::Commit),
            None,
        ] {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            land(
                &mut store,
                &private,
                &proof,
                1,
                &[payload("rebind", "account-default", "Space", "V", 10)],
            );
            let local = local(&store, "rebind");
            add_profile(&mut store, "Other", "other-profile");
            seed(&mut store, scope, &local);
            let before_children = children(&store.db);
            let before = f.scan();
            if point.is_none() {
                store.db.execute_batch("CREATE TEMP TRIGGER reject_rebind BEFORE UPDATE ON bookmark_roots BEGIN SELECT RAISE(ABORT,'alias failure'); END").unwrap();
            }
            store.failure = point;
            let command = request(&local, "Other", 91);
            assert!(
                store.execute_at(store.token(), &command, date()).is_err(),
                "{scope} {point:?}"
            );
            if point != Some(Failure::Commit) {
                assert_eq!(f.scan(), before, "{scope} {point:?}");
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if point != Some(Failure::Commit) {
                assert!(
                    store
                        .receipt(store.token(), command.operation)
                        .unwrap()
                        .is_none()
                );
            }
            assert!(matches!(execute(&mut store, &command), Outcome::Changed(_)));
            assert_rebound(&store.db, scope, &local, before_children);
            assert_eq!(intent(&store, &local).iter().count(), 1);
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}

#[test]
fn local_space_rebind_replaces_held_remote_binding_and_parks_until_its_profile_is_mapped() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    land(
        &mut store,
        &private,
        &proof,
        1,
        &[payload("rebind", "account-default", "Space", "V", 10)],
    );
    let local = local(&store, "rebind");
    land(
        &mut store,
        &private,
        &proof,
        2,
        &[payload("rebind", "unmapped-remote", "Held", "V", 20)],
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT held_global_profile IS NOT NULL FROM entity_cursors WHERE kind=2",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO profiles VALUES('Other','guid-Other','Other',NULL,NULL,0,0,0)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    execute(&mut store, &request(&local, "Other", 91));
    assert!(store.db.query_row("SELECT held_global_profile IS NULL AND held_local_profile IS NULL FROM entity_cursors WHERE kind=2", [], |r| r.get::<_,bool>(0)).unwrap());
    assert!(crate::data::space_content::binding_parked(&store.db, &local).unwrap());
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO profile_mappings VALUES('Other',?,0,1)",
                [b"new-account-owner".as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
    // Newer remote binding wins after mapping becomes available; its owner is
    // unresolved, so retain the exact remote hold against the newly local owner.
    let proof = fresh(&mut store, &private);
    let h = begin_inventory(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"newer-binding",
            false,
            &[arrival(
                3,
                &payload("rebind", "unmapped-remote", "New name", "V", 1200),
            )],
        ),
    )
    .unwrap();
    assert!(intent(&store, &local).is_empty());
    let held: (Vec<u8>, String) = store
        .db
        .query_row(
            "SELECT held_global_profile,held_local_profile FROM entity_cursors WHERE kind=2",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(held, (b"unmapped-remote".to_vec(), "Other".into()));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn local_space_rebind_is_offline_and_rejects_missing_reserved_or_unavailable_owners() {
    let f = Fixture::new();
    let db = f.connection();
    db.execute(
        "INSERT INTO profiles VALUES('Other','guid-Other','Other',NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    for id in ["offline", "default-space", "incognito-space", "hidden"] {
        db.execute(
            "INSERT INTO spaces VALUES(?,'Default','Name','','',0,0,?,?,?,0)",
            params![
                id,
                TimestampValue(date()),
                TimestampValue(date()),
                i64::from(id == "hidden")
            ],
        )
        .unwrap();
    }
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for (n, (id, owner, expected)) in [
        ("missing", "Other", Rejection::NotFound),
        ("default-space", "Other", Rejection::InvalidState),
        ("incognito-space", "Other", Rejection::UnavailableOwner),
        ("hidden", "Other", Rejection::UnavailableOwner),
        ("offline", "missing", Rejection::UnavailableOwner),
    ]
    .into_iter()
    .enumerate()
    {
        let clock = store.control.state().unwrap().high_water;
        assert!(
            matches!(execute(&mut store, &request(id,owner,91+n as u8)), Outcome::Rejected {reason,..} if reason==expected)
        );
        assert_eq!(store.control.state().unwrap().high_water, clock);
    }
    assert!(matches!(
        execute(&mut store, &request("offline", "Other", 100)),
        Outcome::Changed(_)
    ));
    assert_eq!(
        intent(&store, "offline").get(MetadataField::LocalProfile),
        Some(&SettingValue::string("Other", 1123))
    );
    assert_eq!(store.db.query_row("SELECT (SELECT count(*) FROM entity_cursors WHERE kind=2)+(SELECT count(*) FROM space_mappings)+(SELECT count(*) FROM profile_mappings)", [], |r|r.get::<_,i64>(0)).unwrap(),0);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
