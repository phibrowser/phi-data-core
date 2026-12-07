//! Exercise real local commands across cursor staging and immutable ACKs.
use super::*;
use phi_core::{commands::EditSpace, metadata_intent::Field};

#[test]
fn space_create_binding_uses_the_current_profile_map_and_exact_creation_stamp() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 0);
    let request = Request {
        operation: OperationId::from_bytes([91; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::CreateSpace(phi_core::commands::CreateSpace {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            name: "Created".into(),
            color_hex: "#123".into(),
            icon_name: "icon".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    };
    let Outcome::SpaceCreated { id, .. } =
        store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let authored = intents(&store, id.as_str())
        .get(Field::LocalProfile)
        .unwrap()
        .clone();
    assert_eq!(authored, SettingValue::string("Default", 1123));
    // Synthetic established mapping fixture: this exercises mapped command
    // composition, not the still-pending initial Space mapping allocator.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO space_mappings VALUES(1,?,?,?,1)",
                params![id.as_str(), b"new-space".as_slice(), header(db)?.0 + 1],
            )?;
            Ok(())
        })
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    let mut remote = PhiEntity::decode(&payload("new-space", "Remote", 1)).unwrap();
    let Some(EntityKind::Space(s)) = &mut remote.kind else {
        panic!()
    };
    s.profile_uuid = Some(SettingValue::string("missing-peer-profile", 1));
    finish(
        &mut store,
        &h,
        &private,
        &page(b"bound", false, &[arrival(1, &remote.encode())]),
    )
    .unwrap();
    assert_eq!(values(&store, id.as_str()).0, "Created");
    let a = issue(&mut store, &h, &private, 92);
    let sent = retained(&store, 92);
    let entry = sent
        .artifact
        .record()
        .entries
        .iter()
        .find(|e| e.snapshot.key.kind == Kind::Space)
        .unwrap();
    let Some(EntityKind::Space(s)) =
        PhiEntity::decode(entry.snapshot.projection.as_deref().unwrap())
            .unwrap()
            .kind
    else {
        panic!()
    };
    assert_eq!(
        s.profile_uuid,
        Some(SettingValue::string("account-default", 1123))
    );
    complete(&mut store, a, &results(&sent, 1, 2));
    assert!(intents(&store, id.as_str()).is_empty());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

fn local(store: &Store<'_, '_>) -> String {
    store
        .db
        .query_row(
            "SELECT local_ref_id FROM space_mappings WHERE global_uuid=?",
            [b"space-00".as_slice()],
            |r| r.get(0),
        )
        .unwrap()
}
fn edit(id: &str, op: u8, name: Option<&str>, color: Option<&str>) -> Request {
    Request {
        operation: OperationId::from_bytes([op; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::EditSpace(EditSpace {
            id: LocalSpaceId::new(id.into()).unwrap(),
            name: name.map(str::to_owned),
            color_hex: color.map(str::to_owned),
            icon_name: None,
        }),
    }
}
fn values(store: &Store<'_, '_>, id: &str) -> (String, String) {
    store
        .db
        .query_row(
            "SELECT name,color_hex FROM spaces WHERE local_id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
fn intents(store: &Store<'_, '_>, id: &str) -> phi_core::metadata_intent::Intents {
    let bytes: Option<crate::values::MetadataIntentValue> = store
        .db
        .query_row(
            "SELECT intent FROM space_local_state WHERE local_id=?",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    bytes.map(|v| v.0).unwrap_or_else(|| {
        phi_core::metadata_intent::Intents::new(phi_core::metadata_intent::Kind::Space)
    })
}

#[test]
fn offline_space_content_has_exact_receipts_independent_stamps_and_reopens() {
    let f = Fixture::new();
    let db = f.connection();
    db.execute(
        "INSERT INTO spaces VALUES('offline','Default','Old','#fff','icon',0,0,?,?,0,0)",
        params![TimestampValue(date()), TimestampValue(date())],
    )
    .unwrap();
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let first = edit("offline", 91, Some("é"), None);
    let result = store.execute_at(store.token(), &first, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    let saved = intents(&store, "offline");
    let before = (header(&store.db).unwrap(), store.control.state().unwrap());
    assert_eq!(
        store.execute_at(store.token(), &first, date()).unwrap(),
        result
    );
    assert_eq!(
        (header(&store.db).unwrap(), store.control.state().unwrap()),
        before
    );
    assert!(matches!(
        store
            .execute_at(
                store.token(),
                &edit("offline", 92, Some("e\u{301}"), None),
                date()
            )
            .unwrap(),
        Outcome::Unchanged(_)
    ));
    assert_eq!(
        store.control.state().unwrap().high_water,
        before.1.high_water
    );
    store
        .execute_at(
            store.token(),
            &edit("offline", 93, None, Some("#000")),
            date(),
        )
        .unwrap();
    let next = intents(&store, "offline");
    assert_eq!(next.get(Field::Name), saved.get(Field::Name));
    assert!(
        next.get(Field::Color).unwrap().updated_at_ms
            > saved.get(Field::Name).unwrap().updated_at_ms
    );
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
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(values(&store, "offline"), ("é".into(), "#000".into()));
    assert_eq!(intents(&store, "offline"), next);
}

#[test]
fn content_command_rolls_back_every_boundary_and_recovers_lost_commit_reply() {
    for point in [
        Failure::Reservation,
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        setup(&mut store, &private, &proof, false, 1);
        let id = local(&store);
        let original = values(&store, &id);
        let request = edit(&id, 94, Some("Local"), Some("#123"));
        let before = f.scan();
        store.failure = Some(point);
        assert!(
            store.execute_at(store.token(), &request, date()).is_err(),
            "{point:?}"
        );
        if point != Failure::Commit {
            assert_eq!(f.scan(), before, "{point:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if point != Failure::Commit {
            assert_eq!(values(&store, &id), original, "{point:?}");
            assert!(
                store
                    .receipt(store.token(), request.operation)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(values(&store, &id), ("Local".into(), "#123".into()));
        assert_eq!(intents(&store, &id).iter().count(), 2);
    }
}

#[test]
fn newer_remote_field_wins_without_erasing_an_independent_local_field() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 1);
    let id = local(&store);
    store
        .execute_at(
            store.token(),
            &edit(&id, 91, Some("Local"), Some("#234")),
            date(),
        )
        .unwrap();
    let old = intents(&store, &id);
    let mut remote = PhiEntity::decode(&payload("space-00", "Remote winner", 5000)).unwrap();
    let Some(EntityKind::Space(s)) = &mut remote.kind else {
        panic!()
    };
    s.name.as_mut().unwrap().unknown = vec![0xa0, 6, 19];
    s.color_hex = Some(SettingValue::string("Losing color", 1));
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"newer", false, &[arrival(3, &remote.encode())]),
    )
    .unwrap();
    assert_eq!(
        values(&store, &id).0,
        "Remote winner",
        "the first bounded sweep lands with the page"
    );
    store
        .materialize_sync_spaces(store.token(), &h, 6000)
        .unwrap();
    assert_eq!(values(&store, &id), ("Remote winner".into(), "#234".into()));
    let kept = intents(&store, &id);
    assert!(kept.get(Field::Name).is_none());
    assert_eq!(kept.get(Field::Color), old.get(Field::Color));
    let a = issue(&mut store, &h, &private, 92);
    let sent = retained(&store, 92);
    let p = sent
        .artifact
        .record()
        .entries
        .iter()
        .find(|e| e.snapshot.key.kind == Kind::Space)
        .unwrap()
        .snapshot
        .projection
        .as_deref()
        .unwrap();
    let Some(EntityKind::Space(p)) = PhiEntity::decode(p).unwrap().kind else {
        panic!()
    };
    assert_eq!(p.name, space_content_field(&remote, Field::Name));
    complete(&mut store, a, &results(&sent, 1, 4));
    assert!(intents(&store, &id).is_empty());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
fn space_content_field(e: &PhiEntity, f: Field) -> Option<SettingValue> {
    let Some(EntityKind::Space(s)) = &e.kind else {
        panic!()
    };
    match f {
        Field::Name => s.name.clone(),
        Field::Color => s.color_hex.clone(),
        _ => panic!(),
    }
}

#[test]
fn cleanup_retains_local_edits_and_seed_without_keeping_mapping_authority() {
    for fail in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        setup(&mut store, &private, &proof, false, 1);
        let id = local(&store);
        store
            .execute_at(
                store.token(),
                &edit(&id, 91, Some("Offline winner"), None),
                date(),
            )
            .unwrap();
        let prior = intents(&store, &id);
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
        if fail {
            let before = f.scan();
            store.failure = Some(Failure::CleanupStage(1));
            assert!(
                store
                    .retire_local_sync_metadata(store.token(), operation)
                    .is_err()
            );
            assert_eq!(f.scan(), before);
            store.failure = None;
            cleanup_tests::quiesce(&mut store, operation);
        }
        store
            .retire_local_sync_metadata(store.token(), operation)
            .unwrap();
        assert_eq!(intents(&store, &id), prior);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM space_mappings", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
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
        let seed: crate::values::MetadataSeedValue = store
            .db
            .query_row(
                "SELECT projection_seed FROM space_local_state WHERE local_id=?",
                [&id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            space_content_field(seed.0.entity(), Field::Name),
            Some(SettingValue::string("Winner", 20))
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(values(&store, &id).0, "Offline winner");
        store
            .execute_at(store.token(), &edit(&id, 92, None, Some("#456")), date())
            .unwrap();
        assert_eq!(
            intents(&store, &id).get(Field::Name),
            prior.get(Field::Name)
        );
    }
}

#[test]
fn saturated_clock_aba_does_not_let_old_request_clear_new_local_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (h, _) = setup(&mut store, &private, &proof, false, 1);
    let id = local(&store);
    store.control.observe(i64::MAX).unwrap();
    store
        .execute_at(store.token(), &edit(&id, 91, Some("A"), None), date())
        .unwrap();
    let a = issue(&mut store, &h, &private, 92);
    let sent = retained(&store, 92);
    store
        .execute_at(store.token(), &edit(&id, 93, Some("B"), None), date())
        .unwrap();
    store
        .execute_at(store.token(), &edit(&id, 94, Some("A"), None), date())
        .unwrap();
    let current = intents(&store, &id);
    complete(&mut store, a, &results(&sent, 1, 4));
    assert_eq!(intents(&store, &id), current);
    assert_eq!(current.get(Field::Name).unwrap().updated_at_ms, i64::MAX);
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(values(&store, &id).0, "A");
    assert_eq!(intents(&store, &id), current);
}

#[test]
fn contradicting_or_future_local_metadata_never_advances_mount_checkpoint() {
    for mutation in [
        "UPDATE spaces SET name='contradiction'",
        "UPDATE space_local_state SET revision=9223372036854775807",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        setup(&mut store, &private, &proof, false, 1);
        let id = local(&store);
        store
            .execute_at(
                store.token(),
                &edit(&id, 91, Some("Accepted"), None),
                date(),
            )
            .unwrap();
        store.db.execute(mutation, []).unwrap();
        drop(store);
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        let before = f.scan();
        assert!(matches!(
            Store::open(&mut control, &f.path),
            Err(Error::InvalidData)
        ));
        assert_eq!(control.state().unwrap(), state);
        assert_eq!(control.checkpoint().unwrap(), checkpoint);
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn edit_between_pull_and_materialization_survives_then_exact_ack_preserves_later_edit() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 1);
    let id = local(&store);
    let h = begin(&mut store, &private, &proof);
    // The real pull owner lands its first 25 identities. Put this target in
    // slot 26 to exercise an actual persisted page/materialization gap.
    let mut arrivals = (0..25)
        .map(|n| arrival(1, &payload(&format!("before-{n:02}"), "Filler", 1)))
        .collect::<Vec<_>>();
    arrivals.push(arrival(3, &payload("space-00", "Remote", 50)));
    finish(
        &mut store,
        &h,
        &private,
        &page(b"pending", false, &arrivals),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=2 AND identity=?",[b"space-00".as_slice()],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(values(&store, &id).0, "Winner");
    store
        .execute_at(store.token(), &edit(&id, 95, Some("Local"), None), date())
        .unwrap();
    store
        .materialize_sync_spaces(store.token(), &h, 1200)
        .unwrap();
    assert_eq!(values(&store, &id).0, "Local");
    let a = issue(&mut store, &h, &private, 96);
    let sent = retained(&store, 96);
    store
        .execute_at(
            store.token(),
            &edit(&id, 97, Some("Later"), Some("#234")),
            date(),
        )
        .unwrap();
    complete(&mut store, a, &results(&sent, 1, 4));
    assert_eq!(values(&store, &id), ("Later".into(), "#234".into()));
    assert_eq!(intents(&store, &id).iter().count(), 2);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"drain", false, &[])).unwrap();
    let a = issue(&mut store, &h, &private, 98);
    let sent = retained(&store, 98);
    complete(&mut store, a, &results(&sent, 1, 5));
    assert!(intents(&store, &id).is_empty());
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(values(&store, &id), ("Later".into(), "#234".into()));
}

#[test]
fn space_rebind_late_ack_retains_new_owner_and_publishes_after_profile_confirmation() {
    use super::super::space_tests::{add_profile, begin_inventory};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 1);
    let id = local(&store);
    add_profile(&mut store, "Other", "other-profile");
    let h = begin_inventory(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"other-confirmed",
            false,
            &[arrival(1, &profile("other-profile", "Other", 20))],
        ),
    )
    .unwrap();
    let command = |owner: &str, op: u8| Request {
        operation: OperationId::from_bytes([op; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::RebindSpace(phi_core::commands::RebindSpace {
            id: LocalSpaceId::new(id.clone()).unwrap(),
            profile: LocalProfileId::new(owner.into()).unwrap(),
        }),
    };
    store.control.observe(i64::MAX).unwrap();
    store
        .execute_at(store.token(), &command("Other", 91), date())
        .unwrap();
    let a = issue(&mut store, &h, &private, 92);
    let sent = retained(&store, 92);
    let entry = sent
        .artifact
        .record()
        .entries
        .iter()
        .find(|e| e.snapshot.key.kind == Kind::Space)
        .unwrap();
    let Some(EntityKind::Space(s)) = PhiEntity::decode(entry.snapshot.projection.as_ref().unwrap())
        .unwrap()
        .kind
    else {
        panic!()
    };
    assert_eq!(
        s.profile_uuid,
        Some(SettingValue::string("other-profile", i64::MAX))
    );
    store
        .execute_at(store.token(), &command("Default", 93), date())
        .unwrap();
    store
        .execute_at(store.token(), &command("Other", 94), date())
        .unwrap();
    let before = intents(&store, &id);
    complete(&mut store, a, &results(&sent, 1, 4));
    assert_eq!(
        intents(&store, &id),
        before,
        "same binding at a saturated stamp is still a later command"
    );
    // A further distinct owner remains publishable after the old request settles.
    store
        .execute_at(store.token(), &command("Default", 95), date())
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin_inventory(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"next", false, &[])).unwrap();
    let a = issue(&mut store, &h, &private, 96);
    let sent = retained(&store, 96);
    let entry = sent
        .artifact
        .record()
        .entries
        .iter()
        .find(|e| e.snapshot.key.kind == Kind::Space)
        .unwrap();
    let Some(EntityKind::Space(s)) = PhiEntity::decode(entry.snapshot.projection.as_ref().unwrap())
        .unwrap()
        .kind
    else {
        panic!()
    };
    assert_eq!(
        s.profile_uuid,
        Some(SettingValue::string("account-default", i64::MAX))
    );
    complete(&mut store, a, &results(&sent, 1, 5));
    assert!(intents(&store, &id).is_empty());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_rebind_between_persisted_page_and_slot_26_materialization_keeps_local_binding() {
    use super::super::space_tests::{add_profile, begin_inventory};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 1);
    let id = local(&store);
    add_profile(&mut store, "Other", "other-profile");
    let h = begin_inventory(&mut store, &private, &proof);
    let mut arrivals = (0..25)
        .map(|n| arrival(1, &payload(&format!("before-{n:02}"), "Filler", 1)))
        .collect::<Vec<_>>();
    arrivals.push(arrival(3, &payload("space-00", "Remote", 50)));
    finish(
        &mut store,
        &h,
        &private,
        &page(b"pending-rebind", false, &arrivals),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=2 AND identity=?",[b"space-00".as_slice()],|r|r.get::<_,bool>(0)).unwrap());
    let c = Request {
        operation: OperationId::from_bytes([91; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::RebindSpace(phi_core::commands::RebindSpace {
            id: LocalSpaceId::new(id.clone()).unwrap(),
            profile: LocalProfileId::new("Other".into()).unwrap(),
        }),
    };
    store.execute_at(store.token(), &c, date()).unwrap();
    let authored = intents(&store, &id)
        .get(Field::LocalProfile)
        .unwrap()
        .clone();
    store
        .materialize_sync_spaces(store.token(), &h, 1200)
        .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT profile_id FROM spaces WHERE local_id=?",
                [&id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "Other"
    );
    assert_eq!(
        intents(&store, &id).get(Field::LocalProfile),
        Some(&authored)
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
