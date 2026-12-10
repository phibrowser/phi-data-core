use super::*;
use crate::values::MetadataIntentValue;
use phi_core::{
    commands::{SetSpaceTheme, SpaceTheme},
    metadata_intent::{Field, Intents, Kind as MetadataKind},
};

fn command(id: &str, theme: Option<&str>, color: &str, operation: u8) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::SetSpaceTheme(SetSpaceTheme {
            id: LocalSpaceId::new(id.into()).unwrap(),
            theme: theme.map_or(SpaceTheme::FollowGlobal, |t| SpaceTheme::Pinned {
                theme: t.into(),
                resolved_color_hex: color.into(),
            }),
            keep_palette: false,
        }),
    }
}
pub(super) fn local(store: &Store<'_, '_>) -> String {
    store
        .db
        .query_row(
            "SELECT local_ref_id FROM space_mappings WHERE global_uuid=?",
            [b"space-00".as_slice()],
            |r| r.get(0),
        )
        .unwrap()
}
fn raw(store: &Store<'_, '_>, id: &str) -> Option<String> {
    store
        .db
        .query_row(
            "SELECT text_value FROM space_preferences WHERE space_id=? AND key='theme'",
            [id],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}
pub(super) fn intent(store: &Store<'_, '_>, id: &str) -> Intents {
    let v: Option<MetadataIntentValue> = store
        .db
        .query_row(
            "SELECT intent FROM space_local_state WHERE local_id=?",
            [id],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
        .flatten();
    v.map(|v| v.0)
        .unwrap_or_else(|| Intents::new(MetadataKind::Space))
}
fn row(store: &Store<'_, '_>, id: &str) -> (String, TimestampValue) {
    store
        .db
        .query_row(
            "SELECT color_hex,updated_at FROM spaces WHERE local_id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}
pub(super) fn offline() -> Fixture {
    let f = Fixture::new();
    let db = f.connection();
    for id in ["ordinary", "default-space"] {
        db.execute(
            "INSERT INTO spaces VALUES(?,'Default','Local','before','icon',0,0,?,?,0,0)",
            params![
                id,
                TimestampValue(LocalTimestamp::from_unix_milliseconds(100)),
                TimestampValue(LocalTimestamp::from_unix_milliseconds(100))
            ],
        )
        .unwrap();
    }
    db.execute(
        "INSERT INTO space_preferences VALUES('ordinary','future-option','preserved',NULL)",
        [],
    )
    .unwrap();
    db.execute("UPDATE store_meta SET storage_commit_sequence=2", [])
        .unwrap();
    f
}
#[test]
fn space_theme_keeps_empty_presence_unknown_keys_and_native_clear_color_semantics() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = row(&store, "ordinary");
    let clock = store.control.state().unwrap().high_water;
    let empty = command("ordinary", Some(""), "before", 91);
    assert!(matches!(
        store.execute_at(store.token(), &empty, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(raw(&store, "ordinary"), Some("".into()));
    assert_eq!(row(&store, "ordinary"), before);
    assert!(intent(&store, "ordinary").is_empty());
    assert_eq!(store.control.state().unwrap().high_water, clock);
    let pinned = command("ordinary", Some("é"), "#resolved", 92);
    let result = store.execute_at(store.token(), &pinned, date()).unwrap();
    assert_eq!(
        row(&store, "ordinary"),
        ("#resolved".into(), TimestampValue(date()))
    );
    assert_eq!(
        intent(&store, "ordinary").get(Field::Theme),
        Some(&SettingValue::string("é", 1123))
    );
    assert_eq!(
        intent(&store, "ordinary").get(Field::Color),
        Some(&SettingValue::string("#resolved", 1123))
    );
    let stable = f.scan();
    assert_eq!(
        store.execute_at(store.token(), &pinned, date()).unwrap(),
        result
    );
    assert_eq!(f.scan(), stable);
    assert!(matches!(
        store
            .execute_at(
                store.token(),
                &command("ordinary", Some("e\u{301}"), "#resolved", 93),
                date()
            )
            .unwrap(),
        Outcome::Unchanged(_)
    ));
    assert_eq!(raw(&store, "ordinary"), Some("é".into()));
    let before = row(&store, "ordinary");
    store
        .execute_at(
            store.token(),
            &command("ordinary", None, "ignored", 94),
            date(),
        )
        .unwrap();
    assert_eq!(raw(&store, "ordinary"), None);
    assert_eq!(
        row(&store, "ordinary"),
        before,
        "clearing a theme does not recolor the Space"
    );
    assert_eq!(
        intent(&store, "ordinary").get(Field::Theme),
        Some(&SettingValue::string("", 1124))
    );
    assert_eq!(
        intent(&store, "ordinary")
            .get(Field::Color)
            .unwrap()
            .updated_at_ms,
        1123
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT text_value FROM space_preferences WHERE key='future-option'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "preserved"
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(raw(&store, "ordinary"), None);
    assert_eq!(row(&store, "ordinary"), before);
}

#[test]
fn space_theme_default_identity_keeps_theme_local_and_publishes_only_color_intent() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(
            store.token(),
            &command("default-space", Some("future-theme"), "before", 91),
            date(),
        )
        .unwrap();
    assert!(intent(&store, "default-space").is_empty());
    let clock = store.control.state().unwrap().high_water;
    store
        .execute_at(
            store.token(),
            &command("default-space", Some("other"), "before", 92),
            date(),
        )
        .unwrap();
    assert_eq!(store.control.state().unwrap().high_water, clock);
    store
        .execute_at(
            store.token(),
            &command("default-space", Some("other"), "#new", 93),
            date(),
        )
        .unwrap();
    assert_eq!(intent(&store, "default-space").iter().count(), 1);
    assert!(intent(&store, "default-space").get(Field::Color).is_some());
    assert_eq!(raw(&store, "default-space"), Some("other".into()));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_theme_failure_cannot_commit_preference_without_color_intent_or_receipt() {
    for failure in [
        Some(Failure::Reservation),
        Some(Failure::Row),
        Some(Failure::Intent),
        Some(Failure::Sequence),
        Some(Failure::Receipt),
        Some(Failure::Commit),
        None,
    ] {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let c = command("ordinary", Some("theme"), "#color", 91);
        if failure.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER reject_theme BEFORE UPDATE ON spaces BEGIN SELECT RAISE(ABORT,'color failure after preference'); END").unwrap();
        }
        let before = f.scan();
        store.failure = failure;
        assert!(store.execute_at(store.token(), &c, date()).is_err());
        if failure != Some(Failure::Commit) {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &c, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(raw(&store, "ordinary"), Some("theme".into()));
        assert_eq!(row(&store, "ordinary").0, "#color");
        assert_eq!(intent(&store, "ordinary").iter().count(), 2);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn space_theme_remote_winners_resolve_independently_and_late_ack_keeps_later_choice() {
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
            &command(&id, Some("Local"), "#local", 91),
            date(),
        )
        .unwrap();
    let mut e = PhiEntity::decode(&payload("space-00", "Remote name", 5000)).unwrap();
    let Some(EntityKind::Space(s)) = &mut e.kind else {
        panic!()
    };
    s.color_hex = Some(SettingValue::string("Remote color", 1));
    s.theme_id = Some(SettingValue {
        value: Some(Scalar::String("Remote theme".into())),
        updated_at_ms: 5000,
        unknown: vec![0xa0, 6, 8],
    });
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"new-theme", false, &[arrival(3, &e.encode())]),
    )
    .unwrap();
    assert_eq!(raw(&store, &id), Some("Remote theme".into()));
    assert_eq!(row(&store, &id).0, "#local");
    assert!(intent(&store, &id).get(Field::Theme).is_none());
    store
        .execute_at(
            store.token(),
            &command(&id, Some("Next"), "#local", 92),
            date(),
        )
        .unwrap();
    assert_eq!(
        intent(&store, &id).get(Field::Theme).unwrap().unknown,
        [0xa0, 6, 8]
    );
    let a = issue(&mut store, &h, &private, 93);
    let sent = retained(&store, 93);
    store
        .execute_at(
            store.token(),
            &command(&id, Some("Later"), "#later", 94),
            date(),
        )
        .unwrap();
    let current = intent(&store, &id);
    complete(&mut store, a, &results(&sent, 1, 4));
    assert_eq!(intent(&store, &id), current);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"drain", false, &[])).unwrap();
    let a = issue(&mut store, &h, &private, 95);
    let sent = retained(&store, 95);
    complete(&mut store, a, &results(&sent, 1, 5));
    assert!(intent(&store, &id).is_empty());
    assert_eq!(raw(&store, &id), Some("Later".into()));
}

#[test]
fn space_theme_local_choice_survives_page_gap_and_account_cleanup_with_seed() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    setup(&mut store, &private, &proof, false, 1);
    let id = local(&store);
    let h = begin(&mut store, &private, &proof);
    let mut arrivals = (0..25)
        .map(|n| arrival(1, &payload(&format!("before-{n:02}"), "Filler", 1)))
        .collect::<Vec<_>>();
    let mut e = PhiEntity::decode(&payload("space-00", "Remote", 50)).unwrap();
    let Some(EntityKind::Space(s)) = &mut e.kind else {
        panic!()
    };
    s.theme_id = Some(SettingValue::string("Old remote", 50));
    arrivals.push(arrival(3, &e.encode()));
    finish(
        &mut store,
        &h,
        &private,
        &page(b"theme-gap", false, &arrivals),
    )
    .unwrap();
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=2 AND identity=?",[b"space-00".as_slice()],|r|r.get::<_,bool>(0)).unwrap());
    store
        .execute_at(
            store.token(),
            &command(&id, Some("Chosen"), "#chosen", 91),
            date(),
        )
        .unwrap();
    let saved = intent(&store, &id);
    store
        .materialize_sync_spaces(store.token(), &h, 1200)
        .unwrap();
    assert_eq!(raw(&store, &id), Some("Chosen".into()));
    assert_eq!(intent(&store, &id), saved);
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
    assert_eq!(intent(&store, &id), saved);
    assert_eq!(raw(&store, &id), Some("Chosen".into()));
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM space_mappings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(store.token(), &command(&id, None, "unused", 92), date())
        .unwrap();
    assert_eq!(raw(&store, &id), None);
    assert_eq!(row(&store, &id).0, "#chosen");
}

#[test]
fn space_theme_contradictory_raw_preference_refuses_mount_without_advancing_control() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(
            store.token(),
            &command("ordinary", Some("theme"), "before", 91),
            date(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE space_preferences SET text_value='contradiction' WHERE key='theme'",
            [],
        )
        .unwrap();
    drop(store);
    let before = f.scan();
    let clock = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::InvalidData)
    ));
    assert_eq!(f.scan(), before);
    assert_eq!(control.state().unwrap(), clock);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

#[test]
fn space_theme_unavailable_missing_and_runtime_private_targets_never_write_preferences() {
    let f = offline();
    let db = f.connection();
    db.execute(
        "UPDATE spaces SET visibility=1 WHERE local_id='ordinary'",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO spaces VALUES('space.incognito.test','Default','Private','','',0,0,?,?,0,0)",
        params![TimestampValue(date()), TimestampValue(date())],
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for (i, (id, reason)) in [
        ("ordinary", Rejection::UnavailableOwner),
        ("missing", Rejection::NotFound),
        ("space.incognito.test", Rejection::UnavailableOwner),
    ]
    .into_iter()
    .enumerate()
    {
        let clock = store.control.state().unwrap().high_water;
        assert!(
            matches!(store.execute_at(store.token(),&command(id,Some("new"),"#new",91+i as u8),date()).unwrap(),Outcome::Rejected{reason:r,..} if r==reason)
        );
        assert_eq!(store.control.state().unwrap().high_water, clock);
        assert_eq!(raw(&store, id), None);
    }
}
