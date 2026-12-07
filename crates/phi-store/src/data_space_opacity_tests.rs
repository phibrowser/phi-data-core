use super::space_theme::{intent, local, offline};
use super::*;
use crate::values::RawNumberValue;
use phi_core::{
    bookmarks::editing::Patch,
    commands::EditSpaceOpacity,
    metadata_intent::Field,
    numeric::{FiniteReal, RawNumber},
};

fn set(v: f64) -> Patch<FiniteReal> {
    Patch::Set(FiniteReal::new(v).unwrap())
}
fn command(id: &str, light: Patch<FiniteReal>, dark: Patch<FiniteReal>, op: u8) -> Request {
    Request {
        operation: OperationId::from_bytes([op; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::EditSpaceOpacity(EditSpaceOpacity {
            id: LocalSpaceId::new(id.into()).unwrap(),
            light,
            dark,
        }),
    }
}
fn raw(store: &Store<'_, '_>, id: &str, field: &str) -> Option<RawNumber> {
    store
        .db
        .query_row(
            "SELECT raw_number FROM space_preferences WHERE space_id=? AND key=?",
            params![id, field],
            |r| r.get::<_, RawNumberValue>(0),
        )
        .optional()
        .unwrap()
        .map(|v| v.0)
}
fn date_of(store: &Store<'_, '_>, id: &str) -> TimestampValue {
    store
        .db
        .query_row(
            "SELECT updated_at FROM spaces WHERE local_id=?",
            [id],
            |r| r.get(0),
        )
        .unwrap()
}
fn milli(store: &Store<'_, '_>, id: &str, field: Field) -> Option<i64> {
    intent(store, id).get(field).map(SettingValue::integer)
}
fn remote(light: i64, ls: i64, dark: i64, ds: i64) -> Vec<u8> {
    let mut e = PhiEntity::decode(&payload("space-00", "Remote", 20)).unwrap();
    let Some(EntityKind::Space(s)) = &mut e.kind else {
        panic!()
    };
    s.overlay_opacity_light = Some(SettingValue {
        value: Some(Scalar::Int(light)),
        updated_at_ms: ls,
        unknown: vec![0xa0, 6, 8],
    });
    s.overlay_opacity_dark = Some(SettingValue {
        value: Some(Scalar::Int(dark)),
        updated_at_ms: ds,
        unknown: vec![],
    });
    e.encode()
}

#[test]
fn space_opacity_preserves_precision_presence_dates_and_exact_retry_without_spurious_stamps() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = date_of(&store, "ordinary");
    let c = command("ordinary", set(0.123456789), set(-0.07551), 91);
    let result = store.execute_at(store.token(), &c, date()).unwrap();
    assert!(matches!(result, Outcome::Changed(_)));
    assert_eq!(milli(&store, "ordinary", Field::OpacityLight), Some(123));
    assert_eq!(milli(&store, "ordinary", Field::OpacityDark), Some(-76));
    assert_eq!(
        raw(&store, "ordinary", "opacity.light"),
        Some(RawNumber::Binary64(0.123456789f64.to_bits()))
    );
    assert_eq!(date_of(&store, "ordinary"), before);
    let clock = store.control.state().unwrap().high_water;
    let saved = intent(&store, "ordinary");
    let precise = command("ordinary", set(0.1234), Patch::Keep, 92);
    assert!(matches!(
        store.execute_at(store.token(), &precise, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(store.control.state().unwrap().high_water, clock);
    assert_eq!(intent(&store, "ordinary"), saved);
    assert_eq!(
        raw(&store, "ordinary", "opacity.light"),
        Some(RawNumber::Binary64(0.1234f64.to_bits()))
    );
    assert_eq!(store.execute_at(store.token(), &c, date()).unwrap(), result);
    assert_eq!(
        raw(&store, "ordinary", "opacity.light"),
        Some(RawNumber::Binary64(0.1234f64.to_bits()))
    );
    assert!(matches!(
        store
            .execute_at(
                store.token(),
                &command("ordinary", set(0.1234), Patch::Keep, 93),
                date()
            )
            .unwrap(),
        Outcome::Unchanged(_)
    ));
    let overflow = command("ordinary", set(f64::MAX), set(0.5), 94);
    assert!(matches!(
        store.execute_at(store.token(), &overflow, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::InvalidState,
            ..
        }
    ));
    assert_eq!(intent(&store, "ordinary"), saved);
    assert_eq!(store.control.state().unwrap().high_water, clock);
    store
        .execute_at(
            store.token(),
            &command("ordinary", set(-0.0014), Patch::Clear, 95),
            date(),
        )
        .unwrap();
    assert_eq!(milli(&store, "ordinary", Field::OpacityLight), Some(-1));
    assert_eq!(milli(&store, "ordinary", Field::OpacityDark), Some(-1));
    let clock = store.control.state().unwrap().high_water;
    store
        .execute_at(
            store.token(),
            &command("ordinary", Patch::Clear, Patch::Keep, 96),
            date(),
        )
        .unwrap();
    assert_eq!(raw(&store, "ordinary", "opacity.light"), None);
    assert_eq!(store.control.state().unwrap().high_water, clock);
    assert_eq!(date_of(&store, "ordinary"), before);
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
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.execute_at(store.token(), &c, date()).unwrap(), result);
    assert_eq!(raw(&store, "ordinary", "opacity.light"), None);
}

#[test]
fn space_opacity_equal_source_numbers_remain_exact_and_explicit_edits_can_replace_nonfinite_evidence()
 {
    for (number, same) in [
        (RawNumber::Integer(1), 1.0),
        (RawNumber::Binary32(0.125f32.to_bits()), 0.125),
        (RawNumber::Binary64((-0.0f64).to_bits()), 0.0),
        (RawNumber::Binary64(f64::NAN.to_bits()), f64::NAN),
        (RawNumber::Binary32(f32::INFINITY.to_bits()), f64::INFINITY),
    ] {
        let f = offline();
        f.connection()
            .execute(
                "INSERT INTO space_preferences VALUES('ordinary','opacity.light',NULL,?)",
                [RawNumberValue(number)],
            )
            .unwrap();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let clock = store.control.state().unwrap().high_water;
        let patch = if same.is_finite() {
            set(same)
        } else {
            Patch::Keep
        };
        assert!(matches!(
            store
                .execute_at(
                    store.token(),
                    &command("ordinary", patch, Patch::Keep, 91),
                    date()
                )
                .unwrap(),
            Outcome::Unchanged(_)
        ));
        assert_eq!(raw(&store, "ordinary", "opacity.light"), Some(number));
        assert_eq!(store.control.state().unwrap().high_water, clock);
        assert!(intent(&store, "ordinary").is_empty());
        store
            .execute_at(
                store.token(),
                &command("ordinary", set(0.0005), set(-0.0005), 92),
                date(),
            )
            .unwrap();
        assert_eq!(milli(&store, "ordinary", Field::OpacityLight), Some(1));
        // Absent -> explicit -0.0005 has the same -1 wire sentinel.
        assert_eq!(milli(&store, "ordinary", Field::OpacityDark), None);
        assert_eq!(
            raw(&store, "ordinary", "opacity.dark"),
            Some(RawNumber::Binary64((-0.0005f64).to_bits()))
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn space_opacity_both_appearances_intent_and_receipt_share_every_failure_boundary() {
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
        let c = command("ordinary", set(0.123456789), set(-0.07551), 91);
        if failure.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER reject_dark BEFORE INSERT ON space_preferences WHEN NEW.key='opacity.dark' BEGIN SELECT RAISE(ABORT,'second preference'); END").unwrap();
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
        assert_eq!(milli(&store, "ordinary", Field::OpacityLight), Some(123));
        assert_eq!(milli(&store, "ordinary", Field::OpacityDark), Some(-76));
        assert_eq!(
            raw(&store, "ordinary", "opacity.light"),
            Some(RawNumber::Binary64(0.123456789f64.to_bits()))
        );
        assert_eq!(
            raw(&store, "ordinary", "opacity.dark"),
            Some(RawNumber::Binary64((-0.07551f64).to_bits()))
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn space_opacity_remote_lww_is_independent_and_old_ack_cannot_clear_later_same_milli_edit() {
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
            &command(&id, set(0.123456789), set(-0.07551), 91),
            date(),
        )
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"opacity",
            false,
            &[arrival(3, &remote(-333, 5000, 500, 1))],
        ),
    )
    .unwrap();
    assert_eq!(raw(&store, &id, "opacity.light"), None);
    assert_eq!(milli(&store, &id, Field::OpacityLight), None);
    assert_eq!(
        raw(&store, &id, "opacity.dark"),
        Some(RawNumber::Binary64((-0.07551f64).to_bits()))
    );
    assert_eq!(milli(&store, &id, Field::OpacityDark), Some(-76));
    let a = issue(&mut store, &h, &private, 92);
    let sent = retained(&store, 92);
    let clock = store.control.state().unwrap().high_water;
    store
        .execute_at(
            store.token(),
            &command(&id, Patch::Keep, set(-0.0756), 93),
            date(),
        )
        .unwrap();
    assert_eq!(store.control.state().unwrap().high_water, clock);
    let current = intent(&store, &id);
    complete(&mut store, a, &results(&sent, 1, 4));
    assert_eq!(intent(&store, &id), current);
    assert_eq!(
        raw(&store, &id, "opacity.dark"),
        Some(RawNumber::Binary64((-0.0756f64).to_bits()))
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"drain", false, &[])).unwrap();
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([94; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(intent(&store, &id), current);
    // A later real wire edit creates new publication work; an equal accepted
    // wire value alone must not create an endless duplicate request loop.
    store
        .execute_at(
            store.token(),
            &command(&id, Patch::Keep, set(-0.1251), 95),
            date(),
        )
        .unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"new-intent", false, &[])).unwrap();
    let a = issue(&mut store, &h, &private, 96);
    let sent = retained(&store, 96);
    let snapshot = &sent
        .artifact
        .record()
        .entries
        .iter()
        .find(|e| e.snapshot.key.kind == Kind::Space)
        .unwrap()
        .snapshot;
    let Some(EntityKind::Space(s)) = PhiEntity::decode(snapshot.projection.as_deref().unwrap())
        .unwrap()
        .kind
    else {
        panic!()
    };
    assert_eq!(wire::value(&s.overlay_opacity_light).integer(), -333);
    assert_eq!(wire::value(&s.overlay_opacity_light).unknown, [0xa0, 6, 8]);
    assert_eq!(wire::value(&s.overlay_opacity_dark).integer(), -125);
    complete(&mut store, a, &results(&sent, 1, 5));
    assert!(intent(&store, &id).is_empty());
    assert_eq!(
        raw(&store, &id, "opacity.dark"),
        Some(RawNumber::Binary64((-0.1251f64).to_bits()))
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn space_opacity_page_gap_and_cleanup_preserve_raw_precision_and_completed_seed() {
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
    arrivals.push(arrival(3, &remote(444, 50, -333, 50)));
    finish(&mut store, &h, &private, &page(b"gap", false, &arrivals)).unwrap();
    assert!(store.db.query_row("SELECT pending_inbound IS NOT NULL FROM entity_cursors WHERE kind=2 AND identity=?", [b"space-00".as_slice()], |r| r.get::<_,bool>(0)).unwrap());
    store
        .execute_at(
            store.token(),
            &command(&id, set(0.123456789), Patch::Keep, 91),
            date(),
        )
        .unwrap();
    let saved = intent(&store, &id);
    store
        .materialize_sync_spaces(store.token(), &h, 1200)
        .unwrap();
    assert_eq!(intent(&store, &id), saved);
    assert_eq!(
        raw(&store, &id, "opacity.light"),
        Some(RawNumber::Binary64(0.123456789f64.to_bits()))
    );
    assert_eq!(raw(&store, &id, "opacity.dark"), None);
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
    let seed: crate::values::MetadataSeedValue = store
        .db
        .query_row(
            "SELECT projection_seed FROM space_local_state WHERE local_id=?",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    let Some(EntityKind::Space(s)) = &seed.0.entity().kind else {
        panic!()
    };
    assert_eq!(wire::value(&s.overlay_opacity_dark).integer(), -333);
    assert_eq!(wire::value(&s.overlay_opacity_dark).updated_at_ms, 50);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let clock = store.control.state().unwrap().high_water;
    // The remote -333 remains in the seed; clearing its absent raw value is no
    // new local edit and cannot silently restamp it as -1 during publication.
    store
        .execute_at(
            store.token(),
            &command(&id, Patch::Keep, Patch::Clear, 92),
            date(),
        )
        .unwrap();
    assert_eq!(store.control.state().unwrap().high_water, clock);
    assert_eq!(intent(&store, &id), saved);
    store
        .execute_at(
            store.token(),
            &command(&id, set(0.5), Patch::Keep, 93),
            date(),
        )
        .unwrap();
    assert_eq!(
        intent(&store, &id)
            .get(Field::OpacityLight)
            .unwrap()
            .unknown,
        [0xa0, 6, 8]
    );
}

#[test]
fn space_opacity_contradictory_intent_refuses_mount_without_control_changes() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(
            store.token(),
            &command("ordinary", set(0.123), Patch::Keep, 91),
            date(),
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE space_preferences SET raw_number=? WHERE key='opacity.light'",
            [RawNumberValue(RawNumber::Integer(123))],
        )
        .unwrap();
    drop(store);
    let before = f.scan();
    let state = control.state().unwrap();
    let checkpoint = control.checkpoint().unwrap();
    assert!(matches!(
        Store::open(&mut control, &f.path),
        Err(Error::InvalidData)
    ));
    assert_eq!(f.scan(), before);
    assert_eq!(control.state().unwrap(), state);
    assert_eq!(control.checkpoint().unwrap(), checkpoint);
}

#[test]
fn space_opacity_default_identity_syncs_but_missing_hidden_and_private_spaces_refuse() {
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
            matches!(store.execute_at(store.token(), &command(id, set(0.5), Patch::Clear, 91+i as u8), date()).unwrap(), Outcome::Rejected{reason:r,..} if r==reason)
        );
        assert_eq!(store.control.state().unwrap().high_water, clock);
        assert_eq!(raw(&store, id, "opacity.light"), None);
    }
    store
        .execute_at(
            store.token(),
            &command("default-space", set(0.5), set(1.5), 94),
            date(),
        )
        .unwrap();
    assert_eq!(
        milli(&store, "default-space", Field::OpacityLight),
        Some(500)
    );
    assert_eq!(
        milli(&store, "default-space", Field::OpacityDark),
        Some(1500)
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
