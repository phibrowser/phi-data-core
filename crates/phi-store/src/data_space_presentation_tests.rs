use super::*;
use crate::values::RawNumberValue;
use phi_core::{
    commands::{SetSpacePresentation, SpacePresentation},
    numeric::{FiniteReal, RawNumber},
};
use space_theme::offline;

const KEYS: [&str; 4] = [
    "pureTheme.slider",
    "saturation.overlayLight",
    "saturation.overlayDark",
    "saturation.windowBackgroundDark",
];
fn request(id: &str, kind: usize, value: f64, op: u8) -> Request {
    let value = FiniteReal::new(value).unwrap();
    Request {
        store: StoreId::from_bytes([2; 16]),
        operation: OperationId::from_bytes([op; 16]),
        expected_revision: None,
        command: Command::SetSpacePresentation(SetSpacePresentation {
            id: LocalSpaceId::new(id.into()).unwrap(),
            value: match kind {
                0 => SpacePresentation::PureThemeSlider(value),
                1 => SpacePresentation::OverlayLightSaturation(value),
                _ => SpacePresentation::OverlayDarkSaturation(value),
            },
        }),
    }
}
fn raw(store: &Store<'_, '_>, id: &str, key: &str) -> Option<RawNumber> {
    store
        .db
        .query_row(
            "SELECT raw_number FROM space_preferences WHERE space_id=? AND key=?",
            params![id, key],
            |r| r.get::<_, RawNumberValue>(0),
        )
        .optional()
        .unwrap()
        .map(|v| v.0)
}
fn seed(store: &mut Store<'_, '_>, id: &str, key: &str, value: RawNumber) {
    store.commit_lifecycle(|db| {db.execute("INSERT INTO space_preferences(space_id,key,raw_number) VALUES(?,?,?) ON CONFLICT(space_id,key) DO UPDATE SET raw_number=excluded.raw_number",params![id,key,RawNumberValue(value)])?;Ok(())}).unwrap();
}
fn stable(store: &Store<'_, '_>, id: &str) -> (String, TimestampValue, TimestampValue) {
    store
        .db
        .query_row(
            "SELECT color_hex,created_at,updated_at FROM spaces WHERE local_id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}
#[test]
fn space_presentation_finite_commands_match_frozen_native_bits_and_coupled_roles() {
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-space-presentation.json"
    ))
    .unwrap();
    let mut covered = 0;
    for case in reference["cases"].as_array().unwrap() {
        let kind = match case["kind"].as_str().unwrap() {
            "slider" => 0,
            "light" => 1,
            "dark" => 2,
            _ => continue,
        };
        let input =
            f64::from_bits(u64::from_str_radix(case["input"].as_str().unwrap(), 16).unwrap());
        if !input.is_finite() {
            continue;
        }
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        for (key, value) in [
            (KEYS[1], 0.25_f64),
            (KEYS[2], 0.5),
            (KEYS[3], 0.6),
            ("saturation.future", 0.7),
        ] {
            seed(
                &mut store,
                "ordinary",
                key,
                RawNumber::Binary64(value.to_bits()),
            );
        }
        let before = stable(&store, "ordinary");
        let clock = store.control.state().unwrap().high_water;
        store
            .execute_at(store.token(), &request("ordinary", kind, input, 91), date())
            .unwrap();
        for (i, key) in KEYS.iter().enumerate() {
            let expected = if i == 0 {
                &case["output"]["sliders"]["target"]
            } else {
                &case["output"]["saturation"]["target"]
                    [["", "overlayLight", "overlayDark", "windowBackgroundDark"][i]]
            };
            let expected = expected
                .as_str()
                .map(|s| RawNumber::Binary64(u64::from_str_radix(s, 16).unwrap()));
            assert_eq!(
                raw(&store, "ordinary", key),
                expected,
                "{kind}/{input}/{key}"
            );
        }
        assert_eq!(stable(&store, "ordinary"), before);
        assert_eq!(store.control.state().unwrap().high_water, clock);
        assert_eq!(
            raw(&store, "ordinary", "saturation.future"),
            Some(RawNumber::Binary64(0.7f64.to_bits()))
        );
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM space_local_state", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
        covered += 1;
    }
    assert_eq!(covered, 30);
}
#[test]
fn space_presentation_preserves_equal_raw_encodings_and_exact_retry_but_replaces_explicit_nan() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    for (key, value) in [
        (KEYS[0], RawNumber::Integer(50)),
        (KEYS[1], RawNumber::Binary32(0.5f32.to_bits())),
        (KEYS[2], RawNumber::Binary64(f64::NAN.to_bits())),
        (KEYS[3], RawNumber::Binary32(0.5f32.to_bits())),
    ] {
        seed(&mut store, "ordinary", key, value)
    }
    let clock = store.control.state().unwrap().high_water;
    for (kind, value, op) in [(0, 50.0, 91), (1, 0.5, 92)] {
        assert!(matches!(
            store
                .execute_at(store.token(), &request("ordinary", kind, value, op), date())
                .unwrap(),
            Outcome::Unchanged(_)
        ));
    }
    assert_eq!(
        raw(&store, "ordinary", KEYS[0]),
        Some(RawNumber::Integer(50))
    );
    assert_eq!(
        raw(&store, "ordinary", KEYS[1]),
        Some(RawNumber::Binary32(0.5f32.to_bits()))
    );
    let c = request("ordinary", 2, 0.5, 93);
    let receipt = store.execute_at(store.token(), &c, date()).unwrap();
    assert!(matches!(receipt, Outcome::Changed(_)));
    assert_eq!(
        raw(&store, "ordinary", KEYS[2]),
        Some(RawNumber::Binary64(0.5f64.to_bits()))
    );
    assert_eq!(
        raw(&store, "ordinary", KEYS[3]),
        Some(RawNumber::Binary32(0.5f32.to_bits()))
    );
    store
        .execute_at(store.token(), &request("ordinary", 2, 0.8, 94), date())
        .unwrap();
    assert_eq!(
        store.execute_at(store.token(), &c, date()).unwrap(),
        receipt
    );
    assert_eq!(
        raw(&store, "ordinary", KEYS[2]),
        Some(RawNumber::Binary64(0.8f64.to_bits()))
    );
    assert!(matches!(
        store.execute_at(store.token(), &request("ordinary", 2, 0.9, 93), date()),
        Err(Error::OperationIdConflict)
    ));
    seed(
        &mut store,
        "ordinary",
        KEYS[0],
        RawNumber::Binary64((-0.0f64).to_bits()),
    );
    assert!(matches!(
        store
            .execute_at(store.token(), &request("ordinary", 0, 0.0, 95), date())
            .unwrap(),
        Outcome::Unchanged(_)
    ));
    assert_eq!(
        raw(&store, "ordinary", KEYS[0]),
        Some(RawNumber::Binary64((-0.0f64).to_bits()))
    );
    assert_eq!(store.control.state().unwrap().high_water, clock);
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}
#[test]
fn space_presentation_dark_roles_share_write_receipt_and_commit_failure_boundaries() {
    for failure in [
        Failure::SpacePresentation(0),
        Failure::SpacePresentation(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Receipt,
        Failure::Commit,
    ] {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        let clock = store.control.state().unwrap().high_water;
        let c = request("ordinary", 2, 0.8, 91);
        store.failure = Some(failure);
        assert!(store.execute_at(store.token(), &c, date()).is_err());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let expected =
            (failure == Failure::Commit).then_some(RawNumber::Binary64(0.8f64.to_bits()));
        assert_eq!(raw(&store, "ordinary", KEYS[2]), expected);
        assert_eq!(raw(&store, "ordinary", KEYS[3]), expected);
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before)
        }
        let result = store.execute_at(store.token(), &c, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        assert_eq!(store.execute_at(store.token(), &c, date()).unwrap(), result);
        assert_eq!(store.control.state().unwrap().high_water, clock);
    }
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    store.db.execute_batch("CREATE TEMP TRIGGER reject_second_role BEFORE INSERT ON space_preferences WHEN NEW.key='saturation.windowBackgroundDark' BEGIN SELECT RAISE(ABORT,'second role fault'); END").unwrap();
    assert!(
        store
            .execute_at(store.token(), &request("ordinary", 2, 0.8, 91), date())
            .is_err()
    );
    assert_eq!(f.scan(), before);
}
#[test]
fn space_presentation_default_identity_is_local_and_missing_private_hidden_owners_are_rejected() {
    for mode in ["missing", "private", "hidden", "unavailable"] {
        let f = offline();
        let db = f.connection();
        let id = if mode == "private" {
            db.execute(
                "UPDATE spaces SET local_id='space.incognito.fixture' WHERE local_id='ordinary'",
                [],
            )
            .unwrap();
            db.execute("UPDATE space_preferences SET space_id='space.incognito.fixture' WHERE space_id='ordinary'",[]).unwrap();
            "space.incognito.fixture"
        } else if mode == "missing" {
            "missing"
        } else {
            "ordinary"
        };
        if mode == "hidden" {
            db.execute(
                "UPDATE spaces SET visibility=1 WHERE local_id='ordinary'",
                [],
            )
            .unwrap();
        }
        if mode == "unavailable" {
            db.execute(
                "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                [],
            )
            .unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let clock = store.control.state().unwrap().high_water;
        assert!(matches!(
            store
                .execute_at(store.token(), &request(id, 2, 0.8, 91), date())
                .unwrap(),
            Outcome::Rejected { .. }
        ));
        assert_eq!(raw(&store, id, KEYS[2]), None);
        assert_eq!(store.control.state().unwrap().high_water, clock);
    }
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let clock = store.control.state().unwrap().high_water;
    store
        .execute_at(
            store.token(),
            &request("default-space", 0, 200.0, 91),
            date(),
        )
        .unwrap();
    assert_eq!(
        raw(&store, "default-space", KEYS[0]),
        Some(RawNumber::Binary64(100.0f64.to_bits()))
    );
    assert_eq!(store.control.state().unwrap().high_water, clock);
}
#[test]
fn space_presentation_does_not_publish_and_survives_remote_metadata_and_account_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (initial, _) = setup(&mut store, &private, &proof, false, 1);
    let a = issue(&mut store, &initial, &private, 179);
    let j = retained(&store, 179);
    let mut remote = PhiEntity::decode(
        j.artifact.record().entries[0]
            .snapshot
            .projection
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    complete(&mut store, a, &results(&j, 1, 3));
    let Some(EntityKind::Space(s)) = &mut remote.kind else {
        panic!()
    };
    s.name = Some(SettingValue::string("New account name", 30));
    let id = space_theme::local(&store);
    let clock = store.control.state().unwrap().high_water;
    store
        .execute_at(store.token(), &request(&id, 2, 0.8, 91), date())
        .unwrap();
    store
        .execute_at(store.token(), &request(&id, 0, 70.25, 92), date())
        .unwrap();
    assert_eq!(store.control.state().unwrap().high_water, clock);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"presentation-remote",
            false,
            &[arrival(4, &remote.encode())],
        ),
    )
    .unwrap();
    settle_initial_settings(&mut store, &h, &private);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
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
    assert_eq!(
        raw(&store, &id, KEYS[0]),
        Some(RawNumber::Binary64(70.25f64.to_bits()))
    );
    assert_eq!(
        raw(&store, &id, KEYS[2]),
        Some(RawNumber::Binary64(0.8f64.to_bits()))
    );
    assert_eq!(
        raw(&store, &id, KEYS[3]),
        Some(RawNumber::Binary64(0.8f64.to_bits()))
    );
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

#[test]
fn space_presentation_delete_clears_full_preference_domain_and_preserves_other_spaces() {
    use crate::data::space_deletion::{
        self,
        local::{Decision, Start, Work},
    };
    use phi_core::{
        bookmarks::editing::Patch,
        commands::{EditSpaceOpacity, SetSpaceTheme, SpaceTheme},
    };
    for fail in [false, true] {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .execute_at(store.token(), &request("ordinary", 2, 0.8, 91), date())
            .unwrap();
        store
            .execute_at(store.token(), &request("ordinary", 0, 42.0, 92), date())
            .unwrap();
        seed(&mut store, "default-space", KEYS[0], RawNumber::Integer(12));
        for (op, command) in [
            (
                93,
                Command::SetSpaceTheme(SetSpaceTheme {
                    id: LocalSpaceId::new("ordinary".into()).unwrap(),
                    theme: SpaceTheme::Pinned {
                        theme: "night".into(),
                        resolved_color_hex: "#123".into(),
                    },
                    keep_palette: false,
                }),
            ),
            (
                94,
                Command::EditSpaceOpacity(EditSpaceOpacity {
                    id: LocalSpaceId::new("ordinary".into()).unwrap(),
                    light: Patch::Set(FiniteReal::new(0.5).unwrap()),
                    dark: Patch::Keep,
                }),
            ),
        ] {
            store
                .execute_at(
                    store.token(),
                    &Request {
                        operation: OperationId::from_bytes([op; 16]),
                        store: store.token().store,
                        expected_revision: None,
                        command,
                    },
                    date(),
                )
                .unwrap();
        }
        // A linked palette set after the theme is part of the same domain.
        store
            .execute_at(
                store.token(),
                &Request {
                    operation: OperationId::from_bytes([95; 16]),
                    store: store.token().store,
                    expected_revision: None,
                    command: Command::SetSpacePresentation(SetSpacePresentation {
                        id: LocalSpaceId::new("ordinary".into()).unwrap(),
                        value: SpacePresentation::ThemePalette(phi_core::commands::ThemePalette {
                            hue: FiniteReal::new(0.3).unwrap(),
                            saturation: FiniteReal::new(0.5).unwrap(),
                            brightness: FiniteReal::new(0.6).unwrap(),
                            harmony: phi_core::commands::PaletteHarmony::Analogous,
                        }),
                    }),
                },
                date(),
            )
            .unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM space_preferences WHERE space_id='ordinary' AND key LIKE 'palette.%'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            4
        );
        let id = LocalSpaceId::new("ordinary".into()).unwrap();
        let Start::Review(a) = store
            .request_local_space_deletion(
                store.token(),
                OperationId::from_bytes([205; 16]),
                id.clone(),
                0,
            )
            .unwrap()
        else {
            panic!()
        };
        let Decision::Dispatch(mut a) = store
            .finish_local_space_deletion_review(
                a,
                space_deletion::Observation::Present {
                    local: id,
                    importing: false,
                },
                0,
            )
            .unwrap()
        else {
            panic!()
        };
        if fail {
            let before = f.scan();
            store.failure = Some(Failure::Row);
            assert!(
                store
                    .finish_local_space_deletion(a, space_deletion::Outcome::Hidden, 0, date())
                    .is_err()
            );
            assert_eq!(f.scan(), before);
            store.failure = None;
            let Work::Lookup(retry) = store
                .lookup_local_space_deletion(store.token(), OperationId::from_bytes([205; 16]), 0)
                .unwrap()
            else {
                panic!()
            };
            a = retry;
        }
        store
            .finish_local_space_deletion(a, space_deletion::Outcome::Hidden, 0, date())
            .unwrap();
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM space_preferences WHERE space_id='ordinary'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            raw(&store, "default-space", KEYS[0]),
            Some(RawNumber::Integer(12))
        );
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
    }
}
