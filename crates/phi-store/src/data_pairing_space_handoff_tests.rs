use super::*;
use crate::values::{MetadataIntentValue, MetadataSeedValue};
use phi_core::{
    bookmarks::editing::Patch,
    commands::{EditSpace, EditSpaceOpacity, SetSpaceTheme, SpaceTheme},
    metadata_intent::{Field, Intents, Seed},
    numeric::FiniteReal,
    wire::{EntityKind, PhiEntity, Scalar, SettingValue, SpaceEntity},
};

fn execute(store: &mut Store<'_, '_>, command: Command, op: u8) -> Outcome {
    store
        .execute_at(
            store.token(),
            &Request {
                store: store.token().store,
                operation: OperationId::from_bytes([op; 16]),
                expected_revision: None,
                command,
            },
            date(),
        )
        .unwrap()
}
fn id() -> LocalSpaceId {
    LocalSpaceId::new("work".into()).unwrap()
}
fn edit_name(name: &str) -> Command {
    Command::EditSpace(EditSpace {
        id: id(),
        name: Some(name.into()),
        color_hex: None,
        icon_name: None,
    })
}
fn retained(store: &Store<'_, '_>) -> Intents {
    store
        .db
        .query_row(
            "SELECT intent FROM space_local_state WHERE local_id='work'",
            [],
            |r| r.get::<_, Option<MetadataIntentValue>>(0),
        )
        .optional()
        .unwrap()
        .flatten()
        .map(|v| v.0)
        .unwrap_or_else(|| Intents::new(phi_core::metadata_intent::Kind::Space))
}
fn seed(store: &Store<'_, '_>) -> Option<Vec<u8>> {
    store
        .db
        .query_row(
            "SELECT projection_seed FROM space_local_state WHERE local_id='work'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
        .flatten()
}
type RawSpace = (
    String,
    String,
    String,
    TimestampValue,
    Option<String>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);
fn raw(store: &Store<'_, '_>) -> RawSpace {
    store.db.query_row("SELECT name,color_hex,icon_name,updated_at,(SELECT text_value FROM space_preferences WHERE space_id='work' AND key='theme'),(SELECT raw_number FROM space_preferences WHERE space_id='work' AND key='opacity.light'),(SELECT raw_number FROM space_preferences WHERE space_id='work' AND key='opacity.dark') FROM spaces WHERE local_id='work'", [], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).unwrap()
}
fn remote() -> PhiEntity {
    PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: "s1".into(),
            name: Some(SettingValue::string("Account name", 1)),
            color_hex: Some(SettingValue::string("#account", 1)),
            icon_name: Some(SettingValue::string("account-icon", 1)),
            theme_id: Some(SettingValue {
                value: Some(Scalar::String("account-theme".into())),
                updated_at_ms: 1,
                unknown: vec![0xa0, 6, 8],
            }),
            overlay_opacity_light: Some(SettingValue {
                value: Some(Scalar::Int(750)),
                updated_at_ms: 1,
                ..Default::default()
            }),
            overlay_opacity_dark: Some(SettingValue {
                value: Some(Scalar::Int(-7)),
                updated_at_ms: 1,
                ..Default::default()
            }),
            profile_uuid: Some(SettingValue::string("p1", 1)),
            rank: Some(SettingValue::string("K", 1)),
            created_at_ms: 10,
            unknown: vec![0xa0, 6, 9],
        })),
        unknown: vec![0xa8, 6, 7],
    }
}
fn prepare(store: &mut Store<'_, '_>) -> DevicePrivateKey {
    add_space(store);
    execute(
        store,
        Command::EditSpace(EditSpace {
            id: id(),
            name: Some("Before".into()),
            color_hex: Some("#before".into()),
            icon_name: Some("before-icon".into()),
        }),
        211,
    );
    execute(
        store,
        Command::SetSpaceTheme(SetSpaceTheme {
            id: id(),
            theme: SpaceTheme::Pinned {
                theme: "".into(),
                resolved_color_hex: "#before".into(),
            },
            keep_palette: false,
        }),
        212,
    );
    execute(
        store,
        Command::EditSpaceOpacity(EditSpaceOpacity {
            id: id(),
            light: Patch::Set(FiniteReal::new(0.123456789).unwrap()),
            dark: Patch::Set(FiniteReal::new(0.8505).unwrap()),
        }),
        213,
    );
    execute(store, Command::ReorderSpaces(vec![id()]), 214);
    // A prior account's carrier is independent of current mapping authority.
    let mut old = remote();
    let Some(EntityKind::Space(s)) = &mut old.kind else {
        panic!()
    };
    s.space_uuid = "old-account".into();
    s.name = Some(SettingValue::string("Seed must not compete", 9000));
    store
        .db
        .execute(
            "UPDATE space_local_state SET projection_seed=? WHERE local_id='work'",
            [MetadataSeedValue(
                Seed::from_payload(&old.encode()).unwrap(),
            )],
        )
        .unwrap();
    prepared_existing_space(store, false)
}
fn arrival() -> Vec<u8> {
    let payload = remote().encode();
    let key = phi_core::sync::prepared::EntityKey::from_payload(&payload).unwrap();
    let cipher =
        phi_core::keys::seal_symmetric(&payload, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap();
    sync_tests::entity(&key.tag().unwrap(), 1, false, &cipher)
}

#[test]
fn reviewed_six_fields_keep_raw_and_seed_until_real_replay_while_new_edits_win() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = prepare(&mut store);
    let before = raw(&store);
    let old_seed = seed(&store);
    let old = retained(&store);
    let result = store
        .complete_pairing(store.token(), operation(), &private)
        .unwrap();
    assert_eq!(raw(&store), before);
    assert_eq!(seed(&store), old_seed);
    assert_eq!(retained(&store).iter().count(), 1); // Rank remains independently authored.
    assert_eq!(
        retained(&store).retained_iter().count(),
        old.retained_iter().count()
    );
    assert_eq!(
        retained(&store).pending_review().unwrap().revision(),
        result.revision()
    );
    assert!(matches!(
        execute(&mut store, edit_name("Before"), 215),
        Outcome::Unchanged(_)
    ));
    assert!(retained(&store).awaiting_reviewed_field(Field::Name));
    execute(&mut store, edit_name("After confirmation"), 216);
    let clock = store.control.state().unwrap().high_water;
    // Same wire milli-value, but a real new raw edit after user confirmation.
    execute(
        &mut store,
        Command::EditSpaceOpacity(EditSpaceOpacity {
            id: id(),
            light: Patch::Set(FiniteReal::new(0.1234).unwrap()),
            dark: Patch::Keep,
        }),
        217,
    );
    assert!(store.control.state().unwrap().high_water > clock);
    assert!(!retained(&store).awaiting_reviewed_field(Field::OpacityLight));
    // Some("") -> None is also a real post-review presence edit.
    execute(
        &mut store,
        Command::SetSpaceTheme(SetSpaceTheme {
            id: id(),
            theme: SpaceTheme::FollowGlobal,
            keep_palette: false,
        }),
        218,
    );
    assert!(!retained(&store).awaiting_reviewed_field(Field::Theme));
    let current = retained(&store);
    assert_eq!(
        store
            .complete_pairing(store.token(), operation(), &private)
            .unwrap(),
        result
    );
    assert_eq!(retained(&store), current);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = sync_tests::fresh(&mut store, &private);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"reviewed", false, &[arrival()]),
    )
    .unwrap();
    let now = raw(&store);
    assert_eq!(
        (now.0.as_str(), now.1.as_str(), now.2.as_str()),
        ("After confirmation", "#account", "account-icon")
    );
    assert_eq!(now.4, None);
    assert_eq!(
        now.5,
        Some(phi_core::numeric::RawNumber::Binary64(0.1234f64.to_bits()).encode())
    );
    assert_eq!(now.6, None);
    assert_eq!(retained(&store).pending_review(), None);
    assert!(retained(&store).get(Field::Name).is_some());
    assert!(retained(&store).get(Field::Rank).is_some());
    let seed = Seed::decode(&seed(&store).unwrap()).unwrap();
    let Some(EntityKind::Space(s)) = &seed.entity().kind else {
        panic!()
    };
    assert_eq!(wire::value(&s.theme_id).unknown, [0xa0, 6, 8]);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn reviewed_fields_cleanup_restores_original_intent_before_retiring_pairing_proof() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = prepare(&mut store);
    let original = retained(&store);
    let original_raw = raw(&store);
    let original_seed = seed(&store);
    store
        .complete_pairing(store.token(), operation(), &private)
        .unwrap();
    let cleanup_op = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup_op,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, cleanup_op);
    store
        .retire_local_sync_metadata(store.token(), cleanup_op)
        .unwrap();
    assert_eq!(retained(&store), original);
    assert_eq!(raw(&store), original_raw);
    assert_eq!(seed(&store), original_seed);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn reviewed_fields_require_exact_parent_selection_mapping_and_receipt_proof_on_mount() {
    for index in [3_usize, 19, 26] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = prepare(&mut store);
        store
            .complete_pairing(store.token(), operation(), &private)
            .unwrap();
        let mut encoded = retained(&store).encode().unwrap();
        encoded[index] ^= 1;
        assert!(Intents::decode(&encoded).is_ok());
        store
            .db
            .execute(
                "UPDATE space_local_state SET intent=? WHERE local_id='work'",
                [encoded],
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
}

#[test]
fn reviewed_field_state_or_seed_changes_after_confirmation_refuse_final_pairing() {
    for intent in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = prepare(&mut store);
        if intent {
            let mut value = retained(&store);
            value
                .edit(Field::Name, Scalar::String("Before".into()), 9999, None)
                .unwrap();
            store
                .db
                .execute(
                    "UPDATE space_local_state SET intent=? WHERE local_id='work'",
                    [MetadataIntentValue(value)],
                )
                .unwrap();
        } else {
            store
                .db
                .execute(
                    "UPDATE space_local_state SET projection_seed=? WHERE local_id='work'",
                    [MetadataSeedValue(
                        Seed::from_payload(&remote().encode()).unwrap(),
                    )],
                )
                .unwrap();
        }
        let before = f.scan();
        assert!(
            store
                .complete_pairing(store.token(), operation(), &private)
                .is_err()
        );
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn reviewed_handoff_shares_final_pairing_faults_and_lost_commit_receipt() {
    for failure in [
        Some(Failure::PairingMapping(1)),
        Some(Failure::PairingEnrollment),
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Receipt),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = prepare(&mut store);
        let original = retained(&store);
        let original_raw = raw(&store);
        if failure.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER reject_handoff BEFORE UPDATE ON lifecycle_journals WHEN NEW.kind=7 AND NEW.stage=5 BEGIN SELECT RAISE(ABORT,'after reviewed state'); END").unwrap();
        }
        let before = f.scan();
        store.failure = failure;
        assert!(
            store
                .complete_pairing(store.token(), operation(), &private)
                .is_err()
        );
        if failure != Some(Failure::Commit) {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(raw(&store), original_raw);
        if failure == Some(Failure::Commit) {
            let recovered = store
                .complete_pairing(store.token(), operation(), &private)
                .unwrap();
            assert_eq!(
                retained(&store).pending_review().unwrap().revision(),
                recovered.revision()
            );
            assert_eq!(
                retained(&store).retained_iter().collect::<Vec<_>>(),
                original.retained_iter().collect::<Vec<_>>()
            );
        } else {
            assert_eq!(retained(&store), original);
        }
    }
}

#[test]
fn reviewed_fields_are_consumed_only_with_successful_arrival_and_recover_after_lost_commit() {
    for failure in [
        Failure::SyncSpace(0),
        Failure::SyncSpace(1),
        Failure::SyncSpace(2),
        Failure::SyncSpace(3),
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = prepare(&mut store);
        store
            .complete_pairing(store.token(), operation(), &private)
            .unwrap();
        let proof = sync_tests::fresh(&mut store, &private);
        let h = sync_tests::begin(&mut store, &private, &proof);
        let before = raw(&store);
        let previous = retained(&store);
        store.failure = Some(failure);
        assert!(
            sync_tests::finish(
                &mut store,
                &h,
                &private,
                &sync_tests::page(b"fault", false, &[arrival()])
            )
            .is_err()
        );
        if failure != Failure::Commit {
            assert_eq!(raw(&store), before);
            assert_eq!(retained(&store), previous);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure != Failure::Commit {
            let proof = sync_tests::fresh(&mut store, &private);
            let h = sync_tests::begin(&mut store, &private, &proof);
            sync_tests::finish(
                &mut store,
                &h,
                &private,
                &sync_tests::page(b"retry", false, &[arrival()]),
            )
            .unwrap();
        }
        assert_eq!(raw(&store).0, "Account name");
        assert_eq!(retained(&store).pending_review(), None);
        assert!(retained(&store).get(Field::Rank).is_some());
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
