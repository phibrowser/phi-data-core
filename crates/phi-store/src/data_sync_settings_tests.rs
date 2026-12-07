use super::*;
use phi_core::{
    merge,
    settings::Key,
    wire::{EntityKind, PhiEntity, Scalar, SettingEntity, SettingValue},
};
#[path = "data_sync_publish_tests.rs"]
mod publish_tests;
#[path = "data_sync_recovery_tests.rs"]
mod recovery_tests;

fn payload(values: impl IntoIterator<Item = (&'static str, SettingValue)>) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Setting(SettingEntity {
            values: values.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
            unknown: vec![0xa0, 6, 0x81, 0],
        })),
        unknown: vec![0xa8, 6, 0x82, 0],
    }
    .encode()
}
fn incoming(version: u64, plain: &[u8]) -> Vec<u8> {
    entity(
        &merge::client_tag_hash("phi-settings"),
        version,
        false,
        &phi_core::keys::seal_symmetric(plain, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
            .unwrap(),
    )
}
fn value(store: &Store<'_, '_>, key: &str) -> SettingValue {
    let (signature, stamp): (Vec<u8>, i64) = store
        .db
        .query_row(
            "SELECT stamped_signature,stamp FROM setting_values WHERE key=?",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let mut value = SettingValue::decode(&signature).unwrap();
    value.updated_at_ms = stamp;
    value
}
fn cursor(store: &Store<'_, '_>) -> (i64, Vec<u8>, Vec<u8>) {
    store.db.query_row("SELECT server_version,server_payload,reconciled_payload FROM entity_cursors WHERE kind=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
}
fn edit(store: &mut Store<'_, '_>, boolean: bool) {
    let request = Request {
        operation: OperationId::from_bytes([65; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::EditSetting {
            key: Key::SelectionTint,
            value: Scalar::Bool(boolean),
        },
    };
    let token = store.token();
    assert!(matches!(
        store.execute_at(token, &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

#[test]
fn ordinary_settings_page_preserves_a_local_pending_pin_scope_choice() {
    use phi_core::pins::{Scope, scope::ChangeScope};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let current = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        operation: OperationId::from_bytes([171; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: current.actual,
            target: Scope::App,
            generation: current.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    store.execute_at(store.token(), &choice, date()).unwrap();
    let pending = store.inspect_pin_scope(store.token()).unwrap();
    let scope_value = value(&store, "PhiPinnedTabScope");
    let remote = payload([("layoutMode", SettingValue::string("comfortable", 5))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"scope-pending-page", false, &[incoming(1, &remote)]),
    )
    .unwrap();
    assert_eq!(pending, store.inspect_pin_scope(store.token()).unwrap());
    assert_eq!(scope_value, value(&store, "PhiPinnedTabScope"));
    assert_eq!(value(&store, "layoutMode").str(), "comfortable");
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(pending, store.inspect_pin_scope(store.token()).unwrap());
}

#[test]
fn ordinary_settings_apply_atomically_and_keep_unknowns_future_values_and_safe_display() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let tint = SettingValue {
        value: Some(Scalar::Bool(false)),
        updated_at_ms: 7,
        unknown: vec![0x98, 6, 0x83, 0],
    };
    let future = SettingValue {
        value: None,
        updated_at_ms: 91,
        unknown: vec![0xa0, 6, 0x84, 0],
    };
    let plain = payload([
        ("PhiSelectionTintEnabled", tint.clone()),
        ("layoutMode", SettingValue::string("future-layout", 9)),
        ("new-future-key", future.clone()),
    ]);
    let handle = begin(&mut store, &private, &proof);
    assert_eq!(
        finish(
            &mut store,
            &handle,
            &private,
            &page(b"landed", false, &[incoming(4, &plain)])
        )
        .unwrap(),
        sync::Progress::Drained { held_arrivals: 0 }
    );
    assert_eq!(value(&store, "PhiSelectionTintEnabled"), tint);
    assert_eq!(value(&store, "new-future-key"), future);
    let mut reconciled = PhiEntity::decode(&plain).unwrap();
    let Some(EntityKind::Setting(values)) = &mut reconciled.kind else {
        panic!()
    };
    values.values.insert(
        "PhiDefaultSpaceUuid".into(),
        SettingValue::string("default-space", 0),
    );
    values.values.insert(
        "PhiPinnedTabScope".into(),
        SettingValue::string("profile", 0),
    );
    assert_eq!(cursor(&store), (4, plain, reconciled.encode()));
    let (applicability, held, stand_in): (i64, Vec<u8>, Vec<u8>) = store
        .db
        .query_row(
            "SELECT applicability,held_remote,stand_in FROM setting_values WHERE key='layoutMode'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(applicability, 2);
    assert_eq!(
        SettingValue::decode(&held[1..]).unwrap().str(),
        "future-layout"
    );
    assert_eq!(
        SettingValue::decode(&stand_in[1..]).unwrap(),
        SettingValue::string("balanced", 0)
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(value(&store, "PhiSelectionTintEnabled"), tint);
    assert!(store.control.state().unwrap().high_water >= 91);
}

#[test]
fn an_edit_during_pull_survives_landing_and_its_later_echo_clears_only_that_intent() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let first = payload([(
        "PhiSelectionTintEnabled",
        SettingValue {
            value: Some(Scalar::Bool(false)),
            updated_at_ms: 10,
            unknown: vec![],
        },
    )]);
    let handle = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &handle,
        &private,
        &page(b"first", false, &[incoming(1, &first)]),
    )
    .unwrap();
    let handle = begin(&mut store, &private, &proof);
    let attempt = store.issue_sync_pull(store.token(), &handle).unwrap();
    edit(&mut store, true);
    let edited = value(&store, "PhiSelectionTintEnabled");
    assert!(edited.updated_at_ms > 10);
    let remote = payload([(
        "PhiSelectionTintEnabled",
        SettingValue {
            value: Some(Scalar::Bool(false)),
            updated_at_ms: 11,
            unknown: vec![],
        },
    )]);
    store
        .finish_sync_pull(
            attempt,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 2000,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &page(b"second", false, &[incoming(2, &remote)]),
            },
            &private,
        )
        .unwrap();
    assert_eq!(value(&store, "PhiSelectionTintEnabled"), edited);
    let pending: Option<Vec<u8>> = store
        .db
        .query_row(
            "SELECT pending_intent FROM setting_values WHERE key='PhiSelectionTintEnabled'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        SettingValue::decode(&pending.unwrap()[1..]).unwrap(),
        edited
    );
    let (_, server, reconciled) = cursor(&store);
    assert_eq!(server, remote);
    assert_ne!(server, reconciled);
    let handle = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &handle,
        &private,
        &page(b"echo", false, &[incoming(3, &reconciled)]),
    )
    .unwrap();
    assert_eq!(value(&store, "PhiSelectionTintEnabled"), edited);
    let (pending,adoption):(Option<Vec<u8>>,i64)=store.db.query_row("SELECT pending_intent,adoption_state FROM setting_values WHERE key='PhiSelectionTintEnabled'",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert!(pending.is_none());
    assert_eq!(adoption, 2);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn initial_display_seeds_cannot_override_zero_stamp_remote_values() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let seed = SettingValue {
        value: Some(Scalar::Bool(true)),
        ..Default::default()
    };
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO setting_values(key,value_kind,bool_value,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('PhiSelectionTintEnabled',1,1,0,?,0,0,0)",[merge::value_signature(&seed)])?;
        Ok(())
    }).unwrap();
    let remote = SettingValue {
        value: Some(Scalar::Bool(false)),
        ..Default::default()
    };
    let handle = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &handle,
        &private,
        &page(
            b"seed",
            false,
            &[incoming(
                1,
                &payload([("PhiSelectionTintEnabled", remote.clone())]),
            )],
        ),
    )
    .unwrap();
    assert_eq!(value(&store, "PhiSelectionTintEnabled"), remote);
}

#[test]
fn settings_rows_cursor_and_marker_roll_back_together_but_observed_time_never_regresses() {
    for failure in [
        Failure::SyncSetting(0),
        Failure::SyncSetting(1),
        Failure::SyncPage(0),
        Failure::SyncPage(1),
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let handle = begin(&mut store, &private, &proof);
        let before = f.scan();
        let plain = payload([("layoutMode", SettingValue::string("performance", 123456789))]);
        store.failure = Some(failure);
        let error = finish(
            &mut store,
            &handle,
            &private,
            &page(b"atomic", false, &[incoming(7, &plain)]),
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
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert!(store.control.state().unwrap().high_water >= 123456789);
        if failure == Failure::Commit {
            assert_eq!(value(&store, "layoutMode").str(), "performance");
            assert_eq!(cursor(&store).1, plain);
            assert_eq!(
                store.sync_state(store.token()).unwrap().unwrap().marker,
                Some(b"atomic".to_vec())
            );
        } else {
            assert_eq!(f.scan(), before);
        }
    }
}

#[test]
fn unsupported_ownership_bad_tags_and_equal_version_contradictions_are_held_without_overwrite() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let plain = payload([("layoutMode", SettingValue::string("performance", 10))]);
    let original = incoming(8, &plain);
    let handle = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &handle,
        &private,
        &page(b"base", false, &[original]),
    )
    .unwrap();
    for (version, plain) in [
        (
            7,
            payload([("layoutMode", SettingValue::string("comfortable", 1000))]),
        ),
        (
            8,
            payload([("layoutMode", SettingValue::string("balanced", 2000))]),
        ),
        (
            9,
            payload([(
                "PhiPinnedTabScope",
                SettingValue::string("future-scope", 3000),
            )]),
        ),
    ] {
        let handle = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &handle,
            &private,
            &page(b"held", false, &[incoming(version, &plain)]),
        )
        .unwrap();
        assert_eq!(value(&store, "layoutMode").str(), "performance");
        assert_eq!(cursor(&store).0, 8);
    }
    let bad = entity(
        "wrong-tag",
        11,
        false,
        &phi_core::keys::seal_symmetric(
            &payload([("layoutMode", SettingValue::string("balanced", 5000))]),
            &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
        )
        .unwrap(),
    );
    let high = store.control.state().unwrap().high_water;
    let handle = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &handle,
        &private,
        &page(b"wrong", false, &[bad]),
    )
    .unwrap();
    assert_eq!(store.control.state().unwrap().high_water, high);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn inconsistent_settings_cursor_or_account_register_is_refused_without_mount_repair() {
    for sql in [
        "UPDATE entity_cursors SET identity=CAST('other' AS BLOB) WHERE kind=1",
        "UPDATE entity_cursors SET server_provenance=2 WHERE kind=1",
        "UPDATE entity_cursors SET server_payload=NULL WHERE kind=1",
        "UPDATE entity_cursors SET server_payload=NULL,server_provenance=NULL WHERE kind=1",
        "UPDATE entity_cursors SET reconciled_payload=x'00' WHERE kind=1",
        "UPDATE entity_cursors SET local_claim='fake' WHERE kind=1",
        "UPDATE entity_cursors SET rekey_rejections=1 WHERE kind=1",
        "DELETE FROM setting_values WHERE key='layoutMode'",
        "UPDATE setting_values SET stamp=999 WHERE key='layoutMode'",
        "UPDATE unreadable_arrivals SET inferred_kind=2 WHERE disposition=1",
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let handle = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &handle,
            &private,
            &page(
                b"first",
                false,
                &[incoming(
                    1,
                    &payload([("layoutMode", SettingValue::string("performance", 23))]),
                )],
            ),
        )
        .unwrap();
        store.db.execute(sql, []).unwrap();
        drop(store);
        let before = f.scan();
        assert!(Store::open(&mut control, &f.path).is_err(), "{sql}");
        assert_eq!(f.scan(), before, "{sql}");
    }
}

#[test]
fn cleanup_preserves_settings_values_and_fences_late_landing_after_cursor_retirement() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let handle = begin(&mut store, &private, &proof);
    let plain = payload([("layoutMode", SettingValue::string("performance", 23))]);
    finish(
        &mut store,
        &handle,
        &private,
        &page(b"first", false, &[incoming(1, &plain)]),
    )
    .unwrap();
    let handle = begin(&mut store, &private, &proof);
    let late = store.issue_sync_pull(store.token(), &handle).unwrap();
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
    store
        .retire_local_sync_metadata(store.token(), operation)
        .unwrap();
    assert_eq!(value(&store, "layoutMode").str(), "performance");
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=1)",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    assert!(
        store
            .finish_sync_pull(
                late,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 2000,
                        monotonic_ms: 0
                    },
                    status: 200,
                    body: &page(b"late", false, &[incoming(2, &plain)])
                },
                &private
            )
            .is_err()
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(value(&store, "layoutMode").str(), "performance");
}
