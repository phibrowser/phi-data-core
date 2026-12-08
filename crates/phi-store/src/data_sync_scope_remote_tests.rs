//! Remote account decisions are distinct from local command receipts.
use super::*;
#[path = "data_sync_scope_remote_recovery_tests.rs"]
mod recovery;
use phi_core::pins::scope::CancelScope;
#[path = "data_sync_scope_empty_tests.rs"]
mod empty_tests;
#[path = "data_sync_scope_input_tests.rs"]
mod input_tests;

fn create_source_pin(store: &mut Store<'_, '_>, scope: Scope) -> phi_core::ids::LocalTabId {
    use phi_core::{
        bookmarks::creation::UrlInput,
        ids::{LocalProfileId, LocalSpaceId},
        pins::Owner,
    };
    let profile = LocalProfileId::new("Default".into()).unwrap();
    let owner = match scope {
        Scope::App => Owner::App,
        Scope::Profile => Owner::Profile(profile),
        Scope::Space => Owner::Space {
            profile,
            space: SpaceRef::Space(LocalSpaceId::new("scope-work".into()).unwrap()),
        },
    };
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([180; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            index: None,
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: "Retained source".into(),
                url: UrlInput::Serialized("https://scope.test/source".into()),
                partner: None,
                layout: None,
            }],
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO tab_assets VALUES(?,0,0,x'00ff0123',NULL,NULL)",
                [ids[0].as_str()],
            )?;
            Ok(())
        })
        .unwrap();
    ids[0].clone()
}

fn pin_image(store: &Store<'_, '_>, id: &phi_core::ids::LocalTabId) -> Vec<u8> {
    crate::pin_evidence::capture_in_view(
        &store.db,
        store.token.store,
        StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
        std::slice::from_ref(id),
    )
    .unwrap()
    .remove(0)
    .original
}

fn apply_pending(store: &mut Store<'_, '_>, operation: u8) -> Request {
    let pending = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([operation; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
    request
}

#[test]
fn all_six_remote_scope_directions_preserve_received_stamps_and_have_distinct_durable_decisions() {
    for source in [Scope::App, Scope::Profile, Scope::Space] {
        for target in [Scope::App, Scope::Profile, Scope::Space] {
            if source == target {
                continue;
            }
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            store.commit_lifecycle(|db| {
                fixture_pin_scope(db, i64::from(phi_core::pins::scope::scope_number(source)))?;
                let time=TimestampValue(date());
                db.execute("INSERT INTO spaces VALUES('scope-work','Default','Work','#fff','circle',0,0,?,?,0,0)",params![time,time])?;
                Ok(())
            }).unwrap();
            let original = create_source_pin(&mut store, source);
            let original_bytes = pin_image(&store, &original);
            let h = begin(&mut store, &private, &proof);
            let value = SettingValue::string(phi_core::settings::pin_scope::name(target), 73);
            let remote = payload([
                ("PhiPinnedTabScope", value.clone()),
                ("layoutMode", SettingValue::string("comfortable", 19)),
            ]);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"remote-scope", false, &[incoming(1, &remote)]),
            )
            .unwrap();
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(
                (state.actual, state.desired, state.generation.get()),
                (source, target, 0)
            );
            let pending = state.pending.unwrap();
            assert_eq!(pending.revision, state.desired_revision);
            assert_eq!(pending.intent.preferred_profile, None);
            assert_eq!(pending.intent.preferred_space, None);
            assert!(
                store
                    .receipt(store.token(), pending.operation)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(super::value(&store, "PhiPinnedTabScope"), value);
            assert!(!scope_pending(&store));
            assert_eq!(cursor(&store).1, remote);
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .pending,
                Some(pending)
            );
            let request = apply_pending(&mut store, 173);
            let after = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(
                (after.actual, after.desired, after.generation.get()),
                (target, target, 1)
            );
            assert!(after.pending.is_none());
            assert_eq!(pin_image(&store, &original), original_bytes);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=?",
                        [phi_core::pins::scope::scope_number(target)],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM tab_assets WHERE bytes=x'00ff0123'",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                2
            );
            assert_eq!(super::value(&store, "PhiPinnedTabScope"), value);
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let snapshot = f.scan();
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Changed(_)
            ));
            assert_eq!(f.scan(), snapshot);
        }
    }
}

#[test]
fn a_newer_peer_choice_for_the_same_pending_target_revokes_old_cancel_and_apply() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (old, result) = change(&mut store, Scope::App, 171);
    let stamp = value(&store, "PhiPinnedTabScope").updated_at_ms;
    let h = begin(&mut store, &private, &proof);
    let remote = payload([("PhiPinnedTabScope", SettingValue::string("app", stamp + 1))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"new-decision", false, &[incoming(1, &remote)]),
    )
    .unwrap();
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_ne!(state.pending.as_ref().unwrap().operation, old.operation);
    assert!(state.desired_revision > result.revision());
    for (id, command, expected) in [
        (
            174,
            Command::CancelPinScope(CancelScope {
                transition: old.operation,
                desired_revision: result.revision(),
            }),
            Rejection::StaleRevision,
        ),
        (
            175,
            Command::ApplyPinScope(ApplyScope {
                transition: old.operation,
                desired_revision: result.revision(),
            }),
            Rejection::StaleScope,
        ),
    ] {
        let request = Request {
            store: store.token.store,
            operation: OperationId::from_bytes([id; 16]),
            expected_revision: None,
            command,
        };
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(outcome,Outcome::Rejected{reason,..} if reason==expected));
        assert_eq!(
            store.inspect_pin_scope(store.token()).unwrap(),
            Some(state.clone())
        );
    }
    apply_pending(&mut store, 176);
}

#[test]
fn a_peer_return_to_actual_scope_cancels_the_pending_decision_and_advances_generation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    change(&mut store, Scope::App, 171);
    let before = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let stamp = value(&store, "PhiPinnedTabScope").updated_at_ms;
    let h = begin(&mut store, &private, &proof);
    let remote = payload([(
        "PhiPinnedTabScope",
        SettingValue::string("profile", stamp + 1),
    )]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"return", false, &[incoming(1, &remote)]),
    )
    .unwrap();
    let after = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(
        (after.actual, after.desired),
        (Scope::Profile, Scope::Profile)
    );
    assert_eq!(after.generation.get(), before.generation.get() + 1);
    assert!(after.pending.is_none());
    assert!(after.desired_revision > before.desired_revision);
    assert_eq!(
        value(&store, "PhiPinnedTabScope"),
        SettingValue::string("profile", stamp + 1)
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// G4-F1 exception: after a proven conversion, a peer's return to actual scope
/// advances generation without a physical conversion or kind-31 proof. The
/// reverse proof-completeness check still mounts it and admits a new choice.
#[test]
fn g4_remote_return_to_actual_after_conversion_mounts_without_another_proof() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    convert(&mut store, Scope::App);
    change(&mut store, Scope::Space, 173);
    let before = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let stamp = value(&store, "PhiPinnedTabScope").updated_at_ms;
    let h = begin(&mut store, &private, &proof);
    let remote = payload([("PhiPinnedTabScope", SettingValue::string("app", stamp + 1))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"g4-return", false, &[incoming(1, &remote)]),
    )
    .unwrap();
    let after = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!((after.actual, after.desired), (Scope::App, Scope::App));
    assert_eq!(after.generation.get(), before.generation.get() + 1);
    assert!(after.pending.is_none());
    let proofs = |store: &Store<'_, '_>| -> i64 {
        store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(proofs(&store), 1);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), Some(after));
    change(&mut store, Scope::Profile, 174);
    assert_eq!(proofs(&store), 1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn remote_scope_record_register_and_page_marker_recover_at_every_write_boundary() {
    for failure in [
        Failure::SyncSetting(0),
        Failure::SyncSetting(1),
        Failure::SyncSetting(2),
        Failure::SyncSetting(3),
        Failure::SyncSetting(4),
        Failure::SyncSetting(5),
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
        let h = begin(&mut store, &private, &proof);
        let before = f.scan();
        let raw = payload([
            ("PhiPinnedTabScope", SettingValue::string("app", 100)),
            ("layoutMode", SettingValue::string("comfortable", 90)),
        ]);
        store.failure = Some(failure);
        let error = finish(
            &mut store,
            &h,
            &private,
            &page(b"atomic-remote-scope", false, &[incoming(1, &raw)]),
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
        if failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let count: i64 = store
            .db
            .query_row(
                "SELECT count(*) FROM lifecycle_journals WHERE kind=33",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, i64::from(failure == Failure::Commit));
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"atomic-remote-scope", false, &[incoming(1, &raw)]),
        )
        .unwrap();
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!((state.actual, state.desired), (Scope::Profile, Scope::App));
        assert!(state.pending.is_some());
        assert_eq!(cursor(&store).1, raw);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=33",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
    }
}

#[test]
fn two_peer_decisions_in_one_page_preserve_order_without_borrowing_a_local_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let first = payload([("PhiPinnedTabScope", SettingValue::string("app", 90))]);
    let last = payload([("PhiPinnedTabScope", SettingValue::string("space", 100))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"two-decisions",
            false,
            &[incoming(2, &last), incoming(1, &first)],
        ),
    )
    .unwrap();
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(
        (state.actual, state.desired, state.generation.get()),
        (Scope::Profile, Scope::Space, 0)
    );
    assert!(state.pending.is_some());
    assert_eq!(cursor(&store).1, last);
    assert_eq!(store.db.query_row("SELECT count(*),count(DISTINCT expected_revision) FROM lifecycle_journals WHERE kind=33",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))).unwrap(),(2,1));
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), Some(state));
}

#[test]
fn same_page_pins_wait_for_the_new_scope_decision_even_when_it_returns_to_actual() {
    for return_to_actual in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let (target, stamp) = if return_to_actual {
            change(&mut store, Scope::App, 171);
            (
                "profile",
                value(&store, "PhiPinnedTabScope").updated_at_ms + 1,
            )
        } else {
            ("app", 100)
        };
        let remote = payload([("PhiPinnedTabScope", SettingValue::string(target, stamp))]);
        let pin = PhiEntity {
            kind: Some(EntityKind::PinTab(wire::PinTabEntity {
                pin_uuid: "same-page-scope".into(),
                owner: wire::PinOwner::Profile("account-default".into()),
                title: Some(SettingValue::string("Retained input", 40)),
                url: Some(SettingValue::string("https://scope.test/incoming", 40)),
                rank: Some(SettingValue::string("V", 40)),
                split_partner_uuid: Some(SettingValue::string("", 40)),
                ..Default::default()
            })),
            ..Default::default()
        }
        .encode();
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"scope-and-pin",
                false,
                &[metadata_tests::arrival(1, &pin), incoming(1, &remote)],
            ),
        )
        .unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
        assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, Scope::Profile);
        assert_eq!(state.pending.is_none(), return_to_actual);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &page(b"later-empty", false, &[])).unwrap();
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            i64::from(return_to_actual)
        );
        if return_to_actual {
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT server_payload FROM entity_cursors WHERE kind=4",
                        [],
                        |r| r.get::<_, Vec<u8>>(0)
                    )
                    .unwrap(),
                pin
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn remote_scope_application_keeps_unknown_carriers_and_publishes_pins_only_in_a_fresh_round() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    store
        .commit_lifecycle(|db| fixture_pin_scope(db, 1))
        .unwrap();
    let source = create_source_pin(&mut store, Scope::Profile);
    let source_bytes = pin_image(&store, &source);
    let mut scope = SettingValue::string("app", 73);
    scope.unknown = vec![0x98, 6, 0x81, 0];
    let raw = PhiEntity {
        kind: Some(EntityKind::Setting(wire::SettingEntity {
            values: [("PhiPinnedTabScope".into(), scope.clone())].into(),
            unknown: vec![0xa0, 6, 0x81, 0],
        })),
        unknown: vec![0xa8, 6, 0x81, 0],
    }
    .encode();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"remote-publish", false, &[incoming(1, &raw)]),
    )
    .unwrap();
    assert!(
        crate::data::pins::publication::context(&store.db)
            .unwrap()
            .is_none()
    );
    apply_pending(&mut store, 173);
    assert_eq!(value(&store, "PhiPinnedTabScope"), scope);
    assert!(!scope_pending(&store));
    assert_eq!(pin_image(&store, &source), source_bytes);
    // The default-role seed may still need publication; the received scope does
    // not acquire a new timestamp or local intent when that shared payload ACKs.
    let attempt = issue(&mut store, &h, &private, 181);
    let record = journal(&store, 181).artifact.into_record();
    let sent = PhiEntity::decode(record.entries[0].snapshot.projection.as_ref().unwrap()).unwrap();
    assert_eq!(sent.unknown, vec![0xa8, 6, 0x81, 0]);
    let Some(EntityKind::Setting(settings)) = sent.kind else {
        panic!()
    };
    assert_eq!(settings.unknown, vec![0xa0, 6, 0x81, 0]);
    assert_eq!(settings.values["PhiPinnedTabScope"], scope);
    complete(&mut store, attempt, 1, "settings-scope", 2);
    assert!(!matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([182; 16]),
                &private
            )
            .unwrap(),
        Preparation::Ready(_)
    ));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = start(&mut store, &private, &proof);
    let prepared = prepare_pin(&mut store, &h, &private);
    let attempt = store
        .issue_sync_commit(store.token(), prepared, &private)
        .unwrap();
    complete(&mut store, attempt, 1, "remote-scope-pin", 3);
    assert_eq!(value(&store, "PhiPinnedTabScope"), scope);
    assert_eq!(pin_image(&store, &source), source_bytes);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn follower_uses_the_latest_remote_decision_even_during_same_target_backoff() {
    use crate::data::pin_scope::follower::{Failure as FollowFailure, Progress, Trigger};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let first = payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"follower-first", false, &[incoming(1, &first)]),
    )
    .unwrap();
    store.failure = Some(Failure::Row);
    let Progress::Waiting(waiting) = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(waiting.failure, FollowFailure::Storage(None));
    store.failure = None;
    let h = begin(&mut store, &private, &proof);
    let last = payload([("PhiPinnedTabScope", SettingValue::string("app", 101))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"follower-later", false, &[incoming(2, &last)]),
    )
    .unwrap();
    assert_ne!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .unwrap()
            .operation,
        waiting.pending.operation
    );
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Applied { .. }
    ));
    assert_eq!(
        value(&store, "PhiPinnedTabScope"),
        SettingValue::string("app", 101)
    );
    assert!(!scope_pending(&store));
    assert_eq!(
        crate::data::tests::scope_formats(&store.db),
        (22, 6),
        "A27 order: v22 around the v6 body"
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Stable
    );
}

/// M4 acceptance G2.15 (wait contract): the backoff holds only while the
/// pending choice and the observed Store revision are unchanged. A Wake inside
/// the deadline returns the same wait and writes nothing; a real page commit
/// with the same choice is re-evaluated at once (keeping the attempt count),
/// and once the failure clears, a later commit applies inside the deadline.
#[test]
fn accept_g15_follower_backoff_holds_only_until_a_real_commit() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = begin(&mut store, &private, &proof);
    let decision = payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"g15-decision", false, &[incoming(1, &decision)]),
    )
    .unwrap();
    let revision = |store: &Store<'_, '_>| -> i64 {
        store
            .db
            .query_row("SELECT view_revision FROM store_meta", [], |r| r.get(0))
            .unwrap()
    };
    store.failure = Some(Failure::Row);
    let Progress::Waiting(first) = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!((first.attempts, first.retry_at_ms), (1, 5_000));
    assert_eq!(first.observed_revision.get(), revision(&store));
    // Same choice, same revision, inside the deadline: the cached wait.
    let before = f.scan();
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Waiting(first.clone())
    );
    assert_eq!(f.scan(), before, "a backed-off Wake writes nothing");
    // A real page commit that leaves the pending choice unchanged.
    store.failure = None;
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"g15-unrelated", false, &[]),
    )
    .unwrap();
    assert!(revision(&store) > first.observed_revision.get());
    store.failure = Some(Failure::Row);
    let Progress::Waiting(second) = store
        .follow_pin_scope_at(store.token(), 2, Trigger::Wake, Some(date()))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(second.pending, first.pending, "same choice");
    assert_eq!(
        (second.attempts, second.retry_at_ms),
        (2, 2 + 10_000),
        "re-evaluated at once, keeping the backoff count"
    );
    assert_eq!(second.observed_revision.get(), revision(&store));
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 3, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Waiting(second.clone())
    );
    // The failure clears; nothing changed yet, so the wait still holds.
    store.failure = None;
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 4, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Waiting(second)
    );
    let h = begin(&mut store, &private, &proof);
    finish(&mut store, &h, &private, &page(b"g15-later", false, &[])).unwrap();
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 5, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Applied { .. }
    ));
    assert!(!scope_pending(&store));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Stable
    );
}

#[test]
fn reserved_space_remote_following_waits_for_real_space_claim_before_pin_publication() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    store.commit_lifecycle(|db| {
        fixture_pin_scope(db,1)?;
        let date=TimestampValue(date());
        db.execute("INSERT INTO spaces VALUES('default-space','Default','Default','#fff','circle',0,0,?,?,0,0)",params![date,date])?;
        Ok(())
    }).unwrap();
    let source = create_source_pin(&mut store, Scope::Profile);
    let original = pin_image(&store, &source);
    let h = begin(&mut store, &private, &proof);
    let raw = payload([("PhiPinnedTabScope", SettingValue::string("space", 100))]);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"reserved-choice", false, &[incoming(1, &raw)]),
    )
    .unwrap();
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Applied { .. }
    ));
    let owner = phi_core::pins::Owner::Space {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    };
    assert_eq!(
        crate::data::pins::wire_owner(&store.db, &owner).unwrap(),
        None
    );
    assert_eq!(
        crate::data::tests::scope_formats(&store.db),
        (22, 7),
        "A27 order: v22 around the v7 body"
    );
    let attempt = issue(&mut store, &h, &private, 181);
    complete(&mut store, attempt, 1, "settings-reserved", 2);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = start(&mut store, &private, &proof);
    let mut blocked = false;
    for operation in 210..220 {
        match store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([operation; 16]),
                &private,
            )
            .unwrap()
        {
            Preparation::ObserveProfiles(attempt) => {
                store
                    .finish_sync_profile_inventory(
                        attempt,
                        InventoryResult::Observed(vec![NativeProfile {
                            id: LocalProfileId::new("Default".into()).unwrap(),
                            name: "Local".into(),
                            device_only: false,
                        }]),
                    )
                    .unwrap();
            }
            // The unattributed reserved Space has no local state (named
            // `LocalStateMissing` since M6-4a; `BaselineUnavailable` before).
            Preparation::Blocked(publish::Block::LocalStateMissing) => {
                blocked = true;
                break;
            }
            Preparation::Ready(prepared) => {
                complete_pin_dependencies(&mut store, &private, prepared, operation)
            }
            Preparation::Blocked(publish::Block::MetadataPending) => (),
            other => panic!("unattributed reserved Space: {other:?}"),
        }
    }
    assert!(blocked);
    assert_eq!(
        crate::data::pins::wire_owner(&store.db, &owner).unwrap(),
        None
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM prepared_commits WHERE kind=4",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"reserved-space-baseline",
            false,
            &[metadata_tests::arrival(1, &bookmark_tests::space())],
        ),
    )
    .unwrap();
    let prepared = prepare_pin(&mut store, &h, &private);
    assert_eq!(
        crate::data::pins::wire_owner(&store.db, &owner).unwrap(),
        Some(wire::PinOwner::Space("default-space".into()))
    );
    let attempt = store
        .issue_sync_commit(store.token(), prepared, &private)
        .unwrap();
    complete(&mut store, attempt, 1, "reserved-pin", 3);
    assert_eq!(pin_image(&store, &source), original);
    assert_eq!(
        value(&store, "PhiPinnedTabScope"),
        SettingValue::string("space", 100)
    );
    assert!(!scope_pending(&store));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    // Retain an accepted reserved-Space claim during the next conversion. The
    // new App projection keeps its exact seed but never inherits server authority.
    let claimed: String = store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let claimed = phi_core::ids::LocalTabId::new(claimed).unwrap();
    let claimed_image = pin_image(&store, &claimed);
    let claim = |store: &Store<'_, '_>| {
        store
            .db
            .query_row("SELECT * FROM entity_cursors WHERE kind=4", [], |r| {
                (0..r.as_ref().column_count())
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
    };
    let original_claim = claim(&store);
    let remote_evidence: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    change(&mut store, Scope::App, 225);
    apply_pending(&mut store, 226);
    assert_eq!(claim(&store), original_claim);
    assert_eq!(pin_image(&store, &claimed), claimed_image);
    assert_eq!(pin_image(&store, &source), original);
    let seed: crate::values::PinSeedValue = store
        .db
        .query_row(
            "SELECT pin_projection_seed FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        seed.0.key().owner(),
        &wire::PinOwner::Space("default-space".into())
    );
    assert_eq!(
        store
            .db
            .query_row(
                // v7 bodies in the A27 order wrapper (kind-31 v22).
                "SELECT count(*) FROM lifecycle_journals WHERE kind=31 AND format_version=22 AND substr(evidence,38,28)=CAST('phi-pin-scope-conversion-v7'||char(0) AS BLOB)",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    // A remote v7 proof cannot be reinterpreted as a local decision by erasing
    // its digest, even when the completion record's own digest is recomputed.
    let mut evidence = remote_evidence.clone();
    assert_eq!(evidence[evidence.len() - 33], 1);
    evidence.truncate(evidence.len() - 33);
    evidence.push(0);
    let digest: [u8; 32] = Sha256::digest(&evidence).into();
    store
        .db
        .execute(
            "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31 AND evidence=?",
            params![evidence, digest.as_slice(), remote_evidence],
        )
        .unwrap();
    let before = f.scan();
    drop(store);
    assert!(Store::open(&mut control, &f.path).is_err());
    assert_eq!(f.scan(), before);
}

#[path = "data_sync_scope_occupied_tests.rs"]
mod occupied_tests;
