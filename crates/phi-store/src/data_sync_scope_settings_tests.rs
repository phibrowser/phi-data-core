//! Stable physical scope must complete the ordinary Settings/page/ACK lifecycle.
use super::*;
#[path = "data_sync_scope_remote_tests.rs"]
mod remote_tests;
#[path = "data_sync_scope_seed_tests.rs"]
mod seed_tests;
use phi_core::pins::{
    Scope,
    scope::{ApplyScope, ChangeScope},
};

fn change(store: &mut Store<'_, '_>, target: Scope, id: u8) -> (Request, Outcome) {
    let current = store.inspect_pin_scope(store.token()).unwrap();
    let (source, generation) = current
        .map(|s| (s.actual, s.generation))
        .unwrap_or((Scope::Profile, phi_core::ids::Generation::new(0).unwrap()));
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([id; 16]),
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source,
            target,
            generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert!(matches!(outcome, Outcome::PinScopeRequested { .. }));
    (request, outcome)
}
fn convert(store: &mut Store<'_, '_>, target: Scope) {
    let (choice, result) = change(store, target, 171);
    apply_choice(store, &choice, &result);
}
fn apply_choice(store: &mut Store<'_, '_>, choice: &Request, result: &Outcome) {
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([172; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: choice.operation,
            desired_revision: result.revision(),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(_)
    ));
}

fn create_app_pin(store: &mut Store<'_, '_>) -> phi_core::ids::LocalTabId {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([175; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: phi_core::pins::Owner::App,
            scope_generation: state.generation,
            index: None,
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: "Pending scope pin".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized(
                    "https://scope.test/".into(),
                ),
                partner: None,
                layout: None,
            }],
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!("pin creation failed")
    };
    ids[0].clone()
}

fn scope_pending(store: &Store<'_, '_>) -> bool {
    store
        .db
        .query_row(
            "SELECT pending_intent IS NOT NULL FROM setting_values WHERE key='PhiPinnedTabScope'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

fn complete_pin_dependencies(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    prepared: publish::Prepared,
    operation: u8,
) {
    let record = journal(store, operation).artifact.into_record();
    assert!(
        record
            .entries
            .iter()
            .all(|e| e.snapshot.key.kind != phi_core::projection::Kind::Pin)
    );
    let entries = record
        .entries
        .iter()
        .enumerate()
        .flat_map(|(n, _)| {
            [
                vec![11],
                int(2, 1),
                bytes(3, format!("dependency-{operation}-{n}").as_bytes()),
                int(6, 1),
                vec![12],
            ]
            .concat()
        })
        .collect::<Vec<_>>();
    let body = [bytes(1, &entries), int(4, 0), bytes(6, b"birthday")].concat();
    let attempt = store
        .issue_sync_commit(store.token(), prepared, private)
        .unwrap();
    store
        .finish_sync_commit(
            attempt,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 0,
                    monotonic_ms: 0,
                },
                status: 200,
                body: &body,
            },
        )
        .unwrap();
}

fn prepare_pin(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
) -> publish::Prepared {
    for operation in 183..210 {
        match store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([operation; 16]),
                private,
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
            Preparation::Blocked(publish::Block::MetadataPending) => {}
            Preparation::Ready(prepared) => {
                let record = journal(store, operation).artifact.into_record();
                if record.entries[0].snapshot.key.kind == phi_core::projection::Kind::Pin {
                    assert_eq!(record.entries.len(), 1);
                    return prepared;
                }
                complete_pin_dependencies(store, private, prepared, operation);
            }
            other => panic!("pin not ready: {other:?}"),
        }
    }
    panic!("metadata did not settle before pin publication")
}

#[test]
fn same_physical_scope_page_adopts_zero_stamp_and_preserves_exact_unknown_fields() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    assert!(store.inspect_pin_scope(store.token()).unwrap().is_none());
    let mut scope = SettingValue::string("profile", 0);
    scope.unknown = vec![0x98, 6, 0x81, 0];
    let remote = payload([
        ("PhiPinnedTabScope", scope.clone()),
        ("layoutMode", SettingValue::string("comfortable", 5)),
    ]);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"scope-current", false, &[incoming(1, &remote)]),
    )
    .unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1,
        "same-scope data must be admitted instead of held indefinitely"
    );
    assert_eq!(value(&store, "PhiPinnedTabScope"), scope);
    assert_eq!(cursor(&store).1, remote);
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(
        (state.actual, state.desired, state.generation.get()),
        (Scope::Profile, Scope::Profile, 0)
    );
    assert!(state.pending.is_none());
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT adoption_state FROM setting_values WHERE key='PhiPinnedTabScope'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn converted_local_scope_publishes_settings_and_releases_pin_fence_only_after_ack() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    convert(&mut store, Scope::App);
    let pin = create_app_pin(&mut store);
    let scope = value(&store, "PhiPinnedTabScope");
    assert!(
        crate::data::pins::publication::context(&store.db)
            .unwrap()
            .is_none()
    );
    let h = start(&mut store, &private, &proof);
    let attempt = issue(&mut store, &h, &private, 181);
    let captured = &journal(&store, 181).artifact.record().entries[0]
        .snapshot
        .projection
        .clone()
        .unwrap();
    let Some(EntityKind::Setting(settings)) = PhiEntity::decode(captured).unwrap().kind else {
        panic!()
    };
    assert_eq!(settings.values["PhiPinnedTabScope"], scope);
    assert!(
        crate::data::pins::publication::context(&store.db)
            .unwrap()
            .is_none()
    );
    complete(&mut store, attempt, 1, "settings-scope", 7);
    assert_eq!(value(&store, "PhiPinnedTabScope"), scope);
    assert!(
        crate::data::pins::publication::context(&store.db)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT pending_intent IS NULL FROM setting_values WHERE key='PhiPinnedTabScope'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    // An already sampled round cannot silently acquire a new scope generation.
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
    complete(&mut store, attempt, 1, "scope-pin", 8);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM tab_rows WHERE local_id=?",
                [pin.as_str()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn same_desired_remote_confirmation_keeps_pending_conversion_receipt_and_generation() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (choice, result) = change(&mut store, Scope::App, 171);
    let before = store.inspect_pin_scope(store.token()).unwrap();
    let scope = value(&store, "PhiPinnedTabScope");
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"same-desired",
            false,
            &[incoming(
                1,
                &payload([
                    ("PhiPinnedTabScope", scope.clone()),
                    ("layoutMode", SettingValue::string("comfortable", 5)),
                ]),
            )],
        ),
    )
    .unwrap();
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), before);
    assert_eq!(value(&store, "PhiPinnedTabScope"), scope);
    assert!(!scope_pending(&store));
    assert!(matches!(
        store
            .prepare_sync_settings(
                store.token(),
                &h,
                OperationId::from_bytes([181; 16]),
                &private
            )
            .unwrap(),
        Preparation::Blocked(publish::Block::MetadataPending)
    ));
    assert!(
        crate::data::pins::publication::context(&store.db)
            .unwrap()
            .is_none()
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), before);
    apply_choice(&mut store, &choice, &result);
    assert!(
        crate::data::pins::publication::context(&store.db)
            .unwrap()
            .is_some()
    );
}

#[test]
fn old_scope_ack_keeps_newer_choice_across_uncertain_replay() {
    for restart in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        convert(&mut store, Scope::App);
        let h = start(&mut store, &private, &proof);
        let attempt = issue(&mut store, &h, &private, 181);
        let original = journal(&store, 181).artifact.into_record();
        change(&mut store, Scope::Space, 173);
        let before = store.inspect_pin_scope(store.token()).unwrap();
        let scope = value(&store, "PhiPinnedTabScope");
        let attempt = if restart {
            drop(store);
            store = Store::open(&mut control, &f.path).unwrap();
            let proof = fresh(&mut store, &private);
            let h = start(&mut store, &private, &proof);
            let attempt = issue(&mut store, &h, &private, 182);
            assert_eq!(journal(&store, 181).artifact.record(), &original);
            attempt
        } else {
            attempt
        };
        complete(&mut store, attempt, 1, "old-scope", 7);
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), before);
        assert_eq!(value(&store, "PhiPinnedTabScope"), scope);
        assert!(scope_pending(&store));
        assert_eq!(
            cursor(&store).1,
            original.entries[0].snapshot.projection.clone().unwrap()
        );
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), before);
        assert!(scope_pending(&store));
    }
}

#[test]
fn a_newer_same_target_peer_choice_cannot_reuse_a_pending_cancel_receipt() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    change(&mut store, Scope::App, 171);
    let before = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let scope = value(&store, "PhiPinnedTabScope");
    let mut newer = scope.clone();
    newer.updated_at_ms += 1;
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"new-same-target",
            false,
            &[incoming(
                1,
                &payload([
                    ("PhiPinnedTabScope", newer.clone()),
                    ("layoutMode", SettingValue::string("comfortable", 5)),
                ]),
            )],
        ),
    )
    .unwrap();
    let after = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(
        (after.actual, after.desired, after.generation),
        (before.actual, before.desired, before.generation)
    );
    assert_ne!(
        after.pending.as_ref().unwrap().operation,
        before.pending.as_ref().unwrap().operation
    );
    assert!(after.desired_revision > before.desired_revision);
    assert_eq!(value(&store, "PhiPinnedTabScope"), newer);
    assert!(!scope_pending(&store));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM setting_values WHERE key='layoutMode'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn adopted_scope_survives_ordinary_pages_and_account_metadata_retirement() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let scope = SettingValue::string("profile", 0);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"adopted",
            false,
            &[incoming(
                1,
                &payload([("PhiPinnedTabScope", scope.clone())]),
            )],
        ),
    )
    .unwrap();
    let original = store.inspect_pin_scope(store.token()).unwrap();
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"ordinary",
            false,
            &[incoming(
                2,
                &payload([("layoutMode", SettingValue::string("comfortable", 5))]),
            )],
        ),
    )
    .unwrap();
    assert_eq!(value(&store, "PhiPinnedTabScope"), scope);
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), original);
    assert!(!scope_pending(&store));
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
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM entity_cursors WHERE kind=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(value(&store, "PhiPinnedTabScope"), scope);
    assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), original);
    assert!(!scope_pending(&store));
}

#[test]
fn held_scope_from_an_older_build_retries_its_exact_raw_arrival_on_an_empty_page() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let raw = payload([("PhiPinnedTabScope", SettingValue::string("profile", 20))]);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"old-scope", false, &[incoming(1, &raw)]),
    )
    .unwrap();
    // Reconstruct the prior release's held state, retaining the exact encrypted
    // arrival and its already advanced page marker. No server redelivery follows.
    store.commit_lifecycle(|db| {
        db.execute("DELETE FROM entity_cursors WHERE kind=1",[])?;
        db.execute("DELETE FROM setting_values WHERE key='PhiPinnedTabScope'",[])?;
        db.execute("UPDATE unreadable_arrivals SET disposition=0,build_discriminator='phi-sync-landing-v10' WHERE inferred_kind=1",[])?;
        Ok(())
    }).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    assert!(
        store
            .sync_state(store.token())
            .unwrap()
            .unwrap()
            .replay_in_progress
    );
    finish(
        &mut store,
        &h,
        &private,
        &page(b"new-build-empty", false, &[]),
    )
    .unwrap();
    assert_eq!(cursor(&store).1, raw);
    assert_eq!(value(&store, "PhiPinnedTabScope").str(), "profile");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn prior_builds_held_remote_scope_retries_without_redelivery_and_a_later_local_choice_wins() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let raw = payload([("PhiPinnedTabScope", SettingValue::string("app", 20))]);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"remote-held", false, &[incoming(1, &raw)]),
    )
    .unwrap();
    // Reconstruct the prior v11 owner's whole held Settings disposition. Its
    // physical Profile rows/zero mirror had not acquired a remote decision.
    store.commit_lifecycle(|db| {
        db.execute("DELETE FROM lifecycle_journals WHERE kind=33",[])?;
        db.execute("DELETE FROM entity_cursors WHERE kind=1",[])?;
        db.execute("DELETE FROM setting_values WHERE key='PhiPinnedTabScope'",[])?;
        db.execute("UPDATE setting_values SET adoption_state=0 WHERE key='PhiDefaultSpaceUuid' AND stamp=0",[])?;
        db.execute("UPDATE data_settings SET desired_pin_scope=actual_pin_scope,scope_generation=0,desired_revision=0,pending_scope_operation=NULL",[])?;
        db.execute("UPDATE unreadable_arrivals SET disposition=0,build_discriminator='phi-sync-landing-v11' WHERE inferred_kind=1",[])?;
        Ok(())
    }).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"remote-retry-empty", false, &[]),
    )
    .unwrap();
    assert_eq!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .desired,
        Scope::App
    );
    assert!(!scope_pending(&store));
    let (choice, result) = change(&mut store, Scope::Space, 171);
    let scope = value(&store, "PhiPinnedTabScope");
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"local-choice-empty", false, &[]),
    )
    .unwrap();
    assert_eq!(cursor(&store).1, raw);
    assert_eq!(value(&store, "PhiPinnedTabScope"), scope);
    assert!(scope_pending(&store));
    apply_choice(&mut store, &choice, &result);
    assert_eq!(
        store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .actual,
        Scope::Space
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn unsupported_scope_winners_hold_the_whole_settings_entity() {
    for remote in [
        SettingValue::string("space", -1),
        SettingValue::string("future-scope", 1),
        SettingValue {
            value: Some(Scalar::Bool(true)),
            updated_at_ms: 1,
            ..Default::default()
        },
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let h = begin(&mut store, &private, &proof);
        let before = store.inspect_pin_scope(store.token()).unwrap();
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"held-scope",
                false,
                &[incoming(
                    1,
                    &payload([
                        ("PhiPinnedTabScope", remote),
                        ("layoutMode", SettingValue::string("comfortable", 5)),
                    ]),
                )],
            ),
        )
        .unwrap();
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), before);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM entity_cursors WHERE kind=1",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM setting_values WHERE key='layoutMode'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            value(&store, "PhiPinnedTabScope"),
            SettingValue::string("profile", 0)
        );
        assert!(!scope_pending(&store));
        assert!(
            crate::data::pins::publication::context(&store.db)
                .unwrap()
                .is_none()
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn scope_page_and_ack_register_transactions_recover_at_every_boundary() {
    for ack in [false, true] {
        let mut failures = vec![
            Failure::SyncSetting(0),
            Failure::Row,
            Failure::Sequence,
            Failure::Commit,
        ];
        failures.extend(if ack {
            vec![
                Failure::SyncSetting(1),
                Failure::SyncSetting(2),
                Failure::SyncCommit(0),
                Failure::SyncCommit(1),
            ]
        } else {
            vec![
                Failure::SyncSetting(1),
                Failure::SyncSetting(2),
                Failure::SyncSetting(3),
                Failure::SyncPage(0),
                Failure::SyncPage(1),
            ]
        });
        for failure in failures {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            if ack {
                convert(&mut store, Scope::App);
            }
            let h = if ack {
                start(&mut store, &private, &proof)
            } else {
                begin(&mut store, &private, &proof)
            };
            let attempt = ack.then(|| issue(&mut store, &h, &private, 181));
            let before = f.scan();
            store.failure = Some(failure);
            let error = if let Some(attempt) = attempt {
                store
                    .finish_sync_commit(
                        attempt,
                        HttpResponse {
                            headers: &[],
                            received: ReceivedAt {
                                wall_ms: 0,
                                monotonic_ms: 0,
                            },
                            status: 200,
                            body: &response(1, "scope", 7),
                        },
                    )
                    .unwrap_err()
            } else {
                finish(
                    &mut store,
                    &h,
                    &private,
                    &page(
                        b"scope-atomic",
                        false,
                        &[incoming(
                            1,
                            &payload([
                                ("PhiPinnedTabScope", SettingValue::string("profile", 0)),
                                ("layoutMode", SettingValue::string("comfortable", 5)),
                            ]),
                        )],
                    ),
                )
                .unwrap_err()
            };
            assert_eq!(
                error,
                if failure == Failure::Commit {
                    Error::CommitOutcomeUnknown
                } else {
                    Error::Storage(None)
                },
                "ack={ack}, {failure:?}"
            );
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            if failure == Failure::Commit {
                assert!(!scope_pending(&store));
                if ack {
                    assert_eq!(journal(&store, 181).status, journal::Status::Processed);
                } else {
                    assert_eq!(
                        store.sync_state(store.token()).unwrap().unwrap().marker,
                        Some(b"scope-atomic".to_vec())
                    );
                }
            } else {
                assert_eq!(f.scan(), before, "ack={ack}, {failure:?}");
                if ack {
                    assert!(scope_pending(&store));
                    let proof = fresh(&mut store, &private);
                    let h = start(&mut store, &private, &proof);
                    let attempt = issue(&mut store, &h, &private, 182);
                    complete(&mut store, attempt, 1, "scope", 7);
                    assert!(!scope_pending(&store));
                }
            }
        }
    }
}
