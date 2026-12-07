//! An empty physical projection cannot collide with retained remote candidates.
use super::*;
use crate::data::pin_scope::follower::{Progress, Trigger};

pub(super) fn pin_inputs(owner: wire::PinOwner, pair: bool) -> Vec<Vec<u8>> {
    (0..if pair { 2 } else { 1 })
        .map(|n| {
            PhiEntity {
                kind: Some(EntityKind::PinTab(wire::PinTabEntity {
                    pin_uuid: format!("empty-scope-pin-{n}"),
                    owner: owner.clone(),
                    title: Some(SettingValue::string(format!("Retained input {n}"), 40)),
                    url: Some(SettingValue::string("https://scope.test/empty", 40)),
                    rank: Some(SettingValue::string(if n == 0 { "V" } else { "W" }, 40)),
                    split_partner_uuid: Some(SettingValue::string(
                        if pair {
                            format!("empty-scope-pin-{}", 1 - n)
                        } else {
                            String::new()
                        },
                        40,
                    )),
                    unknown: vec![0xa0, 6, 1],
                    ..Default::default()
                })),
                unknown: vec![0xa8, 6, 2],
            }
            .encode()
        })
        .collect()
}
pub(super) fn held(store: &Store<'_, '_>) -> Vec<Vec<rusqlite::types::Value>> {
    let mut q = store.db.prepare("SELECT * FROM unreadable_arrivals WHERE inferred_kind=4 ORDER BY tag_hash,server_version").unwrap();
    let width = q.column_count();
    q.query_map([], |r| (0..width).map(|i| r.get(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn no_local_projection(store: &Store<'_, '_>) {
    assert!(store.db.query_row("SELECT NOT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind=3) AND NOT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4)", [], |r|r.get::<_,bool>(0)).unwrap());
}
fn setup_input(
    store: &mut Store<'_, '_>,
    source: Scope,
    target: Scope,
    pair: bool,
) -> (DevicePrivateKey, Vec<Vec<u8>>) {
    let (private, proof) = paired(store);
    store
        .commit_lifecycle(|db| {
            fixture_pin_scope(db, i64::from(phi_core::pins::scope::scope_number(source)))
        })
        .unwrap();
    let owner = match target {
        Scope::App => wire::PinOwner::App,
        Scope::Profile => wire::PinOwner::Profile(metadata_tests::mapped(store).0),
        Scope::Space => wire::PinOwner::Space("default-space".into()),
    };
    let pins = pin_inputs(owner, pair);
    let remote = payload([(
        "PhiPinnedTabScope",
        SettingValue::string(phi_core::settings::pin_scope::name(target), 100),
    )]);
    let mut entries: Vec<_> = pins.iter().map(|p| metadata_tests::arrival(1, p)).collect();
    entries.push(incoming(1, &remote));
    if source == Scope::Space || target == Scope::Space {
        entries.push(metadata_tests::arrival(1, &bookmark_tests::space()));
    }
    let h = begin(store, &private, &proof);
    finish(
        store,
        &h,
        &private,
        &page(b"empty-scope-input", false, &entries),
    )
    .unwrap();
    no_local_projection(store);
    (private, pins)
}

#[test]
fn empty_scope_follower_unblocks_six_directions_without_consuming_input_before_normal_landing() {
    for source in [Scope::App, Scope::Profile, Scope::Space] {
        for target in [Scope::App, Scope::Profile, Scope::Space] {
            if source == target {
                continue;
            }
            for restart_and_pair in [false, true] {
                let f = Fixture::new();
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                let (private, pins) = setup_input(&mut store, source, target, restart_and_pair);
                let original = held(&store);
                let marker: Vec<u8> = store
                    .db
                    .query_row("SELECT marker FROM sync_state", [], |r| r.get(0))
                    .unwrap();
                if restart_and_pair {
                    drop(store);
                    store = Store::open(&mut control, &f.path).unwrap();
                }
                let result = store
                    .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                    .unwrap();
                assert!(
                    matches!(result, Progress::Applied { .. }),
                    "{source:?}->{target:?}: {result:?}"
                );
                let scope = store.inspect_pin_scope(store.token()).unwrap().unwrap();
                assert_eq!((scope.actual, scope.desired), (target, target));
                assert!(scope.pending.is_none());
                assert_eq!(held(&store), original);
                assert_eq!(
                    store
                        .db
                        .query_row("SELECT marker FROM sync_state", [], |r| r
                            .get::<_, Vec<u8>>(0))
                        .unwrap(),
                    marker
                );
                no_local_projection(&store);
                drop(store);
                let mut store = Store::open(&mut control, &f.path).unwrap();
                let proof = fresh(&mut store, &private);
                let h = begin(&mut store, &private, &proof);
                finish(
                    &mut store,
                    &h,
                    &private,
                    &page(b"empty-scope-retry", false, &[]),
                )
                .unwrap();
                let received: Vec<Vec<u8>> = store
                    .db
                    .prepare(
                        "SELECT server_payload FROM entity_cursors WHERE kind=4 ORDER BY identity",
                    )
                    .unwrap()
                    .query_map([], |r| r.get(0))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                assert_eq!(received, pins);
                assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=10",[],|r|r.get::<_,i64>(0)).unwrap(), pins.len() as i64);
                assert_eq!(
                    store
                        .db
                        .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                            r.get::<_, i64>(0)
                        })
                        .unwrap(),
                    pins.len() as i64
                );
                assert_eq!(store.db.query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3 AND split_partner IS NOT NULL",[],|r|r.get::<_,i64>(0)).unwrap(), if restart_and_pair { 2 } else { 0 });
                drop(store);
                Store::open(&mut control, &f.path).unwrap();
            }
        }
    }
}

#[test]
fn empty_scope_following_preserves_input_and_recovers_each_conversion_write_boundary() {
    for failure in [
        Failure::PinScope(0),
        Failure::PinScope(1),
        Failure::PinScope(2),
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        setup_input(&mut store, Scope::Profile, Scope::App, true);
        let original = held(&store);
        let before = f.scan();
        store.failure = Some(failure);
        let result = store.follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()));
        if failure == Failure::Commit {
            assert_eq!(result, Err(Error::CommitOutcomeUnknown));
        } else {
            assert!(
                matches!(result, Ok(Progress::Waiting(_))),
                "{failure:?}: {result:?}"
            );
            assert_eq!(f.scan(), before);
        }
        assert_eq!(held(&store), original);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let result = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        assert_eq!(
            matches!(result, Progress::Stable),
            failure == Failure::Commit
        );
        assert!(matches!(
            result,
            Progress::Stable | Progress::Applied { .. }
        ));
        assert_eq!(held(&store), original);
        no_local_projection(&store);
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM lifecycle_journals WHERE kind=31",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn empty_scope_preserves_terminal_obligations_and_gates_local_or_unknown_input() {
    for gate in 0..4 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        store
            .commit_lifecycle(|db| fixture_pin_scope(db, 1))
            .unwrap();
        if gate == 0 {
            create_source_pin(&mut store, Scope::Profile);
        }
        if gate == 3 {
            let old = pin_inputs(
                wire::PinOwner::Profile(metadata_tests::mapped(&store).0),
                false,
            )
            .remove(0);
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"old-pin", false, &[metadata_tests::arrival(1, &old)]),
            )
            .unwrap();
            let tag = phi_core::sync::prepared::EntityKey::from_payload(&old)
                .unwrap()
                .tag()
                .unwrap();
            let h = begin(&mut store, &private, &proof);
            finish(
                &mut store,
                &h,
                &private,
                &page(b"old-pin-death", false, &[entity(&tag, 2, true, &[])]),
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
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM entity_cursors WHERE kind=4",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
        }
        let remote = payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]);
        let mut pins = pin_inputs(wire::PinOwner::App, false);
        if gate == 0 {
            let lineage: Vec<u8> = store
                .db
                .query_row(
                    "SELECT pin_lineage FROM tab_rows WHERE row_kind=3",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let mut payload = PhiEntity::decode(&pins[0]).unwrap();
            let Some(EntityKind::PinTab(pin)) = &mut payload.kind else {
                panic!()
            };
            pin.pin_uuid =
                phi_core::pin_identity::local_lineage_key(std::str::from_utf8(&lineage).unwrap());
            pins[0] = payload.encode();
        }
        let mut entries = vec![incoming(1, &remote), metadata_tests::arrival(1, &pins[0])];
        if gate == 1 {
            entries.push(entity("opaque-scope-input", 1, false, b"unreadable"));
        }
        if gate == 2 {
            let mut changed = PhiEntity::decode(&pins[0]).unwrap();
            let Some(EntityKind::PinTab(pin)) = &mut changed.kind else {
                panic!()
            };
            pin.title = Some(SettingValue::string("contradictory same version", 40));
            entries.push(metadata_tests::arrival(1, &changed.encode()));
        }
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"held-empty-scope", false, &entries),
        )
        .unwrap();
        let before = f.scan();
        let pins_before = input_tests::pin_snapshot(&store);
        let held_before = held(&store);
        let state_before = store.inspect_pin_scope(store.token()).unwrap();
        let receipts_before: i64 = store
            .db
            .query_row("SELECT count(*) FROM command_receipts", [], |r| r.get(0))
            .unwrap();
        let high = store.control.state().unwrap().high_water;
        let result = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        if gate == 0 {
            let Progress::RepairRequired {
                case,
                evidence_digest,
            } = result
            else {
                panic!("gate {gate}: {result:?}")
            };
            let record = store
                .inspect_pin_scope_repair(store.token(), case)
                .unwrap()
                .unwrap();
            assert_eq!(record.digest, evidence_digest);
            assert_eq!(record.contributions.len(), 1);
            assert!(record.decision.is_none() && record.completion.is_none());
            assert_eq!(input_tests::pin_snapshot(&store), pins_before);
            assert_eq!(held(&store), held_before);
            assert_eq!(
                store.inspect_pin_scope(store.token()).unwrap(),
                state_before
            );
            assert_eq!(
                store
                    .db
                    .query_row("SELECT count(*) FROM command_receipts", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                receipts_before
            );
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM entity_cursors WHERE kind=4",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            );
            let captured = f.scan();
            assert!(
                // Review G2-F4: a later Wake waits on the reported case.
                matches!(store.follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date())).unwrap(), Progress::Waiting(w) if w.dependencies.contains(&crate::data::pin_scope::follower::Dependency::IdentityRepair { case: Some(case) }))
            );
            assert_eq!(f.scan(), captured);
        } else if gate == 3 {
            assert!(matches!(result, Progress::Applied { .. }), "{result:?}");
            assert_eq!(input_tests::pin_snapshot(&store), pins_before);
            assert_eq!(held(&store), held_before);
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(state.actual, Scope::App);
            assert_eq!(state.desired, Scope::App);
            assert!(state.pending.is_none());
            assert_eq!(store.db.query_row("SELECT count(*) FROM entity_cursors WHERE kind=4 AND local_claim IS NULL AND deleted_at_ms IS NOT NULL", [], |r|r.get::<_,i64>(0)).unwrap(), 1);
        } else {
            assert!(
                matches!(result, Progress::Waiting(_)),
                "gate {gate}: {result:?}"
            );
            assert_eq!(f.scan(), before);
        }
        assert_eq!(store.control.state().unwrap().high_water, high);
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn empty_scope_conversion_cannot_mark_an_unsupported_pin_payload_applied() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let remote = payload([("PhiPinnedTabScope", SettingValue::string("app", 100))]);
    let mut unsupported = PhiEntity::decode(&pin_inputs(wire::PinOwner::App, false)[0]).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut unsupported.kind else {
        panic!()
    };
    pin.title = Some(SettingValue {
        value: Some(Scalar::Bool(true)),
        updated_at_ms: 40,
        ..Default::default()
    });
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"unsupported-empty-input",
            false,
            &[
                incoming(1, &remote),
                metadata_tests::arrival(1, &unsupported.encode()),
            ],
        ),
    )
    .unwrap();
    let envelope: Vec<u8> = store
        .db
        .query_row(
            "SELECT envelope FROM unreadable_arrivals WHERE inferred_kind=4",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Applied { .. }
    ));
    no_local_projection(&store);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"unsupported-empty-retry", false, &[]),
    )
    .unwrap();
    no_local_projection(&store);
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT envelope,disposition FROM unreadable_arrivals WHERE inferred_kind=4",
                [],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
            )
            .unwrap(),
        (envelope, 0)
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
