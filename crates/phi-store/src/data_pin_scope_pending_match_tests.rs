//! P4 while physical scope conversion is still pending, without a completed origin.
use super::*;

// Independent native vector in phi-core/tests/fixtures/pin_identity.json.
const BASE: &str = "00000000-0000-0000-0000-000000000001";
const DERIVED: &str = "e3863ce5-4c21-6786-90b1-befadf281c6e";
/// Pending-scope P4 scenarios (A27 order, 2026-11-03). Every synthetic
/// arrival below was built for `other-pin` (and its split partner `peer-b`)
/// at ordinal zero (`BASE`) and `pin-a`/`peer-a` at ordinal one (`DERIVED`).
/// The fixture places `other-pin` in the Space that wins ordinal zero under
/// the active writer order: under the owner-identity order that is `work`,
/// whose minted account identity (`79061fc7-…`) sorts before Home's
/// (`878afb01-…`); under the legacy writer (`LEGACY_ORDINAL_ORDER`) it is
/// `home`, whose local ID sorts first.
fn fixture() -> Fixture {
    fixture_with_split(false)
}
fn fixture_with_split(split: bool) -> Fixture {
    layout_fixture(split, !legacy_order())
}
fn legacy_order() -> bool {
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(std::cell::Cell::get)
}
/// Space of `pin-a`/`peer-a` (the ordinal-one variant) under the active order.
fn pin_space() -> &'static str {
    if legacy_order() { "work" } else { "home" }
}
/// The layout the frozen v9 proof was captured with: `pin-a` in `work`,
/// `other-pin` in `home`, where the legacy local order gives `other-pin`
/// ordinal zero. Only the legacy writer reproduces that proof.
fn legacy_layout_fixture() -> Fixture {
    layout_fixture(false, false)
}
fn layout_fixture(split: bool, other_in_work: bool) -> Fixture {
    let f = scope_variant_fixture_in(false, split, if other_in_work { "home" } else { "work" });
    let db = f.connection();
    db.execute(
        "UPDATE tab_rows SET pin_lineage=? WHERE local_id IN ('pin-a','other-pin')",
        [BASE.as_bytes()],
    )
    .unwrap();
    if split {
        db.execute(
            "UPDATE tab_rows SET pin_lineage=? WHERE local_id IN ('peer-a','peer-b')",
            [b"lineage".as_slice()],
        )
        .unwrap();
    }
    drop(db);
    super::super::seeded::with_seeds(f)
}
fn payload(store: &Store<'_, '_>) -> Vec<u8> {
    let url: String = store
        .db
        .query_row(
            "SELECT url FROM tab_rows WHERE local_id='other-pin'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    wire::PhiEntity {
        kind: Some(wire::EntityKind::PinTab(wire::PinTabEntity {
            pin_uuid: DERIVED.into(),
            owner: wire::PinOwner::App,
            title: Some(wire::SettingValue::string("é", 84)),
            url: Some(wire::SettingValue::string(url, 84)),
            split_partner_uuid: Some(wire::SettingValue::string("", 84)),
            rank: Some(wire::SettingValue::string("W", 90)),
            created_at_ms: 12,
            source: 3,
            split_pane_uuids: None,
            split_layout: None,
            unknown: vec![0x78, 61],
        })),
        unknown: vec![0x78, 62],
    }
    .encode()
}

#[path = "data_sync_accept_g1_tests.rs"]
mod accept_g1;
#[path = "data_pin_scope_accept_g15_tests.rs"]
mod accept_g15;
#[path = "data_pin_scope_coupled_zero_tests.rs"]
mod coupled_zero;
#[path = "data_pin_scope_golden_tests.rs"]
mod golden;
#[path = "data_pin_scope_golden_formats_tests.rs"]
mod golden_formats;
#[path = "data_pin_scope_local_recovery_tests.rs"]
mod local_recovery;
#[path = "data_pin_scope_mixed_match_tests.rs"]
mod mixed;
#[path = "data_pin_scope_order_tests.rs"]
mod order;

#[test]
fn pending_scope_p4_commits_conversion_claim_and_original_input_together() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let before = images(&store);
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    let raw = payload(&store);
    let encrypted = entry(&raw, 1);
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"pending-p4", false, std::slice::from_ref(&encrypted)),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    assert_eq!(images(&store), before);
    assert_eq!(count(&store), 0);
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)), "{done:?}");
    let key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
    let row = claim(&store, &key)
        .expect("converted positive variant must own the exact incoming identity");
    let after = images(&store);
    assert_eq!(after.len(), 4);
    for source in ["pin-a", "other-pin"] {
        assert_eq!(after[source].original, before[source].original);
    }
    assert_eq!(
        store
            .db
            .query_row("SELECT title FROM tab_rows WHERE local_id=?", [&row], |r| r
                .get::<_, String>(0))
            .unwrap(),
        "é"
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT bytes FROM tab_assets WHERE tab_id=? AND pane=0",
                [&row],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        vec![0, 255, 1]
    );
    let saved: (Vec<u8>, i64) = store
        .db
        .query_row(
            "SELECT envelope,disposition FROM unreadable_arrivals WHERE inferred_kind=4",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        crate::data::sync::arrivals::decode(&saved.0).unwrap()[0].raw,
        encrypted
    );
    assert_eq!(saved.1, 10);
    assert_eq!(
        count(&store),
        0,
        "pending scope must not fabricate already-materialized match history"
    );
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(images(&store), after);
    assert_eq!(claim(&store, &key), Some(row));
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
}

fn stage(store: &mut Store<'_, '_>, raw: &[Vec<u8>]) -> Request {
    let (private, proof) = enroll(store);
    let (choice, result) = choose(store, Scope::App, 201);
    let h = sync_tests::begin(store, &private, &proof);
    let entries = raw
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let entity = wire::PhiEntity::decode(r).unwrap();
            let Some(wire::EntityKind::PinTab(pin)) = entity.kind else {
                panic!("Pin")
            };
            let tag =
                phi_core::merge::client_tag_hash(&Key::from_entity(&pin).unwrap().client_tag());
            let encrypted =
                phi_core::keys::seal_symmetric(r, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
                    .unwrap();
            sync_tests::entity(&tag, (i + 1) as u64, false, &encrypted)
        })
        .collect::<Vec<_>>();
    sync_tests::finish(
        store,
        &h,
        &private,
        &sync_tests::page(b"pending-p4", false, &entries),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    application(&choice, &result, 202)
}
fn change(raw: &[u8], edit: impl FnOnce(&mut wire::PinTabEntity)) -> Vec<u8> {
    let mut entity = wire::PhiEntity::decode(raw).unwrap();
    let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!("Pin")
    };
    edit(pin);
    entity.encode()
}

#[test]
fn pending_scope_p4_selects_current_match_and_retains_all_disjoint_versions() {
    for reverse in [false, true] {
        for separate_pages in [false, true] {
            let f = fixture();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = enroll(&mut store);
            let (choice, result) = choose(&mut store, Scope::App, 201);
            let apply = application(&choice, &result, 202);
            let latest = payload(&store);
            let old = change(&latest, |p| {
                p.title = Some(wire::SettingValue::string("Obsolete signature", 80));
                p.split_partner_uuid = Some(wire::SettingValue::string("obsolete-peer", 80));
            });
            let disjoint = change(&latest, |p| {
                p.pin_uuid = "unrelated-held".into();
                p.owner = wire::PinOwner::Profile("unmapped-owner".into());
                p.split_partner_uuid = Some(wire::SettingValue::string("unseen-peer", 80));
            });
            let mut arrivals = [
                entry(&old, 1),
                entry(&latest, 2),
                entry(&disjoint, 1),
                entry(&disjoint, 2),
            ];
            if reverse {
                arrivals.reverse();
            }
            let width = if separate_pages { 1 } else { arrivals.len() };
            for entries in arrivals.chunks(width) {
                let h = sync_tests::begin(&mut store, &private, &proof);
                sync_tests::finish(
                    &mut store,
                    &h,
                    &private,
                    &sync_tests::page(b"p4-version-selection", false, entries),
                )
                .unwrap();
                store
                    .end_sync_round(store.token(), &h, store.sync_session.observed_time())
                    .unwrap();
            }
            let source = pin_scope::input::complete(&store.db).unwrap();
            assert_eq!(source.records.len(), 4);
            let result = store.execute_at(store.token(), &apply, date()).unwrap();
            assert!(
                matches!(result, Outcome::Changed(_)),
                "reverse={reverse}, separate={separate_pages}: {result:?}"
            );
            let key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
            let row = claim(&store, &key).expect("latest actual P4 claim");
            let actual: (i64, Vec<u8>) = store.db.query_row("SELECT server_version,server_payload FROM entity_cursors WHERE kind=4 AND identity=?", [key.encode()], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            assert_eq!(actual, (2, latest));
            let tag = phi_core::merge::client_tag_hash(&key.client_tag());
            assert!(store.db.query_row("SELECT disposition=4 AND resolved_by_version=2 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=1", [&tag], |r| r.get::<_, bool>(0)).unwrap());
            assert!(store.db.query_row("SELECT disposition=10 AND resolved_by_version IS NULL FROM unreadable_arrivals WHERE tag_hash=? AND server_version=2", [&tag], |r| r.get::<_, bool>(0)).unwrap());
            assert_eq!(store.db.query_row("SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0 AND resolved_by_version IS NULL", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT bytes FROM tab_assets WHERE tab_id=? AND pane=0",
                        [&row],
                        |r| r.get::<_, Vec<u8>>(0)
                    )
                    .unwrap(),
                vec![0, 255, 1]
            );
            let after = f.scan();
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                result
            );
            assert_eq!(f.scan(), after);
            source
                .verify_sources(
                    &store.db,
                    store.token.store,
                    StoreRevision::new(header(&store.db).unwrap().0).unwrap(),
                    header(&store.db).unwrap().1 + 1,
                )
                .unwrap();
        }
    }
}

#[test]
fn pending_scope_p4_rejects_unproven_identity_signature_reference_and_latest_version() {
    for invalid in 0..8 {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let original = payload(&store);
        let raw = change(&original, |pin| match invalid {
            0 => pin.pin_uuid = BASE.into(),
            1 => pin.title = Some(wire::SettingValue::string("different", 84)),
            2 => pin.pin_uuid = DERIVED.to_uppercase(),
            3 => pin.split_partner_uuid = Some(wire::SettingValue::string(BASE, 90)),
            4 => pin.split_partner_uuid = Some(wire::SettingValue::string("unrelated", 90)),
            7 => pin.owner = wire::PinOwner::Profile("app".into()),
            _ => (),
        });
        if invalid == 6 {
            store
                .db
                .execute("UPDATE tab_rows SET pin_projection_seed=NULL", [])
                .unwrap();
        }
        let inputs = if invalid == 5 {
            vec![
                raw.clone(),
                change(&raw, |p| {
                    p.title = Some(wire::SettingValue::string("Latest signature differs", 100))
                }),
            ]
        } else {
            vec![raw]
        };
        let apply = stage(&mut store, &inputs);
        if invalid == 7 {
            assert_eq!(
                pin_scope::input::complete(&store.db).unwrap().records.len(),
                1,
                "a supported owner alias must reach the complete authenticated-input gate"
            );
        }
        if invalid == 2 {
            // Guard-rejected spelling (owner decision 2026-10-30): recorded as
            // raw reason 6, never proven or claimed, and it does not hold Apply.
            assert!(matches!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                Outcome::Changed(_)
            ));
            assert_eq!(
                store
                    .db
                    .query_row(
                        "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=6 AND disposition=0",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                1
            );
            assert_eq!(
                claim(
                    &store,
                    &Key::new(DERIVED.to_uppercase(), wire::PinOwner::App).unwrap()
                ),
                None
            );
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
            continue;
        }
        let before = images(&store);
        let state = store.inspect_pin_scope(store.token()).unwrap();
        assert!(
            matches!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                Outcome::Rejected {
                    reason: Rejection::ScopeApplicationBlocked,
                    ..
                }
            ),
            "{invalid}"
        );
        assert_eq!(images(&store), before, "{invalid}");
        assert_eq!(store.inspect_pin_scope(store.token()).unwrap(), state);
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
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pending_scope_p4_versions_cannot_change_the_server_association() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let (choice, result) = choose(&mut store, Scope::App, 201);
    let apply = application(&choice, &result, 202);
    let raw = payload(&store);
    let original = entry(&raw, 1);
    let latest = entry(&raw, 2);
    let decoded = wire::updates::decode_entity(&latest).unwrap();
    let prefix = sync_tests::bytes(1, decoded.id.as_bytes());
    let latest = [
        sync_tests::bytes(1, b"different-server"),
        latest[prefix.len()..].to_vec(),
    ]
    .concat();
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(b"changed-server", false, &[original, latest]),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    assert_eq!(
        pin_scope::input::complete(&store.db).unwrap().records.len(),
        2
    );
    let before = f.scan();
    use crate::data::pin_scope::follower::{Progress, Trigger};
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Waiting(_)
    ));
    assert_eq!(
        f.scan(),
        before,
        "no speculative source, receipt or input disposition"
    );
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::ScopeApplicationBlocked,
            ..
        }
    ));
    assert!(
        claim(
            &store,
            &Key::new(DERIVED.into(), wire::PinOwner::App).unwrap()
        )
        .is_none()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pending_scope_p4_split_reference_matches_the_final_whole_component() {
    for both in [false, true] {
        let f = fixture_with_split(true);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let raw = change(&payload(&store), |p| {
            p.split_partner_uuid = Some(wire::SettingValue::string(
                "9fa5d34c-bcb7-ecf8-ec9b-f9de83d45371",
                84,
            ))
        });
        let peer = change(&raw, |p| {
            p.pin_uuid = "9fa5d34c-bcb7-ecf8-ec9b-f9de83d45371".into();
            p.split_partner_uuid = Some(wire::SettingValue::string(DERIVED, 84));
        });
        let apply = stage(&mut store, &if both { vec![raw, peer] } else { vec![raw] });
        let before = images(&store);
        let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(outcome, Outcome::Changed(_)),
            "both={both}: {outcome:?}"
        );
        let key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
        let row = claim(&store, &key).unwrap();
        let pair:(String,String,Option<String>)=store.db.query_row("SELECT p.local_id,t.layout,p.split_partner FROM tab_rows t JOIN tab_rows p ON p.local_id=t.split_partner WHERE t.local_id=?",[&row],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(pair.1, "vertical");
        assert_eq!(pair.2, Some(row));
        let peer_key = Key::new(
            "9fa5d34c-bcb7-ecf8-ec9b-f9de83d45371".into(),
            wire::PinOwner::App,
        )
        .unwrap();
        assert_eq!(claim(&store, &peer_key), both.then_some(pair.0));
        assert!(
            crate::data::scope_conversion::validate(&store.db).unwrap()
                >= store.control.state().unwrap().high_water,
            "completed scope history must retain the reserved link clock even after both local intents are merged into cursors"
        );
        let after = images(&store);
        for source in ["pin-a", "other-pin", "peer-a", "peer-b"] {
            assert_eq!(before[source].original, after[source].original);
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            outcome
        );
    }
}

#[test]
fn pending_scope_p4_rolls_back_every_claim_disposition_scope_and_receipt_boundary() {
    for failure in (0..=13).map(Failure::PinScope).chain([
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]) {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let raw = payload(&store);
        let apply = stage(&mut store, &[raw.clone(), raw]);
        let before = f.scan();
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan().digest(), before.digest(), "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{failure:?}: {done:?}");
        assert!(
            claim(
                &store,
                &Key::new(DERIVED.into(), wire::PinOwner::App).unwrap()
            )
            .is_some()
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pending_scope_p4_remote_decision_keeps_unrelated_input_and_replays_normal_versions() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = enroll(&mut store);
    let source = images(&store);
    let raw = change(&payload(&store), |pin| {
        pin.title = Some(wire::SettingValue::string("e\u{301}", 84))
    });
    let unrelated = change(&raw, |pin| {
        pin.pin_uuid = "unrelated".into();
        pin.title = Some(wire::SettingValue::string("Unrelated", 90));
    });
    let settings = wire::PhiEntity {
        kind: Some(wire::EntityKind::Setting(wire::SettingEntity {
            values: BTreeMap::from([(
                "PhiPinnedTabScope".into(),
                wire::SettingValue::string("app", 10_000),
            )]),
            unknown: vec![],
        })),
        unknown: vec![],
    }
    .encode();
    let h = sync_tests::begin(&mut store, &private, &proof);
    sync_tests::finish(
        &mut store,
        &h,
        &private,
        &sync_tests::page(
            b"remote-scope-p4",
            false,
            &[entry(&settings, 1), entry(&unrelated, 1), entry(&raw, 1)],
        ),
    )
    .unwrap();
    store
        .end_sync_round(store.token(), &h, store.sync_session.observed_time())
        .unwrap();
    assert!(matches!(
        store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap(),
        Progress::Applied { .. }
    ));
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
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    let key = Key::new(DERIVED.into(), wire::PinOwner::App).unwrap();
    let row = claim(&store, &key).unwrap();
    let after = images(&store);
    for id in ["pin-a", "other-pin"] {
        assert_eq!(after[id].original, source[id].original);
    }
    let (server,reconciled,outbound):(Vec<u8>,Vec<u8>,Option<Vec<u8>>)=store.db.query_row("SELECT server_payload,reconciled_payload,pending_outbound FROM entity_cursors WHERE kind=4",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(server, raw);
    let entity = wire::PhiEntity::decode(&reconciled).unwrap();
    assert_eq!(entity.unknown, vec![0x78, 62]);
    let Some(wire::EntityKind::PinTab(pin)) = entity.kind else {
        panic!()
    };
    assert_eq!(wire::value(&pin.title).str(), "e\u{301}");
    assert_eq!(wire::value(&pin.title).updated_at_ms, 84);
    assert_eq!(wire::value(&pin.rank).str(), "W");
    assert_eq!(wire::value(&pin.rank).updated_at_ms, 90);
    assert_eq!(wire::value(&pin.split_partner_uuid).updated_at_ms, 85);
    assert_eq!(pin.created_at_ms, 12);
    assert_eq!(pin.unknown, vec![0x78, 61]);
    assert_eq!(outbound, Some(reconciled));
    let history: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = sync_tests::fresh(&mut store, &private);
    for version in [1, 2] {
        let next = if version == 2 {
            change(&raw, |p| {
                p.title = Some(wire::SettingValue::string("later edit", 95))
            })
        } else {
            raw.clone()
        };
        let h = sync_tests::begin(&mut store, &private, &proof);
        sync_tests::finish(
            &mut store,
            &h,
            &private,
            &sync_tests::page(b"later-normal-page", false, &[entry(&next, version)]),
        )
        .unwrap();
        store
            .end_sync_round(store.token(), &h, store.sync_session.observed_time())
            .unwrap();
        assert_eq!(claim(&store, &key), Some(row.clone()));
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                    [],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap(),
            history
        );
    }
    assert_eq!(images(&store).len(), 5);
    assert_eq!(
        store
            .db
            .query_row("SELECT title FROM tab_rows WHERE local_id=?", [row], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
        "later edit"
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pending_scope_p4_preserves_a_closed_source_claim_on_its_original_backup() {
    // `pin-a` (ordinal one, DERIVED) keeps its closed source claim in its
    // own Space; `other-pin` wins ordinal zero (see `fixture`).
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let raw = payload(&store);
    let apply = stage(&mut store, &[raw]);
    let owner = crate::data::pins::wire_owner(
        &store.db,
        &phi_core::pins::Owner::Space {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Space(LocalSpaceId::new(pin_space().into()).unwrap()),
        },
    )
    .unwrap()
    .unwrap();
    let key = Key::new(BASE.into(), owner).unwrap();
    let before = images(&store);
    let seed =
        crate::pin_matches::project_image(&before["pin-a"].original, &key, None, None).unwrap();
    // An explicit synthetic closed cursor, followed by actual scope/page APIs.
    store.commit_lifecycle(|db| {
        db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,owner_uuid,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,'source-server',1,?,?,3,3,1,?,'pin-a',0,0,0,0,0,0,0,0,0)",params![key.encode(),seed.payload(),seed.payload(),key.owner_key().as_bytes()])?;Ok(())
    }).unwrap();
    let saved = crate::pin_repairs::cursor::capture(&store.db, &key)
        .unwrap()
        .unwrap()
        .bytes;
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(
        crate::pin_repairs::cursor::capture(&store.db, &key)
            .unwrap()
            .unwrap()
            .bytes,
        saved
    );
    assert_eq!(images(&store)["pin-a"].original, before["pin-a"].original);
    assert!(
        claim(
            &store,
            &Key::new(DERIVED.into(), wire::PinOwner::App).unwrap()
        )
        .is_some()
    );
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[test]
fn pending_scope_p4_history_recomputes_merged_output_and_requires_original_source_records() {
    // The corruptions target a bare v9 body that also mounts as a record
    // written before v21. Such a pre-v22 record recomputes the legacy order,
    // so this scenario uses the legacy writer (its fixture follows).
    crate::data::tests::LEGACY_ORDINAL_ORDER.with(|o| o.set(true));
    for corruption in 0..5 {
        let f = fixture();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let raw = payload(&store);
        let apply = stage(&mut store, &[raw]);
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let mut bytes: Vec<u8> = store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get(0),
            )
            .unwrap();
        // G1-F3: this positive-ordinal scenario now writes the v21 name
        // wrapper. The corruptions target the framed v9 body, which also
        // mounts unwrapped as a legacy record written before v21.
        let magic = b"phi-pin-scope-conversion-v21\0";
        assert!(bytes.starts_with(magic));
        let n = u64::from_be_bytes(bytes[magic.len()..magic.len() + 8].try_into().unwrap());
        bytes = bytes[magic.len() + 8..magic.len() + 8 + n as usize].to_vec();
        store
            .db
            .execute(
                "UPDATE lifecycle_journals SET format_version=9 WHERE kind=31",
                [],
            )
            .unwrap();
        match corruption {
            0 => {
                let n = bytes.len();
                bytes[n - 1] ^= 1;
            }
            1 => {
                store
                    .db
                    .execute("DELETE FROM lifecycle_journals WHERE kind=34", [])
                    .unwrap();
            }
            2 => {
                let n = bytes.len();
                bytes.truncate(n - 8);
                let at = b"phi-pin-scope-conversion-v".len();
                bytes[at] = b'8';
                store
                    .db
                    .execute(
                        "UPDATE lifecycle_journals SET format_version=8 WHERE kind=31",
                        [],
                    )
                    .unwrap();
            }
            3 => {
                let at = super::super::provenance_offset(&bytes);
                bytes[at + 8..at + 16].copy_from_slice(&1u64.to_be_bytes());
            }
            4 => {
                store
                    .db
                    .execute(
                        "DELETE FROM command_receipts WHERE operation_uuid=?",
                        [apply.operation.as_bytes().as_slice()],
                    )
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        store
            .db
            .execute(
                "UPDATE lifecycle_journals SET evidence=?,decision_digest=? WHERE kind=31",
                params![bytes, digest.as_slice()],
            )
            .unwrap();
        let before = f.scan();
        drop(store);
        assert!(Store::open(&mut control, &f.path).is_err(), "{corruption}");
        assert_eq!(f.scan().digest(), before.digest());
    }
}

#[test]
fn pending_scope_p4_crash_child() {
    let Ok(dir) = std::env::var("PHI_PENDING_P4_CRASH_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let phase = std::env::var("PHI_PENDING_P4_CRASH_PHASE").unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &dir.join("data.sqlite")).unwrap();
    let pending = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    let apply = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([202; 16]),
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: pending.operation,
            desired_revision: pending.revision,
        }),
    };
    if phase == "uncommitted" {
        store
            .db
            .commit_hook(Some(|| -> bool { std::process::exit(75) }))
            .unwrap();
    }
    assert!(matches!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        Outcome::Changed(_)
    ));
    std::process::exit(76);
}

#[test]
fn pending_scope_p4_process_exit_keeps_claim_and_conversion_atomic() {
    for phase in ["uncommitted", "committed"] {
        let f = fixture();
        let (apply, before) = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let raw = payload(&store);
            let apply = stage(&mut store, &[raw.clone(), raw]);
            (apply, f.scan())
        };
        let child=std::process::Command::new(std::env::current_exe().unwrap()).args([
            "--exact","data::tests::pins::scope::conversion::variants::page_matches::pending::pending_scope_p4_crash_child","--nocapture",
        ]).env("PHI_PENDING_P4_CRASH_DIR",&f.dir).env("PHI_PENDING_P4_CRASH_PHASE",phase).output().unwrap();
        assert_eq!(
            child.status.code(),
            Some(if phase == "committed" { 76 } else { 75 }),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        if phase == "uncommitted" {
            assert_eq!(f.scan().digest(), before.digest());
        }
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            claim(
                &store,
                &Key::new(DERIVED.into(), wire::PinOwner::App).unwrap()
            )
            .is_some(),
            phase == "committed"
        );
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert!(
            claim(
                &store,
                &Key::new(DERIVED.into(), wire::PinOwner::App).unwrap()
            )
            .is_some()
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

fn enroll_profiles(
    store: &mut Store<'_, '_>,
) -> (
    DevicePrivateKey,
    crate::data::registration::DeviceAuthorization,
) {
    use crate::data::{
        pairing_review,
        tests::{pairing_key_tests, pairing_preview_tests},
    };
    use phi_core::{ids::ProfileUuid, pairing::profiles::Choice};
    let (private, _, proof, ark) = pairing_preview_tests::setup_with_key(
        store,
        DevicePrivateKey::from_bytes(&[101; 32]).unwrap(),
    );
    let mut rows = Vec::new();
    let mut native = Vec::new();
    let mut choices = pairing_review::Choices::default();
    for (i, local) in ["Default", "Other"].iter().enumerate() {
        let global = ProfileUuid::new(format!("account-{local}")).unwrap();
        let body = phi_core::keys::profiles::seal(
            &SymmetricKey::from_bytes(&[39 + i as u8; 32]).unwrap(),
            local,
            Some(i == 0),
            &ark,
        )
        .unwrap();
        rows.push((global.clone(), body));
        let id = LocalProfileId::new((*local).into()).unwrap();
        native.push(pairing_review::NativeProfile {
            id: id.clone(),
            name: (*local).into(),
            device_only: false,
        });
        choices.profiles.insert(id, Choice::Remote(global));
    }
    choices.spaces.insert(
        SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
        phi_core::pairing::spaces::Assignment::AddAsNew,
    );
    let confirmation =
        pairing_key_tests::confirm_registry(store, &proof, &private, &rows, 0, &native, choices);
    let operation = OperationId::from_bytes([229; 16]);
    let parent = store
        .begin_pairing_keys(store.token(), operation, &confirmation, &private, 2)
        .unwrap();
    for i in 0..2 {
        let step = parent.profile_step(i).unwrap();
        let body = &rows.iter().find(|(id, _)| id == &step.remote).unwrap().1;
        let attempt = store
            .issue_key_read(store.token(), step.key_operation, &proof)
            .unwrap();
        store
            .finish_key_read(
                attempt,
                crate::data::key_effects::ReadResult::Envelope(body),
                &private,
            )
            .unwrap();
    }
    store
        .complete_pairing(store.token(), operation, &private)
        .unwrap();
    let proof = sync_tests::fresh(store, &private);
    (private, proof)
}

#[test]
fn pending_scope_p4_covers_all_fan_in_directions_with_exact_owner_bindings() {
    for (source, target) in [(Scope::Space, Scope::Profile), (Scope::Profile, Scope::App)] {
        let f = if source == Scope::Profile {
            let f = variant_fixture();
            let db = f.connection();
            db.execute(
                "UPDATE tab_rows SET pin_lineage=? WHERE row_kind=3",
                [BASE.as_bytes()],
            )
            .unwrap();
            drop(db);
            super::super::seeded::with_seeds(f)
        } else {
            fixture()
        };
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = if source == Scope::Profile {
            enroll_profiles(&mut store)
        } else {
            enroll(&mut store)
        };
        let owner = if target == Scope::Profile {
            crate::data::pins::wire_owner(
                &store.db,
                &phi_core::pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
            )
            .unwrap()
            .unwrap()
        } else {
            wire::PinOwner::App
        };
        let raw = change(&payload(&store), |p| {
            p.owner = owner.clone();
            if source == Scope::Profile {
                p.title = Some(wire::SettingValue::string("second variant", 84));
            }
        });
        let (choice, result) = choose(&mut store, target, 201);
        let now = store.sync_session.observed_time();
        store
            .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
            .unwrap();
        let attempt = store
            .begin_sync_round(
                store.token(),
                OperationId::from_bytes([21; 16]),
                &proof,
                &private,
                now,
            )
            .unwrap();
        let h = attempt.handle().clone();
        let names = if source == Scope::Profile {
            vec!["Default", "Other"]
        } else {
            vec!["Default"]
        };
        store
            .finish_sync_inventory(
                attempt,
                crate::data::pairing_review::InventoryResult::Observed(
                    names
                        .into_iter()
                        .map(|name| crate::data::pairing_review::NativeProfile {
                            id: LocalProfileId::new(name.into()).unwrap(),
                            name: name.into(),
                            device_only: false,
                        })
                        .collect(),
                ),
            )
            .unwrap();
        sync_tests::finish(
            &mut store,
            &h,
            &private,
            &sync_tests::page(b"fan-in-p4", false, &[entry(&raw, 1)]),
        )
        .unwrap();
        store
            .end_sync_round(store.token(), &h, store.sync_session.observed_time())
            .unwrap();
        let before = images(&store);
        let done = store
            .execute_at(store.token(), &application(&choice, &result, 202), date())
            .unwrap();
        assert!(
            matches!(done, Outcome::Changed(_)),
            "{source:?}->{target:?}: {done:?}"
        );
        let key = Key::new(DERIVED.into(), owner).unwrap();
        assert!(claim(&store, &key).is_some());
        let after = images(&store);
        for id in ["pin-a", "other-pin"] {
            assert_eq!(after[id].original, before[id].original);
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[test]
fn pending_scope_p4_completion_survives_sync_retirement_without_live_claims() {
    let f = fixture();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let raw = payload(&store);
    let apply = stage(&mut store, &[raw]);
    let done = store.execute_at(store.token(), &apply, date()).unwrap();
    assert!(matches!(done, Outcome::Changed(_)));
    let history: Vec<u8> = store
        .db
        .query_row(
            "SELECT evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let operation = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            operation,
            OperationId::from_bytes([191; 16]),
            crate::data::cleanup::Mode::Reconfigure,
        )
        .unwrap();
    crate::data::tests::cleanup_tests::quiesce(&mut store, operation);
    store
        .retire_local_sync_metadata(store.token(), operation)
        .unwrap();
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
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT evidence FROM lifecycle_journals WHERE kind=31",
                [],
                |r| r.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
        history
    );
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        done
    );
}
