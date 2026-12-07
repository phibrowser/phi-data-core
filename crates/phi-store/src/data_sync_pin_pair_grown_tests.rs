//! A pair here that the account's split no longer is (M5 slice S6h; the
//! coordinator's rulings under the owner's decisions of 2026-11-19 and
//! 2026-11-25, the design is the implementer's). While this device was not
//! syncing another device grew its pair `Left`/`Right` into a split of three
//! or four panes (shape a). The halves' copies state that split and stage the
//! pair's case; the added Pins are new Pins of the account that land here as
//! ordinary Pins. The pair's case takes them as context and settles with them:
//! one split, the account's, when only the account changed the pair since its
//! halves' seeds, else the account's split at its identities and this
//! device's pair kept apart as a whole pair. Shape b (the account paired one
//! half with a new Pin) settles since slice S6j3 (module `fresh`); the reverse
//! shape (a unit here that the account shrank to a pair) is not settled; its
//! witness records what happens.
use super::*;

const THIRD: &str = "4c1d2e3f-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
const FOURTH: &str = "0b8a3c1e-6f2d-4a5b-9c7d-1e2f3a4b5c6d";
/// A rank that sorts after the pair's rows here (slice S6g2).
const AFTER: &str = "x";

struct Pair {
    ids: Vec<LocalTabId>,
    keys: Vec<Key>,
    lineages: Vec<String>,
    private: DevicePrivateKey,
    proof: DeviceAuthorization,
}

/// A paired App-scope store with one unpublished pair `Left`/`Right` (URLs
/// `url(0)`, `url(1)`) of the layout `grid`.
fn pair_store(store: &mut Store<'_, '_>) -> Pair {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(store, &private, &proof, &[]);
    claim_tests::settle_empty(store, &h, &private);
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([230; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: ["Left", "Right"]
                .iter()
                .enumerate()
                .map(|(n, title)| phi_core::pins::NewPin {
                    panes: Vec::new(),
                    title: (*title).into(),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(url(n)),
                    partner: Some(1 - n),
                    layout: Some("grid".into()),
                })
                .collect(),
            index: Some(0),
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let keys: Vec<Key> = ids.iter().map(|id| key(store, id)).collect();
    let lineages = keys.iter().map(|k| k.lineage().to_owned()).collect();
    Pair {
        ids,
        keys,
        lineages,
        private,
        proof,
    }
}

/// The account's copy of an App Pin in the pair with `partner` (`""`: a
/// solo) of the wire layout `grid`.
fn pair_copy(lineage: &str, partner: &str, title: &str, url: &str, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: lineage.into(),
            owner: PinOwner::App,
            title: Some(SettingValue::string(title, stamp)),
            url: Some(SettingValue::string(url, stamp)),
            split_partner_uuid: Some(SettingValue::string(partner, stamp)),
            rank: Some(SettingValue::string("V", stamp)),
            created_at_ms: 12,
            source: 3,
            split_pane_uuids: Some(SettingValue::string("", stamp)),
            split_layout: (!partner.is_empty()).then(|| SettingValue::string("grid", stamp)),
            unknown: Vec::new(),
        })),
        unknown: Vec::new(),
    }
    .encode()
}

fn with_rank(raw: &[u8], rank: &str) -> Vec<u8> {
    let mut entity = PhiEntity::decode(raw).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        panic!()
    };
    pin.rank = Some(SettingValue::string(rank, 300));
    entity.encode()
}

/// Shape a: the account's copies of the split of the pair's halves and the
/// added Pins (`Third`, and `Fourth` when `four`), each stating that split;
/// the added Pins sort after the pair's rows.
fn grown(p: &Pair, four: bool) -> Vec<Vec<u8>> {
    let mut list = p.lineages.clone();
    list.push(THIRD.into());
    if four {
        list.push(FOURTH.into());
    }
    let titles = ["Left", "Right", "Third", "Fourth"];
    (0..list.len())
        .map(|n| {
            let raw = member_copy(&list[n], &list, titles[n], &url(n), 300, Some("grid"));
            if n < 2 { raw } else { with_rank(&raw, AFTER) }
        })
        .collect()
}

/// Shape b: the account paired `Left` with the new Pin `Third` and left
/// `Right` alone.
fn repaired(p: &Pair) -> Vec<Vec<u8>> {
    vec![
        pair_copy(&p.lineages[0], THIRD, "Left", &url(0), 300),
        pair_copy(&p.lineages[1], "", "Right", &url(1), 300),
        with_rank(
            &pair_copy(THIRD, &p.lineages[0], "Third", &url(2), 300),
            AFTER,
        ),
    ]
}

/// The seeds of the pair both sides last held, the left half titled `left`.
fn seeded(store: &Store<'_, '_>, p: &Pair, left: &str) {
    for (n, title) in [left, "Right"].iter().enumerate() {
        let base = phi_core::pin_identity::Seed::new(pair_copy(
            &p.lineages[n],
            &p.lineages[1 - n],
            title,
            &url(n),
            1,
        ))
        .unwrap();
        store
            .db
            .execute(
                "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
                params![crate::values::PinSeedValue(base), p.ids[n].as_str()],
            )
            .unwrap();
    }
}

fn one_page(store: &mut Store<'_, '_>, p: &Pair, copies: &[Vec<u8>]) -> sync::Handle {
    let input: Vec<_> = copies.iter().map(|raw| arrival(1, raw)).collect();
    drain(store, &p.private, &p.proof, &input)
}

fn sorted_statuses(store: &Store<'_, '_>) -> Vec<i64> {
    let mut found = statuses(store);
    found.sort();
    found
}

/// The pairs here: the halves' titles, each pair sorted, all sorted.
fn pairs(store: &Store<'_, '_>) -> Vec<(String, String)> {
    let rows: Vec<(String, String)> = store
        .db
        .prepare("SELECT a.title,b.title FROM tab_rows a JOIN tab_rows b ON a.split_partner=b.local_id WHERE a.row_kind=3 AND a.title<b.title")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut rows = rows;
    rows.sort();
    rows
}

fn grid(titles: &[&str]) -> (Vec<String>, Option<String>) {
    (strings(titles), Some("grid".into()))
}

/// The identities the next round publishes; `None` when nothing is owed.
fn published(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    p: &Pair,
    owed: bool,
) -> Option<Vec<Vec<u8>>> {
    if !owed {
        let next = store
            .prepare_sync_next(
                store.token(),
                h,
                OperationId::from_bytes([211; 16]),
                &p.private,
            )
            .unwrap();
        assert!(matches!(next, Preparation::NoChange), "{next:?}");
        return None;
    }
    let (_, j) = issue(store, h, &p.private, 210);
    Some(
        j.artifact
            .record()
            .entries
            .iter()
            .map(|e| e.snapshot.key.identity.clone())
            .collect(),
    )
}

/// Shape a: the account grew this device's pair into a split of three (or
/// four) panes. Only the account changed the pair (the halves equal their
/// seeds): one split, the account's, in this device's rows with the landed
/// Pins, and nothing is published. This device changed a half too, or never
/// published its pair (no seed): the account's split stands at its
/// identities with the landed Pins, and this device's pair is kept apart as
/// a whole pair, which alone is published. Every settled group mounts.
#[test]
fn a_pair_that_the_account_grew_settles_with_its_landed_pins() {
    for (variant, four) in [
        ("only the account changed", false),
        ("only the account changed", true),
        ("changed here too", false),
        ("changed here too", true),
        ("no seed", false),
    ] {
        let ctx = format!("{variant}, four: {four}");
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let p = pair_store(&mut store);
        match variant {
            "only the account changed" => seeded(&store, &p, "Left"),
            "changed here too" => seeded(&store, &p, "Base"),
            _ => {}
        }
        let copies = grown(&p, four);
        let h = one_page(&mut store, &p, &copies);
        assert_eq!(sorted_statuses(&store), [3, 5], "{ctx}");
        for (n, key) in p.keys.iter().enumerate() {
            let (claim, server, reconciled, outbound) = cursor(&store, key);
            assert_eq!(claim.as_deref(), Some(p.ids[n].as_str()), "{ctx}");
            assert_eq!(server, copies[n], "{ctx}");
            assert_eq!(reconciled.as_deref(), Some(copies[n].as_slice()), "{ctx}");
            assert_eq!(outbound, None, "{ctx}");
        }
        let split = if four {
            grid(&["Left", "Right", "Third", "Fourth"])
        } else {
            grid(&["Left", "Right", "Third"])
        };
        assert_eq!(units(&store), [split], "{ctx}");
        let only = variant == "only the account changed";
        let sent = published(&mut store, &h, &p, !only);
        if only {
            assert!(pairs(&store).is_empty(), "{ctx}");
            assert_eq!(sent, None, "{ctx}: nothing published");
        } else {
            assert_eq!(
                pairs(&store),
                [("Left".to_owned(), "Right".to_owned())],
                "{ctx}: the kept pair"
            );
            let sent = sent.expect("the kept pair is published");
            assert_eq!(sent.len(), 2, "{ctx}: only the kept pair");
            assert!(
                sent.iter().all(|k| !p.keys.iter().any(|m| &m.encode() == k)
                    && ![THIRD, FOURTH]
                        .iter()
                        .any(|l| k.windows(l.len()).any(|w| w == l.as_bytes()))),
                "{ctx}"
            );
        }
        let before = header(&store.db).unwrap();
        store.settle_pin_repairs().unwrap();
        assert_eq!(header(&store.db).unwrap(), before, "{ctx}: settled once");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(sorted_statuses(&store), [3, 5], "{ctx}");
    }
}

// Shape b (the account paired the left half with a new Pin `Third`) settles
// since slice S6j3: module `fresh`.

fn held(store: &Store<'_, '_>) -> usize {
    store
        .db
        .query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as usize
}

/// The open case of an earlier build (the pair's case was not a group
/// member before S6h): the next pull page or the next mount settles it. An
/// added Pin that the user changed here since it landed is not taken: the
/// case stays open (as S6g's, a residual; a cleanup ends it).
#[test]
fn an_earlier_builds_pair_case_settles_and_one_whose_landed_pin_changed_here_stays_open() {
    for variant in ["next page", "next mount", "changed here"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let p = pair_store(&mut store);
        seeded(&store, &p, "Left");
        crate::data::tests::keep_pin_repair_cases();
        one_page(&mut store, &p, &grown(&p, false));
        crate::data::tests::KEEP_PIN_REPAIR_CASES.with(|k| k.set(false));
        assert_eq!(statuses(&store), [0], "{variant}");
        assert_eq!(
            pairs(&store),
            [("Left".to_owned(), "Right".to_owned())],
            "{variant}"
        );
        let third: LocalTabId = LocalTabId::new(
            store
                .db
                .query_row(
                    "SELECT local_id FROM tab_rows WHERE row_kind=3 AND title='Third'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .unwrap(),
        )
        .unwrap();
        match variant {
            "next page" => {
                drain(&mut store, &p.private, &p.proof, &[]);
            }
            "next mount" => {
                drop(store);
                store = Store::open(&mut control, &f.path).unwrap();
            }
            _ => {
                let generation = store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .generation;
                let edit = Request {
                    store: store.token.store,
                    operation: OperationId::from_bytes([212; 16]),
                    expected_revision: None,
                    command: Command::EditPin(phi_core::pins::Edit {
                        id: third.clone(),
                        owner: phi_core::pins::Owner::App,
                        scope_generation: generation,
                        title: Some("Third here".into()),
                        url: None,
                    }),
                };
                assert!(matches!(
                    store.execute_at(store.token(), &edit, date()).unwrap(),
                    Outcome::Changed(_)
                ));
                store.settle_pin_repairs().unwrap();
                drain(&mut store, &p.private, &p.proof, &[]);
            }
        }
        if variant == "changed here" {
            assert_eq!(statuses(&store), [0], "{variant}");
            assert_eq!(
                pairs(&store),
                [("Left".to_owned(), "Right".to_owned())],
                "{variant}"
            );
            assert!(units(&store).is_empty(), "{variant}");
        } else {
            assert_eq!(sorted_statuses(&store), [3, 5], "{variant}");
            assert_eq!(
                units(&store),
                [grid(&["Left", "Right", "Third"])],
                "{variant}"
            );
            assert!(pairs(&store).is_empty(), "{variant}");
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// The mount recomputes a settled pair's group with its landed context: the
/// record without the context does not validate (recomputed, a lineage that
/// the arrivals name is no member's), and a store whose context bytes were
/// altered does not mount.
#[test]
fn a_settled_pair_without_its_landed_context_is_refused() {
    for tamper in 0..2 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let p = pair_store(&mut store);
        seeded(&store, &p, "Left");
        one_page(&mut store, &p, &grown(&p, false));
        assert_eq!(sorted_statuses(&store), [3, 5]);
        let (operation, bytes): (Vec<u8>, Vec<u8>) = store
            .db
            .query_row(
                "SELECT operation_uuid,case_record FROM pin_identity_repairs WHERE status=5",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let envelopes = vec![bytes.clone()];
        let decoded =
            crate::pin_repairs::codec::decode_settlement_with(&bytes, || Ok(envelopes.clone()))
                .unwrap();
        let record = &decoded.0;
        let cursor = record
            .evidence()
            .iter()
            .find(|e| e.kind == crate::pin_repairs::EvidenceKind::Cursor)
            .expect("the record holds the landed context")
            .bytes
            .clone();
        if tamper == 0 {
            crate::data::pin_settlement::validate_unit(&[(record, &decoded.1.plan, &decoded.2)])
                .unwrap();
            let mut component = record.component().clone();
            let bound: Vec<_> = component
                .bindings
                .iter()
                .flat_map(|b| b.sources.clone())
                .collect();
            component.sources.retain(|s| bound.contains(&s.row));
            let stripped = crate::pin_repairs::Record::new(
                record.store(),
                record.case(),
                record.view(),
                component,
                record
                    .evidence()
                    .iter()
                    .filter(|e| e.kind != crate::pin_repairs::EvidenceKind::Cursor)
                    .cloned()
                    .collect(),
            )
            .unwrap();
            assert!(
                crate::data::pin_settlement::validate_unit(&[(
                    &stripped,
                    &decoded.1.plan,
                    &decoded.2
                )])
                .is_err()
            );
            assert!(
                crate::data::pin_settlement::derive_unit(&[&stripped])
                    .unwrap()
                    .is_none()
            );
            continue;
        }
        let mut forged = bytes.clone();
        let at = forged
            .windows(cursor.len())
            .position(|w| w == cursor.as_slice())
            .unwrap()
            + cursor.len()
            - 8;
        forged[at] ^= 1;
        store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?",params![forged,Sha256::digest(&forged).as_slice(),operation]).unwrap();
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "tamper {tamper} must refuse the mount"
        );
    }
}

/// The reverse shape, not a part of slice S6h (a residual, recorded as it
/// behaves): a unit of three here that the account shrank to the pair of its
/// first two members and a solo, only the account having changed since the
/// seeds. The page stages two cases that no settlement takes (the pair's two
/// copies join one case of two members of a unit here, which is neither a
/// unit member's case nor a pair's), so they stay open, the unit here is
/// unchanged, and the store mounts.
#[test]
fn a_unit_that_the_account_shrank_to_a_pair_stays_open() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let u = unit_store(&mut store, &["A", "B", "C"], "grid");
    for (n, title) in ["A", "B", "C"].iter().enumerate() {
        let base = phi_core::pin_identity::Seed::new(member_copy(
            &u.lineages[n],
            &u.lineages,
            title,
            &url(n),
            1,
            Some("grid"),
        ))
        .unwrap();
        store
            .db
            .execute(
                "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
                params![crate::values::PinSeedValue(base), u.ids[n].as_str()],
            )
            .unwrap();
    }
    let copies = [
        pair_copy(&u.lineages[0], &u.lineages[1], "A", &url(0), 300),
        pair_copy(&u.lineages[1], &u.lineages[0], "B", &url(1), 300),
        pair_copy(&u.lineages[2], "", "C", &url(2), 300),
    ];
    let input: Vec<_> = copies.iter().map(|raw| arrival(1, raw)).collect();
    drain(&mut store, &u.private, &u.proof, &input);
    store.settle_pin_repairs().unwrap();
    assert_eq!(statuses(&store), [0, 0]);
    let mut pins: Vec<usize> = crate::pin_repairs::pending_in_view(&store.db)
        .unwrap()
        .iter()
        .map(|p| p.record.component().pins.len())
        .collect();
    pins.sort();
    assert_eq!(pins, [1, 2], "the pair's copies share one case");
    assert_eq!(units(&store), [grid(&["A", "B", "C"])]);
    assert!(pairs(&store).is_empty());
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

#[path = "data_sync_pin_confine_tests.rs"]
mod confine;
#[path = "data_sync_pin_fresh_partner_tests.rs"]
mod fresh;
#[path = "data_sync_pin_place_tests.rs"]
mod place;

/// Slice S6j8, what the group path does (not changed by S6j8): the account
/// grew the pair into a split of three and renamed both halves (`OnC`,
/// `RightOnC`) while this device renamed the left half (`Left`, its seed
/// `Base`), so `Right` changed only on the account's side. `derive_unit`
/// judges the group whole (S6h): a half changed here, so this device's pair
/// is kept apart whole with this device's content in both halves
/// (`Left`, `Right`), not decided half by half as `derive` decides a pair
/// since S6j8. The group settles only when every member's copy is there, so
/// the outcome is the same with one page and with the halves' copies on two
/// pages in either order: a per-member reading in the group path would need
/// a design of its own (a unit's copy signature names every member's
/// content).
#[test]
fn a_grown_pair_whose_half_only_the_account_renamed_is_kept_whole_with_this_devices_content() {
    for order in ["one page", "right first", "left first"] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let p = pair_store(&mut store);
        seeded(&store, &p, "Base");
        let mut list = p.lineages.clone();
        list.push(THIRD.into());
        let copies: Vec<Vec<u8>> = ["OnC", "RightOnC", "Third"]
            .iter()
            .enumerate()
            .map(|(n, title)| {
                let raw = member_copy(&list[n], &list, title, &url(n), 300, Some("grid"));
                if n < 2 { raw } else { with_rank(&raw, AFTER) }
            })
            .collect();
        let pages: Vec<Vec<Vec<u8>>> = match order {
            "one page" => vec![copies.clone()],
            "right first" => vec![
                vec![copies[1].clone()],
                vec![copies[0].clone(), copies[2].clone()],
            ],
            _ => vec![
                vec![copies[0].clone()],
                vec![copies[1].clone(), copies[2].clone()],
            ],
        };
        for page in &pages {
            one_page(&mut store, &p, page);
        }
        assert_eq!(held(&store), 0, "{order}");
        assert_eq!(
            units(&store),
            [grid(&["OnC", "RightOnC", "Third"])],
            "{order}"
        );
        assert_eq!(
            pairs(&store),
            [("Left".to_owned(), "Right".to_owned())],
            "{order}: the kept pair holds this device's content in both halves"
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
