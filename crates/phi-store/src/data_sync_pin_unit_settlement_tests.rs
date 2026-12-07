//! Settlement of the cases of a split of three or four panes (M5 slice S5;
//! the coordinator's ruling on option 1 under the owner's decisions of
//! 2026-11-25, the design is the implementer's). Each member of a unit is a
//! case of its own; the Store settles the members' cases of one unit
//! together, all or none. One synthetic store meets synthetic arrivals at
//! the lineages of its own unpublished unit.
use super::*;
use phi_core::local_intent::Field;
use std::collections::{BTreeMap, BTreeSet};

fn url(n: usize) -> String {
    format!("https://unit.test/{n}")
}

/// The account's copy of an App Pin that states the split `members` (pane
/// order; empty for a solo) with the wire layout `layout` (`None`: absent).
fn member_copy(
    lineage: &str,
    members: &[String],
    title: &str,
    url: &str,
    stamp: i64,
    layout: Option<&str>,
) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: lineage.into(),
            owner: PinOwner::App,
            title: Some(SettingValue::string(title, stamp)),
            url: Some(SettingValue::string(url, stamp)),
            split_partner_uuid: Some(SettingValue::string("", stamp)),
            rank: Some(SettingValue::string("V", stamp)),
            created_at_ms: 12,
            source: 3,
            split_pane_uuids: Some(SettingValue::string(
                phi_core::split_wire::encode_pane_lineages(members),
                stamp,
            )),
            split_layout: layout.map(|l| SettingValue::string(l, stamp)),
            unknown: Vec::new(),
        })),
        unknown: Vec::new(),
    }
    .encode()
}

pub(super) struct Unit {
    pub ids: Vec<LocalTabId>,
    pub keys: Vec<Key>,
    pub lineages: Vec<String>,
    pub private: DevicePrivateKey,
    pub proof: DeviceAuthorization,
}

/// A paired App-scope store with one unpublished split of `titles` (three or
/// four panes, URLs `url(n)`) of the local layout `layout`.
pub(super) fn unit_store(store: &mut Store<'_, '_>, titles: &[&str], layout: &str) -> Unit {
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
            entries: titles
                .iter()
                .enumerate()
                .map(|(n, title)| phi_core::pins::NewPin {
                    panes: (0..titles.len()).collect(),
                    title: (*title).into(),
                    url: phi_core::bookmarks::creation::UrlInput::Serialized(url(n)),
                    partner: None,
                    layout: Some(layout.into()),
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
    Unit {
        ids,
        keys,
        lineages,
        private,
        proof,
    }
}

/// The splits of three or four panes: the members' titles in pane order and
/// the anchor's stored layout, sorted.
pub(super) fn units(store: &Store<'_, '_>) -> Vec<(Vec<String>, Option<String>)> {
    let rows: Vec<(String, String, i64, Option<String>)> = store
        .db
        .prepare("SELECT split_anchor,title,split_slot,layout FROM tab_rows WHERE row_kind=3 AND split_anchor IS NOT NULL ORDER BY split_anchor,split_slot")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out: BTreeMap<String, (Vec<String>, Option<String>)> = BTreeMap::new();
    for (anchor, title, slot, layout) in rows {
        let entry = out.entry(anchor).or_default();
        if slot == 0 {
            entry.1 = layout;
        }
        entry.0.push(title);
    }
    let mut out: Vec<_> = out.into_values().collect();
    out.sort();
    out
}
/// The titles of the Pins in no split, sorted.
fn solos(store: &Store<'_, '_>) -> Vec<String> {
    store
        .db
        .prepare("SELECT title FROM tab_rows WHERE row_kind=3 AND split_anchor IS NULL AND split_partner IS NULL ORDER BY title")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn strings(titles: &[&str]) -> Vec<String> {
    titles.iter().map(|t| (*t).to_owned()).collect()
}

/// An unchanged unit of three or four panes meets the account's copies of
/// its members with the same content: one unit, no copy, nothing owed, and
/// the settled group mounts. The default layout is `"vertical"` in the rows
/// and `""` or no value on the wire.
#[test]
fn an_equal_unit_settles_as_one_unit() {
    let variants: [(&[&str], &str, Option<&str>); 4] = [
        (&["A", "B", "C"], "vertical", Some("")),
        (&["A", "B", "C"], "grid", Some("grid")),
        (&["A", "B", "C", "D"], "vertical", None),
        (&["A", "B", "C", "D"], "grid", Some("grid")),
    ];
    for (titles, layout, wire) in variants {
        let ctx = format!("{titles:?} {layout}");
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let u = unit_store(&mut store, titles, layout);
        let input: Vec<_> = titles
            .iter()
            .enumerate()
            .map(|(n, t)| {
                arrival(
                    1,
                    &member_copy(&u.lineages[n], &u.lineages, t, &url(n), 300, wire),
                )
            })
            .collect();
        drain(&mut store, &u.private, &u.proof, &input);
        assert_eq!(statuses(&store), vec![5; titles.len()], "{ctx}");
        assert_eq!(
            units(&store),
            [(strings(titles), Some(layout.to_owned()))],
            "{ctx}"
        );
        for (row, key) in u.ids.iter().zip(&u.keys) {
            let (claim, _, _, outbound) = cursor(&store, key);
            assert_eq!(claim.as_deref(), Some(row.as_str()), "{ctx}");
            assert_eq!(outbound, None, "{ctx}");
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(statuses(&store), vec![5; titles.len()], "{ctx}");
    }
}

/// What the account's copies of a unit of `titles` say in the variants of
/// `a_changed_unit_without_a_baseline_is_kept_apart_whole`: each member's
/// title, the split each states (as indexes of members) and the wire layout.
type Account = (Vec<&'static str>, Vec<Vec<usize>>, &'static str);
/// A variant: its name, the titles here, the account's copies, the account's
/// units (titles) and the account's solos.
type Variant = (
    &'static str,
    &'static [&'static str],
    Account,
    Vec<Vec<String>>,
    Vec<&'static str>,
);

/// A unit whose content differs from the account's copies, on a device that
/// has no seed to tell which side changed (never published): the account's
/// split stands in the kept rows exactly as it arrived (members, order,
/// layout and titles), and this device's unit is kept apart as a new whole
/// unit at lineages derived from the identities and the unit's content, with
/// intents for its member list and layout; the next publication carries the
/// new unit and nothing at the identities. A renamed member, a changed
/// layout, a changed member order and a changed member set (the account's
/// unit has three of the four members, the fourth is a solo there).
#[test]
fn a_changed_unit_without_a_baseline_is_kept_apart_whole() {
    let three = vec![vec![0, 1, 2]; 3];
    let variants: [Variant; 4] = [
        (
            "renamed",
            &["A", "B", "C"],
            (vec!["A", "B2", "C"], three.clone(), "grid"),
            vec![strings(&["A", "B2", "C"])],
            vec![],
        ),
        (
            "layout",
            &["A", "B", "C"],
            (vec!["A", "B", "C"], three.clone(), "horizontal"),
            vec![strings(&["A", "B", "C"])],
            vec![],
        ),
        (
            "order",
            &["A", "B", "C"],
            (vec!["A", "B", "C"], vec![vec![1, 0, 2]; 3], "grid"),
            vec![strings(&["B", "A", "C"])],
            vec![],
        ),
        (
            "member set",
            &["A", "B", "C", "D"],
            (
                vec!["A", "B", "C", "D"],
                vec![vec![0, 1, 2], vec![0, 1, 2], vec![0, 1, 2], vec![]],
                "grid",
            ),
            vec![strings(&["A", "B", "C"])],
            vec!["D"],
        ),
    ];
    for (ctx, titles, (arrived, splits, wire), account_units, account_solos) in variants {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let u = unit_store(&mut store, titles, "grid");
        let raws: Vec<Vec<u8>> = arrived
            .iter()
            .enumerate()
            .map(|(n, t)| {
                let members: Vec<String> =
                    splits[n].iter().map(|m| u.lineages[*m].clone()).collect();
                member_copy(&u.lineages[n], &members, t, &url(n), 300, Some(wire))
            })
            .collect();
        let input: Vec<_> = raws.iter().map(|raw| arrival(1, raw)).collect();
        let h = drain(&mut store, &u.private, &u.proof, &input);
        assert_eq!(statuses(&store), vec![5; titles.len()], "{ctx}");
        let account_layout = phi_core::split_wire::local_layout(wire).map(str::to_owned);
        let mut expected: Vec<_> = account_units
            .into_iter()
            .map(|titles| (titles, account_layout.clone()))
            .collect();
        expected.push((strings(titles), Some("grid".into())));
        expected.sort();
        assert_eq!(units(&store), expected, "{ctx}");
        assert_eq!(solos(&store), account_solos, "{ctx}");
        for (n, key) in u.keys.iter().enumerate() {
            let (claim, server, reconciled, outbound) = cursor(&store, key);
            assert_eq!(claim.as_deref(), Some(u.ids[n].as_str()), "{ctx}");
            assert_eq!(server, raws[n], "{ctx}");
            assert_eq!(reconciled.as_deref(), Some(raws[n].as_slice()), "{ctx}");
            assert_eq!(outbound, None, "{ctx}");
        }
        // The kept unit's lineages derive from the identities and content.
        let contents: Vec<(String, String)> = titles
            .iter()
            .enumerate()
            .map(|(n, t)| ((*t).to_owned(), url(n)))
            .collect();
        let contents: Vec<(&str, &str)> = contents
            .iter()
            .map(|(t, u)| (t.as_str(), u.as_str()))
            .collect();
        let copies: Vec<Key> = u
            .keys
            .iter()
            .enumerate()
            .map(|(n, key)| {
                let signature = crate::data::pin_settlement::unit_copy_signature(
                    n as u8,
                    &contents,
                    Some("grid"),
                );
                let lineage = resolution::kept_copy_lineage(key, &signature);
                Key::new(lineage.as_str().into(), PinOwner::App).unwrap()
            })
            .collect();
        let panes: Vec<String> = copies
            .iter()
            .map(|k| phi_core::pin_identity::local_lineage_key(k.lineage()))
            .collect();
        for (n, copy) in copies.iter().enumerate() {
            let (slot, intent): (i64, crate::values::ContentIntentValue) = store
                .db
                .query_row(
                    "SELECT split_slot,content_intent FROM tab_rows WHERE pin_lineage=?",
                    [copy.lineage().as_bytes()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(slot, n as i64, "{ctx}");
            assert_eq!(
                intent.0.get(Field::SplitPanes).map(|v| v.str().to_owned()),
                Some(phi_core::split_wire::encode_pane_lineages(&panes)),
                "{ctx}"
            );
            assert_eq!(
                intent.0.get(Field::SplitLayout).map(|v| v.str().to_owned()),
                Some("grid".to_owned()),
                "{ctx}"
            );
        }
        let (attempt, j) = issue(&mut store, &h, &u.private, 210);
        let published: BTreeSet<_> = j
            .artifact
            .record()
            .entries
            .iter()
            .map(|e| e.snapshot.key.identity.clone())
            .collect();
        let wanted: BTreeSet<_> = copies.iter().map(Key::encode).collect();
        assert_eq!(published, wanted, "{ctx}: only the kept unit");
        complete(&mut store, attempt, &j, 1, 1).unwrap();
        let before = header(&store.db).unwrap();
        store.settle_pin_repairs().unwrap();
        assert_eq!(header(&store.db).unwrap(), before, "{ctx}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(statuses(&store), vec![5; titles.len()], "{ctx}");
    }
}

/// Never half a unit: with the account's copies of two members of three on
/// a page, their cases stay open and no row changes (the third member's
/// arrival on a later page is held by the unit's gate today: finding 2 of
/// the S5 probe, slice S5b). Arrivals that contradict each other on the
/// split (one member states the unit, another a different list) stay open
/// too, and so does an account unit that names a member this device does not
/// hold.
#[test]
fn an_incomplete_or_contradictory_unit_stays_open() {
    for variant in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let u = unit_store(&mut store, &["A", "B", "C"], "grid");
        let before = units(&store);
        let stranger = "0b8a3c1e-6f2d-4a5b-9c7d-1e2f3a4b5c6d".to_owned();
        let lists: Vec<Vec<String>> = match variant {
            0 => vec![u.lineages.clone(); 2],
            1 => vec![
                u.lineages.clone(),
                u.lineages.clone(),
                vec![
                    u.lineages[2].clone(),
                    u.lineages[1].clone(),
                    u.lineages[0].clone(),
                ],
            ],
            _ => {
                let mut list = u.lineages.clone();
                list.push(stranger.clone());
                vec![list; 3]
            }
        };
        let input: Vec<_> = lists
            .iter()
            .enumerate()
            .map(|(n, members)| {
                let title = if n == 0 { "A2" } else { ["A", "B", "C"][n] };
                arrival(
                    1,
                    &member_copy(&u.lineages[n], members, title, &url(n), 300, Some("grid")),
                )
            })
            .collect();
        drain(&mut store, &u.private, &u.proof, &input);
        assert_eq!(statuses(&store), vec![0; lists.len()], "variant {variant}");
        assert_eq!(units(&store), before, "variant {variant}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// The mount checks a settled member's case with its siblings: a group
/// with a member's record removed, a member recorded at another revision
/// (siblings that disagree) and a member whose bytes changed are refused.
#[test]
fn a_tampered_unit_settlement_refuses_the_mount() {
    for tamper in 0..3 {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let titles = ["A", "B", "C"];
        let u = unit_store(&mut store, &titles, "grid");
        let input: Vec<_> = titles
            .iter()
            .enumerate()
            .map(|(n, t)| {
                let title = if n == 1 { "B2" } else { t };
                arrival(
                    1,
                    &member_copy(
                        &u.lineages[n],
                        &u.lineages,
                        title,
                        &url(n),
                        300,
                        Some("grid"),
                    ),
                )
            })
            .collect();
        drain(&mut store, &u.private, &u.proof, &input);
        assert_eq!(statuses(&store), [5, 5, 5]);
        let records: Vec<(Vec<u8>, Vec<u8>)> = store
            .db
            .prepare("SELECT operation_uuid,case_record FROM pin_identity_repairs ORDER BY operation_uuid")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let (case, bytes) = records[1].clone();
        match tamper {
            0 => {
                store
                    .db
                    .execute(
                        "DELETE FROM pin_identity_repairs WHERE operation_uuid=?",
                        [&case],
                    )
                    .unwrap();
            }
            1 => {
                let all: Vec<Vec<u8>> = records.iter().map(|r| r.1.clone()).collect();
                let (record, decision, mut resolved) =
                    crate::pin_repairs::codec::decode_settlement_with(&bytes, || Ok(all)).unwrap();
                resolved.revision =
                    phi_core::ids::StoreRevision::new(resolved.revision.get() - 1).unwrap();
                let forged = crate::pin_repairs::codec::encode_settlement(
                    &record,
                    &decision.plan,
                    &resolved,
                );
                store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?",params![forged,Sha256::digest(&forged).as_slice(),case]).unwrap();
            }
            _ => {
                let mut forged = bytes.clone();
                let last = forged.len() - 1;
                forged[last] ^= 1;
                store.db.execute("UPDATE pin_identity_repairs SET case_record=?,resolution_digest=? WHERE operation_uuid=?",params![forged,Sha256::digest(&forged).as_slice(),case]).unwrap();
            }
        }
        drop(store);
        assert!(
            Store::open(&mut control, &f.path).is_err(),
            "tamper {tamper} must refuse the mount"
        );
    }
}

/// Slice S4 for a unit: the members' seeds are the unit both sides last
/// held; only the side that changed since stands, whatever the stamps say.
/// With `local`, only this device renamed a member (one unit with this
/// device's name, published at that member's identity as an edit);
/// otherwise only the account renamed it (one unit with the account's name,
/// nothing owed).
#[test]
fn the_side_of_a_unit_that_changed_stands_whatever_the_stamps() {
    for local in [true, false] {
        for newer in [false, true] {
            let ctx = format!("local {local}, newer {newer}");
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let titles = ["A", "B", "C"];
            let u = unit_store(&mut store, &titles, "grid");
            let edited: i64 = store
                .db
                .query_row(
                    "SELECT content_stamp FROM tab_rows WHERE local_id=?",
                    [u.ids[1].as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            // The unit both last held: member 1 was `Base` when this device
            // renamed it since (its row says `B`), else the row's own.
            for (n, title) in titles.iter().enumerate() {
                let was = if local && n == 1 { "Base" } else { title };
                let base = phi_core::pin_identity::Seed::new(member_copy(
                    &u.lineages[n],
                    &u.lineages,
                    was,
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
            let stamp = if newer {
                edited + 1_000_000
            } else {
                edited - 1
            };
            let raws: Vec<Vec<u8>> = titles
                .iter()
                .enumerate()
                .map(|(n, title)| {
                    let arrived = match (n, local) {
                        (1, true) => "Base",
                        (1, false) => "Account",
                        _ => title,
                    };
                    member_copy(
                        &u.lineages[n],
                        &u.lineages,
                        arrived,
                        &url(n),
                        stamp,
                        Some("grid"),
                    )
                })
                .collect();
            let input: Vec<_> = raws.iter().map(|raw| arrival(1, raw)).collect();
            let h = drain(&mut store, &u.private, &u.proof, &input);
            assert_eq!(statuses(&store), [5, 5, 5], "{ctx}");
            let middle = if local { "B" } else { "Account" };
            assert_eq!(
                units(&store),
                [(strings(&["A", middle, "C"]), Some("grid".into()))],
                "{ctx}: one unit"
            );
            for (n, key) in u.keys.iter().enumerate() {
                let (claim, server, reconciled, outbound) = cursor(&store, key);
                assert_eq!(claim.as_deref(), Some(u.ids[n].as_str()), "{ctx}");
                assert_eq!(server, raws[n], "{ctx}");
                assert_eq!(reconciled.as_deref(), Some(raws[n].as_slice()), "{ctx}");
                assert_eq!(outbound, None, "{ctx}");
            }
            if local {
                // This device's edit is published at the member's identity,
                // stamped above the arrival; nothing else is owed.
                let (attempt, j) = issue(&mut store, &h, &u.private, 210);
                let keys: Vec<_> = j
                    .artifact
                    .record()
                    .entries
                    .iter()
                    .map(|e| e.snapshot.key.identity.clone())
                    .collect();
                assert_eq!(keys, [u.keys[1].encode()], "{ctx}");
                let restamped: i64 = store
                    .db
                    .query_row(
                        "SELECT content_stamp FROM tab_rows WHERE local_id=?",
                        [u.ids[1].as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(restamped > stamp, "{ctx}");
                complete(&mut store, attempt, &j, 2, 1).unwrap();
                let next = store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([230; 16]),
                        &u.private,
                    )
                    .unwrap();
                assert!(
                    matches!(next, Preparation::NoChange),
                    "{ctx}: nothing more owed: {next:?}"
                );
            } else {
                let next = store
                    .prepare_sync_next(
                        store.token(),
                        &h,
                        OperationId::from_bytes([210; 16]),
                        &u.private,
                    )
                    .unwrap();
                assert!(matches!(next, Preparation::NoChange), "{ctx}: {next:?}");
            }
            drop(store);
            Store::open(&mut control, &f.path).unwrap();
        }
    }
}

#[path = "data_sync_pin_split_pages_tests.rs"]
mod pages;

#[path = "data_sync_pin_landed_member_tests.rs"]
mod landed;

#[path = "data_sync_pin_pair_grown_tests.rs"]
mod pair_grown;
