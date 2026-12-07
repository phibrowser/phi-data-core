//! M5 slice S6j1 (the implementer's design under the coordinator's ruling): a
//! complete re-pair that one page carries lands. Another device paired the
//! half `a` of the pair `a`/`b` with `c` (new, an existing solo) or moved `b` to
//! the solo `c`; the page holds every changed copy. Before S6j1 the planner
//! refused each of these pages (`InconsistentSplit`), and the Store held every
//! Pin copy of the scope. The pair's layout is the one its copies state,
//! whatever the order of the steps.
use phi_core::{
    ids::{LocalTabId, PinLineage},
    pin_identity::Key,
    pins::{
        self, Owner, Scope,
        landing::{Action, Step},
        materialization::{self, Error, Input, OwnerBinding, Row},
    },
    wire::{EntityKind, Message, PhiEntity, PinOwner, PinTabEntity, SettingValue},
};
use std::collections::{BTreeMap, BTreeSet};

fn key(l: &str) -> Key {
    Key::new(l.into(), PinOwner::App).unwrap()
}
fn id(l: &str) -> LocalTabId {
    LocalTabId::new(format!("row-{l}")).unwrap()
}
fn payload(l: &str, partner: &str, layout: Option<&str>) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: l.into(),
            owner: PinOwner::App,
            title: Some(SettingValue::string(l, 20)),
            url: Some(SettingValue::string("https://pin.test/", 20)),
            rank: Some(SettingValue::string("V", 10)),
            split_partner_uuid: Some(SettingValue::string(partner, 30)),
            split_layout: layout.map(|v| SettingValue::string(v, 30)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn row(l: &str, index: i64, partner: Option<&str>) -> Row {
    Row {
        identity: Some(key(l)),
        pin: pins::Row {
            id: id(l),
            lineage: PinLineage::new(l.into()).unwrap(),
            owner: Owner::App,
            dormant: false,
            index,
            rank: Some(phi_core::rank::StoredRank::new("V".into(), 10).unwrap()),
            split_partner: partner.map(id),
            split_unit: None,
        },
    }
}
fn update(l: &str, partner: &str, layout: Option<&str>) -> Step {
    Step {
        key: key(l),
        action: Action::Update {
            payload: payload(l, partner, layout),
        },
    }
}
fn create(l: &str, partner: &str, layout: Option<&str>) -> Step {
    Step {
        key: key(l),
        action: Action::Create {
            payload: payload(l, partner, layout),
            rank: "V".into(),
        },
    }
}
/// The pair `a`/`b` (and the solo `c` when `existing`), with `steps`.
fn input(existing: bool, steps: Vec<Step>) -> Input {
    let mut rows = vec![row("a", 0, Some("b")), row("b", 1, Some("a"))];
    let mut reserved = BTreeMap::new();
    if existing {
        rows.push(row("c", 2, None));
    } else {
        reserved.insert(key("c"), id("c"));
    }
    let baselines = rows
        .iter()
        .map(|r| {
            let l = r.pin.lineage.as_str();
            let partner = match l {
                "a" => "b",
                "b" => "a",
                _ => "",
            };
            (key(l), payload(l, partner, None))
        })
        .collect();
    Input {
        scope: Scope::App,
        scope_blocked: false,
        rows,
        owners: vec![OwnerBinding {
            identity: PinOwner::App,
            local: Owner::App,
            writable: true,
        }],
        baselines,
        pending_partners: BTreeMap::new(),
        reserved,
        steps,
    }
}
fn partners(p: &materialization::Plan) -> BTreeMap<String, Option<String>> {
    p.rows
        .iter()
        .map(|r| {
            (
                r.pin.lineage.as_str().to_owned(),
                r.pin
                    .split_partner
                    .as_ref()
                    .map(|id| id.as_str()[4..].to_owned()),
            )
        })
        .collect()
}
fn pairs(list: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
    list.iter()
        .map(|(l, p)| ((*l).to_owned(), p.map(str::to_owned)))
        .collect()
}

#[test]
fn a_complete_re_pair_on_one_page_lands_in_any_order() {
    let layout = Some("horizontal");
    for existing in [false, true] {
        let c = |partner| {
            if existing {
                update("c", partner, layout)
            } else {
                create("c", partner, layout)
            }
        };
        let steps = vec![c("a"), update("a", "c", layout), update("b", "", None)];
        for order in [steps.clone(), steps.into_iter().rev().collect()] {
            let p = materialization::plan(&input(existing, order)).unwrap();
            assert_eq!(
                partners(&p),
                pairs(&[("a", Some("c")), ("b", None), ("c", Some("a"))]),
                "{existing}"
            );
            assert_eq!(p.applied, [key("a"), key("b"), key("c")].into());
            assert!(p.parked.is_empty());
            // The old partner ends solo with its layout cleared; nothing waits.
            assert_eq!(p.clear_layout, BTreeSet::from([id("b")]));
            assert!(p.pending_partners.values().all(String::is_empty));
            // The pair's layout is the one its copies state (the anchor `a`'s).
            assert_eq!(
                p.set_layout,
                BTreeMap::from([
                    (id("a"), Some("horizontal".to_owned())),
                    (id("c"), Some("horizontal".to_owned()))
                ]),
                "{existing}"
            );
        }
    }
}

#[test]
fn the_re_paired_layout_follows_the_copies_not_the_row() {
    // An explicit default (`""`) on the anchor's copy: the rows take the
    // default, whatever they held.
    let p = materialization::plan(&input(
        false,
        vec![
            create("c", "a", Some("")),
            update("a", "c", Some("")),
            update("b", "", None),
        ],
    ))
    .unwrap();
    assert_eq!(
        p.set_layout,
        BTreeMap::from([(id("a"), None), (id("c"), None)])
    );
    // A copy without the field (a peer that publishes no layout) decides
    // nothing, as for every other split (wider splits, slice 6).
    let p = materialization::plan(&input(
        false,
        vec![
            create("c", "a", None),
            update("a", "c", None),
            update("b", "", None),
        ],
    ))
    .unwrap();
    assert!(p.set_layout.is_empty());
    assert_eq!(p.clear_layout, BTreeSet::from([id("b")]));
}

#[test]
fn a_half_moved_to_a_solo_leaves_the_other_half_solo() {
    let p = materialization::plan(&input(
        true,
        vec![
            update("a", "", None),
            update("b", "c", None),
            update("c", "b", None),
        ],
    ))
    .unwrap();
    assert_eq!(
        partners(&p),
        pairs(&[("a", None), ("b", Some("c")), ("c", Some("b"))])
    );
    // `a` is left solo; `b`, re-linked, keeps its layout for its new pair.
    assert_eq!(p.clear_layout, BTreeSet::from([id("a")]));
}

/// The rows' local IDs sort the other way: the old partner comes first in
/// the planner's loops. The result is the same.
#[test]
fn the_result_does_not_depend_on_which_row_comes_first() {
    for (a, b, c) in [("a", "b", "c"), ("z", "b", "c")] {
        let mut i = input(
            false,
            vec![
                create("c", "a", None),
                update("a", "c", None),
                update("b", "", None),
            ],
        );
        // Rename the rows' local IDs only (lineages and copies unchanged).
        for row in &mut i.rows {
            let new = match row.pin.lineage.as_str() {
                "a" => a,
                "b" => b,
                _ => c,
            };
            row.pin.id = LocalTabId::new(format!("row-{new}")).unwrap();
        }
        for row in &mut i.rows {
            if let Some(p) = &row.pin.split_partner {
                let other = if p.as_str() == "row-a" { a } else { b };
                row.pin.split_partner = Some(LocalTabId::new(format!("row-{other}")).unwrap());
            }
        }
        let p = materialization::plan(&i).unwrap();
        assert_eq!(p.clear_layout, BTreeSet::from([id(b)]), "{a}");
    }
}

#[test]
fn a_target_without_a_copy_of_its_own_stays_occupied() {
    // Only `c`'s copy: `a` still holds `b` and states nothing on this page.
    let i = input(false, vec![create("c", "a", None)]);
    assert_eq!(materialization::plan(&i), Err(Error::InconsistentSplit));
    // `a`'s copy names someone else than `c`: competing intent.
    let i = input(
        false,
        vec![
            create("c", "a", None),
            update("a", "b", None),
            update("b", "a", None),
        ],
    );
    assert_eq!(materialization::plan(&i), Err(Error::InconsistentSplit));
    // The old partner dies on the page but `a` states nothing: `a`'s copy
    // still names `b`, so `c` does not take `a` (the final link check alone
    // would accept the result).
    let i = input(
        false,
        vec![
            create("c", "a", None),
            Step {
                key: key("b"),
                action: Action::Delete,
            },
        ],
    );
    assert_eq!(materialization::plan(&i), Err(Error::InconsistentSplit));
    // Without the old partner's copy the planner unlinks it; the Store's link
    // check does not apply such a plan (`b`'s own copy still names `a`).
    let p = materialization::plan(&input(
        false,
        vec![create("c", "a", None), update("a", "c", None)],
    ))
    .unwrap();
    assert_eq!(
        partners(&p),
        pairs(&[("a", Some("c")), ("b", None), ("c", Some("a"))])
    );
}
