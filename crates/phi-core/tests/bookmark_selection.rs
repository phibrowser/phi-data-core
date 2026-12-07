use phi_core::{
    bookmarks::{
        movement::{Destination, Owner, Parent, TreeRoot, TreeRow},
        selection::{self, Gesture, Request},
    },
    commands::{Rejection, SpaceRef},
    ids::{LocalProfileId, LocalSpaceId, LocalTabId},
    rank::StoredRank,
};
use serde_json::Value;
use std::collections::BTreeMap;

fn id(value: &str) -> LocalTabId {
    LocalTabId::new(value.into()).unwrap()
}
fn space(value: &str) -> SpaceRef {
    if value == "default-space" {
        SpaceRef::Default
    } else {
        SpaceRef::Space(LocalSpaceId::new(value.into()).unwrap())
    }
}
fn owner(profile: &str, value: &str) -> Owner {
    Owner {
        profile: LocalProfileId::new(profile.into()).unwrap(),
        space: space(value),
    }
}
fn text<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().unwrap()
}
fn request(v: &Value) -> Request {
    Request {
        gesture: if text(v, "mode") == "selection" {
            Gesture::Selection
        } else {
            Gesture::SpaceBatch
        },
        selection: v["selection"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id_value| id(id_value.as_str().unwrap()))
            .collect(),
        source_profile: LocalProfileId::new(text(v, "source_profile").into()).unwrap(),
        source_space: v["source_space"].as_str().map(space),
        destination: Destination {
            owner: owner(text(v, "target_profile"), text(v, "target_space")),
            parent: v["parent"]
                .as_str()
                .map_or(Parent::UseRoot, |v| Parent::Explicit(id(v))),
        },
        index: v["index"].as_i64(),
    }
}
fn forest(v: &Value) -> (Vec<TreeRow>, Vec<TreeRoot>) {
    let rows: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|v| TreeRow {
            id: id(text(v, "id")),
            parent: v["parent"].as_str().map(id),
            folder: v["folder"].as_bool().unwrap(),
            owner: owner(text(v, "profile"), text(v, "space")),
            index: v["index"].as_i64().unwrap(),
            rank: None,
        })
        .collect();
    let roots = rows
        .iter()
        .filter(|r| r.parent.is_none())
        .map(|r| TreeRoot {
            id: r.id.clone(),
            owner: r.owner.clone(),
        })
        .collect();
    (rows, roots)
}

#[test]
fn both_gestures_match_all_164_native_geometry_and_date_outputs() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-bookmark-movement.json"
    ))
    .unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 164);
    for c in fixture["cases"].as_array().unwrap() {
        let label = text(&c["input"], "label");
        let (mut rows, roots) = forest(&c["output"]["before"]);
        let req = request(&c["input"]);
        let planned = selection::plan(&rows, &roots, &req);
        rows.reverse();
        assert_eq!(
            selection::plan(&rows, &roots, &req),
            planned,
            "{label}: input order"
        );
        if c["output"]["error"].is_string() {
            assert!(planned.is_err(), "{label}: native refusal: {planned:?}");
            assert_eq!(c["output"]["before"], c["output"]["rows"]);
            continue;
        }
        let plan = planned.unwrap_or_else(|e| panic!("{label}: {e:?}"));
        let mut actual: BTreeMap<_, _> = c["output"]["before"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (text(r, "id").to_owned(), r.clone()))
            .collect();
        for change in plan.changes {
            let row = actual.get_mut(change.id.as_str()).unwrap();
            row["parent"] = change
                .parent
                .map_or(Value::Null, |v| Value::from(v.as_str()));
            row["profile"] = Value::from(change.owner.profile.as_str());
            row["space"] = Value::from(match &change.owner.space {
                SpaceRef::Default => "default-space",
                SpaceRef::Space(v) => v.as_str(),
            });
            row["index"] = Value::from(change.index);
            if change.raw_updated {
                row["updated"] = Value::Bool(true);
            }
            if change.raw_location {
                row["location"] = Value::Bool(true);
            }
        }
        assert_eq!(
            actual.into_values().collect::<Vec<_>>(),
            *c["output"]["rows"].as_array().unwrap(),
            "{label}"
        );
    }
}

fn basic() -> (Vec<TreeRow>, Vec<TreeRoot>, Request) {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-bookmark-movement.json"
    ))
    .unwrap();
    let c = &fixture["cases"][0];
    let (rows, roots) = forest(&c["output"]["before"]);
    (rows, roots, request(&c["input"]))
}

#[test]
fn explicit_owner_admission_and_iterative_depth_are_not_legacy_ui_assumptions() {
    let (mut rows, roots, mut req) = basic();
    req.gesture = Gesture::Selection;
    req.destination.owner = owner("Default", "default-space");
    req.source_space = None;
    assert_eq!(
        selection::plan(&rows, &roots, &req),
        Err(Rejection::InvalidState)
    );
    req.source_space = Some(SpaceRef::Default);
    req.index = Some(-1);
    assert_eq!(
        selection::plan(&rows, &roots, &req),
        Err(Rejection::InvalidState)
    );
    req.index = None;
    req.destination.parent = Parent::Explicit(id("target"));
    assert_eq!(
        selection::plan(&rows, &roots, &req),
        Err(Rejection::WrongOwner)
    );
    req.destination.parent = Parent::UseRoot;
    let mut parent = id("g");
    for n in 0..20_000 {
        let child = id(&format!("deep-{n:05}"));
        rows.push(TreeRow {
            id: child.clone(),
            parent: Some(parent),
            folder: true,
            owner: owner("Default", "default-space"),
            index: 0,
            rank: None,
        });
        parent = child;
    }
    req.selection = vec![id("f"), parent];
    let plan = selection::plan(&rows, &roots, &req).unwrap();
    assert!(
        plan.changes
            .iter()
            .any(|c| c.id.as_str() == "deep-19999" && c.parent == Some(id("f")))
    );
}

#[test]
fn raw_reorder_dates_do_not_create_location_ballots_and_rank_unknowns_refuse() {
    let (mut rows, roots, mut req) = basic();
    req.destination.owner = owner("Default", "default-space");
    req.index = Some(0);
    for r in &mut rows {
        if r.parent == Some(id("root:Default:default-space")) {
            r.rank = Some(
                StoredRank::new(
                    match r.id.as_str() {
                        "f" => "B",
                        "d" => "V",
                        _ => "s",
                    }
                    .into(),
                    9,
                )
                .unwrap(),
            );
        }
    }
    let plan = selection::plan(&rows, &roots, &req).unwrap();
    let d = plan.changes.iter().find(|c| c.id.as_str() == "d").unwrap();
    assert!(d.rank_changed && d.raw_updated && d.raw_location);
    assert!(!d.location_changed && !d.rank_derived);
    req.gesture = Gesture::Selection;
    let plan = selection::plan(&rows, &roots, &req).unwrap();
    let d = plan.changes.iter().find(|c| c.id.as_str() == "d").unwrap();
    assert!(d.rank_changed && !d.location_changed && !d.raw_location);
    rows.iter_mut().find(|r| r.id.as_str() == "f").unwrap().rank = Some(StoredRank::from_wire(
        phi_core::wire::SettingValue::string("invalid!", 9),
    ));
    assert_eq!(
        selection::plan(&rows, &roots, &req),
        Err(Rejection::InvalidRank)
    );
}
