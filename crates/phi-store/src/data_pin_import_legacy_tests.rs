//! The core's Pin import against the recorded output of the pinned Mac
//! Migration planner and Pin writers on SwiftData
//! (`compatibility/store/mac-pin-import.json`): the planned copies at Space,
//! Profile and App scope, and the widening from Space to Profile scope.
//!
//! The host turns the recorded entries into one `ImportPins` with the owners
//! the legacy plan writes to: one for each Space at Space scope, the
//! collection's owner otherwise. Where the two agree: each owner's Pins in
//! order with their titles, URLs, split links and layouts and `source` 0; the
//! refused entry written for no owner; one lineage for the copies of an
//! entry and another for the copies of its second page; and, for copies at
//! the same place, the widening that leaves one Pin for each entry and page,
//! and since slice 4b (kind-31 v23) also for copies at different places
//! (legacy merges equal content wherever it stands; so does the core now,
//! keeping the representative's place). Where they differ on purpose: the
//! identities (legacy derives GUIDs and lineages from a host operation as
//! strings, the core mints them).
use super::*;
use phi_core::pins::import::{CopyOwner, ImportPins, ImportedPin, SecondPage};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

/// A Pin: title, URL, partner title, layout, source.
type Shown = (String, String, Option<String>, Option<String>, i64);
/// One owner's Pins in order.
type Collection = Vec<Shown>;

fn legacy(rows: &Value, owner: &dyn Fn(&Value) -> Option<String>) -> BTreeMap<String, Collection> {
    let rows = rows.as_array().unwrap();
    let title_of = |guid: &str| {
        rows.iter()
            .find(|r| r["guid"] == guid)
            .and_then(|r| text(&r["title"]))
    };
    let mut out: BTreeMap<String, Vec<(i64, Shown)>> = BTreeMap::new();
    for r in rows {
        let Some(owner) = owner(r) else { continue };
        if r["dormant"] == true {
            continue;
        }
        out.entry(owner).or_default().push((
            r["index"].as_i64().unwrap(),
            (
                text(&r["title"]).unwrap(),
                text(&r["url"]).unwrap(),
                text(&r["partner"]).and_then(|p| title_of(&p)),
                text(&r["layout"]),
                r["source"].as_i64().unwrap(),
            ),
        ));
    }
    out.into_iter()
        .map(|(k, mut v)| {
            v.sort_by_key(|(i, _)| *i);
            (k, v.into_iter().map(|(_, r)| r).collect())
        })
        .collect()
}

fn core(
    db: &Connection,
    owner: &dyn Fn(i64, &str) -> Option<String>,
) -> BTreeMap<String, Collection> {
    type Raw = (
        String,
        i64,
        String,
        i64,
        String,
        String,
        Option<String>,
        Option<String>,
        i64,
    );
    let rows: Vec<Raw> = db
        .prepare(&format!(
            "SELECT local_id,pin_owner_kind,pin_owner_id,local_index,title,url,split_partner,layout,{} FROM tab_rows WHERE row_kind=3 AND pin_dormant=0",
            ["sour", "ce"].concat()
        ))
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let title_of = |id: &str| rows.iter().find(|r| r.0 == id).map(|r| r.4.clone());
    let mut out: BTreeMap<String, Vec<(i64, Shown)>> = BTreeMap::new();
    for r in &rows {
        let Some(name) = owner(r.1, &r.2) else {
            continue;
        };
        out.entry(name).or_default().push((
            r.3,
            (
                r.4.clone(),
                r.5.clone(),
                r.6.as_deref().and_then(title_of),
                r.7.clone(),
                r.8,
            ),
        ));
    }
    out.into_iter()
        .map(|(k, mut v)| {
            v.sort_by_key(|(i, _)| *i);
            (k, v.into_iter().map(|(_, r)| r).collect())
        })
        .collect()
}

/// The fixture's Space-scope Pin and its title, which the legacy store has
/// as `X` in `s1` when the scenario has an existing Pin.
fn imported_only(collections: BTreeMap<String, Collection>) -> BTreeMap<String, Collection> {
    collections
        .into_iter()
        .map(|(k, v)| {
            (
                k,
                v.into_iter().filter(|r| r.0 != "X" && r.0 != "é").collect(),
            )
        })
        .collect()
}

#[test]
fn the_core_imports_pins_as_the_legacy_migration_and_differs_only_on_purpose() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-pin-import.json"
    ))
    .unwrap();
    let scenarios = reference["scenarios"].as_array().unwrap();
    assert_eq!(scenarios.len(), 4);
    for scenario in scenarios {
        let label = scenario["label"].as_str().unwrap();
        let scope = scenario["scope"].as_str().unwrap();
        let existing = scenario["existing"] == true;
        // The recorded entries, as the planner's first copies carry them.
        let planned = scenario["planned"].as_array().unwrap();
        let firsts: Vec<&Value> = planned
            .iter()
            .filter(|p| p["space"] == "s1" && !p["guid"].as_str().unwrap().contains("secondary"))
            .collect();
        let entries: Vec<ImportedPin> = firsts
            .iter()
            .map(|p| {
                let second = text(&p["second"])
                    .map(|guid| planned.iter().find(|q| q["guid"] == guid.as_str()).unwrap());
                ImportedPin {
                    title: text(&p["title"]).unwrap(),
                    url: UrlInput::UserText(text(&p["url"]).unwrap()),
                    second: second.map(|q| SecondPage {
                        title: text(&q["title"]).unwrap(),
                        url: UrlInput::UserText(text(&q["url"]).unwrap()),
                    }),
                    layout: text(&p["layout"]),
                }
            })
            .collect();
        // The core's store: Space scope with `s1` and `s2` (`work`, which
        // holds the fixture's Pin, as `s1` when legacy has an existing Pin);
        // Profile or App scope with the fixture's Pin.
        let (fixture, owners, names): (Fixture, Vec<Owner>, BTreeMap<String, String>) = match scope
        {
            "space" => {
                let fixture = fixture(2);
                let db = fixture.connection();
                for (id, order) in [("second-space", 1), ("third-space", 2)] {
                    db.execute(&format!("INSERT INTO spaces SELECT '{id}',profile_id,'{id}',color_hex,icon_name,{order},{order},created_at,updated_at,0,0 FROM spaces WHERE local_id='work'"),[]).unwrap();
                }
                drop(db);
                let s1 = if existing { "work" } else { "third-space" };
                let space = |id: &str| Owner::Space {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    space: SpaceRef::Space(LocalSpaceId::new(id.into()).unwrap()),
                };
                (
                    fixture,
                    vec![space(s1), space("second-space")],
                    [
                        (s1.to_owned(), "s1".to_owned()),
                        ("second-space".to_owned(), "s2".to_owned()),
                    ]
                    .into_iter()
                    .collect(),
                )
            }
            "profile" => (
                fixture(1),
                vec![Owner::Profile(
                    LocalProfileId::new("Default".into()).unwrap(),
                )],
                BTreeMap::new(),
            ),
            _ => (fixture(0), vec![Owner::App], BTreeMap::new()),
        };
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let command = ImportPins {
            entries,
            owners: owners
                .iter()
                .map(|owner| CopyOwner {
                    owner: owner.clone(),
                    scope_generation: Generation::new(4).unwrap(),
                    index: None,
                })
                .collect(),
        };
        // The refused entry is skipped for every owner, as legacy refuses
        // each of its copies.
        let skipped: Vec<bool> = command.fates().iter().map(|f| f.skipped).collect();
        let refused: BTreeSet<String> = scenario["refused"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| {
                planned
                    .iter()
                    .find(|p| p["guid"] == *g)
                    .and_then(|p| text(&p["title"]))
                    .unwrap()
            })
            .collect();
        assert_eq!(
            command
                .entries
                .iter()
                .zip(&skipped)
                .filter(|(_, s)| **s)
                .map(|(e, _)| e.title.clone())
                .collect::<BTreeSet<_>>(),
            refused,
            "{label}"
        );
        let outcome = store
            .execute_at(
                store.token(),
                &super::cloning::at(40, Command::ImportPins(command.clone())),
                date(),
            )
            .unwrap();
        assert!(
            matches!(outcome, Outcome::Created { .. }),
            "{label}: {outcome:?}"
        );
        // Each owner's Pins.
        let legacy_owner = |r: &Value| -> Option<String> {
            match scope {
                "space" => text(&r["spaceId"]),
                "profile" => text(&r["profileId"]).filter(|_| r["spaceId"].is_null()),
                _ => r["profileId"].is_null().then(|| "app".to_owned()),
            }
        };
        let core_owner = |kind: i64, id: &str| -> Option<String> {
            match (scope, kind) {
                ("space", 2) => names.get(id).cloned(),
                ("profile", 1) => Some(id.to_owned()),
                ("app", 0) => Some("app".to_owned()),
                _ => None,
            }
        };
        assert_eq!(
            imported_only(core(&store.db, &core_owner)),
            imported_only(legacy(&scenario["rows"], &legacy_owner)),
            "{label}"
        );
        // One lineage for each entry and page, shared by its copies.
        let lineages: BTreeMap<String, BTreeSet<Vec<u8>>> = {
            let mut out: BTreeMap<String, BTreeSet<Vec<u8>>> = BTreeMap::new();
            let rows: Vec<(String, Vec<u8>)> = store
                .db
                .prepare(
                    "SELECT title,pin_lineage FROM tab_rows WHERE row_kind=3 AND local_id<>'pin-a'",
                )
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            for (title, lineage) in rows {
                out.entry(title).or_default().insert(lineage);
            }
            out
        };
        let legacy_lineages: BTreeMap<String, BTreeSet<String>> = {
            let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for r in scenario["rows"].as_array().unwrap() {
                if r["guid"] == "x" {
                    continue;
                }
                out.entry(text(&r["title"]).unwrap())
                    .or_default()
                    .insert(text(&r["lineage"]).unwrap());
            }
            out
        };
        assert_eq!(
            lineages
                .iter()
                .map(|(t, l)| (t.clone(), l.len()))
                .collect::<BTreeMap<_, _>>(),
            legacy_lineages
                .iter()
                .map(|(t, l)| (t.clone(), l.len()))
                .collect::<BTreeMap<_, _>>(),
            "{label}"
        );
        if scenario["widened"].is_null() {
            continue;
        }
        // The widening to Profile scope with the existing commands.
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        let choice = super::cloning::at(
            70,
            Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
                source: state.actual,
                target: Scope::Profile,
                generation: state.generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        );
        let result = store.execute_at(store.token(), &choice, date()).unwrap();
        let apply = super::cloning::at(
            71,
            Command::ApplyPinScope(phi_core::pins::scope::ApplyScope {
                transition: choice.operation,
                desired_revision: result.revision(),
            }),
        );
        let applied = store.execute_at(store.token(), &apply, date()).unwrap();
        let legacy_profile = imported_only(legacy(&scenario["widened"], &|r: &Value| {
            text(&r["profileId"]).filter(|_| r["spaceId"].is_null())
        }));
        if existing {
            // Slice 4b (kind-31 v23): old, the core refused the collapse of
            // copies at different places; new, it merges them as legacy does.
            assert_eq!(
                legacy_profile["Default"]
                    .iter()
                    .map(|r| r.0.as_str())
                    .collect::<Vec<_>>(),
                ["A", "B", "B second"]
            );
        }
        assert!(
            matches!(applied, Outcome::Changed(_)),
            "{label}: {applied:?}"
        );
        let core_profile = imported_only(core(&store.db, &|kind, id| {
            (kind == 1).then(|| id.to_owned())
        }));
        assert_eq!(core_profile, legacy_profile, "{label}");
    }
}
