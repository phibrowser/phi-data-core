//! Physical expectations are observed from the original native engine and writer.
use phi_core::{
    commands::SpaceRef,
    ids::{LocalProfileId, LocalSpaceId, LocalTabId, PinLineage},
    pin_identity::{self, Key},
    pins::{
        self, Owner, Scope,
        landing::{Action, Step},
        materialization::{self, Input, OwnerBinding, Row},
    },
    wire::{EntityKind, Message, PhiEntity, PinOwner, PinTabEntity, SettingValue},
};
use serde_json::Value;
use std::collections::BTreeMap;

fn scope(s: &str) -> Scope {
    match s {
        "app" => Scope::App,
        "profile" => Scope::Profile,
        "space" => Scope::Space,
        _ => panic!(),
    }
}
fn local(v: &Value) -> Owner {
    match (v["profile"].as_str(), v["space"].as_str()) {
        (None, None) => Owner::App,
        (Some(p), None) => Owner::Profile(LocalProfileId::new(p.into()).unwrap()),
        (Some(p), Some(s)) => Owner::Space {
            profile: LocalProfileId::new(p.into()).unwrap(),
            space: SpaceRef::Space(LocalSpaceId::new(s.into()).unwrap()),
        },
        _ => panic!(),
    }
}
fn bytes(v: &Value) -> Vec<u8> {
    let field = |name: &str, text: &str| {
        let mut out = SettingValue::string(
            v[text].as_str().unwrap(),
            v[format!("{name}_stamp")].as_i64().unwrap(),
        );
        if let Some(n) = v["fields"][name].as_u64().filter(|n| *n != 0) {
            out.unknown = vec![0xa0, 6, n as u8];
        }
        Some(out)
    };
    let marker = |v: &Value| {
        let n = v.as_u64().unwrap();
        if n == 0 {
            vec![]
        } else {
            vec![0xa0, 6, n as u8]
        }
    };
    PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: v["identity"].as_str().unwrap().into(),
            owner: match v["owner_kind"].as_str().unwrap() {
                "app" => PinOwner::App,
                "profile" => PinOwner::Profile(v["owner"].as_str().unwrap().into()),
                "space" => PinOwner::Space(v["owner"].as_str().unwrap().into()),
                _ => panic!(),
            },
            title: field("title", "title"),
            url: field("url", "url"),
            rank: field("rank", "rank"),
            split_partner_uuid: field("partner", "partner"),
            source: v["source"].as_i64().unwrap() as i32,
            created_at_ms: v["created"].as_i64().unwrap(),
            split_pane_uuids: None,
            split_layout: None,
            unknown: marker(&v["unknown"]),
        })),
        unknown: marker(&v["outer"]),
    }
    .encode()
}
fn payload_key(v: &Value) -> Key {
    let e = PhiEntity::decode(&bytes(v)).unwrap();
    let Some(EntityKind::PinTab(pin)) = e.kind else {
        panic!()
    };
    Key::from_entity(&pin).unwrap()
}
fn input(c: &Value) -> Input {
    let v = &c["input"];
    let scope = scope(v["scope"].as_str().unwrap());
    let mut owners = vec![OwnerBinding {
        identity: PinOwner::App,
        local: Owner::App,
        writable: true,
    }];
    for (wire, local) in v["profiles"].as_object().unwrap() {
        owners.push(OwnerBinding {
            identity: PinOwner::Profile(wire.clone()),
            local: Owner::Profile(LocalProfileId::new(local.as_str().unwrap().into()).unwrap()),
            writable: true,
        });
    }
    for (wire, id) in v["spaces"].as_object().unwrap() {
        let id = id.as_str().unwrap();
        owners.push(OwnerBinding {
            identity: PinOwner::Space(wire.clone()),
            local: Owner::Space {
                profile: LocalProfileId::new(v["space_profiles"][id].as_str().unwrap().into())
                    .unwrap(),
                space: SpaceRef::Space(LocalSpaceId::new(id.into()).unwrap()),
            },
            writable: v["mode"] != "import",
        });
    }
    let rows = v["rows"].as_array().unwrap();
    let rows: Vec<_> = rows
        .iter()
        .map(|r| {
            let owner = local(r);
            let lineage = r["lineage"].as_str().unwrap();
            let identity = owners.iter().find(|b| b.local == owner).map(|b| {
                Key::new(pin_identity::local_lineage_key(lineage), b.identity.clone()).unwrap()
            });
            let partner = r["partner"]
                .as_str()
                .and_then(|p| {
                    rows.iter().find(|other| {
                        other["guid"] != r["guid"] && other["lineage"] == p && local(other) == owner
                    })
                })
                .map(|p| LocalTabId::new(p["guid"].as_str().unwrap().into()).unwrap());
            Row {
                pin: pins::Row {
                    id: LocalTabId::new(r["guid"].as_str().unwrap().into()).unwrap(),
                    lineage: PinLineage::new(lineage.into()).unwrap(),
                    owner,
                    dormant: r["dormant"].as_bool().unwrap(),
                    index: r["index"].as_i64().unwrap(),
                    split_partner: partner,
                    // Wider splits (slice 4 cases): the V14 member list.
                    split_unit: r["panes"].as_array().map(|panes| {
                        let slot = panes.iter().position(|p| *p == r["guid"]).unwrap();
                        (
                            LocalTabId::new(panes[0].as_str().unwrap().into()).unwrap(),
                            slot as u8,
                        )
                    }),
                    rank: None,
                },
                identity,
            }
        })
        .collect();
    // The physical boundary receives admitted claims. These tests do not grant
    // those claims to the Store or authorize native first-row content adoption.
    let mut keys: BTreeMap<_, _> = rows
        .iter()
        .filter_map(|r| r.identity.clone())
        .map(|k| (format!("{}:{}", k.lineage(), k.owner_key()), k))
        .collect();
    for p in v["baseline"].as_object().unwrap().values().chain(
        v["steps"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["payload"].is_object().then_some(&s["payload"])),
    ) {
        let k = payload_key(p);
        keys.insert(format!("{}:{}", k.lineage(), k.owner_key()), k);
    }
    let key = |s: &str| {
        keys.get(s).cloned().unwrap_or_else(|| {
            let (l, o) = s.split_once(':').unwrap();
            let owner = if o == "app" {
                PinOwner::App
            } else if v["profiles"].as_object().unwrap().contains_key(o) {
                PinOwner::Profile(o.into())
            } else {
                PinOwner::Space(o.into())
            };
            Key::new(l.into(), owner).unwrap()
        })
    };
    let steps: Vec<_> = v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| Step {
            key: key(s["identity"].as_str().unwrap()),
            action: match s["kind"].as_str().unwrap() {
                "create" => Action::Create {
                    payload: bytes(&s["payload"]),
                    rank: s["rank"].as_str().unwrap().into(),
                },
                "move" => Action::Move {
                    payload: bytes(&s["payload"]),
                    rank: s["rank"].as_str().unwrap().into(),
                },
                "update" => Action::Update {
                    payload: bytes(&s["payload"]),
                },
                "delete" => Action::Delete,
                _ => panic!(),
            },
        })
        .collect();
    Input {
        scope,
        scope_blocked: v["mode"] == "busy"
            || v["account_scope"]
                .as_str()
                .is_some_and(|s| self::scope(s) != scope),
        rows,
        owners,
        baselines: v["baseline"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (key(k), bytes(v)))
            .collect(),
        pending_partners: v["pending_partners"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (key(k), v.as_str().unwrap().into()))
            .collect(),
        reserved: steps
            .iter()
            .filter(|s| !matches!(s.action, Action::Delete))
            .map(|s| {
                (
                    s.key.clone(),
                    LocalTabId::new(format!("new:{}:{}", s.key.lineage(), s.key.owner_key()))
                        .unwrap(),
                )
            })
            .collect(),
        steps,
    }
}
fn names(keys: &std::collections::BTreeSet<Key>) -> Vec<String> {
    let mut out: Vec<_> = keys
        .iter()
        .map(|k| format!("{}:{}", k.lineage(), k.owner_key()))
        .collect();
    out.sort();
    out
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn physical_rows_indices_and_split_waits_match_native_committed_results() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/pin_application.json")).unwrap();
    check_cases(&fixture, 37);
}
#[test]
fn reconstruction_and_split_edges_match_or_gate_the_complete_native_footprint() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/pin_application_edges.json")).unwrap();
    check_cases(&fixture, 16);
}
fn check_cases(fixture: &Value, count: usize) {
    assert!(assert_no_wide_splits(fixture) > 0);
    let mut checked = 0;
    let mut wide = 0;
    for c in fixture["cases"].as_array().unwrap() {
        // These failures occur after pure planning. Store failure tests must prove
        // rollback/generation admission, rather than passing a fake planner flag.
        if ["gate-generation", "gate-write-failure"].contains(&c["label"].as_str().unwrap()) {
            continue;
        }
        let i = input(c);
        let before = i.clone();
        if [
            "occupied-target",
            "delete-inbound-only",
            "self-link",
            "competing-link-unlink-ab",
            "competing-link-unlink-ba",
        ]
        .contains(&c["label"].as_str().unwrap())
        {
            assert_eq!(
                materialization::plan(&i),
                Err(materialization::Error::InconsistentSplit),
                "{}",
                c["label"]
            );
            assert_eq!(i, before);
            // These references expose unsafe native outcomes: dangling raw
            // GUIDs, competing inbound links, or contradictory partner intent.
            // The shared contract retains the whole component for repair.
            continue;
        }
        if c["label"] == "re-pair-old-partner-absent" {
            // M5 slice S6j1: the same class as `occupied-target`. The page
            // re-pairs `a` with `c` without `b`'s copy: the Mac keeps `b`
            // pointing at `a` (competing inbound links); the planner unlinks
            // `b`, a result that `b`'s own copy does not state, so the Store
            // does not apply it (its link check refuses it).
            let p = materialization::plan(&i).unwrap();
            assert_eq!(i, before);
            let partner = |guid: &str| {
                let row = p.rows.iter().find(|r| r.pin.id.as_str() == guid).unwrap();
                row.pin
                    .split_partner
                    .as_ref()
                    .map(|id| id.as_str().to_owned())
            };
            assert_eq!(partner("a"), Some("new:c:account".into()));
            assert_eq!(partner("b"), None);
            let mac = c["output"]["persisted"].as_array().unwrap();
            let b = mac.iter().find(|r| r["guid"] == "b").unwrap();
            assert_eq!(b["partner"], "a", "the Mac's competing inbound link");
            continue;
        }
        let p = materialization::plan(&i).unwrap_or_else(|e| panic!("{}: {e:?}", c["label"]));
        assert_eq!(i, before);
        let expected = &c["output"];
        let label = c["label"].as_str().unwrap();
        // Wider splits (slice 4): every wire value, index and wait equals the
        // Mac's; the only differences are local and asserted exactly below.
        let mut kept_layouts = std::collections::BTreeSet::new();
        if label.starts_with("wide") {
            wide_split_difference(&i, &p, expected, label);
            wide += 1;
        }
        let raw_before: BTreeMap<_, _> = expected["physical_before"]["entities"]["TabDataModel"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["guid"].as_str().unwrap(), r))
            .collect();
        for r in expected["physical_after"]["entities"]["TabDataModel"]
            .as_array()
            .unwrap()
        {
            let id = LocalTabId::new(r["guid"].as_str().unwrap().into()).unwrap();
            let layout = if p.clear_layout.contains(&id) {
                Value::Null
            } else {
                raw_before
                    .get(id.as_str())
                    .map_or(Value::Null, |r| r["layout"].clone())
            };
            if label.starts_with("wide") && layout != r["layout"] {
                // The core clears the layout of members its normalization
                // turns into solos; the Mac keeps it (and the stale list).
                assert!(p.clear_layout.contains(&id) && r["layout"] == "vertical");
                kept_layouts.insert(id.as_str().to_owned());
                continue;
            }
            if [
                ("re-pair-new-partner-reversed", "a"),
                ("re-pair-other-half", "b"),
            ]
            .contains(&(label, id.as_str()))
            {
                // M5 slice S6j1, a recorded difference: the Mac clears the
                // local layout of a row that the page re-links to another Pin
                // when it applies the old partner's unlink first, so its result
                // depends on the order of the steps (`re-pair-new-partner`
                // keeps it); the core never clears a re-linked row's layout for
                // its old pair. These copies state no layout, so the row keeps
                // its own.
                assert_eq!(
                    (layout, &r["layout"]),
                    (Value::from("vertical"), &Value::Null)
                );
                continue;
            }
            assert_eq!(layout, r["layout"], "{} layout {}", c["label"], id.as_str());
        }
        if label.starts_with("wide") {
            let expected: std::collections::BTreeSet<String> = if label.starts_with("wide3") {
                ["w1".into(), "w3".into()].into()
            } else {
                Default::default()
            };
            assert_eq!(kept_layouts, expected, "{label}");
        }
        let rows: BTreeMap<_, _> = p.rows.iter().map(|r| (r.pin.id.as_str(), r)).collect();
        assert_eq!(
            rows.len(),
            expected["persisted"].as_array().unwrap().len(),
            "{}",
            c["label"]
        );
        for r in expected["persisted"].as_array().unwrap() {
            let actual = rows[r["guid"].as_str().unwrap()];
            assert_eq!(actual.pin.owner, local(r), "{}", c["label"]);
            assert_eq!(
                actual.pin.index,
                r["index"].as_i64().unwrap(),
                "{}",
                c["label"]
            );
            assert_eq!(
                actual.pin.lineage.as_str(),
                r["lineage"].as_str().unwrap(),
                "{}",
                c["label"]
            );
            assert_eq!(actual.pin.dormant, r["dormant"].as_bool().unwrap());
            assert_eq!(
                actual
                    .pin
                    .split_partner
                    .as_ref()
                    .map(|p| rows[p.as_str()].pin.lineage.as_str()),
                r["partner"].as_str(),
                "{}",
                c["label"]
            );
        }
        for (actual, field) in [
            (&p.applied, "landed"),
            (&p.parked, "parked"),
            (&p.deleted, "deleted"),
        ] {
            assert_eq!(
                serde_json::to_value(names(actual)).unwrap(),
                expected[field],
                "{}: {field}",
                c["label"]
            );
        }
        let pending: BTreeMap<_, _> = p
            .pending_partners
            .iter()
            .map(|(k, v)| (format!("{}:{}", k.lineage(), k.owner_key()), v))
            .collect();
        assert_eq!(
            serde_json::to_value(pending).unwrap(),
            expected["pending_partners"],
            "{}",
            c["label"]
        );
        let payloads: BTreeMap<_, _> = p
            .payloads
            .iter()
            .map(|(k, v)| (format!("{}:{}", k.lineage(), k.owner_key()), hex(v)))
            .collect();
        assert_eq!(
            serde_json::to_value(payloads).unwrap(),
            expected["reconciled"],
            "{}",
            c["label"]
        );
        checked += 1;
    }
    assert_eq!(checked, count);
    assert_eq!(wide, if count == 37 { 6 } else { 0 });
}
/// The Mac (574c20c4) clears only the landed row's member list and leaves the
/// other members' lists naming the deleted or re-paired row; the core
/// normalizes the whole unit. Asserted on exactly the wide reference cases.
fn wide_split_difference(i: &Input, p: &materialization::Plan, expected: &Value, label: &str) {
    let original: Vec<&str> = i
        .rows
        .iter()
        .filter(|r| r.pin.split_unit.is_some())
        .map(|r| r.pin.id.as_str())
        .collect();
    let leaving: Vec<&str> = original
        .iter()
        .copied()
        .filter(|id| {
            p.rows
                .iter()
                .find(|r| r.pin.id.as_str() == *id)
                .is_none_or(|r| r.pin.split_partner.is_some())
        })
        .collect();
    assert_eq!(leaving, vec!["w2"], "{label}");
    let rest: Vec<&str> = original.iter().copied().filter(|id| *id != "w2").collect();
    let mut differing = 0;
    for r in expected["physical_after"]["entities"]["TabDataModel"]
        .as_array()
        .unwrap()
    {
        let id = r["guid"].as_str().unwrap();
        let mac: Vec<String> = r["splitPaneGuids"]
            .as_str()
            .map(|s| serde_json::from_str(s).unwrap())
            .unwrap_or_default();
        let mut core: Vec<_> = p
            .rows
            .iter()
            .filter(|o| {
                p.rows
                    .iter()
                    .find(|x| x.pin.id.as_str() == id)
                    .and_then(|x| x.pin.split_unit.as_ref())
                    .is_some_and(|(a, _)| o.pin.split_unit.as_ref().is_some_and(|(b, _)| a == b))
            })
            .map(|o| {
                (
                    o.pin.split_unit.as_ref().unwrap().1,
                    o.pin.id.as_str().to_owned(),
                )
            })
            .collect();
        core.sort();
        let core: Vec<String> = core.into_iter().map(|(_, id)| id).collect();
        if rest.contains(&id) {
            // The Mac keeps the full original list on every other member.
            assert_eq!(mac, original, "{label}: Mac list of {id}");
            let normalized: Vec<String> = if rest.len() >= 3 {
                rest.iter().map(|s| s.to_string()).collect()
            } else {
                vec![]
            };
            assert_eq!(core, normalized, "{label}: core unit of {id}");
            assert_ne!(core, mac, "{label}: {id}");
            differing += 1;
        } else {
            // The landed row (or a solo) has no list on either side.
            assert!(mac.is_empty() && core.is_empty(), "{label}: {id}");
        }
    }
    assert_eq!(differing, rest.len(), "{label}");
}

fn sample(label: &str) -> Input {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/pin_application.json")).unwrap();
    assert!(assert_no_wide_splits(&fixture) > 0);
    input(
        fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["label"] == label)
            .unwrap(),
    )
}
fn rejects(i: &Input, error: materialization::Error) {
    let original = i.clone();
    assert_eq!(materialization::plan(i), Err(error));
    assert_eq!(*i, original);
}

#[test]
fn canonical_split_references_keep_admitted_claims_and_original_physical_spellings() {
    let local = ["é", "à"];
    let wire = ["e\u{301}", "a\u{300}"];
    let ids: Vec<_> = ["left", "right"]
        .into_iter()
        .map(|s| LocalTabId::new(s.into()).unwrap())
        .collect();
    let keys: Vec<_> = wire
        .iter()
        .map(|s| Key::new((*s).into(), PinOwner::App).unwrap())
        .collect();
    let payload = |n: usize, partner: &str| {
        PhiEntity {
            kind: Some(EntityKind::PinTab(PinTabEntity {
                pin_uuid: wire[n].into(),
                owner: PinOwner::App,
                title: Some(SettingValue::string("next edit", 20)),
                url: Some(SettingValue::string("https://pin.test/", 20)),
                rank: Some(SettingValue::string(if n == 0 { "V" } else { "W" }, 10)),
                split_partner_uuid: Some(SettingValue::string(partner, 10)),
                ..Default::default()
            })),
            ..Default::default()
        }
        .encode()
    };
    let rows = (0..2)
        .map(|n| Row {
            identity: Some(keys[n].clone()),
            pin: pins::Row {
                id: ids[n].clone(),
                lineage: PinLineage::new(local[n].into()).unwrap(),
                owner: Owner::App,
                dormant: false,
                index: n as i64,
                rank: Some(
                    phi_core::rank::StoredRank::new(if n == 0 { "V" } else { "W" }.into(), 10)
                        .unwrap(),
                ),
                split_partner: Some(ids[1 - n].clone()),
                split_unit: None,
            },
        })
        .collect();
    let input = Input {
        scope: Scope::App,
        scope_blocked: false,
        rows,
        owners: vec![OwnerBinding {
            identity: PinOwner::App,
            local: Owner::App,
            writable: true,
        }],
        baselines: (0..2)
            .map(|n| (keys[n].clone(), payload(n, local[1 - n])))
            .collect(),
        pending_partners: BTreeMap::new(),
        reserved: BTreeMap::new(),
        steps: (0..2)
            .map(|n| Step {
                key: keys[n].clone(),
                action: Action::Update {
                    payload: payload(n, local[1 - n]),
                },
            })
            .collect(),
    };
    let result = materialization::plan(&input).unwrap();
    assert_eq!(result.rows, input.rows);
    assert_eq!(result.applied, keys.iter().cloned().collect());
    for n in 0..2 {
        assert_eq!(result.payloads[&keys[n]], payload(n, local[1 - n]));
    }
    let mut unsigned = input.clone();
    unsigned.rows[1].identity = None;
    assert!(
        materialization::plan(&unsigned).is_err(),
        "an alias reference cannot establish the missing claim"
    );
    let mut self_link = input;
    self_link.steps[0].action = Action::Update {
        payload: payload(0, local[0]),
    };
    rejects(&self_link, materialization::Error::InconsistentSplit);
}

#[test]
fn unsigned_rows_are_parked_and_fresh_ids_cannot_replace_or_alias_existing_claims() {
    use materialization::Error::*;
    let original = sample("existing-space-create");
    let mut i = original.clone();
    i.rows[0].identity = None;
    let p = materialization::plan(&i).unwrap();
    assert_eq!(p.rows, i.rows);
    assert!(p.applied.is_empty() && p.payloads.is_empty());
    assert_eq!(p.parked, [i.steps[0].key.clone()].into());

    let mut i = original.clone();
    i.reserved
        .insert(i.steps[0].key.clone(), i.rows[0].pin.id.clone());
    rejects(&i, ConflictingClaim);
    let mut i = sample("new-split-ab");
    let id = i.reserved.values().next().unwrap().clone();
    for value in i.reserved.values_mut() {
        *value = id.clone();
    }
    rejects(&i, ConflictingClaim);
    let mut i = original;
    i.rows[0].identity =
        Some(Key::new("different".into(), PinOwner::Space("account".into())).unwrap());
    rejects(&i, ConflictingClaim);
    let mut i = sample("new-space");
    i.reserved.clear();
    rejects(&i, InvalidContext);
}

#[test]
fn all_local_and_wire_identity_namespaces_reject_aliasing_before_any_plan() {
    use materialization::Error::*;
    let mut i = sample("new-app");
    i.reserved.insert(
        Key::new("a".into(), PinOwner::Profile("app".into())).unwrap(),
        LocalTabId::new("other".into()).unwrap(),
    );
    rejects(&i, IdentityAlias);
    let mut i = sample("new-space");
    i.reserved.insert(
        Key::new("é".into(), PinOwner::Space("account".into())).unwrap(),
        LocalTabId::new("one".into()).unwrap(),
    );
    i.reserved.insert(
        Key::new("e\u{301}".into(), PinOwner::Space("account".into())).unwrap(),
        LocalTabId::new("two".into()).unwrap(),
    );
    rejects(&i, IdentityAlias);
    let mut i = sample("new-space");
    let mut alias = i
        .owners
        .iter()
        .find(|o| matches!(o.identity, PinOwner::Space(_)))
        .unwrap()
        .clone();
    alias.identity = PinOwner::Space("alias".into());
    i.owners.push(alias);
    rejects(&i, InvalidContext);
    let mut i = sample("existing-space-create");
    let mut alias = i.rows[0].clone();
    alias.pin.id = LocalTabId::new("alias".into()).unwrap();
    alias.identity = None;
    let Owner::Space { profile, .. } = &mut alias.pin.owner else {
        panic!()
    };
    *profile = LocalProfileId::new("different".into()).unwrap();
    i.rows.push(alias);
    rejects(&i, InvalidContext);
}

#[test]
fn payload_phase_and_complete_split_footprints_are_validated_before_returning_work() {
    use materialization::Error::*;
    let mut i = sample("new-space");
    i.steps.push(i.steps[0].clone());
    rejects(&i, InvalidContext);
    let mut i = sample("new-space");
    i.steps.push(Step {
        key: i.steps[0].key.clone(),
        action: Action::Delete,
    });
    rejects(&i, InvalidContext);
    let mut i = sample("new-space");
    let Action::Create { rank, .. } = &mut i.steps[0].action else {
        panic!()
    };
    *rank = "b".into();
    rejects(&i, InvalidPayload);
    let mut i = sample("new-space");
    let Action::Create { payload, .. } = &mut i.steps[0].action else {
        panic!()
    };
    let mut envelope = PhiEntity::decode(payload).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut envelope.kind else {
        panic!()
    };
    pin.title = Some(SettingValue {
        value: Some(phi_core::wire::Scalar::Bool(true)),
        ..Default::default()
    });
    *payload = envelope.encode();
    rejects(&i, InvalidPayload);
    let mut i = sample("existing-space-create");
    i.rows[0].pin.split_partner = Some(LocalTabId::new("absent".into()).unwrap());
    rejects(&i, InconsistentSplit);
    let mut i = sample("split-unlink");
    i.rows[1].pin.owner = Owner::App;
    i.rows[1].identity = Some(Key::new("b".into(), PinOwner::App).unwrap());
    rejects(&i, ConflictingClaim);
    let mut i = sample("split-completion");
    i.rows[0].identity = None;
    rejects(&i, ConflictingClaim);
}

#[test]
fn accepted_current_rank_wins_over_historical_rank_without_new_edit_intent() {
    let mut i = sample("rank-ties-and-rankless");
    let a = i
        .rows
        .iter_mut()
        .find(|r| r.pin.lineage.as_str() == "a")
        .unwrap();
    a.pin.rank = Some(phi_core::rank::StoredRank::new("z".into(), 90).unwrap());
    let original = a.pin.rank.clone();
    let p = materialization::plan(&i).unwrap();
    let order: BTreeMap<_, _> = p
        .rows
        .iter()
        .map(|r| (r.pin.index, r.pin.lineage.as_str()))
        .collect();
    assert_eq!(
        order.into_values().collect::<Vec<_>>(),
        ["b", "new", "a", "rankless"]
    );
    assert_eq!(
        p.rows
            .iter()
            .find(|r| r.pin.lineage.as_str() == "a")
            .unwrap()
            .pin
            .rank,
        original
    );
    assert_eq!(p.payloads.len(), 1);
}

#[test]
fn replay_reuses_admitted_rows_and_preserves_opaque_envelope_bytes() {
    let mut i = sample("new-split-ab");
    for step in &mut i.steps {
        let Action::Create { payload, .. } = &mut step.action else {
            panic!()
        };
        let mut envelope = PhiEntity::decode(payload).unwrap();
        envelope.unknown = vec![0xa0, 6, 17];
        let Some(EntityKind::PinTab(pin)) = &mut envelope.kind else {
            panic!()
        };
        pin.unknown = vec![0xa0, 6, 18];
        pin.title.as_mut().unwrap().unknown = vec![0xa0, 6, 19];
        *payload = envelope.encode();
    }
    let first = materialization::plan(&i).unwrap();
    i.rows = first.rows.clone();
    i.baselines = first.payloads.clone();
    i.pending_partners = first.pending_partners.clone();
    i.reserved.clear();
    let second = materialization::plan(&i).unwrap();
    assert_eq!(first, second);
    for step in &i.steps {
        let Action::Create { payload, .. } = &step.action else {
            panic!()
        };
        assert_eq!(&second.payloads[&step.key], payload);
    }
}

#[test]
fn bounded_inputs_fail_without_truncating_rows_or_payloads() {
    let mut i = sample("new-space");
    i.steps = vec![i.steps[0].clone(); phi_core::pins::landing::MAX_ROWS + 1];
    assert_eq!(
        materialization::plan(&i),
        Err(materialization::Error::Limit)
    );
    let mut i = sample("new-space");
    let Action::Create { payload, .. } = &mut i.steps[0].action else {
        panic!()
    };
    let mut envelope = PhiEntity::decode(payload).unwrap();
    let Some(EntityKind::PinTab(pin)) = &mut envelope.kind else {
        panic!()
    };
    pin.title = Some(SettingValue::string(
        "x".repeat(phi_core::pins::landing::MAX_INPUT_BYTES),
        10,
    ));
    *payload = envelope.encode();
    assert_eq!(
        materialization::plan(&i),
        Err(materialization::Error::Limit)
    );
}

/// A row outside the actual scope is a retained backup with no live identity:
/// its spelling never vetoes a canonically equal identity in the actual scope.
/// An unsigned live row in the actual scope keeps the alias refusal.
#[test]
fn only_live_rows_in_the_actual_scope_veto_canonical_lineage_aliases() {
    let base = sample("new-app");
    assert_eq!(base.scope, Scope::App);
    let alias = Key::new("e\u{301}".into(), PinOwner::App).unwrap();
    let with_row = |owner: Owner| {
        let mut i = base.clone();
        i.rows.push(Row {
            identity: None,
            pin: pins::Row {
                id: LocalTabId::new("backup".into()).unwrap(),
                lineage: PinLineage::new("\u{e9}".into()).unwrap(),
                owner,
                dormant: false,
                index: 90,
                rank: None,
                split_partner: None,
                split_unit: None,
            },
        });
        i.reserved
            .insert(alias.clone(), LocalTabId::new("alias-row".into()).unwrap());
        i
    };
    rejects(&with_row(Owner::App), materialization::Error::IdentityAlias);
    let backup = with_row(Owner::Profile(
        LocalProfileId::new("Default".into()).unwrap(),
    ));
    let planned = materialization::plan(&backup).unwrap();
    assert!(
        planned
            .rows
            .iter()
            .any(|r| r.pin.lineage.as_str() == "\u{e9}")
    );
}

/// Every V14 wide-split column in the reference is null outside the appended
/// wide cases (slice 4, labels `wide…`); returns how many it found.
fn assert_no_wide_splits(value: &Value) -> usize {
    match value {
        Value::Object(map)
            if map
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|l| l.starts_with("wide")) =>
        {
            0
        }
        Value::Object(map) => map
            .iter()
            .map(|(key, item)| {
                if key == "splitPaneGuids" || key == "splitExtraPanes" {
                    assert!(item.is_null(), "{key}: {item}");
                    1
                } else {
                    assert_no_wide_splits(item)
                }
            })
            .sum(),
        Value::Array(items) => items.iter().map(assert_no_wide_splits).sum(),
        _ => 0,
    }
}

/// Wider splits (slice 4): landing normalizes a whole unit in the same plan.
/// A remote deletion of a member, an arriving non-empty partner on a member
/// (landed or waiting) and an arriving partner naming a member take that row
/// out of its unit; three remaining members stay a unit (slots compacted, the
/// anchor re-pointed when pane 0 left), two or one become solos with their
/// layout cleared. An ordinary update of a member (empty partner) keeps it.
#[test]
fn wide_split_members_are_normalized_by_landing() {
    let id = |s: &str| LocalTabId::new(s.into()).unwrap();
    let key = |lineage: &str| Key::new(lineage.into(), PinOwner::App).unwrap();
    let payload = |lineage: &str, partner: &str| {
        PhiEntity {
            kind: Some(EntityKind::PinTab(PinTabEntity {
                pin_uuid: lineage.into(),
                owner: PinOwner::App,
                title: Some(SettingValue::string("remote", 50)),
                url: Some(SettingValue::string("https://remote.test/", 50)),
                rank: Some(SettingValue::string("V", 50)),
                split_partner_uuid: Some(SettingValue::string(partner, 50)),
                source: 0,
                created_at_ms: 1,
                split_pane_uuids: None,
                split_layout: None,
                unknown: vec![],
            })),
            unknown: vec![],
        }
        .encode()
    };
    let rows = |size: usize| -> Vec<Row> {
        let names = ["w1", "w2", "w3", "w4"];
        names[..size]
            .iter()
            .enumerate()
            .map(|(slot, name)| (*name, Some(("w1", slot as u8))))
            .chain([("s", None)])
            .enumerate()
            .map(|(index, (name, unit))| Row {
                pin: pins::Row {
                    id: id(name),
                    lineage: PinLineage::new(name.into()).unwrap(),
                    owner: Owner::App,
                    dormant: false,
                    index: index as i64,
                    split_partner: None,
                    split_unit: unit.map(|(anchor, slot)| (id(anchor), slot)),
                    rank: None,
                },
                identity: Some(key(name)),
            })
            .collect()
    };
    let plan = |size: usize, step: Step| {
        materialization::plan(&Input {
            scope: Scope::App,
            scope_blocked: false,
            rows: rows(size),
            owners: vec![OwnerBinding {
                identity: PinOwner::App,
                local: Owner::App,
                writable: true,
            }],
            baselines: BTreeMap::new(),
            pending_partners: BTreeMap::new(),
            reserved: BTreeMap::new(),
            steps: vec![step],
        })
        .unwrap()
    };
    let update = |name: &str, partner: &str| Step {
        key: key(name),
        action: Action::Update {
            payload: payload(name, partner),
        },
    };
    let delete = |name: &str| Step {
        key: key(name),
        action: Action::Delete,
    };
    type Expected<'a> = &'a [(&'a str, Option<(&'a str, u8)>, Option<&'a str>)];
    let check =
        |label: &str, plan: &materialization::Plan, expected: Expected<'_>, cleared: &[&str]| {
            for (name, unit, partner) in expected {
                let row = plan.rows.iter().find(|r| r.pin.id == id(name));
                let row = row.unwrap_or_else(|| panic!("{label}: {name} missing"));
                assert_eq!(
                    row.pin.split_unit,
                    unit.map(|(a, s)| (id(a), s)),
                    "{label}: {name}"
                );
                assert_eq!(row.pin.split_partner, partner.map(id), "{label}: {name}");
            }
            assert_eq!(
                plan.clear_layout,
                cleared.iter().map(|n| id(n)).collect(),
                "{label}"
            );
        };
    let unit3 = |a: &'static str, b: &'static str, c: &'static str| {
        vec![
            (a, Some((a, 0)), None),
            (b, Some((a, 1)), None),
            (c, Some((a, 2)), None),
        ]
    };
    // Four panes: three remain a unit.
    let p = plan(4, delete("w2"));
    assert!(p.rows.iter().all(|r| r.pin.id != id("w2")));
    check("4: delete member", &p, &unit3("w1", "w3", "w4"), &[]);
    let p = plan(4, delete("w1"));
    check("4: delete anchor", &p, &unit3("w2", "w3", "w4"), &[]);
    let mut expected = unit3("w1", "w3", "w4");
    expected.extend([("w2", None, Some("s")), ("s", None, Some("w2"))]);
    let p = plan(4, update("w2", "s"));
    check("4: partner on member", &p, &expected, &[]);
    let p = plan(4, update("s", "w2"));
    check("4: partner naming member", &p, &expected, &[]);
    let p = plan(4, update("w3", "absent"));
    let mut expected = unit3("w1", "w2", "w4");
    expected.push(("w3", None, None));
    check("4: waiting partner on member", &p, &expected, &["w3"]);
    assert_eq!(p.pending_partners[&key("w3")], "absent");
    // Three panes: two remain, as solos with their layout cleared.
    let p = plan(3, delete("w2"));
    check(
        "3: delete member",
        &p,
        &[("w1", None, None), ("w3", None, None)],
        &["w1", "w3"],
    );
    let p = plan(3, update("w1", "s"));
    check(
        "3: partner on anchor",
        &p,
        &[
            ("w1", None, Some("s")),
            ("s", None, Some("w1")),
            ("w2", None, None),
            ("w3", None, None),
        ],
        &["w2", "w3"],
    );
    // An ordinary update of a member keeps every unit, and landing has no
    // split intent of its own to write.
    for size in [3, 4] {
        let updated = plan(size, update("w2", ""));
        assert!(updated.applied.contains(&key("w2")));
        for row in &rows(size) {
            let after = updated
                .rows
                .iter()
                .find(|r| r.pin.id == row.pin.id)
                .unwrap();
            assert_eq!(after.pin.split_unit, row.pin.split_unit);
            assert_eq!(after.pin.split_partner, None);
        }
        assert!(updated.clear_layout.is_empty());
        // The deletion of a solo beside the unit lands as before.
        let deleted = plan(size, delete("s"));
        assert!(deleted.deleted.contains(&key("s")));
        assert!(deleted.clear_layout.is_empty());
    }
}
