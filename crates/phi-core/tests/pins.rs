use phi_core::{
    bookmarks::creation::UrlInput,
    commands::SpaceRef,
    ids::{LocalProfileId, LocalSpaceId, LocalTabId, PinLineage},
    pins::{self, Content, Error, Owner, Row, Scope, Snapshot, Transfer},
    rank::StoredRank,
};
use serde_json::Value;

#[test]
fn split_commands_preserve_native_source_results_and_commit_reciprocal_relationships() {
    use phi_core::{bookmarks::editing::Patch, ids::Generation};
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_commands.json")).unwrap();
    let mut compared = 0;
    for case in frozen_cases(&fixture, FROZEN_COMMAND_CASES) {
        let input = &case["input"];
        if input["operation"] != "split" {
            continue;
        }
        let scope = scope(input["scope"].as_str().unwrap());
        let mut before = rows(&case["before"]);
        let original = before.clone();
        let plan = pins::plan_split(
            &Snapshot::new(&before, scope).unwrap(),
            &pins::SetPinSplit {
                panes: Vec::new(),
                id: id("a"),
                owner: scope.owner(profile("Default"), space("work")),
                scope_generation: Generation::new(4).unwrap(),
                partner: input["partner"].as_str().map(id),
                layout: Patch::Keep,
            },
        )
        .unwrap();
        for binding in plan {
            before
                .iter_mut()
                .find(|r| r.id == binding.id)
                .unwrap()
                .split_partner = binding.partner;
        }
        let reference = rows(&case["after"]);
        assert_eq!(
            before
                .iter()
                .find(|r| r.id == id("a"))
                .unwrap()
                .split_partner,
            reference
                .iter()
                .find(|r| r.id == id("a"))
                .unwrap()
                .split_partner
        );
        for row in &before {
            if let Some(partner) = &row.split_partner {
                assert_eq!(
                    before
                        .iter()
                        .find(|r| &r.id == partner)
                        .unwrap()
                        .split_partner,
                    Some(row.id.clone())
                );
            }
            let mut restored = row.clone();
            restored.split_partner = original
                .iter()
                .find(|r| r.id == row.id)
                .unwrap()
                .split_partner
                .clone();
            assert_eq!(&restored, original.iter().find(|r| r.id == row.id).unwrap());
        }
        compared += 1;
    }
    assert_eq!(compared, 6);
}

#[test]
fn every_valid_four_pin_graph_can_pair_reassign_or_unpair_without_orphaning_a_neighbor() {
    use phi_core::{bookmarks::editing::Patch, ids::Generation};
    use std::collections::{BTreeMap, BTreeSet};
    let ids = [id("a"), id("b"), id("c"), id("d")];
    let mut cases = 0;
    for code in 0..625 {
        let mut n = code;
        let links: Vec<_> = (0..4)
            .map(|_| {
                let x = n % 5;
                n /= 5;
                if x == 4 { None } else { Some(x) }
            })
            .collect();
        if (0..4).any(|i| {
            links[i] == Some(i)
                || links[i].is_some_and(|j| links[j].is_some_and(|back| back != i))
                || links.iter().filter(|p| **p == Some(i)).count() > 1
        }) {
            continue;
        }
        let rows: Vec<_> = (0..4)
            .map(|i| Row {
                id: ids[i].clone(),
                lineage: PinLineage::new(format!("lineage-{i}")).unwrap(),
                owner: Owner::App,
                dormant: false,
                index: i as i64,
                split_partner: links[i].map(|j| ids[j].clone()),
                split_unit: None,
                rank: None,
            })
            .collect();
        for from in 0..4 {
            for to in 0..5 {
                if from == to {
                    continue;
                }
                let partner = (to < 4).then(|| ids[to].clone());
                let plan = pins::plan_split(
                    &Snapshot::new(&rows, Scope::App).unwrap(),
                    &pins::SetPinSplit {
                        panes: Vec::new(),
                        id: ids[from].clone(),
                        owner: Owner::App,
                        scope_generation: Generation::new(1).unwrap(),
                        partner: partner.clone(),
                        layout: Patch::Keep,
                    },
                )
                .unwrap();
                // Independent undirected reachability model of the affected units.
                let mut component = BTreeSet::from([from]);
                if to < 4 {
                    component.insert(to);
                }
                loop {
                    let old = component.len();
                    for (i, j) in links
                        .iter()
                        .enumerate()
                        .filter_map(|(i, j)| j.map(|j| (i, j)))
                    {
                        if component.contains(&i) || component.contains(&j) {
                            component.insert(i);
                            component.insert(j);
                        }
                    }
                    if old == component.len() {
                        break;
                    }
                }
                let mut expected: BTreeMap<_, _> = rows
                    .iter()
                    .map(|r| (r.id.clone(), r.split_partner.clone()))
                    .collect();
                for i in component {
                    expected.insert(ids[i].clone(), None);
                }
                expected.insert(ids[from].clone(), partner);
                if to < 4 {
                    expected.insert(ids[to].clone(), Some(ids[from].clone()));
                }
                let mut actual: BTreeMap<_, _> = rows
                    .iter()
                    .map(|r| (r.id.clone(), r.split_partner.clone()))
                    .collect();
                for binding in plan {
                    actual.insert(binding.id, binding.partner);
                }
                assert_eq!(actual, expected, "{code} {from} {to}");
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 736);
}

#[test]
fn split_planning_refuses_ambiguous_or_cross_owner_components_without_repairing_input() {
    use phi_core::{bookmarks::editing::Patch, ids::Generation};
    for fault in 0..5 {
        let mut rows: Vec<_> = ["a", "b", "c"]
            .iter()
            .enumerate()
            .map(|(i, s)| Row {
                id: id(s),
                lineage: PinLineage::new(s.to_string()).unwrap(),
                owner: Owner::App,
                dormant: false,
                index: i as i64,
                split_partner: None,
                split_unit: None,
                rank: None,
            })
            .collect();
        rows[0].split_partner = Some(id("b"));
        rows[1].split_partner = Some(id("a"));
        match fault {
            0 => rows[0].split_partner = Some(id("a")),
            1 => rows[0].split_partner = Some(id("missing")),
            2 => rows[1].split_partner = Some(id("c")),
            3 => {
                rows[2].split_partner = Some(id("a"));
                rows[2].dormant = true;
            }
            _ => rows[1].owner = Owner::Profile(profile("other")),
        }
        let before = rows.clone();
        assert!(
            pins::plan_split(
                &Snapshot::new(&rows, Scope::App).unwrap(),
                &pins::SetPinSplit {
                    panes: Vec::new(),
                    id: id("a"),
                    owner: Owner::App,
                    scope_generation: Generation::new(1).unwrap(),
                    partner: Some(id("c")),
                    layout: Patch::Keep
                }
            )
            .is_err(),
            "{fault}"
        );
        assert_eq!(rows, before);
    }
}

fn id(s: &str) -> LocalTabId {
    LocalTabId::new(s.into()).unwrap()
}
fn profile(s: &str) -> LocalProfileId {
    LocalProfileId::new(s.into()).unwrap()
}
fn space(s: &str) -> SpaceRef {
    SpaceRef::Space(LocalSpaceId::new(s.into()).unwrap())
}
fn scope(s: &str) -> Scope {
    match s {
        "app" => Scope::App,
        "profile" => Scope::Profile,
        "space" => Scope::Space,
        _ => panic!("scope"),
    }
}
fn rows(value: &Value) -> Vec<Row> {
    value["TabDataModel"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let owner = match (r["profileId"].as_str(), r["spaceId"].as_str()) {
                (None, None) => Owner::App,
                (Some(p), None) => Owner::Profile(profile(p)),
                (Some(p), Some(s)) => Owner::Space {
                    profile: profile(p),
                    space: space(s),
                },
                _ => panic!("owner"),
            };
            Row {
                id: id(r["guid"].as_str().unwrap()),
                lineage: PinLineage::new(r["pinLineageId"].as_str().unwrap().into()).unwrap(),
                owner,
                dormant: r["isPinnedTabDormant"].as_bool().unwrap(),
                index: r["index"].as_i64().unwrap(),
                split_partner: r["splitPartnerGuid"].as_str().map(id),
                // The reviewed Mac's member list (every member's guid, pane
                // order) as the core's anchor (pane 0) and slot.
                split_unit: {
                    let panes = mac_panes(r);
                    let own = r["guid"].as_str().unwrap();
                    panes
                        .iter()
                        .position(|p| p == own)
                        .map(|slot| (id(&panes[0]), slot as u8))
                },
                rank: None,
            }
        })
        .collect()
}
/// The decoded `splitPaneGuids` of a reference row; empty when absent.
fn mac_panes(row: &Value) -> Vec<String> {
    row["splitPaneGuids"]
        .as_str()
        .map(|text| serde_json::from_str(text).unwrap())
        .unwrap_or_default()
}
fn sort(rows: &mut [Row]) {
    rows.sort_by(|a, b| a.id.cmp(&b.id));
}

#[test]
fn transfer_and_delete_follow_original_reference_except_ambiguous_graphs() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_commands.json")).unwrap();
    let mut compared = 0;
    let mut conflicts = 0;
    let mut refused = 0;
    let mut differences = 0;
    for case in frozen_cases(&fixture, FROZEN_COMMAND_CASES) {
        let input = &case["input"];
        let operation = input["operation"].as_str().unwrap();
        if !matches!(operation, "transfer" | "delete-unit") {
            continue;
        }
        let scope = scope(input["scope"].as_str().unwrap());
        let before = rows(&case["before"]);
        let snapshot = Snapshot::new(&before, scope).unwrap();
        let owner = scope.owner(profile("Default"), space("work"));
        let source = id(input["id"].as_str().unwrap_or("a"));
        let mut after = before.clone();
        let result = if operation == "delete-unit" {
            pins::plan_delete_unit(&snapshot, &owner, &source).map(|plan| {
                after.retain(|r| !plan.removed.contains(&r.id));
                for placement in plan.placements {
                    after
                        .iter_mut()
                        .find(|r| r.id == placement.id)
                        .unwrap()
                        .index = placement.index;
                }
            })
        } else {
            let target = scope.owner(
                profile(input["targetProfile"].as_str().unwrap_or("Default")),
                space(input["targetSpace"].as_str().unwrap_or("work")),
            );
            let is_pair = matches!(input["links"].as_i64(), Some(1 | 2 | 4))
                || input["hint"].as_str() == Some("b");
            let allocation = if target == owner {
                vec![]
            } else if is_pair {
                vec![id("copy-a"), id("copy-b")]
            } else {
                vec![id("copy-a")]
            };
            pins::plan_transfer(
                &snapshot,
                &Transfer {
                    id: source,
                    source: owner,
                    target,
                    partner_hint: input["hint"].as_str().map(id),
                    index: input["index"].as_i64().unwrap(),
                    index_includes_source: input["includes"].as_bool().unwrap_or(false),
                },
                &allocation,
            )
            .map(|plan| {
                if let Some(plan) = plan {
                    for copy in plan.copies {
                        let mut row = before.iter().find(|r| r.id == copy.source).unwrap().clone();
                        row.id = copy.id;
                        row.owner = copy.owner;
                        after.push(row);
                    }
                    after.retain(|r| !plan.removed.contains(&r.id));
                    for link in plan.links {
                        after
                            .iter_mut()
                            .find(|r| r.id == link.id)
                            .unwrap()
                            .split_partner = Some(link.partner);
                    }
                    for placement in plan.placements {
                        after
                            .iter_mut()
                            .find(|r| r.id == placement.id)
                            .unwrap()
                            .index = placement.index;
                    }
                }
            })
        };
        // Documented difference since the reviewed Mac `574c20c4`: its
        // `pinnedTransferUnit(containing:memberGuidsHint:in:)` no longer checks a
        // hint against the existing links, so a self-hint and a hint that
        // competes with an existing partner now move. The core keeps refusing
        // both (local-transactions.md, pin planning prerequisite).
        let hint = input["hint"].as_str();
        let loosened_hint = operation == "transfer"
            && case["error"].is_null()
            && (hint == input["id"].as_str().or(Some("a"))
                || (hint.is_some() && input["links"] == 4));
        if loosened_hint {
            assert_eq!(result, Err(Error::AmbiguousSplit), "{input}");
            differences += 1;
        } else if !case["error"].is_null() {
            assert!(result.is_err(), "{input}");
            refused += 1;
        } else if input["links"] == 4 {
            assert_eq!(result, Err(Error::AmbiguousSplit), "{input}");
            conflicts += 1;
        } else {
            result.unwrap_or_else(|e| panic!("{input}: {e:?}"));
            let mut expected = rows(&case["after"]);
            sort(&mut expected);
            sort(&mut after);
            assert_eq!(after, expected, "{input}");
            compared += 1;
        }
    }
    assert_eq!((compared, conflicts, refused, differences), (96, 30, 33, 6));
}

#[test]
fn content_changes_match_reference_without_rewriting_canonical_equal_title() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_commands.json")).unwrap();
    let mut compared = 0;
    for case in frozen_cases(&fixture, FROZEN_COMMAND_CASES) {
        let input = &case["input"];
        if input["operation"] != "edit" || input["id"].as_str().is_some() {
            continue;
        }
        let find = |state: &Value| {
            state["TabDataModel"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["guid"] == "a")
                .unwrap()
                .clone()
        };
        let old = find(&case["before"]);
        let expected = find(&case["after"]);
        let content = Content {
            title: old["title"].as_str().unwrap().into(),
            url: old["url"].as_str().unwrap().into(),
            needs_metadata: old["needUpdateMetaData"].as_bool().unwrap(),
        };
        let url = input["url"]
            .as_str()
            .map(|s| UrlInput::Serialized(s.into()));
        let plan = pins::plan_edit(&content, input["title"].as_str(), url.as_ref());
        if !case["error"].is_null() {
            assert_eq!(plan, Err(Error::InvalidEdit));
            continue;
        }
        let plan = plan.unwrap();
        let changed = plan.as_ref().is_some_and(|p| p.content_changed);
        let after = plan.map_or(content.clone(), |p| p.content);
        assert!(phi_core::text::content_equal(
            &after.title,
            expected["title"].as_str().unwrap()
        ));
        assert_eq!(after.url, expected["url"].as_str().unwrap());
        assert_eq!(
            after.needs_metadata,
            expected["needUpdateMetaData"].as_bool().unwrap()
        );
        assert_eq!(
            changed,
            old["contentUpdatedDate"] != expected["contentUpdatedDate"]
        );
        if input["title"] == "e\u{301}" {
            assert_eq!(after.title, content.title);
        }
        compared += 1;
    }
    assert_eq!(compared, 15);
}

fn row(name: &str, ordinal: u8) -> Row {
    Row {
        id: id(name),
        lineage: PinLineage::from_uuid_bytes([ordinal; 16]),
        owner: Owner::Profile(profile("p")),
        dormant: false,
        index: i64::from(ordinal),
        split_partner: None,
        split_unit: None,
        rank: Some(StoredRank::new(format!("{}V", ordinal + 1), 7).unwrap()),
    }
}
fn transfer() -> Transfer {
    Transfer {
        id: id("a"),
        source: Owner::Profile(profile("p")),
        target: Owner::Profile(profile("q")),
        partner_hint: None,
        index: 0,
        index_includes_source: false,
    }
}

#[test]
fn touched_identity_and_split_conflicts_are_refused_without_touching_input() {
    let a = row("a", 0);
    let mut b = row("b", 1);
    let command = transfer();
    b.owner = command.target.clone();
    b.lineage = a.lineage.clone();
    let rows = vec![a.clone(), b.clone()];
    assert_eq!(
        pins::plan_transfer(
            &Snapshot::new(&rows, Scope::Profile).unwrap(),
            &command,
            &[id("new")]
        ),
        Err(Error::IdentityConflict {
            lineage: a.lineage.clone(),
            owner: b.owner
        })
    );
    for mode in 0..6 {
        let mut a = a.clone();
        let mut b = row("b", 1);
        let mut c = row("c", 2);
        a.split_partner = Some(b.id.clone());
        b.split_partner = Some(a.id.clone());
        match mode {
            0 => a.split_partner = Some(a.id.clone()),
            1 => b.split_partner = Some(c.id.clone()),
            2 => c.split_partner = Some(a.id.clone()),
            3 => {
                c.split_partner = Some(b.id.clone());
                c.dormant = true;
            }
            4 => {
                b.owner = Owner::App;
            }
            _ => {
                b.dormant = true;
            }
        }
        let rows = vec![a, b, c];
        let saved = rows.clone();
        let snapshot = Snapshot::new(&rows, Scope::Profile).unwrap();
        assert!(pins::plan_transfer(&snapshot, &command, &[id("new-a"), id("new-b")]).is_err());
        if mode < 4 {
            assert_eq!(
                pins::plan_delete_unit(&snapshot, &command.source, &id("a")),
                Err(Error::AmbiguousSplit)
            );
        }
        assert_eq!(rows, saved);
    }
}

#[test]
fn opaque_lineage_conflicts_include_native_lowercase_dormant_and_owner_alias_reservations() {
    use pins::{Create, NewPin};
    for (original, collision) in [("A", "a"), ("Legacy-ǅ", "legacy-ǆ")] {
        for alias in [false, true] {
            for dormant in [false, true] {
                let mut command = transfer();
                let mut a = row("a", 0);
                let mut b = row("b", 1);
                a.lineage = PinLineage::new(original.into()).unwrap();
                b.lineage = PinLineage::new(collision.into()).unwrap();
                b.dormant = dormant;
                let scope = if alias {
                    command.source = Owner::Space {
                        profile: profile("p"),
                        space: space("source"),
                    };
                    command.target = Owner::Space {
                        profile: profile("p"),
                        space: SpaceRef::Default,
                    };
                    b.owner = Owner::Space {
                        profile: profile("q"),
                        space: SpaceRef::Default,
                    };
                    Scope::Space
                } else {
                    b.owner = command.target.clone();
                    Scope::Profile
                };
                a.owner = command.source.clone();
                let rows = vec![a.clone(), b];
                let saved = rows.clone();
                let snapshot = Snapshot::new(&rows, scope).unwrap();
                assert_eq!(
                    pins::plan_transfer(&snapshot, &command, &[id("new")]),
                    Err(Error::IdentityConflict {
                        lineage: a.lineage.clone(),
                        owner: command.target.clone()
                    })
                );
                let create = Create {
                    owner: command.target,
                    scope_generation: phi_core::ids::Generation::new(4).unwrap(),
                    entries: vec![NewPin {
                        panes: Vec::new(),
                        title: "new".into(),
                        url: UrlInput::Serialized("https://new.test/".into()),
                        partner: None,
                        layout: None,
                    }],
                    index: None,
                };
                assert_eq!(
                    pins::plan_create(&snapshot, &create, &[(id("new"), a.lineage.clone())]),
                    Err(Error::IdentityConflict {
                        lineage: a.lineage.clone(),
                        owner: create.owner
                    })
                );
                assert_eq!(rows, saved);
            }
        }
    }
}

#[test]
fn allocation_noops_dormancy_and_existing_rank_intent_are_separate() {
    let mut rows = vec![row("a", 0), row("b", 1), row("c", 2)];
    let mut command = transfer();
    for allocation in [vec![], vec![id("a")], vec![id("new"), id("new")]] {
        assert_eq!(
            pins::plan_transfer(
                &Snapshot::new(&rows, Scope::Profile).unwrap(),
                &command,
                &allocation
            ),
            Err(Error::InvalidAllocation)
        );
    }
    rows[0].dormant = true;
    assert_eq!(
        pins::plan_transfer(
            &Snapshot::new(&rows, Scope::Profile).unwrap(),
            &command,
            &[id("new")]
        ),
        Err(Error::SourceNotFound)
    );
    rows[0].dormant = false;
    command.target = command.source.clone();
    command.index = 1;
    command.index_includes_source = true;
    assert_eq!(
        pins::plan_transfer(
            &Snapshot::new(&rows, Scope::Profile).unwrap(),
            &command,
            &[]
        ),
        Ok(None)
    );
    command.index = i64::MAX;
    let plan = pins::plan_transfer(
        &Snapshot::new(&rows, Scope::Profile).unwrap(),
        &command,
        &[],
    )
    .unwrap()
    .unwrap();
    assert!(plan.copies.is_empty() && plan.removed.is_empty());
    assert_eq!(
        plan.placements
            .iter()
            .find(|p| p.id == id("a"))
            .unwrap()
            .index,
        2
    );
    let changed: Vec<_> = plan.placements.iter().filter(|p| p.rank_changed).collect();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].id, id("a"));
    assert!(!changed[0].rank_derived);
    rows[0].rank = None;
    let plan = pins::plan_transfer(
        &Snapshot::new(&rows, Scope::Profile).unwrap(),
        &command,
        &[],
    )
    .unwrap()
    .unwrap();
    assert!(
        plan.placements
            .iter()
            .find(|p| p.id == id("a"))
            .unwrap()
            .rank_derived
    );
    rows.push(rows[0].clone());
    assert!(Snapshot::new(&rows, Scope::Profile).is_err());
}

#[test]
fn batch_creation_matches_independent_reference_order_content_and_split_links() {
    use pins::{Create, NewPin};
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_creation.json")).unwrap();
    let mut counts = (0, 0);
    for case in frozen_cases(&fixture, FROZEN_CREATION_CASES) {
        let input = &case["input"];
        let scope = scope(input["scope"].as_str().unwrap());
        let before = rows(&case["before"]);
        let entries = input["tabs"].as_array().unwrap();
        let command = Create {
            owner: scope.owner(profile("Default"), space("work")),
            scope_generation: phi_core::ids::Generation::new(4).unwrap(),
            index: input["index"].as_i64(),
            entries: entries
                .iter()
                .map(|e| NewPin {
                    panes: Vec::new(),
                    title: e["title"].as_str().unwrap().into(),
                    url: UrlInput::Serialized(e["url"].as_str().unwrap().into()),
                    partner: e["partner"].as_i64().map(|p| {
                        entries
                            .iter()
                            .position(|v| v["id"] == p)
                            .unwrap_or(entries.len())
                    }),
                    layout: e["layout"].as_str().map(str::to_owned),
                })
                .collect(),
        };
        let allocation: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                (
                    id(&format!("copy-tab-{}", e["id"].as_i64().unwrap())),
                    PinLineage::from_uuid_bytes([200 + i as u8; 16]),
                )
            })
            .collect();
        let result = pins::plan_create(
            &Snapshot::new(&before, scope).unwrap(),
            &command,
            &allocation,
        );
        if !case["error"].is_null() {
            assert!(result.is_err(), "{input}");
            counts.1 += 1;
            continue;
        }
        let plan = result.unwrap_or_else(|e| panic!("{input}: {e:?}"));
        let expected = case["after"]["TabDataModel"].as_array().unwrap();
        for pin in &plan.created {
            let native = expected
                .iter()
                .find(|v| v["guid"].as_str() == Some(pin.id.as_str()))
                .unwrap();
            assert_eq!(pin.content.title, native["title"]);
            assert_eq!(pin.content.url, native["url"]);
            assert_eq!(pin.content.needs_metadata, native["needUpdateMetaData"]);
            assert_eq!(
                pin.partner.as_ref().map(LocalTabId::as_str),
                native["splitPartnerGuid"].as_str()
            );
            assert_eq!(pin.layout.as_deref(), native["layout"].as_str());
            assert_eq!(pin.owner, command.owner);
        }
        for (i, e) in entries.iter().enumerate() {
            assert_eq!(
                plan.created[i].id.as_str(),
                format!("copy-tab-{}", e["id"].as_i64().unwrap())
            );
        }
        for native in expected {
            let id = id(native["guid"].as_str().unwrap());
            let index = plan
                .placements
                .iter()
                .find(|p| p.id == id)
                .map(|p| p.index)
                .unwrap_or_else(|| before.iter().find(|r| r.id == id).unwrap().index);
            assert_eq!(index, native["index"].as_i64().unwrap(), "{input}");
        }
        counts.0 += 1;
    }
    assert_eq!(counts, (30, 9));
}

#[test]
fn batch_creation_rejects_incomplete_pairs_and_reserved_allocations() {
    use pins::{Create, NewPin};
    let rows = vec![row("a", 0)];
    let mut command = Create {
        owner: rows[0].owner.clone(),
        scope_generation: phi_core::ids::Generation::new(4).unwrap(),
        index: None,
        entries: vec![NewPin {
            panes: Vec::new(),
            title: "".into(),
            url: UrlInput::Serialized("https://new.test/".into()),
            partner: None,
            layout: None,
        }],
    };
    let allocation = vec![(id("new"), PinLineage::from_uuid_bytes([200; 16]))];
    let snapshot = Snapshot::new(&rows, Scope::Profile).unwrap();
    assert_eq!(
        pins::plan_create(&snapshot, &command, &[]),
        Err(Error::InvalidAllocation)
    );
    for (partner, layout) in [
        (Some(0), None),
        (Some(1), None),
        (None, Some("vertical".into())),
    ] {
        command.entries[0].partner = partner;
        command.entries[0].layout = layout;
        assert_eq!(
            pins::plan_create(&snapshot, &command, &allocation),
            Err(Error::AmbiguousSplit)
        );
    }
    command.entries[0].partner = None;
    command.entries[0].layout = None;
    assert_eq!(
        pins::plan_create(&snapshot, &command, &[(id("a"), allocation[0].1.clone())]),
        Err(Error::InvalidAllocation)
    );
    assert!(matches!(
        pins::plan_create(&snapshot, &command, &[(id("new"), rows[0].lineage.clone())]),
        Err(Error::IdentityConflict { .. })
    ));
    let plan = pins::plan_create(&snapshot, &command, &allocation).unwrap();
    assert_eq!(
        plan.placements
            .iter()
            .find(|p| p.id == id("new"))
            .unwrap()
            .index,
        1
    );
    command.entries.push(command.entries[0].clone());
    command.entries[0].partner = Some(1);
    assert_eq!(
        pins::plan_create(
            &snapshot,
            &command,
            &[
                allocation[0].clone(),
                (id("other"), PinLineage::from_uuid_bytes([201; 16]))
            ]
        ),
        Err(Error::AmbiguousSplit)
    );

    // Canonical identity is not split into namespaces by local Profile aliases.
    command.entries.truncate(1);
    command.entries[0].partner = None;
    command.owner = Owner::Space {
        profile: profile("p"),
        space: SpaceRef::Default,
    };
    let mut reserved = row("reserved", 3);
    reserved.owner = Owner::Space {
        profile: profile("other"),
        space: SpaceRef::Default,
    };
    reserved.lineage = allocation[0].1.clone();
    let reserved = vec![reserved];
    assert!(matches!(
        pins::plan_create(
            &Snapshot::new(&reserved, Scope::Space).unwrap(),
            &command,
            &allocation
        ),
        Err(Error::IdentityConflict { .. })
    ));
    // Dormant backups retain identity reservations too.
    command.owner = Owner::Profile(profile("p"));
    let mut reserved = row("reserved", 3);
    reserved.dormant = true;
    reserved.lineage = allocation[0].1.clone();
    let reserved = vec![reserved];
    assert!(matches!(
        pins::plan_create(
            &Snapshot::new(&reserved, Scope::Profile).unwrap(),
            &command,
            &allocation
        ),
        Err(Error::IdentityConflict { .. })
    ));
}

/// The cases recorded before the wider splits (the re-pin to Mac `574c20c4`):
/// every V14 wide-split column in them is null. The wider splits' cases are
/// appended after them (slice 3) and compared by the wide tests below.
const FROZEN_COMMAND_CASES: usize = 210;
const FROZEN_CREATION_CASES: usize = 39;

/// The frozen prefix of a reference's cases. Asserts that its wide-split
/// columns exist and are all null, and that the appended cases set some.
fn frozen_cases(fixture: &Value, frozen: usize) -> &[Value] {
    let cases = fixture["cases"].as_array().unwrap();
    let (old, appended) = cases.split_at(frozen);
    let (mut keys, mut set) = (0, 0);
    old.iter()
        .for_each(|case| wide_columns(case, &mut keys, &mut set));
    assert!(keys > 0 && set == 0, "{keys} {set}");
    let (mut keys, mut set) = (0, 0);
    appended
        .iter()
        .for_each(|case| wide_columns(case, &mut keys, &mut set));
    assert!(keys > 0 && set > 0, "{keys} {set}");
    old
}
fn appended_cases(fixture: &Value, frozen: usize) -> &[Value] {
    &fixture["cases"].as_array().unwrap()[frozen..]
}
/// Counts the V14 wide-split columns and those that are set; a Pin reference
/// never sets a bookmark's extra panes.
fn wide_columns(value: &Value, keys: &mut usize, set: &mut usize) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                if key == "splitPaneGuids" || key == "splitExtraPanes" {
                    *keys += 1;
                    if !item.is_null() {
                        assert_eq!(key, "splitPaneGuids");
                        *set += 1;
                    }
                } else {
                    wide_columns(item, keys, set);
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|i| wide_columns(i, keys, set)),
        _ => {}
    }
}

/// One Pin's split state as both sides can express it: owner, index, partner,
/// the member list in pane order (empty for a solo and a pair) and layout.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Shape {
    owner: Owner,
    index: i64,
    partner: Option<String>,
    panes: Vec<String>,
    layout: Option<String>,
}
type Shapes = std::collections::BTreeMap<String, Shape>;
fn mac_shapes(side: &Value) -> Shapes {
    let rows = rows(side);
    side["TabDataModel"]
        .as_array()
        .unwrap()
        .iter()
        .zip(rows)
        .map(|(native, row)| {
            (
                row.id.as_str().to_owned(),
                Shape {
                    owner: row.owner,
                    index: row.index,
                    partner: row.split_partner.map(|p| p.as_str().to_owned()),
                    panes: mac_panes(native),
                    layout: native["layout"].as_str().map(str::to_owned),
                },
            )
        })
        .collect()
}
type Layouts = std::collections::BTreeMap<LocalTabId, Option<String>>;
fn layouts(side: &Value) -> Layouts {
    side["TabDataModel"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                id(r["guid"].as_str().unwrap()),
                r["layout"].as_str().map(str::to_owned),
            )
        })
        .collect()
}
fn core_shapes(rows: &[Row], layouts: &Layouts) -> Shapes {
    rows.iter()
        .map(|row| {
            let mut panes: Vec<_> = row
                .split_unit
                .as_ref()
                .map(|(anchor, _)| {
                    rows.iter()
                        .filter_map(|r| match &r.split_unit {
                            Some((a, slot)) if a == anchor => {
                                Some((*slot, r.id.as_str().to_owned()))
                            }
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            panes.sort();
            (
                row.id.as_str().to_owned(),
                Shape {
                    owner: row.owner.clone(),
                    index: row.index,
                    partner: row.split_partner.as_ref().map(|p| p.as_str().to_owned()),
                    panes: panes.into_iter().map(|(_, id)| id).collect(),
                    layout: layouts[&row.id].clone(),
                },
            )
        })
        .collect()
}
fn names(values: &Value) -> Vec<LocalTabId> {
    values
        .as_array()
        .map(|v| v.iter().map(|g| id(g.as_str().unwrap())).collect())
        .unwrap_or_default()
}

/// Wider splits (slice 3) against the reviewed Mac `574c20c4`: membership and
/// layout writes (`updatePinnedSplit`, `clearPinnedSplit`,
/// `updatePinnedSplitLayout`), unit deletion (`removePinnedTabUnit`), the
/// single-pane close path composed from its Library calls, and unit transfer
/// (`transferPinnedTab`) of three- and four-pane units. Every row's owner,
/// index, partner, member list and layout is equal, except the declared
/// differences, each asserted on its exact cases:
/// (1) a member dropped by `updatePinnedSplit` (4 to 3, 3 to 2) keeps the
///     Mac's stale list and layout; the core makes it a solo, layout cleared;
/// (2) the Mac's pane close deletes without reindexing; the core's `DeletePin`
///     re-places the remaining rows (same order, no gap);
/// (3) the Mac's transfer relinks a unit in grid order; the core keeps the
///     pane order of a unit whose pane order differs from its grid order.
#[test]
fn wide_split_commands_follow_the_reviewed_mac_reference_except_declared_differences() {
    use phi_core::{bookmarks::editing::Patch, ids::Generation};
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_commands.json")).unwrap();
    frozen_cases(&fixture, FROZEN_COMMAND_CASES);
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut differences = std::collections::BTreeMap::<&str, Vec<usize>>::new();
    for (n, case) in appended_cases(&fixture, FROZEN_COMMAND_CASES)
        .iter()
        .enumerate()
    {
        let number = FROZEN_COMMAND_CASES + n;
        let input = &case["input"];
        assert!(case["error"].is_null(), "{input}");
        let operation = input["operation"].as_str().unwrap();
        let scope = scope(input["scope"].as_str().unwrap());
        let owner = scope.owner(profile("Default"), space("work"));
        let before = rows(&case["before"]);
        let snapshot = Snapshot::new(&before, scope).unwrap();
        let old_layouts = layouts(&case["before"]);
        let mut after = before.clone();
        let mut new_layouts = old_layouts.clone();
        let guids = names(&input["guids"]);
        let source = id(input["id"].as_str().unwrap_or("a"));
        let links = input["links"].as_i64().unwrap();
        match operation {
            "update-split" | "clear-split" | "split-layout" => {
                let command = pins::SetPinSplit {
                    id: guids[0].clone(),
                    owner: owner.clone(),
                    scope_generation: Generation::new(4).unwrap(),
                    partner: (operation == "update-split" && guids.len() == 2)
                        .then(|| guids[1].clone()),
                    layout: input["layout"]
                        .as_str()
                        .map_or(Patch::Keep, |l| Patch::Set(l.into())),
                    panes: if operation != "clear-split" && guids.len() >= 3 {
                        guids.clone()
                    } else {
                        Vec::new()
                    },
                };
                for binding in pins::plan_split(&snapshot, &command).unwrap() {
                    let row = after.iter_mut().find(|r| r.id == binding.id).unwrap();
                    row.split_partner = binding.partner;
                    row.split_unit = binding.unit;
                    let layout = match binding.layout {
                        pins::BindingLayout::Cleared => None,
                        pins::BindingLayout::Own => old_layouts[&binding.id].clone(),
                        pins::BindingLayout::Of(of) => old_layouts[&of].clone(),
                        pins::BindingLayout::Set(layout) => Some(layout),
                    };
                    new_layouts.insert(binding.id, layout);
                }
            }
            "delete-unit" | "close-pane" => {
                let plan = if operation == "delete-unit" {
                    pins::plan_delete_unit(&snapshot, &owner, &source)
                } else {
                    pins::plan_delete_pane(&snapshot, &owner, &source)
                }
                .unwrap();
                after.retain(|r| !plan.removed.contains(&r.id));
                for relink in plan.relinks {
                    let row = after.iter_mut().find(|r| r.id == relink.id).unwrap();
                    row.split_partner = relink.partner;
                    row.split_unit = relink.unit;
                    if relink.clear_layout {
                        new_layouts.insert(relink.id, None);
                    }
                }
                for placement in plan.placements {
                    after
                        .iter_mut()
                        .find(|r| r.id == placement.id)
                        .unwrap()
                        .index = placement.index;
                }
            }
            "transfer" => {
                let target = scope.owner(
                    profile(input["targetProfile"].as_str().unwrap_or("Default")),
                    space(input["targetSpace"].as_str().unwrap_or("work")),
                );
                let command = Transfer {
                    id: source.clone(),
                    source: owner.clone(),
                    target: target.clone(),
                    partner_hint: None,
                    index: input["index"].as_i64().unwrap(),
                    index_includes_source: input["includes"].as_bool().unwrap_or(false),
                };
                let unit = snapshot.transfer_unit(&command).unwrap();
                assert!(unit.len() >= 3, "{input}");
                let allocation: Vec<_> = if target == owner {
                    Vec::new()
                } else {
                    unit.iter()
                        .map(|u| id(&format!("copy-{}", u.as_str())))
                        .collect()
                };
                if let Some(plan) = pins::plan_transfer(&snapshot, &command, &allocation).unwrap() {
                    assert!(plan.links.is_empty());
                    for copy in &plan.copies {
                        let mut row = before.iter().find(|r| r.id == copy.source).unwrap().clone();
                        row.id = copy.id.clone();
                        row.owner = copy.owner.clone();
                        let membership = plan.memberships.iter().find(|m| m.id == copy.id).unwrap();
                        row.split_unit = Some((membership.anchor.clone(), membership.slot));
                        new_layouts.insert(copy.id.clone(), old_layouts[&copy.source].clone());
                        after.push(row);
                    }
                    after.retain(|r| !plan.removed.contains(&r.id));
                    for placement in plan.placements {
                        after
                            .iter_mut()
                            .find(|r| r.id == placement.id)
                            .unwrap()
                            .index = placement.index;
                    }
                }
            }
            other => panic!("{other}"),
        }
        let core = core_shapes(&after, &new_layouts);
        let mut mac = mac_shapes(&case["after"]);
        // (1) The member that `updatePinnedSplit` drops keeps its stale list.
        let dropped = match (operation, links, guids.len()) {
            ("update-split", 6, 3) => Some(("d", 4)),
            ("update-split", 5, 2) => Some(("c", 3)),
            _ => None,
        };
        if let Some((dropped, members)) = dropped {
            let shape = mac.get_mut(dropped).unwrap();
            assert_eq!(shape.panes.len(), members, "{input}");
            assert_eq!(shape.layout.as_deref(), Some("vertical"), "{input}");
            assert_eq!(core[dropped].panes, Vec::<String>::new());
            assert_eq!(core[dropped].layout, None);
            shape.panes.clear();
            shape.layout = None;
            differences.entry("stale member").or_default().push(number);
        }
        // (2) The Mac's pane close leaves an index gap; the order is equal.
        if operation == "close-pane" {
            let order = |shapes: &Shapes| {
                let mut ids: Vec<_> = shapes
                    .iter()
                    .map(|(k, s)| (s.owner.clone(), s.index, k.clone()))
                    .collect();
                ids.sort();
                ids.into_iter().map(|(o, _, k)| (o, k)).collect::<Vec<_>>()
            };
            assert_eq!(order(&mac), order(&core), "{input}");
            let mut gap = false;
            for (key, shape) in &mut mac {
                gap |= shape.index != core[key].index;
                shape.index = core[key].index;
            }
            if gap {
                differences.entry("index gap").or_default().push(number);
            }
        }
        // (3) The Mac relinks a transferred unit in grid order.
        if operation == "transfer" && links == 8 {
            for (key, shape) in &mut mac {
                if !shape.panes.is_empty() {
                    let prefix = if key.starts_with("copy-") {
                        "copy-"
                    } else {
                        ""
                    };
                    let grid: Vec<_> = ["a", "b", "c"]
                        .iter()
                        .map(|n| format!("{prefix}{n}"))
                        .collect();
                    let panes: Vec<_> = ["c", "a", "b"]
                        .iter()
                        .map(|n| format!("{prefix}{n}"))
                        .collect();
                    assert_eq!(shape.panes, grid, "{input}");
                    assert_eq!(core[key].panes, panes, "{input}");
                    shape.panes = panes;
                }
            }
            differences.entry("pane order").or_default().push(number);
        }
        assert_eq!(core, mac, "{input}");
        *counts.entry(operation.to_owned()).or_default() += 1;
    }
    assert_eq!(
        counts.into_iter().collect::<Vec<_>>(),
        [
            ("clear-split".to_owned(), 3),
            ("close-pane".to_owned(), 12),
            ("delete-unit".to_owned(), 6),
            ("split-layout".to_owned(), 6),
            ("transfer".to_owned(), 15),
            ("update-split".to_owned(), 15),
        ]
    );
    assert_eq!(
        differences.into_iter().collect::<Vec<_>>(),
        [
            (
                "index gap",
                vec![220, 221, 223, 239, 240, 242, 258, 259, 261]
            ),
            ("pane order", vec![228, 247, 266]),
            ("stale member", vec![212, 213, 231, 232, 250, 251]),
        ]
    );
}

/// Wider splits (slice 3): cross-window creation of three- and four-pane
/// units (`createPinnedTabsForCrossWindowDrop` with `paneTabIds`) against the
/// reviewed Mac. Rows, content, members in pane order, layouts and indices are
/// equal, except two declared differences the core refuses (`InvalidEdit`)
/// where the Mac lets the first input decide: members stating different
/// layouts (the Mac copies `inputs[0].layout`) and members not all stating the
/// pane list (the Mac takes the first non-empty list).
#[test]
fn wide_split_creation_follows_the_reviewed_mac_reference_except_declared_differences() {
    use pins::{Create, NewPin};
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_creation.json")).unwrap();
    frozen_cases(&fixture, FROZEN_CREATION_CASES);
    let (mut compared, mut refused) = (0, Vec::new());
    for (n, case) in appended_cases(&fixture, FROZEN_CREATION_CASES)
        .iter()
        .enumerate()
    {
        let input = &case["input"];
        assert!(case["error"].is_null(), "{input}");
        let scope = scope(input["scope"].as_str().unwrap());
        let before = rows(&case["before"]);
        let entries = input["tabs"].as_array().unwrap();
        let position = |tab: &Value| entries.iter().position(|e| e["id"] == *tab).unwrap();
        let command = Create {
            owner: scope.owner(profile("Default"), space("work")),
            scope_generation: phi_core::ids::Generation::new(4).unwrap(),
            index: input["index"].as_i64(),
            entries: entries
                .iter()
                .map(|e| NewPin {
                    title: e["title"].as_str().unwrap().into(),
                    url: UrlInput::Serialized(e["url"].as_str().unwrap().into()),
                    partner: None,
                    layout: e["layout"].as_str().map(str::to_owned),
                    panes: e["panes"]
                        .as_array()
                        .map(|p| p.iter().map(position).collect())
                        .unwrap_or_default(),
                })
                .collect(),
        };
        let allocation: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                (
                    id(&format!("copy-tab-{}", e["id"].as_i64().unwrap())),
                    PinLineage::from_uuid_bytes([200 + i as u8; 16]),
                )
            })
            .collect();
        let result = pins::plan_create(
            &Snapshot::new(&before, scope).unwrap(),
            &command,
            &allocation,
        );
        let disagree = command
            .entries
            .iter()
            .filter(|e| !e.panes.is_empty())
            .any(|e| {
                e.panes.iter().any(|&p| {
                    command.entries[p].panes != e.panes || command.entries[p].layout != e.layout
                })
            });
        if disagree {
            assert_eq!(result, Err(Error::InvalidEdit), "{input}");
            refused.push(FROZEN_CREATION_CASES + n);
            continue;
        }
        let plan = result.unwrap_or_else(|e| panic!("{input}: {e:?}"));
        let mut after = before.clone();
        let mut new_layouts = layouts(&case["before"]);
        for pin in &plan.created {
            let native = case["after"]["TabDataModel"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["guid"].as_str() == Some(pin.id.as_str()))
                .unwrap();
            assert_eq!(pin.content.title, native["title"]);
            assert_eq!(pin.content.url, native["url"]);
            assert_eq!(pin.partner, None);
            after.push(Row {
                id: pin.id.clone(),
                lineage: pin.lineage.clone(),
                owner: pin.owner.clone(),
                dormant: false,
                index: 0,
                split_partner: None,
                split_unit: pin.unit.clone(),
                rank: None,
            });
            new_layouts.insert(pin.id.clone(), pin.layout.clone());
        }
        for placement in plan.placements {
            after
                .iter_mut()
                .find(|r| r.id == placement.id)
                .unwrap()
                .index = placement.index;
        }
        assert_eq!(
            core_shapes(&after, &new_layouts),
            mac_shapes(&case["after"]),
            "{input}"
        );
        compared += 1;
    }
    assert_eq!(compared, 12);
    assert_eq!(refused, [43, 44, 49, 50, 55, 56]);
}

/// Wider splits (slice 3): the planners' whole-unit rules and the refusals
/// that keep one encoding per shape and refuse an inconsistent graph.
#[test]
fn wide_split_planning_rules_and_refusals() {
    use phi_core::{bookmarks::editing::Patch, ids::Generation};
    // a, b, c: a unit anchored at a; d, e: a pair; f: a solo.
    let mut rows: Vec<_> = ["a", "b", "c", "d", "e", "f"]
        .into_iter()
        .zip(0..)
        .map(|(name, ordinal)| row(name, ordinal))
        .collect();
    for (slot, row) in rows[..3].iter_mut().enumerate() {
        row.split_unit = Some((id("a"), slot as u8));
    }
    rows[3].split_partner = Some(id("e"));
    rows[4].split_partner = Some(id("d"));
    let snapshot = Snapshot::new(&rows, Scope::Profile).unwrap();
    let owner = Owner::Profile(profile("p"));
    let same = |name: &str, hint: Option<&str>| Transfer {
        id: id(name),
        target: owner.clone(),
        partner_hint: hint.map(id),
        ..transfer()
    };
    // The unit of any member is the whole unit, in grid order.
    for name in ["a", "b", "c"] {
        assert_eq!(
            snapshot.transfer_unit(&same(name, None)).unwrap(),
            [id("a"), id("b"), id("c")]
        );
        assert_eq!(
            pins::plan_delete_unit(&snapshot, &owner, &id(name))
                .unwrap()
                .removed,
            [id("a"), id("b"), id("c")]
        );
    }
    // A partner hint stays pair-only.
    for (name, hint) in [("a", "b"), ("b", "f"), ("f", "c")] {
        assert_eq!(
            snapshot.transfer_unit(&same(name, Some(hint))),
            Err(Error::AmbiguousSplit),
            "{name} {hint}"
        );
    }
    // Cross-owner: every member copied, the anchor remapped, slots kept.
    let mut moved = transfer();
    moved.id = id("b");
    let plan = pins::plan_transfer(&snapshot, &moved, &[id("x"), id("y"), id("z")])
        .unwrap()
        .unwrap();
    assert_eq!(plan.removed, [id("a"), id("b"), id("c")]);
    assert_eq!(
        plan.memberships
            .iter()
            .map(|m| (m.id.as_str(), m.anchor.as_str(), m.slot))
            .collect::<Vec<_>>(),
        [("x", "x", 0), ("y", "x", 1), ("z", "x", 2)]
    );
    assert!(plan.links.is_empty());
    let split = |name: &str, partner: Option<&str>, panes: &[&str], layout: Patch<String>| {
        pins::SetPinSplit {
            id: id(name),
            owner: owner.clone(),
            scope_generation: Generation::new(4).unwrap(),
            partner: partner.map(id),
            layout,
            panes: panes.iter().copied().map(id).collect(),
        }
    };
    // One encoding per shape.
    for (name, partner, panes, layout) in [
        ("f", None, &["f", "d"][..], Patch::Keep),
        ("f", None, &["f", "d", "a", "b", "e"][..], Patch::Keep),
        ("f", Some("d"), &["f", "d", "a"][..], Patch::Keep),
        ("f", None, &["f", "d", "d"][..], Patch::Keep),
        ("f", None, &["d", "e", "a"][..], Patch::Keep),
        ("f", None, &[][..], Patch::Set("vertical".into())),
        ("f", None, &["f"][..], Patch::Keep),
    ] {
        assert_eq!(
            pins::plan_split(&snapshot, &split(name, partner, panes, layout)),
            Err(Error::InvalidEdit),
            "{panes:?}"
        );
    }
    let bindings = |command| {
        pins::plan_split(&snapshot, &command)
            .unwrap()
            .into_iter()
            .map(|b| (b.id.as_str().to_owned(), b.partner, b.unit, b.layout))
            .collect::<Vec<_>>()
    };
    // Every named row's complete unit is collected and dissolved; the
    // requested unit takes the command row's layout under `Keep`.
    let of_f = pins::BindingLayout::Of(id("f"));
    assert_eq!(
        bindings(split("f", None, &["f", "d", "a"], Patch::Keep)),
        [
            ("a".into(), None, Some((id("f"), 2)), of_f.clone()),
            ("b".into(), None, None, pins::BindingLayout::Cleared),
            ("c".into(), None, None, pins::BindingLayout::Cleared),
            ("d".into(), None, Some((id("f"), 1)), of_f.clone()),
            ("e".into(), None, None, pins::BindingLayout::Cleared),
            ("f".into(), None, Some((id("f"), 0)), of_f),
        ]
    );
    // M5 slice S6j5: a pair under `Keep` takes its anchor's layout (the half
    // of the smaller lineage, `split_wire::anchors_pair`), whichever half the
    // command names, so the two halves never hold two layouts.
    let anchor = {
        let lineage = |name: &str| {
            rows.iter()
                .find(|r| r.id == id(name))
                .unwrap()
                .lineage
                .as_str()
                .to_owned()
        };
        if phi_core::split_wire::anchors_pair(&lineage("b"), &lineage("f")) {
            id("b")
        } else {
            id("f")
        }
    };
    let of_anchor = pins::BindingLayout::Of(anchor);
    for (name, partner) in [("b", "f"), ("f", "b")] {
        assert_eq!(
            bindings(split(name, Some(partner), &[], Patch::Keep)),
            [
                ("a".into(), None, None, pins::BindingLayout::Cleared),
                ("b".into(), Some(id("f")), None, of_anchor.clone()),
                ("c".into(), None, None, pins::BindingLayout::Cleared),
                ("f".into(), Some(id("b")), None, of_anchor.clone()),
            ],
            "{name}"
        );
    }
    // One pane: four leave three (compacted), three leave a pair, a pair a
    // solo with its layout cleared, a solo is deleted alone.
    let pane = |name: &str| pins::plan_delete_pane(&snapshot, &owner, &id(name)).unwrap();
    let relinks = |plan: pins::DeletePlan| {
        plan.relinks
            .into_iter()
            .map(|r| (r.id.as_str().to_owned(), r.partner, r.unit, r.clear_layout))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        relinks(pane("a")),
        [
            ("b".into(), Some(id("c")), None, false),
            ("c".into(), Some(id("b")), None, false)
        ]
    );
    assert_eq!(relinks(pane("d")), [("e".into(), None, None, true)]);
    assert_eq!(relinks(pane("f")), []);
    let mut four = rows.clone();
    four[5].split_unit = Some((id("a"), 3));
    let snapshot4 = Snapshot::new(&four, Scope::Profile).unwrap();
    let plan = pins::plan_delete_pane(&snapshot4, &owner, &id("a")).unwrap();
    assert_eq!(plan.removed, [id("a")]);
    assert_eq!(
        relinks(plan),
        [
            ("b".into(), None, Some((id("b"), 0)), false),
            ("c".into(), None, Some((id("b"), 1)), false),
            ("f".into(), None, Some((id("b"), 2)), false)
        ]
    );
    // Only the members whose slot moves are rewritten.
    assert_eq!(
        relinks(pins::plan_delete_pane(&snapshot4, &owner, &id("c")).unwrap()),
        [("f".into(), None, Some((id("a"), 2)), false)]
    );
    // Late death propagation keeps its slice-2 refusal (landing, slice 4).
    assert_eq!(
        pins::plan_delete_single(&snapshot, &owner, &id("b")),
        Err(Error::AmbiguousSplit)
    );
    // An inconsistent unit is refused by every planner, not repaired.
    type Change = fn(&mut Vec<Row>);
    let broken: [(&str, Change); 7] = [
        ("dormant member", |r| r[2].dormant = true),
        ("member of another owner", |r| r[2].owner = Owner::App),
        ("unit of two", |r| r[2].split_unit = None),
        ("slot gap", |r| r[2].split_unit = Some((id("a"), 3))),
        ("member with a partner", |r| {
            r[2].split_partner = Some(id("f"))
        }),
        ("row partnering a member", |r| {
            r[5].split_partner = Some(id("c"))
        }),
        ("anchor naming a member", |r| {
            r[5].split_unit = Some((id("b"), 0))
        }),
    ];
    for (name, change) in broken {
        let mut changed = rows.clone();
        change(&mut changed);
        let snapshot = Snapshot::new(&changed, Scope::Profile).unwrap();
        assert_eq!(
            snapshot.transfer_unit(&same("a", None)),
            Err(Error::AmbiguousSplit),
            "{name}"
        );
        assert_eq!(
            pins::plan_delete_pane(&snapshot, &owner, &id("a")),
            Err(Error::AmbiguousSplit),
            "{name}"
        );
        assert_eq!(
            pins::plan_split(&snapshot, &split("a", None, &[], Patch::Keep)),
            Err(Error::AmbiguousSplit),
            "{name}"
        );
    }
}

/// Wider splits (slice 3): a creation batch names each unit once, with one
/// encoding (a pair is the partner form) and members that agree.
#[test]
fn wide_split_creation_refuses_every_other_encoding() {
    use pins::{Create, NewPin};
    let rows = vec![row("a", 0)];
    let snapshot = Snapshot::new(&rows, Scope::Profile).unwrap();
    let entry = |panes: &[usize]| NewPin {
        title: String::new(),
        url: UrlInput::Serialized("https://new.test/".into()),
        partner: None,
        layout: Some("vertical".into()),
        panes: panes.to_vec(),
    };
    let allocation: Vec<_> = (0..4)
        .map(|i| {
            (
                id(&format!("n{i}")),
                PinLineage::from_uuid_bytes([210 + i; 16]),
            )
        })
        .collect();
    let plan = |entries: Vec<NewPin>| {
        let n = entries.len();
        pins::plan_create(
            &snapshot,
            &Create {
                owner: rows[0].owner.clone(),
                scope_generation: phi_core::ids::Generation::new(4).unwrap(),
                index: None,
                entries,
            },
            &allocation[..n],
        )
    };
    let group = [3, 1, 0, 2];
    let made = plan(vec![entry(&group); 4]).unwrap();
    assert_eq!(
        made.created
            .iter()
            .map(|p| p.unit.clone().unwrap())
            .collect::<Vec<_>>(),
        [(id("n3"), 2), (id("n3"), 1), (id("n3"), 3), (id("n3"), 0)]
    );
    let mut refused: Vec<Vec<NewPin>> = vec![
        vec![entry(&[0, 1]), entry(&[0, 1])],
        vec![entry(&[0, 1, 1]); 3],
        vec![
            entry(&[1, 2, 3]),
            entry(&[1, 2, 3]),
            entry(&[1, 2, 3]),
            entry(&[1, 2, 3]),
        ],
        vec![entry(&[0, 1, 4]); 3],
        vec![entry(&[0, 1, 2]), entry(&[0, 1, 2]), entry(&[0, 2, 1])],
        vec![entry(&[0, 1, 2]), entry(&[0, 1, 2]), entry(&[])],
        vec![entry(&[0, 1, 2, 3]); 3],
    ];
    let mut layout = vec![entry(&[0, 1, 2]); 3];
    layout[2].layout = Some("horizontal".into());
    refused.push(layout);
    let mut paired = vec![entry(&[0, 1, 2]); 3];
    paired[0].partner = Some(1);
    refused.push(paired);
    for entries in refused {
        let shown = format!("{entries:?}");
        assert_eq!(plan(entries), Err(Error::InvalidEdit), "{shown}");
    }
}
