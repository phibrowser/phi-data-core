use phi_core::{
    commands::SpaceRef,
    ids::{Generation, LocalProfileId, LocalSpaceId, LocalTabId, PinLineage},
    pins::{
        Owner, Row, Scope,
        scope::{
            ChangeScope, ContentSignature, Inventory, PartnerTarget, ScopeError, ScopeRow,
            UnitError, VariantSignature, source_order, stage_scope, unit_targets,
            unit_targets_each,
        },
    },
};
use serde_json::Value;
use std::collections::BTreeSet;

fn id(s: &str) -> LocalTabId {
    LocalTabId::new(s.into()).unwrap()
}
fn profile(s: &str) -> LocalProfileId {
    LocalProfileId::new(s.into()).unwrap()
}
fn space(s: &str) -> LocalSpaceId {
    LocalSpaceId::new(s.into()).unwrap()
}
fn scope(s: &str) -> Scope {
    match s {
        "app" => Scope::App,
        "profile" => Scope::Profile,
        "space" => Scope::Space,
        _ => panic!("unknown scope"),
    }
}
fn owner(v: &Value) -> Owner {
    match (v["profileId"].as_str(), v["spaceId"].as_str()) {
        (Some(p), Some(s)) => Owner::Space {
            profile: profile(p),
            space: SpaceRef::Space(space(s)),
        },
        (Some(p), None) => Owner::Profile(profile(p)),
        (None, None) => Owner::App,
        _ => panic!("invalid fixture owner"),
    }
}
fn rows(v: &Value) -> Vec<ScopeRow> {
    v["TabDataModel"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| ScopeRow {
            row: Row {
                id: id(v["guid"].as_str().unwrap()),
                lineage: PinLineage::new(
                    v["pinLineageId"]
                        .as_str()
                        .unwrap_or(v["guid"].as_str().unwrap())
                        .into(),
                )
                .unwrap(),
                owner: owner(v),
                dormant: v["isPinnedTabDormant"].as_bool().unwrap(),
                index: v["index"].as_i64().unwrap(),
                split_partner: v["splitPartnerGuid"].as_str().map(id),
                // Wider splits (slice 4 cases): the V14 member list.
                split_unit: panes(v).map(|panes| {
                    let slot = panes.iter().position(|p| p == v["guid"].as_str().unwrap());
                    (id(&panes[0]), slot.unwrap() as u8)
                }),
                rank: None,
            },
            content: ContentSignature {
                title: v["title"].as_str().unwrap_or("").into(),
                url: v["url"].as_str().unwrap().into(),
            },
            layout: v["layout"].as_str().map(String::from),
            wire_class: Vec::new(),
        })
        .collect()
}
fn panes(v: &Value) -> Option<Vec<String>> {
    v["splitPaneGuids"]
        .as_str()
        .map(|s| serde_json::from_str(s).unwrap())
}
fn inventory(v: &Value) -> Inventory {
    Inventory {
        profiles: v["ProfileModel"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| profile(p["profileId"].as_str().unwrap()))
            .collect(),
        spaces: v["SpaceModel"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    space(s["spaceId"].as_str().unwrap()),
                    profile(s["profileId"].as_str().unwrap()),
                )
            })
            .collect(),
    }
}
fn command(source: Scope, target: Scope) -> ChangeScope {
    ChangeScope {
        source,
        target,
        generation: Generation::new(17).unwrap(),
        preferred_profile: None,
        preferred_space: None,
    }
}

#[test]
fn native_string_order_url_and_scope_variant_comparisons() {
    let f: Value = serde_json::from_str(include_str!("fixtures/pin_scope_signature.json")).unwrap();
    let strings = f["strings"].as_array().unwrap();
    assert_eq!(strings.len(), 400);
    for case in strings {
        let a = case["a"].as_str().unwrap();
        let b = case["b"].as_str().unwrap();
        assert_eq!(
            phi_core::text::content_equal(a, b),
            case["equal"].as_bool().unwrap()
        );
        // Native canonical-equal IDs have no total order; exact bytes make
        // staging deterministic while retaining both physical identities.
        if case["equal"].as_bool().unwrap() {
            assert_eq!(source_order(a, b), a.cmp(b));
        } else {
            assert_eq!(source_order(a, b).is_lt(), case["less"].as_bool().unwrap());
        }
    }
    let urls = f["urls"].as_array().unwrap();
    assert_eq!(urls.len(), 324);
    for case in urls {
        let content = |v: &Value| ContentSignature {
            title: "same".into(),
            url: v.as_str().unwrap().into(),
        };
        assert_eq!(
            content(&case["a"]).equivalent(&content(&case["b"])),
            case["equal"]
        );
    }
    let signatures = f["signatures"].as_array().unwrap();
    assert_eq!(signatures.len(), 2025);
    let signature = |v: &Value| VariantSignature {
        content: ContentSignature {
            title: v["title"].as_str().unwrap().into(),
            url: v["url"].as_str().unwrap().into(),
        },
        partner_lineage: v["partner"].as_str().map(String::from),
        partner_content: v["partnerTitle"].as_str().map(|s| ContentSignature {
            title: s.into(),
            url: v["partnerUrl"].as_str().unwrap().into(),
        }),
        layout: v["layout"].as_str().map(String::from),
        pane_lineages: vec![],
        wire_class: Vec::new(),
    };
    for case in signatures {
        // These pairs compare equality only. Parsing user text into serialized
        // URLs has its own independent Foundation fixtures.
        assert_eq!(
            signature(&case["a"]).equivalent(&signature(&case["b"])),
            case["equal"],
            "{case}"
        );
    }
}

#[test]
fn all_native_conversions_and_round_trips_keep_routing_representatives_and_evidence() {
    let f: Value = serde_json::from_str(include_str!("fixtures/pin_scope.json")).unwrap();
    assert!(assert_no_wide_splits(&f) > 0);
    let mut checked = 0;
    let mut retained_distinct_metadata = 0;
    for case in f["cases"].as_array().unwrap() {
        if case["input"]["mode"].as_i64().unwrap() >= 8 {
            continue;
        }
        let source = scope(case["input"]["source"].as_str().unwrap());
        let target = scope(case["input"]["target"].as_str().unwrap());
        for (before, after, source, target) in [
            (&case["before"], &case["after"], source, target),
            (&case["after"], &case["round_trip"], target, source),
        ] {
            let input_rows = rows(before);
            let original = input_rows.clone();
            let mut cmd = command(source, target);
            if case["input"]["preferred"].as_bool().unwrap() {
                cmd.preferred_profile = Some(profile("Other"));
                cmd.preferred_space = Some(space("home"));
            }
            let plan = stage_scope(&input_rows, &inventory(before), &cmd)
                .unwrap()
                .unwrap();
            assert_eq!(input_rows, original);
            assert_eq!(plan.generation, cmd.generation);
            assert_eq!((plan.source, plan.target), (source, target));
            let native: Vec<_> = after["TabDataModel"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| owner(r).scope() == target)
                .collect();
            assert_eq!(plan.candidates.len(), native.len(), "{:?}", case["input"]);
            let targets: Vec<_> = plan
                .candidates
                .iter()
                .map(|c| {
                    *native
                        .iter()
                        .find(|r| owner(r) == c.owner && r["index"] == c.index)
                        .unwrap()
                })
                .collect();
            for (candidate, result) in plan.candidates.iter().zip(&targets) {
                let representative = before["TabDataModel"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["guid"] == candidate.sources[0].as_str())
                    .unwrap();
                assert_eq!(
                    candidate.lineage.as_str(),
                    result["pinLineageId"].as_str().unwrap()
                );
                assert_eq!(candidate.signature.content.title, result["title"]);
                assert_eq!(candidate.signature.content.url, result["url"]);
                assert_eq!(
                    candidate.signature.layout.as_deref(),
                    result["layout"].as_str()
                );
                // Original complete rows remain reachable, including metadata
                // the native clone selects from only its first source.
                for key in ["favicon", "icon", "createdDate", "overrideTitle", "source"] {
                    assert_eq!(
                        representative[key], result[key],
                        "{key}: {:?}",
                        case["input"]
                    );
                }
                for source in &candidate.sources {
                    let raw = before["TabDataModel"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|r| r["guid"] == source.as_str())
                        .unwrap();
                    if raw["favicon"] != representative["favicon"] {
                        retained_distinct_metadata += 1;
                    }
                }
                assert_eq!(candidate.partners.len(), candidate.sources.len());
                for (evidence, source) in candidate.partners.iter().zip(&candidate.sources) {
                    assert_eq!(&evidence.source, source);
                    let original = input_rows.iter().find(|r| r.row.id == *source).unwrap();
                    match &evidence.target {
                        Some(PartnerTarget::Candidate(i)) => {
                            assert!(
                                plan.candidates[*i]
                                    .sources
                                    .contains(original.row.split_partner.as_ref().unwrap())
                            );
                            assert_eq!(plan.candidates[*i].owner, candidate.owner);
                        }
                        Some(PartnerTarget::Unresolved(id)) => {
                            assert_eq!(original.row.split_partner.as_ref(), Some(id))
                        }
                        None => assert!(original.row.split_partner.is_none()),
                    }
                }
                let representative_partner = match &candidate.partners[0].target {
                    Some(PartnerTarget::Candidate(i)) => targets[*i]["guid"].as_str(),
                    Some(PartnerTarget::Unresolved(_)) | None => None,
                };
                assert_eq!(representative_partner, result["splitPartnerGuid"].as_str());
            }
            let retired: BTreeSet<_> = plan.retired_backups.iter().cloned().collect();
            assert_eq!(
                retired,
                input_rows
                    .iter()
                    .filter(|r| r.row.owner.scope() == target)
                    .map(|r| r.row.id.clone())
                    .collect()
            );
            for (id, dormant) in &plan.dormant {
                let original = input_rows.iter().find(|r| r.row.id == *id).unwrap();
                // Portable native snapshots renumber random GUID aliases at
                // every snapshot. Locate retained backups by owner/position.
                let actual = after["TabDataModel"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| owner(r) == original.row.owner && r["index"] == original.row.index)
                    .unwrap();
                assert_eq!(
                    actual["isPinnedTabDormant"],
                    *dormant,
                    "{:?} {source:?}->{target:?} {}",
                    case["input"],
                    id.as_str()
                );
            }
            let accounted: BTreeSet<_> = plan
                .candidates
                .iter()
                .flat_map(|c| c.sources.iter())
                .chain(plan.dormant.iter().filter(|(_, d)| *d).map(|(id, _)| id))
                .chain(&plan.unrepresented)
                .collect();
            for row in input_rows.iter().filter(|r| {
                r.row.owner.scope() == source
                    || (source == Scope::Space
                        && r.row.dormant
                        && matches!(r.row.owner, Owner::Profile(_)))
            }) {
                assert!(accounted.contains(&row.row.id));
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 192);
    assert!(retained_distinct_metadata > 0);
}

fn row(name: &str, owner: Owner, lineage: &str) -> ScopeRow {
    ScopeRow {
        row: Row {
            id: id(name),
            lineage: PinLineage::new(lineage.into()).unwrap(),
            owner,
            dormant: false,
            index: 0,
            split_partner: None,
            split_unit: None,
            rank: None,
        },
        content: ContentSignature {
            title: "title".into(),
            url: "https://example.test/".into(),
        },
        layout: None,
        wire_class: Vec::new(),
    }
}
fn empty_inventory() -> Inventory {
    Inventory {
        profiles: vec![],
        spaces: vec![],
    }
}

#[test]
fn missing_destinations_are_retained_as_dormant_or_unrepresented() {
    let app = vec![row("a", Owner::App, "a")];
    for target in [Scope::Space, Scope::Profile] {
        let p = stage_scope(&app, &empty_inventory(), &command(Scope::App, target))
            .unwrap()
            .unwrap();
        assert!(p.candidates.is_empty());
        assert_eq!(p.unrepresented, vec![id("a")]);
    }
    let input = vec![row("a", Owner::Profile(profile("P")), "a")];
    let p = stage_scope(
        &input,
        &empty_inventory(),
        &command(Scope::Profile, Scope::Space),
    )
    .unwrap()
    .unwrap();
    assert!(p.candidates.is_empty());
    assert!(p.unrepresented.is_empty());
    assert_eq!(p.dormant, vec![(id("a"), true)]);
}

#[test]
fn equal_visible_variants_keep_every_different_or_missing_partner_edge() {
    let mut input = vec![
        row("a", Owner::Profile(profile("A")), "source"),
        row("b", Owner::Profile(profile("B")), "source"),
        row("c", Owner::Profile(profile("A")), "partner"),
        row("d", Owner::Profile(profile("B")), "partner"),
    ];
    input[0].row.split_partner = Some(id("c"));
    input[1].row.split_partner = Some(id("d"));
    // Partner content/lineage are equal, but their own layout keeps them as
    // separate candidates. Collapsing the two sources would lose an edge.
    input[3].layout = Some("vertical".into());
    let p = stage_scope(
        &input,
        &empty_inventory(),
        &command(Scope::Profile, Scope::App),
    )
    .unwrap()
    .unwrap();
    let source = p
        .candidates
        .iter()
        .find(|c| c.sources == vec![id("a"), id("b")])
        .unwrap();
    assert_ne!(source.partners[0].target, source.partners[1].target);
    input[0].row.split_partner = Some(id("missing-a"));
    input[1].row.split_partner = Some(id("missing-b"));
    let p = stage_scope(
        &input,
        &empty_inventory(),
        &command(Scope::Profile, Scope::App),
    )
    .unwrap()
    .unwrap();
    let source = p
        .candidates
        .iter()
        .find(|c| c.sources == vec![id("a"), id("b")])
        .unwrap();
    assert_eq!(
        source.partners[0].target,
        Some(PartnerTarget::Unresolved(id("missing-a")))
    );
    assert_eq!(
        source.partners[1].target,
        Some(PartnerTarget::Unresolved(id("missing-b")))
    );
}

#[test]
fn canonical_and_delimiter_aliases_do_not_discard_physical_ids_or_owner_tuples() {
    let input = vec![
        row("é", Owner::App, "É"),
        row("e\u{301}", Owner::App, "E\u{301}"),
    ];
    let inv = Inventory {
        profiles: vec![profile("P\0Q"), profile("P")],
        spaces: vec![(space("S"), profile("P\0Q")), (space("Q\0S"), profile("P"))],
    };
    let p = stage_scope(&input, &inv, &command(Scope::App, Scope::Space))
        .unwrap()
        .unwrap();
    assert_eq!(p.candidates.len(), 2);
    assert_ne!(p.candidates[0].owner, p.candidates[1].owner);
    for c in &p.candidates {
        assert_eq!(c.sources, vec![id("e\u{301}"), id("é")]);
    }
    let mut reversed = input.clone();
    reversed.reverse();
    let mut inv_reversed = inv.clone();
    inv_reversed.profiles.reverse();
    inv_reversed.spaces.reverse();
    assert_eq!(
        stage_scope(&reversed, &inv_reversed, &command(Scope::App, Scope::Space)).unwrap(),
        Some(p)
    );
}

#[test]
fn invalid_inputs_and_unimplemented_default_role_are_explicit_refusals() {
    let one = row("a", Owner::App, "a");
    let cmd = command(Scope::App, Scope::Space);
    assert_eq!(
        stage_scope(&[one.clone(), one.clone()], &empty_inventory(), &cmd),
        Err(ScopeError::DuplicateIdentity)
    );
    for inv in [
        Inventory {
            profiles: vec![profile("p"), profile("p")],
            spaces: vec![],
        },
        Inventory {
            profiles: vec![],
            spaces: vec![(space("s"), profile("p"))],
        },
        Inventory {
            profiles: vec![profile("p")],
            spaces: vec![(space("s"), profile("p")), (space("s"), profile("p"))],
        },
    ] {
        assert_eq!(
            stage_scope(std::slice::from_ref(&one), &inv, &cmd),
            Err(ScopeError::InvalidInventory)
        );
    }
    let mut invalid = one.clone();
    invalid.content.url = "https://x.test/raw space".into();
    assert_eq!(
        stage_scope(&[invalid], &empty_inventory(), &cmd),
        Err(ScopeError::InvalidUrl)
    );
    let mut default = one.clone();
    default.row.owner = Owner::Space {
        profile: profile("p"),
        space: SpaceRef::Default,
    };
    assert_eq!(
        stage_scope(&[default], &empty_inventory(), &cmd),
        Err(ScopeError::DefaultRoleRequired)
    );
    assert_eq!(
        stage_scope(&[one], &empty_inventory(), &command(Scope::App, Scope::App)).unwrap(),
        None
    );
}

#[test]
fn entering_space_scope_requires_role_planning_even_without_existing_default_aliases() {
    let one = row("a", Owner::App, "a");
    let inventory = Inventory {
        profiles: vec![profile("p")],
        spaces: vec![(space("default-space"), profile("p"))],
    };
    assert_eq!(
        stage_scope(
            std::slice::from_ref(&one),
            &inventory,
            &command(Scope::App, Scope::Space)
        ),
        Err(ScopeError::DefaultRoleRequired)
    );
    // A mere default inventory entry does not affect an unrelated target kind.
    assert!(stage_scope(&[one], &inventory, &command(Scope::App, Scope::Profile)).is_ok());
}

#[test]
fn materialized_reserved_space_matches_all_native_conversion_and_round_trip_schedules() {
    let f: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-pin-default-scope.json"
    ))
    .unwrap();
    assert!(assert_no_wide_splits(&f) > 0);
    let resolved_owner = |raw: &Value| match owner(raw) {
        Owner::Space {
            profile,
            space: SpaceRef::Space(id),
        } if id.as_str() == "default-space" => Owner::Space {
            profile,
            space: SpaceRef::Default,
        },
        other => other,
    };
    let mut checked = 0;
    for case in f["cases"].as_array().unwrap() {
        if case["input"]["mode"].as_i64().unwrap() >= 8 {
            continue;
        }
        let source = scope(case["input"]["source"].as_str().unwrap());
        let target = scope(case["input"]["target"].as_str().unwrap());
        for (before, after, source, target) in [
            (&case["before"], &case["after"], source, target),
            (&case["after"], &case["round_trip"], target, source),
        ] {
            let mut input = rows(before);
            for row in &mut input {
                if matches!(&row.row.owner, Owner::Space { space: SpaceRef::Space(s), .. } if s.as_str() == "default-space")
                {
                    let Owner::Space { profile, .. } = &row.row.owner else {
                        unreachable!()
                    };
                    row.row.owner = Owner::Space {
                        profile: profile.clone(),
                        space: SpaceRef::Default,
                    };
                }
            }
            let original = input.clone();
            let mut cmd = command(source, target);
            if case["input"]["preferred"].as_bool().unwrap() {
                cmd.preferred_profile =
                    Some(profile(case["input"]["reserved_profile"].as_str().unwrap()));
                cmd.preferred_space = Some(space("default-space"));
            }
            let plan = phi_core::pins::scope::stage_scope_with_reserved_space(
                &input,
                &inventory(before),
                &cmd,
                64 * 1024 * 1024,
            )
            .unwrap()
            .unwrap();
            assert_eq!(input, original);
            let native: Vec<_> = after["TabDataModel"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| resolved_owner(r).scope() == target)
                .collect();
            assert_eq!(plan.candidates.len(), native.len(), "{:?}", case["input"]);
            let targets: Vec<_> = plan
                .candidates
                .iter()
                .map(|c| {
                    *native
                        .iter()
                        .find(|r| resolved_owner(r) == c.owner && r["index"] == c.index)
                        .unwrap()
                })
                .collect();
            for (candidate, result) in plan.candidates.iter().zip(&targets) {
                assert_eq!(
                    candidate.lineage.as_str(),
                    result["pinLineageId"].as_str().unwrap()
                );
                assert_eq!(candidate.signature.content.title, result["title"]);
                assert_eq!(candidate.signature.content.url, result["url"]);
                assert_eq!(
                    candidate.signature.layout.as_deref(),
                    result["layout"].as_str()
                );
                let representative = before["TabDataModel"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["guid"] == candidate.sources[0].as_str())
                    .unwrap();
                for key in ["favicon", "icon", "createdDate", "overrideTitle", "source"] {
                    assert_eq!(
                        representative[key], result[key],
                        "{key}: {:?}",
                        case["input"]
                    );
                }
                let partner = match &candidate.partners[0].target {
                    Some(PartnerTarget::Candidate(i)) => targets[*i]["guid"].as_str(),
                    _ => None,
                };
                assert_eq!(partner, result["splitPartnerGuid"].as_str());
            }
            for (id, dormant) in &plan.dormant {
                let original = input.iter().find(|r| r.row.id == *id).unwrap();
                let actual = after["TabDataModel"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| {
                        resolved_owner(r) == original.row.owner && r["index"] == original.row.index
                    })
                    .unwrap();
                assert_eq!(actual["isPinnedTabDormant"], *dormant);
            }
            assert!(plan.unrepresented.is_empty());
            checked += 1;
        }
    }
    assert_eq!(checked, 96);
}

#[test]
fn reserved_space_staging_refuses_missing_or_cross_profile_default_aliases() {
    use phi_core::pins::scope::stage_scope_with_reserved_space;
    let p = profile("P");
    let mut input = row(
        "source",
        Owner::Space {
            profile: p.clone(),
            space: SpaceRef::Default,
        },
        "lineage",
    );
    let cmd = command(Scope::Space, Scope::App);
    let mut inventory = Inventory {
        profiles: vec![p.clone(), profile("Other")],
        spaces: vec![],
    };
    assert_eq!(
        stage_scope_with_reserved_space(&[input.clone()], &inventory, &cmd, 1 << 20),
        Err(ScopeError::DefaultRoleRequired)
    );
    inventory
        .spaces
        .push((space("default-space"), profile("Other")));
    assert_eq!(
        stage_scope_with_reserved_space(&[input.clone()], &inventory, &cmd, 1 << 20),
        Err(ScopeError::DefaultRoleRequired)
    );
    inventory.spaces[0].1 = p.clone();
    assert!(stage_scope_with_reserved_space(&[input.clone()], &inventory, &cmd, 1 << 20).is_ok());
    assert_eq!(
        stage_scope_with_reserved_space(&[input.clone()], &inventory, &cmd, 1),
        Err(ScopeError::Exhausted)
    );
    assert_eq!(
        stage_scope(&[input.clone()], &inventory, &cmd),
        Err(ScopeError::DefaultRoleRequired)
    );
    input.row.owner = Owner::Space {
        profile: p,
        space: SpaceRef::Space(space("default-space")),
    };
    assert_eq!(
        stage_scope_with_reserved_space(&[input], &inventory, &cmd, 1 << 20),
        Err(ScopeError::DefaultRoleRequired)
    );
}

/// Every V14 wide-split column in the reference is null outside the appended
/// wide schedules (slice 4, modes 8-10); returns how many it found.
fn assert_no_wide_splits(value: &Value) -> usize {
    match value {
        Value::Object(map)
            if map
                .get("input")
                .is_some_and(|i| i["mode"].as_i64() >= Some(8)) =>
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

/// Wider splits (slice 4): a unit of three or four rows in `owner`, members
/// named `<prefix>1..`, lineages `l1..`.
fn wide(prefix: &str, owner: Owner, size: usize) -> Vec<ScopeRow> {
    (1..=size)
        .map(|n| {
            let mut r = row(&format!("{prefix}{n}"), owner.clone(), &format!("l{n}"));
            r.row.index = n as i64;
            r.row.split_unit = Some((id(&format!("{prefix}1")), (n - 1) as u8));
            r.content.title = format!("t{n}");
            r
        })
        .collect()
}
/// (owner, lineage, (anchor lineage, slot)) of every candidate, sorted.
type Placed = (Owner, String, Option<(String, u8)>);
fn targets_of(p: &phi_core::pins::scope::ScopeStaging) -> Vec<Placed> {
    let units = unit_targets(p).unwrap();
    let mut out: Vec<_> = p
        .candidates
        .iter()
        .zip(units)
        .map(|(c, u)| {
            (
                c.owner.clone(),
                c.lineage.as_str().to_owned(),
                u.map(|u| (p.candidates[u.anchor].lineage.as_str().to_owned(), u.slot)),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn narrowing_copies_a_unit_into_every_owner_with_its_pane_order() {
    let inventory = Inventory {
        profiles: vec![profile("A"), profile("B")],
        spaces: vec![],
    };
    for size in [3, 4] {
        let input = wide("w", Owner::App, size);
        let p = stage_scope(&input, &inventory, &command(Scope::App, Scope::Profile))
            .unwrap()
            .unwrap();
        let expected: Vec<_> = ["A", "B"]
            .into_iter()
            .flat_map(|o| {
                (1..=size).map(move |n| {
                    (
                        Owner::Profile(profile(o)),
                        format!("l{n}"),
                        Some(("l1".to_owned(), (n - 1) as u8)),
                    )
                })
            })
            .collect();
        assert_eq!(targets_of(&p), expected);
        let lineages: Vec<_> = (1..=size).map(|n| format!("l{n}")).collect();
        assert!(
            p.candidates
                .iter()
                .all(|c| c.signature.pane_lineages == lineages)
        );
    }
}

#[test]
fn widening_collapses_equal_units_and_keeps_membership_variants_apart() {
    for size in [3, 4] {
        let mut input = wide("a", Owner::Profile(profile("A")), size);
        input.extend(wide("b", Owner::Profile(profile("B")), size));
        let p = stage_scope(
            &input,
            &empty_inventory(),
            &command(Scope::Profile, Scope::App),
        )
        .unwrap()
        .unwrap();
        // Equal copies across owners collapse into one unit.
        assert_eq!(p.candidates.len(), size);
        assert!(p.candidates.iter().all(|c| c.sources.len() == 2));
        let expected: Vec<_> = (1..=size)
            .map(|n| {
                (
                    Owner::App,
                    format!("l{n}"),
                    Some(("l1".to_owned(), (n - 1) as u8)),
                )
            })
            .collect();
        assert_eq!(targets_of(&p), expected);
    }
    // Two units that differ only in membership (the same first members, a
    // different third member) are different variants: both stay whole.
    let mut input = wide("a", Owner::Profile(profile("A")), 3);
    let mut other = wide("b", Owner::Profile(profile("B")), 3);
    other[2].row.lineage = PinLineage::new("l9".into()).unwrap();
    input.extend(other);
    let p = stage_scope(
        &input,
        &empty_inventory(),
        &command(Scope::Profile, Scope::App),
    )
    .unwrap()
    .unwrap();
    assert_eq!(p.candidates.len(), 6);
    let units = targets_of(&p);
    assert_eq!(units.iter().filter(|(_, _, u)| u.is_some()).count(), 6);
    // Reordering the panes is a different membership too (order-sensitive).
    let mut input = wide("a", Owner::Profile(profile("A")), 3);
    let mut other = wide("b", Owner::Profile(profile("B")), 3);
    other[1].row.split_unit = Some((id("b1"), 2));
    other[2].row.split_unit = Some((id("b1"), 1));
    input.extend(other);
    let p = stage_scope(
        &input,
        &empty_inventory(),
        &command(Scope::Profile, Scope::App),
    )
    .unwrap()
    .unwrap();
    // The anchor l1 compares equal in content but not in pane order.
    assert_eq!(p.candidates.len(), 6);
    unit_targets(&p).unwrap();
}

#[test]
fn a_unit_whose_members_merge_into_different_candidates_is_not_placed() {
    // Widening two copies of one unit where one member's content differs:
    // the other members merge, that member does not, so the merged members
    // would name two different target units.
    let mut input = wide("a", Owner::Profile(profile("A")), 3);
    let mut other = wide("b", Owner::Profile(profile("B")), 3);
    other[1].content.title = "changed".into();
    input.extend(other);
    let p = stage_scope(
        &input,
        &empty_inventory(),
        &command(Scope::Profile, Scope::App),
    )
    .unwrap()
    .unwrap();
    assert_eq!(p.candidates.len(), 4);
    assert_eq!(unit_targets(&p), Err(UnitError::Disagreeing));
    // Per candidate: only the merged members disagree; the two copies of the
    // changed member each see the other members' disagreement.
    assert!(unit_targets_each(&p).iter().all(Result::is_err));
}

#[test]
fn unit_targets_refuse_every_unplaceable_shape() {
    let input = wide("w", Owner::App, 3);
    let inventory = Inventory {
        profiles: vec![profile("A"), profile("B")],
        spaces: vec![],
    };
    let base = stage_scope(&input, &inventory, &command(Scope::App, Scope::Profile))
        .unwrap()
        .unwrap();
    assert!(unit_targets(&base).is_ok());
    let edit = |f: &dyn Fn(&mut phi_core::pins::scope::ScopeStaging)| {
        let mut p = base.clone();
        f(&mut p);
        unit_targets(&p)
    };
    let panes = |p: &mut phi_core::pins::scope::ScopeStaging, i: usize| -> Vec<PartnerTarget> {
        p.candidates[i].units[0].panes.clone().unwrap()
    };
    // A member with no candidate in the target owner.
    assert_eq!(
        edit(&|p| {
            let mut list = panes(p, 0);
            list[2] = PartnerTarget::Unresolved(id("gone"));
            p.candidates[0].units[0].panes = Some(list);
        }),
        Err(UnitError::Unplaced)
    );
    // Members collapsing into fewer than three distinct candidates.
    assert_eq!(
        edit(&|p| {
            let mut list = panes(p, 0);
            list[2] = list[1].clone();
            p.candidates[0].units[0].panes = Some(list);
        }),
        Err(UnitError::Collapsed)
    );
    // A member that would land in another owner (the copy in Profile B).
    assert_eq!(
        edit(&|p| {
            let mut list = panes(p, 0);
            list[2] = PartnerTarget::Candidate(5);
            p.candidates[0].units[0].panes = Some(list);
        }),
        Err(UnitError::CrossOwner)
    );
    // A member's own list naming another pane order than the others'.
    assert_eq!(
        edit(&|p| {
            let mut list = panes(p, 0);
            list.swap(0, 1);
            p.candidates[0].units[0].panes = Some(list);
        }),
        Err(UnitError::Disagreeing)
    );
    // Sources of one candidate disagreeing on their unit: that candidate is
    // refused itself, not only through its members.
    let mut p = base.clone();
    let mut extra = p.candidates[0].units[0].clone();
    extra.panes = None;
    p.candidates[0].units.push(extra);
    assert_eq!(unit_targets_each(&p)[0], Err(UnitError::Disagreeing));
    assert_eq!(
        edit(&|p| {
            let mut extra = p.candidates[0].units[0].clone();
            extra.panes = None;
            p.candidates[0].units.push(extra);
        }),
        Err(UnitError::Disagreeing)
    );
}

/// Wider splits (slice 4): the appended Mac schedules (574c20c4) with a split
/// of three panes in every source owner. Mode 8 (equal units) and mode 9 (units
/// that differ only in membership) give the Mac's candidates and remapped member
/// lists exactly: equal copies collapse into one unit, a narrowing copies the
/// unit into every owner with its pane order, membership variants stay apart.
/// Mode 10 (one member's copy differs, so its members merge into different
/// candidates) is a recorded difference: the Mac writes two disagreeing member
/// lists, the core refuses to place the unit (`Disagreeing`, the conversion is
/// blocked).
#[test]
fn wide_native_conversions_match_the_mac_or_block_where_its_lists_disagree() {
    let f: Value = serde_json::from_str(include_str!("fixtures/pin_scope.json")).unwrap();
    let mut checked = [0; 3];
    let mut blocked = 0;
    let mut local_differences = 0;
    for case in f["cases"].as_array().unwrap() {
        let mode = case["input"]["mode"].as_i64().unwrap();
        if mode < 8 {
            continue;
        }
        let source = scope(case["input"]["source"].as_str().unwrap());
        let target = scope(case["input"]["target"].as_str().unwrap());
        let (before, after) = (&case["before"], &case["after"]);
        let plan = stage_scope(&rows(before), &inventory(before), &command(source, target))
            .unwrap()
            .unwrap();
        let native: Vec<_> = after["TabDataModel"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| owner(r).scope() == target)
            .collect();
        assert_eq!(plan.candidates.len(), native.len(), "{:?}", case["input"]);
        let targets: Vec<_> = plan
            .candidates
            .iter()
            .map(|c| {
                *native
                    .iter()
                    .find(|r| owner(r) == c.owner && r["index"] == c.index)
                    .unwrap()
            })
            .collect();
        let units = unit_targets(&plan);
        if units.is_err() {
            // Only a widening of mode 10 merges the members apart.
            assert_eq!(units, Err(UnitError::Disagreeing), "{:?}", case["input"]);
            assert_eq!(mode, 10, "{:?}", case["input"]);
            // The Mac's target rows: two member lists of one owner share
            // members and disagree.
            let lists: Vec<_> = targets.iter().filter_map(|r| panes(r)).collect();
            assert!(lists.iter().any(|a| {
                lists
                    .iter()
                    .any(|b| a != b && a.iter().any(|m| b.contains(m)))
            }));
            blocked += 1;
            continue;
        }
        let units = units.unwrap();
        for (i, unit) in units.iter().enumerate() {
            let Some(unit) = unit else {
                // A solo (the dormant backup of a Space source) has no list.
                assert_eq!(panes(targets[i]), None, "{:?}", case["input"]);
                continue;
            };
            let members: Vec<String> = units
                .iter()
                .enumerate()
                .filter(|(_, u)| u.is_some_and(|u| u.anchor == unit.anchor))
                .map(|(j, u)| {
                    (
                        u.unwrap().slot,
                        targets[j]["guid"].as_str().unwrap().to_owned(),
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_values()
                .collect();
            assert_eq!(panes(targets[i]).unwrap(), members, "{:?}", case["input"]);
            assert_eq!(
                plan.candidates[i].signature.pane_lineages.len(),
                3,
                "{:?}",
                case["input"]
            );
        }
        // Membership variants of one lineage in one owner: a local difference
        // for the wire-visible allocation (the core asks an explicit case).
        let widening = matches!(
            (source, target),
            (Scope::Profile, Scope::App) | (Scope::Space, _)
        );
        let local_difference = phi_core::pins::scope::allocation::plan(&rows(before), &plan)
            == Err(phi_core::pins::scope::allocation::Error::LocalDifference);
        assert_eq!(
            local_difference,
            mode == 9 && widening,
            "{:?}",
            case["input"]
        );
        local_differences += usize::from(local_difference);
        checked[(mode - 8) as usize] += 1;
    }
    // Mode 10 merges apart only where owner 1 widens into owner 0's target:
    // profile -> app, space -> app and space -> profile.
    assert_eq!((checked, blocked, local_differences), ([6, 6, 3], 3, 3));
}

/// Slice 4b (owner decisions of 2026-11-19, "和旧版完全一致：各自保留"): under the
/// merge rule of kind-31 v23 a widening keeps apart exactly the copies that
/// the Mac keeps apart and refuses nothing for them.
///
/// - Mode 4 (a pair whose layout differs in one owner) and mode 9 (a unit of
///   three whose third member has another lineage in one owner): the core's
///   candidates are the Mac's target rows. Old (slice 4): a `LocalDifference`
///   that the strict plan refused. New: every candidate is a variant; the
///   first keeps the lineage and the second gets a derived lineage, where the
///   Mac keeps one lineage on both rows (its A11 relineage remints it at the
///   next round). Every unit of mode 9 is placed with the Mac's member list.
/// - Mode 10 (one member's copy differs in content): the Mac writes two member
///   lists that share members. Old: `UnitError::Disagreeing`, blocked. New:
///   the core places the list that its members agree on (the representative
///   source's) and leaves the differing copy a solo; every other row equals the
///   Mac's list.
#[test]
fn the_merge_rule_keeps_apart_what_the_mac_keeps_apart() {
    use phi_core::pins::scope::{
        allocation::{self, OrdinalOrder, VariantRule},
        dissolved_units, unit_targets_resolved,
    };
    let f: Value = serde_json::from_str(include_str!("fixtures/pin_scope.json")).unwrap();
    let mut seen = std::collections::BTreeMap::new();
    for (n, case) in f["cases"].as_array().unwrap().iter().enumerate() {
        let mode = case["input"]["mode"].as_i64().unwrap();
        let source = scope(case["input"]["source"].as_str().unwrap());
        let target = scope(case["input"]["target"].as_str().unwrap());
        let widening = matches!(
            (source, target),
            (Scope::Profile, Scope::App) | (Scope::Space, _)
        );
        let (before, after) = (&case["before"], &case["after"]);
        let plan = stage_scope(&rows(before), &inventory(before), &command(source, target))
            .unwrap()
            .unwrap();
        let merged = allocation::plan_ordered_by(
            &rows(before),
            &plan,
            OrdinalOrder::Legacy,
            &Default::default(),
            VariantRule::Merge,
        );
        if !matches!(mode, 4 | 9 | 10) || !widening {
            // Elsewhere the merge rule allocates as the wire rule does.
            assert_eq!(merged, allocation::plan(&rows(before), &plan), "case {n}");
            continue;
        }
        // The wire rule refuses these widenings of modes 4 and 9; the merge
        // rule refuses none.
        assert_eq!(
            allocation::plan(&rows(before), &plan).err(),
            (mode != 10).then_some(allocation::Error::LocalDifference),
            "case {n}"
        );
        let allocations = merged.unwrap_or_else(|e| panic!("case {n}: {e:?}"));
        let native: Vec<_> = after["TabDataModel"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| owner(r).scope() == target)
            .collect();
        assert_eq!(plan.candidates.len(), native.len(), "case {n}");
        let targets: Vec<_> = plan
            .candidates
            .iter()
            .map(|c| {
                *native
                    .iter()
                    .find(|r| owner(r) == c.owner && r["index"] == c.index)
                    .unwrap()
            })
            .collect();
        // The Mac keeps one lineage on two rows of one owner; the core gives
        // the second a derived lineage. The bases are the Mac's lineages, row
        // for row, and every target identity is distinct.
        let mut mac: Vec<_> = native
            .iter()
            .map(|r| {
                (
                    format!("{:?}", owner(r)),
                    r["pinLineageId"].as_str().unwrap().to_lowercase(),
                )
            })
            .collect();
        let mut bases: Vec<_> = allocations
            .iter()
            .map(|a| (format!("{:?}", a.owner), a.base.as_str().to_lowercase()))
            .collect();
        mac.sort();
        bases.sort();
        assert_eq!(bases, mac, "case {n}");
        let identities: BTreeSet<_> = allocations
            .iter()
            .map(|a| (format!("{:?}", a.owner), a.target.as_str().to_lowercase()))
            .collect();
        assert_eq!(identities.len(), allocations.len(), "case {n}");
        let derived = allocations.iter().filter(|a| a.ordinal > 0).count();
        let units = unit_targets_resolved(&plan);
        let dissolved = dissolved_units(&plan, &units);
        let mut solos = 0;
        for (i, unit) in units.iter().enumerate() {
            let members = |anchor: usize| -> Vec<String> {
                units
                    .iter()
                    .enumerate()
                    .filter(|(_, u)| u.is_some_and(|u| u.anchor == anchor))
                    .map(|(j, u)| {
                        (
                            u.unwrap().slot,
                            targets[j]["guid"].as_str().unwrap().to_owned(),
                        )
                    })
                    .collect::<std::collections::BTreeMap<_, _>>()
                    .into_values()
                    .collect()
            };
            match unit {
                Some(unit) => {
                    assert_eq!(panes(targets[i]).unwrap(), members(unit.anchor), "case {n}")
                }
                None if dissolved[i] => {
                    // Only mode 10: the Mac's list of this row shares
                    // members with the list that the core placed.
                    assert_eq!(mode, 10, "case {n}");
                    let mac = panes(targets[i]).unwrap();
                    let placed: Vec<String> = units
                        .iter()
                        .flatten()
                        .map(|u| members(u.anchor))
                        .find(|m| m.iter().any(|g| mac.contains(g)))
                        .unwrap();
                    assert_ne!(mac, placed, "case {n}");
                    solos += 1;
                }
                None => assert_eq!(panes(targets[i]), None, "case {n}"),
            }
        }
        *seen.entry(mode).or_insert((0, 0, 0)) = {
            let (c, d, s) = seen.get(&mode).copied().unwrap_or((0, 0, 0));
            (c + 1, d + derived, s + solos)
        };
    }
    // Per mode: widening cases, derived lineages, dissolved copies. Mode 4:
    // 40, 41, 72, 73, 88, 89; mode 9: 103, 109, 112; mode 10: 104, 110, 113.
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [(4, (6, 12, 0)), (9, (3, 7, 0)), (10, (3, 4, 3))]
    );
}

/// Slice 4b (kind-31 v23): the wire class that the Store derives from each
/// copy's synced payload joins the staging key. Copies with equal classes
/// merge; a different class keeps a copy apart like a content variant, and a
/// pair carries its partner's class, so both sides of a pair split alike. An
/// empty class (every earlier rule) changes nothing.
#[test]
fn copies_with_different_wire_classes_stay_apart() {
    let inventory = Inventory {
        profiles: vec![profile("P"), profile("Q")],
        spaces: vec![],
    };
    let stage = |classes: [&[u8]; 4]| {
        let mut rows = vec![
            row("a", Owner::Profile(profile("P")), "a"),
            row("b", Owner::Profile(profile("P")), "b"),
            row("c", Owner::Profile(profile("Q")), "a"),
            row("d", Owner::Profile(profile("Q")), "b"),
        ];
        for (r, (partner, class)) in rows.iter_mut().zip([
            ("b", classes[0]),
            ("a", classes[1]),
            ("d", classes[2]),
            ("c", classes[3]),
        ]) {
            r.row.split_partner = Some(id(partner));
            r.row.index = i64::from(matches!(r.row.id.as_str(), "b" | "d"));
            r.wire_class = class.to_vec();
        }
        stage_scope(&rows, &inventory, &command(Scope::Profile, Scope::App))
            .unwrap()
            .unwrap()
            .candidates
            .iter()
            .map(|c| {
                c.sources
                    .iter()
                    .map(|s| s.as_str().to_owned())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        stage([b"", b"", b"", b""]),
        [vec!["a", "c"], vec!["b", "d"]]
    );
    assert_eq!(
        stage([b"x", b"y", b"x", b"y"]),
        [vec!["a", "c"], vec!["b", "d"]]
    );
    // Only `c` differs, yet its partner `d` splits too (it carries `c`'s class).
    assert_eq!(
        stage([b"x", b"y", b"z", b"y"]),
        [vec!["a"], vec!["b"], vec!["c"], vec!["d"]]
    );
}
