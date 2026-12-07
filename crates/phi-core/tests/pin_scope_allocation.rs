use phi_core::{
    ids::{Generation, LocalProfileId, LocalTabId, PinLineage},
    pins::{
        Owner, Row, Scope,
        scope::{ChangeScope, ContentSignature, Inventory, ScopeRow, allocation, stage_scope},
    },
};
fn row(id: &str, profile: &str, lineage: &str, title: &str) -> ScopeRow {
    ScopeRow {
        row: Row {
            id: LocalTabId::new(id.into()).unwrap(),
            lineage: PinLineage::new(lineage.into()).unwrap(),
            owner: Owner::Profile(LocalProfileId::new(profile.into()).unwrap()),
            index: 0,
            dormant: false,
            split_partner: None,
            split_unit: None,
            rank: None,
        },
        content: ContentSignature {
            title: title.into(),
            url: "https://pin.test/".into(),
        },
        layout: None,
        wire_class: Vec::new(),
    }
}
fn staged(rows: &[ScopeRow]) -> phi_core::pins::scope::ScopeStaging {
    stage_scope(
        rows,
        &Inventory {
            profiles: vec![
                LocalProfileId::new("A".into()).unwrap(),
                LocalProfileId::new("B".into()).unwrap(),
            ],
            spaces: vec![],
        },
        &ChangeScope {
            source: Scope::Profile,
            target: Scope::App,
            generation: Generation::new(3).unwrap(),
            preferred_profile: None,
            preferred_space: None,
        },
    )
    .unwrap()
    .unwrap()
}
#[test]
fn offline_local_variants_have_finite_replayable_identity_and_original_provenance() {
    let rows = vec![
        row("a", "A", "seed", "first"),
        row("b", "B", "seed", "second"),
    ];
    let stage = staged(&rows);
    let plan = allocation::plan(&rows, &stage).unwrap();
    assert_eq!(plan.len(), 2);
    assert_eq!(plan[0].ordinal, 0);
    assert_eq!(plan[0].target.as_str(), "seed");
    assert_eq!(plan[1].ordinal, 1);
    assert_eq!(
        plan[1].target.as_str(),
        "9baed3e3-a5c8-e822-b1bf-699d4dfc98bd"
    );
    assert_eq!(plan[1].source, rows[1].row.id);
    assert_eq!(plan[1].source_owner, rows[1].row.owner);
    assert_eq!(plan[1].source_lineage, rows[1].row.lineage);
    assert_eq!(plan[1].owner, Owner::App);
    assert_eq!(plan[1].base.as_str(), "seed");
    assert_eq!(plan[1].rule_version, 1);
    let reversed = rows.into_iter().rev().collect::<Vec<_>>();
    assert_eq!(
        plan,
        allocation::plan(&reversed, &staged(&reversed)).unwrap()
    );
}
#[test]
fn scope_layout_difference_is_not_another_a11_variant() {
    let mut rows = vec![row("a", "A", "seed", "same"), row("b", "B", "seed", "same")];
    rows[0].layout = Some("vertical".into());
    rows[1].layout = Some("horizontal".into());
    assert_eq!(
        allocation::plan(&rows, &staged(&rows)),
        Err(allocation::Error::LocalDifference)
    );
}
#[test]
fn occupied_derived_identity_is_not_retried_at_another_ordinal() {
    let mut rows = vec![
        row("a", "A", "seed", "first"),
        row("b", "B", "seed", "second"),
    ];
    let mut backup = row(
        "backup",
        "A",
        "9baed3e3-a5c8-e822-b1bf-699d4dfc98bd",
        "old backup",
    );
    backup.row.owner = Owner::App;
    rows.push(backup);
    assert_eq!(
        allocation::plan(&rows, &staged(&rows)),
        Err(allocation::Error::OccupiedIdentity)
    );
    rows[2].row.owner = Owner::Profile(LocalProfileId::new("A".into()).unwrap());
    assert_eq!(
        allocation::plan(&rows, &staged(&rows)),
        Err(allocation::Error::OccupiedIdentity)
    );
}
#[test]
fn normalized_aliases_and_invented_staging_do_not_get_new_identity() {
    let rows = vec![
        row("a", "A", "SEED", "first"),
        row("b", "B", "seed", "second"),
    ];
    assert_eq!(
        allocation::plan(&rows, &staged(&rows)),
        Err(allocation::Error::Alias)
    );
    let mut stage = staged(&rows);
    stage.candidates[0].sources[0] = LocalTabId::new("absent".into()).unwrap();
    assert_eq!(
        allocation::plan(&rows, &stage),
        Err(allocation::Error::InvalidStaging)
    );
}

#[test]
fn equal_derived_lineages_under_distinct_offline_owners_do_not_collide() {
    use phi_core::{commands::SpaceRef, ids::LocalSpaceId};
    let mut rows = Vec::new();
    let mut inventory = Inventory {
        profiles: vec![],
        spaces: vec![],
    };
    for profile in ["A", "B"] {
        let p = LocalProfileId::new(profile.into()).unwrap();
        inventory.profiles.push(p.clone());
        for (i, title) in ["first", "second"].iter().enumerate() {
            let id = format!("{profile}-{i}");
            let space = LocalSpaceId::new(id.clone()).unwrap();
            let mut r = row(&id, profile, "seed", title);
            r.row.owner = Owner::Space {
                profile: p.clone(),
                space: SpaceRef::Space(space.clone()),
            };
            inventory.spaces.push((space, p.clone()));
            rows.push(r);
        }
    }
    let stage = stage_scope(
        &rows,
        &inventory,
        &ChangeScope {
            source: Scope::Space,
            target: Scope::Profile,
            generation: Generation::new(3).unwrap(),
            preferred_profile: None,
            preferred_space: None,
        },
    )
    .unwrap()
    .unwrap();
    let result = allocation::plan(&rows, &stage).unwrap();
    assert_eq!(result.len(), 4);
    assert_eq!(result[0].ordinal, 0);
    assert_eq!(result[2].ordinal, 0);
    assert_eq!(result[1].ordinal, 1);
    assert_eq!(result[3].ordinal, 1);
    assert_eq!(result[1].target, result[3].target);
    assert_ne!(result[1].owner, result[3].owner);
}

#[test]
fn scope_staging_checks_its_budget_before_retaining_fanout_or_member_evidence() {
    use phi_core::pins::scope::{ScopeError, stage_scope_bounded};
    let rows = vec![row("a", "A", "seed", "content")];
    let inv = Inventory {
        profiles: (0..100)
            .map(|i| LocalProfileId::new(format!("p{i}")).unwrap())
            .collect(),
        spaces: vec![],
    };
    let mut rows = rows;
    rows[0].row.owner = Owner::App;
    let command = ChangeScope {
        source: Scope::App,
        target: Scope::Profile,
        generation: Generation::new(3).unwrap(),
        preferred_profile: None,
        preferred_space: None,
    };
    assert_eq!(
        stage_scope_bounded(&rows, &inv, &command, 16_000),
        Err(ScopeError::Exhausted)
    );
    assert_eq!(
        stage_scope_bounded(&rows, &inv, &command, 1 << 20).unwrap(),
        stage_scope(&rows, &inv, &command).unwrap()
    );
    let rows = (0..100)
        .map(|i| row(&format!("row{i}"), &format!("p{i}"), "seed", "same"))
        .collect::<Vec<_>>();
    let command = ChangeScope {
        source: Scope::Profile,
        target: Scope::App,
        ..command
    };
    // The visible result is only one candidate, but every source ID/reference
    // still consumes retained evidence. Collapsing must not evade the budget.
    assert_eq!(
        stage_scope_bounded(&rows, &inv, &command, 25_000),
        Err(ScopeError::Exhausted)
    );
}

#[test]
fn large_distinct_groups_and_one_large_variant_group_use_the_same_finite_rules() {
    use phi_core::pins::scope::stage_scope_bounded;
    for one_group in [false, true] {
        let mut inv = Inventory {
            profiles: vec![],
            spaces: vec![],
        };
        let mut rows = Vec::new();
        for i in 0..5000 {
            let p = format!("p{i:04}");
            inv.profiles.push(LocalProfileId::new(p.clone()).unwrap());
            rows.push(row(
                &format!("r{i:04}"),
                &p,
                &if one_group {
                    "seed".to_string()
                } else {
                    format!("seed-{i:04}")
                },
                &format!("title-{i:04}"),
            ));
        }
        let command = ChangeScope {
            source: Scope::Profile,
            target: Scope::App,
            generation: Generation::new(3).unwrap(),
            preferred_profile: None,
            preferred_space: None,
        };
        let staged = stage_scope_bounded(&rows, &inv, &command, 32 * 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(staged.candidates.len(), 5000);
        let allocated = allocation::plan(&rows, &staged).unwrap();
        assert_eq!(allocated.len(), 5000);
        for (i, a) in allocated.iter().enumerate() {
            assert_eq!(a.ordinal, if one_group { i as u64 } else { 0 });
            assert_eq!(a.source, rows[i].row.id);
        }
    }
}

#[test]
fn local_scope_diagnostic_keeps_all_layout_variants_at_one_native_ordinal() {
    let mut rows = vec![
        row("a", "A", "seed", "same"),
        row("b", "B", "seed", "same"),
        row("c", "B", "seed", "different"),
    ];
    rows[0].layout = Some("vertical".into());
    rows[1].layout = Some("horizontal".into());
    rows[2].row.index = 1;
    let stage = staged(&rows);
    let proposals = allocation::diagnose(&rows, &stage).unwrap();
    assert_eq!(proposals.len(), 2);
    let grouped = proposals.iter().find(|p| p.members.len() == 2).unwrap();
    assert_eq!(grouped.allocation.ordinal, 0);
    assert_eq!(grouped.allocation.target.as_str(), "seed");
    assert_eq!(
        grouped.reasons,
        [allocation::Reason::LocalDifference].into()
    );
    let mut sources = grouped
        .members
        .iter()
        .flat_map(|i| stage.candidates[*i as usize].sources.clone())
        .collect::<Vec<_>>();
    sources.sort();
    assert_eq!(
        sources,
        vec![rows[0].row.id.clone(), rows[1].row.id.clone()]
    );
    let derived = proposals.iter().find(|p| p.members.len() == 1).unwrap();
    assert_eq!(derived.allocation.source, rows[2].row.id);
    assert_eq!(derived.allocation.ordinal, 1);
    assert_eq!(
        derived.allocation.target.as_str(),
        "9baed3e3-a5c8-e822-b1bf-699d4dfc98bd"
    );
    assert!(derived.reasons.is_empty());
    assert_eq!(
        allocation::plan(&rows, &stage),
        Err(allocation::Error::LocalDifference)
    );
    rows.reverse();
    assert_eq!(
        allocation::diagnose(&rows, &staged(&rows)).unwrap(),
        proposals
    );
}

#[test]
fn scope_diagnostic_uses_native_a11_equivalence_without_discarding_exact_membership() {
    let mut rows = vec![
        row("a", "A", "seed", "\u{e9}"),
        row("b", "B", "seed", "e\u{301}"),
    ];
    rows[0].layout = Some("vertical".into());
    rows[1].layout = Some("horizontal".into());
    // Physical staging retains the layouts and exact source titles. A11 uses
    // canonical String equivalence, so there is still only one finite identity.
    let stage = staged(&rows);
    assert_eq!(stage.candidates.len(), 2);
    let proposals = allocation::diagnose(&rows, &stage).unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].members, vec![0, 1]);
    assert_eq!(proposals[0].allocation.ordinal, 0);
    assert_eq!(
        proposals[0].reasons,
        [allocation::Reason::LocalDifference].into()
    );
    assert_eq!(
        allocation::plan(&rows, &stage),
        Err(allocation::Error::LocalDifference)
    );
    assert_eq!(stage.candidates[0].sources, vec![rows[0].row.id.clone()]);
    assert_eq!(stage.candidates[1].sources, vec![rows[1].row.id.clone()]);
    assert_ne!(rows[0].content.title, rows[1].content.title);
}

#[test]
fn scope_diagnostic_retains_alias_and_occupied_targets_without_probing_a_new_ordinal() {
    let rows = vec![
        row("a", "A", "SEED", "first"),
        row("b", "B", "seed", "second"),
    ];
    let proposals = allocation::diagnose(&rows, &staged(&rows)).unwrap();
    assert!(
        proposals
            .iter()
            .all(|p| p.reasons.contains(&allocation::Reason::Alias))
    );
    assert_eq!(
        allocation::plan(&rows, &staged(&rows)),
        Err(allocation::Error::Alias)
    );
    let mut rows = vec![
        row("a", "A", "seed", "first"),
        row("b", "B", "seed", "second"),
    ];
    let mut backup = row(
        "backup",
        "A",
        "9baed3e3-a5c8-e822-b1bf-699d4dfc98bd",
        "old backup",
    );
    backup.row.owner = Owner::App;
    rows.push(backup);
    let proposals = allocation::diagnose(&rows, &staged(&rows)).unwrap();
    let occupied = proposals
        .iter()
        .find(|p| p.allocation.ordinal == 1)
        .unwrap();
    assert_eq!(occupied.allocation.target, rows[2].row.lineage);
    assert!(
        occupied
            .reasons
            .contains(&allocation::Reason::OccupiedIdentity)
    );
    assert_eq!(
        allocation::plan(&rows, &staged(&rows)),
        Err(allocation::Error::OccupiedIdentity)
    );
}

#[test]
fn scope_diagnostic_covers_every_candidate_and_keeps_unmapped_local_owners_typed() {
    let mut rows = vec![
        row("a", "A", "seed", "first"),
        row("b", "A", "seed", "second"),
    ];
    for r in &mut rows {
        r.row.owner = Owner::App;
    }
    rows[1].row.index = 1;
    // This local profile name is deliberately also the native App owner tag.
    // With no mapping, it must remain a local Profile, never a synthetic key.
    let inv = Inventory {
        profiles: vec![
            LocalProfileId::new("app".into()).unwrap(),
            LocalProfileId::new("offline".into()).unwrap(),
        ],
        spaces: vec![],
    };
    let stage = stage_scope(
        &rows,
        &inv,
        &ChangeScope {
            source: Scope::App,
            target: Scope::Profile,
            generation: Generation::new(3).unwrap(),
            preferred_profile: None,
            preferred_space: None,
        },
    )
    .unwrap()
    .unwrap();
    let proposals = allocation::diagnose(&rows, &stage).unwrap();
    let mut members = proposals
        .iter()
        .flat_map(|p| p.members.clone())
        .collect::<Vec<_>>();
    members.sort();
    assert_eq!(
        members,
        (0..stage.candidates.len() as u64).collect::<Vec<_>>()
    );
    assert!(
        proposals
            .iter()
            .all(|p| p.reasons.is_empty() && matches!(p.allocation.owner, Owner::Profile(_)))
    );
    assert_eq!(
        proposals
            .iter()
            .filter(|p| p.allocation.ordinal == 1)
            .count(),
        2
    );
    assert_eq!(
        allocation::plan(&rows, &stage).unwrap(),
        proposals
            .into_iter()
            .map(|p| p.allocation)
            .collect::<Vec<_>>()
    );
    let mut invalid = stage.clone();
    invalid.candidates[0].sources[0] = LocalTabId::new("missing".into()).unwrap();
    assert_eq!(
        allocation::diagnose(&rows, &invalid),
        Err(allocation::Error::InvalidStaging)
    );
    invalid = stage;
    invalid.unrepresented.push(rows[0].row.id.clone());
    assert_eq!(
        allocation::diagnose(&rows, &invalid),
        Err(allocation::Error::InvalidStaging)
    );
}

// A27 replica-independent ordinal order (`OrdinalOrder::OwnerIdentity`).
mod owner_identity {
    use super::*;
    use allocation::{BoundOwners, OrdinalOrder, SourceRank};
    use phi_core::{commands::SpaceRef, ids::LocalSpaceId};

    fn profile(id: &str) -> Owner {
        Owner::Profile(LocalProfileId::new(id.into()).unwrap())
    }
    fn space(profile: &str, space: &str) -> Owner {
        Owner::Space {
            profile: LocalProfileId::new(profile.into()).unwrap(),
            space: SpaceRef::Space(LocalSpaceId::new(space.into()).unwrap()),
        }
    }
    fn profiles(ids: &[&str]) -> Inventory {
        Inventory {
            profiles: ids
                .iter()
                .map(|p| LocalProfileId::new((*p).into()).unwrap())
                .collect(),
            spaces: vec![],
        }
    }
    fn to_app(
        rows: &[ScopeRow],
        inventory: &Inventory,
        preferred: Option<&str>,
    ) -> phi_core::pins::scope::ScopeStaging {
        stage_scope(
            rows,
            inventory,
            &ChangeScope {
                source: Scope::Profile,
                target: Scope::App,
                generation: Generation::new(3).unwrap(),
                preferred_profile: preferred.map(|p| LocalProfileId::new(p.into()).unwrap()),
                preferred_space: None,
            },
        )
        .unwrap()
        .unwrap()
    }
    /// Title of the ordinal-zero allocation of lineage `seed`.
    fn zero(
        rows: &[ScopeRow],
        stage: &phi_core::pins::scope::ScopeStaging,
        order: OrdinalOrder,
        bound: &BoundOwners,
    ) -> String {
        let plan = allocation::plan_ordered(rows, stage, order, bound).unwrap();
        let a = plan.iter().find(|a| a.ordinal == 0).unwrap();
        stage.candidates[a.candidate as usize]
            .signature
            .content
            .title
            .clone()
    }

    #[test]
    fn source_rank_classes_bound_unbound_and_dormant_backup() {
        let bound = BoundOwners::from([(profile("A"), b"uuid-a".to_vec())]);
        let a = row("a", "A", "seed", "x");
        let b = row("b", "B", "seed", "x");
        assert_eq!(
            allocation::source_rank(&a, Scope::Profile, &bound),
            SourceRank {
                class: 0,
                key: b"uuid-a".to_vec()
            }
        );
        // Unbound live owner: canonical local key (kind byte, local ID).
        let unbound = allocation::source_rank(&b, Scope::Profile, &bound);
        assert_eq!(unbound.class, 1);
        assert_eq!(unbound.key[1..], *b"B");
        // A dormant Profile backup row of a Space-source conversion is class 2
        // even when its Profile is bound; a bound class beats it.
        let mut backup = row("c", "A", "seed", "x");
        backup.row.dormant = true;
        assert_eq!(
            allocation::source_rank(&backup, Scope::Space, &bound).class,
            2
        );
        assert!(
            allocation::source_rank(&a, Scope::Profile, &bound)
                < allocation::source_rank(&b, Scope::Profile, &bound)
        );
        assert!(unbound < allocation::source_rank(&backup, Scope::Space, &bound));
    }

    #[test]
    fn bound_owner_identity_wins_ordinal_zero_regardless_of_local_ids_and_preference() {
        let rows = vec![
            row("a", "A", "seed", "from A"),
            row("b", "B", "seed", "from B"),
        ];
        let inventory = profiles(&["A", "B"]);
        // B's account identity sorts first, although its local ID sorts last.
        let bound = BoundOwners::from([
            (profile("A"), b"uuid-z".to_vec()),
            (profile("B"), b"uuid-a".to_vec()),
        ]);
        for preferred in [None, Some("A"), Some("B")] {
            let stage = to_app(&rows, &inventory, preferred);
            assert_eq!(
                zero(&rows, &stage, OrdinalOrder::OwnerIdentity, &bound),
                "from B"
            );
        }
        // The legacy order follows display order: local IDs, then preference.
        assert_eq!(
            zero(
                &rows,
                &to_app(&rows, &inventory, None),
                OrdinalOrder::Legacy,
                &bound
            ),
            "from A"
        );
        assert_eq!(
            zero(
                &rows,
                &to_app(&rows, &inventory, Some("B")),
                OrdinalOrder::Legacy,
                &bound
            ),
            "from B"
        );
        // An unbound owner never precedes a bound one.
        let only_a = BoundOwners::from([(profile("A"), b"uuid-z".to_vec())]);
        let stage = to_app(&rows, &inventory, Some("B"));
        assert_eq!(
            zero(&rows, &stage, OrdinalOrder::OwnerIdentity, &only_a),
            "from A"
        );
    }

    #[test]
    fn merged_candidate_ranks_by_the_minimum_over_all_its_sources() {
        // "x" appears in A and C (one merged candidate, first source A); "y"
        // in B. C's identity is the smallest, so "x" wins although its first
        // source (A) ranks after B.
        let rows = vec![
            row("a", "A", "seed", "x"),
            row("b", "B", "seed", "y"),
            row("c", "C", "seed", "x"),
        ];
        let inventory = profiles(&["A", "B", "C"]);
        let bound = BoundOwners::from([
            (profile("A"), b"uuid-m".to_vec()),
            (profile("B"), b"uuid-k".to_vec()),
            (profile("C"), b"uuid-a".to_vec()),
        ]);
        let stage = to_app(&rows, &inventory, None);
        assert_eq!(stage.candidates.len(), 2);
        let merged = stage
            .candidates
            .iter()
            .find(|c| c.sources.len() == 2)
            .unwrap();
        assert_eq!(merged.sources[0].as_str(), "a");
        assert_eq!(
            zero(&rows, &stage, OrdinalOrder::OwnerIdentity, &bound),
            "x"
        );
        // Without C's identity the first-source owner order would pick "y".
        let without_c = BoundOwners::from([
            (profile("A"), b"uuid-m".to_vec()),
            (profile("B"), b"uuid-k".to_vec()),
        ]);
        assert_eq!(
            zero(&rows, &stage, OrdinalOrder::OwnerIdentity, &without_c),
            "y"
        );
    }

    #[test]
    fn default_space_per_profile_ties_break_on_the_profile_identity() {
        // Both Spaces have the reserved default wire name; the key's Profile
        // part orders them. Local IDs and preference point the other way.
        let mut rows = Vec::new();
        let mut inventory = profiles(&["P1", "P2"]);
        for (p, title) in [("P1", "from P1"), ("P2", "from P2")] {
            let id = format!("{p}-default");
            let mut r = row(&id, p, "seed", title);
            r.row.owner = space(p, &id);
            inventory.spaces.push((
                LocalSpaceId::new(id).unwrap(),
                LocalProfileId::new(p.into()).unwrap(),
            ));
            rows.push(r);
        }
        let key = |profile: &str| {
            let mut k = profile.as_bytes().to_vec();
            k.push(0);
            k.extend(b"default-space");
            k
        };
        let bound = BoundOwners::from([
            (space("P1", "P1-default"), key("uuid-2")),
            (space("P2", "P2-default"), key("uuid-1")),
        ]);
        for preferred in [None, Some("P1-default")] {
            let stage = stage_scope(
                &rows,
                &inventory,
                &ChangeScope {
                    source: Scope::Space,
                    target: Scope::App,
                    generation: Generation::new(3).unwrap(),
                    preferred_profile: None,
                    preferred_space: preferred.map(|s| LocalSpaceId::new(s.into()).unwrap()),
                },
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                zero(&rows, &stage, OrdinalOrder::OwnerIdentity, &bound),
                "from P2"
            );
        }
    }

    #[test]
    fn positions_are_a_total_order_independent_of_input_order() {
        let mut rows = Vec::new();
        let ids = ["A", "B", "C", "D"];
        for (i, p) in ids.iter().enumerate() {
            rows.push(row(&format!("{p}0"), p, "seed", &format!("t{i}")));
            rows.push(row(&format!("{p}1"), p, &format!("other-{p}"), "o"));
        }
        let inventory = profiles(&ids);
        // Two bound (in reverse local order), two unbound.
        let bound = BoundOwners::from([
            (profile("C"), b"uuid-1".to_vec()),
            (profile("A"), b"uuid-2".to_vec()),
        ]);
        let titles = |rows: &[ScopeRow]| {
            let stage = to_app(rows, &inventory, Some("D"));
            let positions =
                allocation::positions(rows, &stage, OrdinalOrder::OwnerIdentity, &bound).unwrap();
            let mut seen = positions.clone();
            seen.sort();
            assert_eq!(seen, (0..stage.candidates.len() as u64).collect::<Vec<_>>());
            let plan = allocation::plan_ordered(rows, &stage, OrdinalOrder::OwnerIdentity, &bound)
                .unwrap();
            let mut seed: Vec<_> = plan
                .iter()
                .filter(|a| a.base.as_str() == "seed")
                .map(|a| (a.ordinal, a.source.as_str().to_owned()))
                .collect();
            seed.sort();
            seed
        };
        let forward = titles(&rows);
        // Bound C, bound A, then unbound B and D by local key.
        assert_eq!(
            forward,
            vec![
                (0, "C0".into()),
                (1, "A0".into()),
                (2, "B0".into()),
                (3, "D0".into())
            ]
        );
        let reversed: Vec<_> = rows.iter().rev().cloned().collect();
        assert_eq!(titles(&reversed), forward);
    }
}
