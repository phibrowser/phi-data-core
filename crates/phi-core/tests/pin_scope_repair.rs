use phi_core::{
    ids::{
        Generation, LocalProfileId, LocalTabId, OperationId, PinLineage, StoreId, StoreRevision,
    },
    pins::{
        Owner, Row, Scope,
        scope::{
            ChangeScope, ContentSignature, Inventory, ScopeRow, ScopeStaging,
            repair::{self, Action, Choice, Contribution, Decision, Error},
            stage_scope,
        },
    },
};
fn id(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
fn row(name: &str, owner: Owner, lineage: &str, index: i64) -> ScopeRow {
    ScopeRow {
        row: Row {
            id: LocalTabId::new(name.into()).unwrap(),
            owner,
            lineage: PinLineage::new(lineage.into()).unwrap(),
            index,
            dormant: false,
            split_partner: None,
            split_unit: None,
            rank: None,
        },
        content: ContentSignature {
            title: "same".into(),
            url: "https://pin.test/".into(),
        },
        layout: None,
        wire_class: Vec::new(),
    }
}
fn profile(name: &str) -> Owner {
    Owner::Profile(LocalProfileId::new(name.into()).unwrap())
}
fn stage(rows: &[ScopeRow], source: Scope, target: Scope) -> ScopeStaging {
    stage_scope(
        rows,
        &Inventory {
            profiles: vec![
                LocalProfileId::new("app".into()).unwrap(),
                LocalProfileId::new("offline".into()).unwrap(),
            ],
            spaces: vec![],
        },
        &ChangeScope {
            source,
            target,
            generation: Generation::new(3).unwrap(),
            preferred_profile: None,
            preferred_space: None,
        },
    )
    .unwrap()
    .unwrap()
}
fn decision(rows: &[ScopeRow], stage: &ScopeStaging, members: &[u64]) -> Decision {
    Decision {
        case: id(2),
        evidence_digest: [7; 32],
        generation: stage.generation,
        sources: rows
            .iter()
            .map(|r| (r.row.id.clone(), StoreRevision::new(8).unwrap()))
            .collect(),
        choices: members
            .iter()
            .flat_map(|i| {
                stage.candidates[*i as usize]
                    .sources
                    .iter()
                    .map(move |source| Choice {
                        contribution: Contribution {
                            candidate: *i,
                            source: source.clone(),
                        },
                        action: Action::KeepNew { partner: None },
                    })
            })
            .collect(),
    }
}
fn run(
    rows: &[ScopeRow],
    stage: &ScopeStaging,
    members: &[u64],
    decision: &Decision,
    occupied_rows: &[LocalTabId],
    identities: &[repair::LocalIdentity],
) -> Result<repair::Plan, Error> {
    let sources = rows
        .iter()
        .map(|r| (r.row.id.clone(), StoreRevision::new(8).unwrap()))
        .collect::<Vec<_>>();
    repair::plan(
        StoreId::from_bytes([1; 16]),
        id(5),
        repair::Case {
            id: id(2),
            evidence_digest: [7; 32],
            transition: id(4),
            rows,
            staging: stage,
            members,
            retained_targets: &[],
            source_revisions: &sources,
        },
        decision,
        occupied_rows,
        identities,
    )
}
fn differing() -> (Vec<ScopeRow>, ScopeStaging) {
    let mut rows = vec![
        row("a", profile("app"), "seed", 0),
        row("b", profile("offline"), "seed", 0),
    ];
    rows[0].layout = Some("vertical".into());
    rows[1].layout = Some("horizontal".into());
    let stage = stage(&rows, Scope::Profile, Scope::App);
    (rows, stage)
}
#[test]
fn offline_scope_choices_cover_all_contributions_and_keep_fixed_new_ids_after_archiving() {
    let (rows, stage) = differing();
    let mut choice = decision(&rows, &stage, &[0, 1]);
    let first = run(&rows, &stage, &[0, 1], &choice, &[], &[]).unwrap();
    assert_eq!(first.created().len(), 2);
    assert!(
        first
            .created()
            .iter()
            .all(|p| p.identity.owner == Owner::App
                && p.identity.lineage.as_str() != "seed"
                && !rows.iter().any(|r| r.row.id == p.row))
    );
    choice.choices.reverse();
    choice.sources.reverse();
    assert_eq!(
        run(&rows, &stage, &[1, 0], &choice, &[], &[]).unwrap(),
        first
    );
    let archived = first.decision().choices[0].contribution.clone();
    choice
        .choices
        .iter_mut()
        .find(|c| c.contribution == archived)
        .unwrap()
        .action = Action::Archive;
    let changed = run(&rows, &stage, &[0, 1], &choice, &[], &[]).unwrap();
    assert_eq!(changed.created(), &first.created()[1..]);
    for c in &mut choice.choices {
        c.action = Action::Archive;
    }
    assert!(
        run(&rows, &stage, &[0, 1], &choice, &[], &[])
            .unwrap()
            .created()
            .is_empty()
    );
    // Archive only removes staged output: the API returns no source-row delete.
    assert_eq!(first.decision().sources.len(), rows.len());
}
#[test]
fn stale_partial_duplicate_and_open_component_scope_choices_are_refused() {
    let (rows, stage) = differing();
    let original = decision(&rows, &stage, &[0, 1]);
    for mutation in 0..7 {
        let mut changed = original.clone();
        let expected = match mutation {
            0 => {
                changed.case = id(99);
                Error::StaleEvidence
            }
            1 => {
                changed.evidence_digest[0] ^= 1;
                Error::StaleEvidence
            }
            2 => {
                changed.generation = Generation::new(4).unwrap();
                Error::StaleEvidence
            }
            3 => {
                changed.sources[0].1 = StoreRevision::new(9).unwrap();
                Error::StaleEvidence
            }
            4 => {
                changed.choices.pop();
                Error::IncompleteDecision
            }
            5 => {
                changed.choices.push(changed.choices[0].clone());
                Error::DuplicateChoice
            }
            _ => {
                changed.choices[0].contribution.source = LocalTabId::new("missing".into()).unwrap();
                Error::IncompleteDecision
            }
        };
        assert_eq!(
            run(&rows, &stage, &[0, 1], &changed, &[], &[]),
            Err(expected)
        );
    }
    for members in [vec![0], vec![0, 0], vec![0, 2], vec![]] {
        assert_eq!(
            run(&rows, &stage, &members, &original, &[], &[]),
            Err(Error::InvalidComponent)
        );
    }
}
#[test]
fn new_scope_rows_and_canonical_local_identity_reservations_cannot_be_reallocated() {
    let (rows, stage) = differing();
    let choice = decision(&rows, &stage, &[0, 1]);
    let first = run(&rows, &stage, &[0, 1], &choice, &[], &[]).unwrap();
    assert_eq!(
        run(
            &rows,
            &stage,
            &[0, 1],
            &choice,
            &[first.created()[0].row.clone()],
            &[]
        ),
        Err(Error::OccupiedRow)
    );
    let mut alias = first.created()[0].identity.clone();
    alias.lineage = PinLineage::new(alias.lineage.as_str().to_uppercase()).unwrap();
    assert_eq!(
        run(&rows, &stage, &[0, 1], &choice, &[], &[alias]),
        Err(Error::OccupiedIdentity)
    );
    let mut distinct = first.created()[0].identity.clone();
    distinct.owner = profile("app");
    // A typed local owner namespace is not the native wire tag namespace. The
    // Store separately checks mapped aliases when it admits the recorded case.
    assert_eq!(
        run(&rows, &stage, &[0, 1], &choice, &[], &[distinct]).unwrap(),
        first
    );
}

#[test]
fn one_visible_candidate_still_requires_every_physical_source_choice() {
    let rows = vec![
        row("a", profile("app"), "seed", 0),
        row("b", profile("offline"), "seed", 0),
    ];
    let stage = stage(&rows, Scope::Profile, Scope::App);
    assert_eq!(stage.candidates.len(), 1);
    assert_eq!(stage.candidates[0].sources.len(), 2);
    let mut choice = decision(&rows, &stage, &[0]);
    assert_eq!(
        run(&rows, &stage, &[0], &choice, &[], &[])
            .unwrap()
            .created()
            .len(),
        2
    );
    choice.choices.pop();
    assert_eq!(
        run(&rows, &stage, &[0], &choice, &[], &[]),
        Err(Error::IncompleteDecision)
    );
    choice = decision(&rows, &stage, &[0]);
    choice.sources.pop();
    assert_eq!(
        run(&rows, &stage, &[0], &choice, &[], &[]),
        Err(Error::StaleEvidence)
    );
}

#[test]
fn scope_decision_reserves_original_staged_rows_and_rejects_incomplete_revision_evidence() {
    let (rows, stage) = differing();
    let choice = decision(&rows, &stage, &[0, 1]);
    for missing in [false, true] {
        let mut sources = choice.sources.clone();
        if missing {
            sources.pop();
        }
        let result = repair::plan(
            StoreId::from_bytes([1; 16]),
            id(5),
            repair::Case {
                id: id(2),
                evidence_digest: [7; 32],
                transition: id(5),
                rows: &rows,
                staging: &stage,
                members: &[0, 1],
                retained_targets: &[],
                source_revisions: &sources,
            },
            &choice,
            &[],
            &[],
        );
        assert_eq!(
            result,
            Err(if missing {
                Error::InvalidComponent
            } else {
                Error::OccupiedRow
            })
        );
    }
}

#[test]
fn a_colliding_staged_target_cannot_be_omitted_from_the_recorded_component() {
    let mut rows = vec![
        row("a", profile("app"), "seed", 0),
        row("b", profile("offline"), "seed", 0),
        row(
            "occupied",
            profile("app"),
            "9baed3e3-a5c8-e822-b1bf-699d4dfc98bd",
            1,
        ),
    ];
    rows[1].content.title = "second variant".into();
    let stage = stage(&rows, Scope::Profile, Scope::App);
    let index = stage
        .candidates
        .iter()
        .position(|c| c.sources.contains(&rows[1].row.id))
        .unwrap() as u64;
    let choice = decision(&rows, &stage, &[index]);
    assert_eq!(
        run(&rows, &stage, &[index], &choice, &[], &[]),
        Err(Error::InvalidComponent)
    );
    let members = (0..stage.candidates.len() as u64).collect::<Vec<_>>();
    let choice = decision(&rows, &stage, &members);
    assert_eq!(
        run(&rows, &stage, &members, &choice, &[], &[])
            .unwrap()
            .created()
            .len(),
        3
    );
}
#[test]
fn split_scope_choices_require_whole_components_and_explicit_same_owner_reciprocity() {
    let mut rows = vec![
        row("a", Owner::App, "left", 0),
        row("b", Owner::App, "right", 1),
    ];
    rows[0].row.split_partner = Some(rows[1].row.id.clone());
    rows[1].row.split_partner = Some(rows[0].row.id.clone());
    let stage = stage(&rows, Scope::App, Scope::Profile);
    let members = (0..stage.candidates.len() as u64).collect::<Vec<_>>();
    let mut choice = decision(&rows, &stage, &members);
    for i in 0..choice.choices.len() {
        let current = choice.choices[i].contribution.clone();
        let owner = &stage.candidates[current.candidate as usize].owner;
        let partner = choice
            .choices
            .iter()
            .find(|c| {
                c.contribution != current
                    && &stage.candidates[c.contribution.candidate as usize].owner == owner
            })
            .unwrap()
            .contribution
            .clone();
        choice.choices[i].action = Action::KeepNew {
            partner: Some(partner),
        };
    }
    let plan = run(&rows, &stage, &members, &choice, &[], &[]).unwrap();
    assert_eq!(plan.created().len(), 4);
    for pin in plan.created() {
        assert!(matches!(pin.identity.owner, Owner::Profile(_)));
        let peer = plan
            .created()
            .iter()
            .find(|p| Some(&p.row) == pin.partner.as_ref())
            .unwrap();
        assert_eq!(peer.partner.as_ref(), Some(&pin.row));
        assert_eq!(pin.partner_identity.as_ref(), Some(&peer.identity));
        assert_eq!(pin.identity.owner, peer.identity.owner);
    }
    assert_eq!(
        run(&rows, &stage, &[0], &choice, &[], &[]),
        Err(Error::InvalidComponent)
    );
    let mut changed = choice.clone();
    changed.choices[0].action = Action::Archive;
    assert_eq!(
        run(&rows, &stage, &members, &changed, &[], &[]),
        Err(Error::InvalidPartner)
    );
    let mut changed = choice.clone();
    changed.choices[0].action = Action::KeepNew { partner: None };
    assert_eq!(
        run(&rows, &stage, &members, &changed, &[], &[]),
        Err(Error::InvalidPartner)
    );
    let original = &choice.choices[0].contribution;
    let other = choice
        .choices
        .iter()
        .find(|c| {
            stage.candidates[c.contribution.candidate as usize].owner
                != stage.candidates[original.candidate as usize].owner
        })
        .unwrap()
        .contribution
        .clone();
    changed.choices[0].action = Action::KeepNew {
        partner: Some(other.clone()),
    };
    changed
        .choices
        .iter_mut()
        .find(|c| c.contribution == other)
        .unwrap()
        .action = Action::KeepNew {
        partner: Some(original.clone()),
    };
    assert_eq!(
        run(&rows, &stage, &members, &changed, &[], &[]),
        Err(Error::InvalidPartner)
    );
    for c in &mut choice.choices {
        c.action = Action::KeepNew { partner: None };
    }
    assert!(
        run(&rows, &stage, &members, &choice, &[], &[])
            .unwrap()
            .created()
            .iter()
            .all(|p| p.partner.is_none())
    );
}

#[test]
fn retained_target_confirmation_requires_complete_valid_original_components() {
    let mut rows = vec![
        row("a", Owner::App, "first", 0),
        row("b", Owner::App, "second", 1),
    ];
    rows[0].row.split_partner = Some(rows[1].row.id.clone());
    rows[1].row.split_partner = Some(rows[0].row.id.clone());
    let stage = stage(&rows, Scope::Profile, Scope::App);
    assert!(stage.candidates.is_empty());
    let choice = decision(&rows, &stage, &[]);
    assert!(Decision::decode(&choice.encode()).is_err());
    assert_eq!(
        repair::decode_retained_decision(&choice.encode()).unwrap(),
        choice
    );
    let sources = choice.sources.clone();
    let complete = rows.iter().map(|r| r.row.id.clone()).collect::<Vec<_>>();
    for retained in [
        complete.clone(),
        vec![],
        vec![complete[0].clone()],
        vec![complete[0].clone(), complete[0].clone()],
        vec![LocalTabId::new("missing".into()).unwrap()],
    ] {
        let result = repair::plan(
            StoreId::from_bytes([1; 16]),
            id(5),
            repair::Case {
                id: id(2),
                evidence_digest: [7; 32],
                transition: id(4),
                rows: &rows,
                staging: &stage,
                members: &[],
                retained_targets: &retained,
                source_revisions: &sources,
            },
            &choice,
            &[],
            &[],
        );
        if retained == complete {
            assert!(result.unwrap().created().is_empty());
        } else {
            assert_eq!(result, Err(Error::InvalidComponent));
        }
    }
}
