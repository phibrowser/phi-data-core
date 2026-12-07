use phi_core::{
    ids::*,
    pin_identity::{Key, allocation as a, components as c, resolution as r},
    wire::PinOwner,
};
fn row(i: u8) -> LocalTabId {
    LocalTabId::new(format!("source-{i}\0é")).unwrap()
}
fn input() -> (c::Component, r::Decision) {
    let key = Key::new("old-lineage".into(), PinOwner::App).unwrap();
    let signature = a::Signature::new("retained".into(), "https://retained.test/".into(), None);
    let context = a::Context {
        operation: OperationId::from_bytes([1; 16]),
        generation: Generation::new(4).unwrap(),
        evidence_digest: [2; 32],
    };
    let candidates: Vec<_> = (1..=2)
        .map(|id| a::Candidate {
            id,
            row: row(id as u8),
            source_row: row(id as u8),
            source_revision: StoreRevision::new(7).unwrap(),
            source_identity: key.clone(),
            base: key.clone(),
            index: id as i64,
            signature: signature.clone(),
        })
        .collect();
    let sources: Vec<_> = (1..=3)
        .map(|i| c::RowEvidence {
            row: row(i),
            revision: StoreRevision::new(7).unwrap(),
            identity: key.clone(),
            signature: signature.clone(),
            partner: None,
            original: vec![i, 255],
            comparable: vec![i],
        })
        .collect();
    let bindings = vec![
        c::Binding {
            candidate: 1,
            sources: vec![row(1), row(3)],
        },
        c::Binding {
            candidate: 2,
            sources: vec![row(2)],
        },
    ];
    let proposals = a::plan(&context, &candidates, &[], &[]).unwrap();
    let component = c::plan(&proposals, &bindings, &sources, &[])
        .unwrap()
        .remove(0);
    let contributions: Vec<_> = component
        .bindings
        .iter()
        .flat_map(|b| {
            b.sources.iter().map(|s| r::Contribution {
                candidate: b.candidate,
                source: s.clone(),
            })
        })
        .collect();
    let decision = r::Decision {
        case: OperationId::from_bytes([3; 16]),
        evidence_digest: [4; 32],
        generation: context.generation,
        sources: sources
            .iter()
            .map(|s| (s.row.clone(), s.revision))
            .collect(),
        choices: contributions
            .into_iter()
            .map(|contribution| r::Choice {
                contribution,
                action: r::Action::KeepNew { partner: None },
            })
            .collect(),
    };
    (component, decision)
}
fn plan(
    component: &c::Component,
    decision: &r::Decision,
    rows: &[LocalTabId],
    keys: &[Key],
) -> Result<r::Plan, r::Error> {
    r::plan(
        StoreId::from_bytes([5; 16]),
        OperationId::from_bytes([6; 16]),
        r::Case {
            id: OperationId::from_bytes([3; 16]),
            evidence_digest: [4; 32],
            component,
        },
        decision,
        rows,
        keys,
    )
}

#[test]
fn every_physical_contribution_is_retained_and_order_does_not_change_allocation() {
    let (mut component, mut decision) = input();
    let original = component.clone();
    assert_eq!(decision.choices.len(), 3);
    decision.choices[0].action = r::Action::KeepNew {
        partner: Some(decision.choices[1].contribution.clone()),
    };
    decision.choices[1].action = r::Action::KeepNew {
        partner: Some(decision.choices[0].contribution.clone()),
    };
    decision.choices[2].action = r::Action::Archive;
    let expected = plan(&component, &decision, &[], &[]).unwrap();
    assert_eq!(component, original);
    assert_eq!(expected.created().len(), 2);
    // Independent SHA-256 domain/store/operation/ordinal calculation, followed
    // by the documented v8/variant bits and native local/wire casing.
    assert_eq!(
        expected.created()[0].row.as_str(),
        "B8875E42-D8CF-8B8D-80EF-47461D162579"
    );
    assert_eq!(
        expected.created()[0].identity.lineage(),
        "c9b42773-8755-8af5-8ddf-49423c39ef42"
    );
    assert_eq!(
        expected.created()[0].partner.as_ref(),
        Some(&expected.created()[1].row)
    );
    assert_eq!(
        expected.created()[1].partner_identity.as_ref(),
        Some(&expected.created()[0].identity)
    );
    assert!(
        expected
            .created()
            .iter()
            .all(|n| n.identity.lineage() != "old-lineage")
    );
    for bitset in 0..32 {
        if bitset & 1 != 0 {
            decision.choices.reverse();
        }
        if bitset & 2 != 0 {
            decision.sources.reverse();
        }
        if bitset & 4 != 0 {
            component.sources.reverse();
        }
        if bitset & 8 != 0 {
            component.bindings.reverse();
        }
        if bitset & 16 != 0 {
            component
                .bindings
                .iter_mut()
                .for_each(|b| b.sources.reverse());
        }
        let actual = plan(&component, &decision, &[], &[]).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual.encode(), expected.encode());
    }
    for choice in &mut decision.choices {
        choice.action = r::Action::Archive;
    }
    assert!(
        plan(&component, &decision, &[], &[])
            .unwrap()
            .created()
            .is_empty()
    );
    assert_eq!(component.sources.len(), 3);
}

#[test]
fn incomplete_stale_and_ambiguous_decisions_are_rejected_as_a_whole() {
    let (component, decision) = input();
    for fault in 0..9 {
        let mut next = decision.clone();
        match fault {
            0 => next.evidence_digest[0] ^= 1,
            1 => next.case = OperationId::from_bytes([9; 16]),
            2 => next.generation = Generation::new(5).unwrap(),
            3 => next.sources[0].1 = StoreRevision::new(8).unwrap(),
            4 => {
                next.sources.pop();
            }
            5 => {
                next.choices.pop();
            }
            6 => next.choices.push(next.choices[0].clone()),
            7 => next.choices[0].contribution.source = row(9),
            8 => next.sources.push(next.sources[0].clone()),
            _ => unreachable!(),
        }
        assert!(plan(&component, &next, &[], &[]).is_err(), "{fault}");
    }
}

#[test]
fn split_decisions_require_explicit_complete_reciprocal_new_partners() {
    let (component, decision) = input();
    for fault in 0..4 {
        let mut next = decision.clone();
        next.choices[0].action = r::Action::KeepNew {
            partner: Some(if fault == 0 {
                next.choices[0].contribution.clone()
            } else {
                next.choices[1].contribution.clone()
            }),
        };
        match fault {
            1 => next.choices[1].action = r::Action::Archive,
            2 => {
                next.choices[1].action = r::Action::KeepNew {
                    partner: Some(next.choices[2].contribution.clone()),
                }
            }
            3 => {}
            _ => {}
        }
        assert_eq!(
            plan(&component, &next, &[], &[]),
            Err(r::Error::InvalidPartner)
        );
    }
}

#[test]
fn identities_are_finite_and_do_not_probe_past_any_claim_history_or_reservation() {
    let (component, decision) = input();
    let expected = plan(&component, &decision, &[], &[]).unwrap();
    let pin = &expected.created()[0];
    assert_eq!(
        plan(&component, &decision, std::slice::from_ref(&pin.row), &[]),
        Err(r::Error::OccupiedRow)
    );
    for key in [
        pin.identity.clone(),
        Key::new(
            pin.identity.lineage().into(),
            PinOwner::Profile("app".into()),
        )
        .unwrap(),
        Key::new(pin.identity.lineage().to_uppercase(), PinOwner::App).unwrap(),
    ] {
        assert_eq!(
            plan(&component, &decision, &[], &[key]),
            Err(r::Error::OccupiedIdentity)
        );
    }
    let other = Key::new(
        pin.identity.lineage().into(),
        PinOwner::Profile("different-owner".into()),
    )
    .unwrap();
    assert_eq!(
        plan(&component, &decision, &[], &[other]).unwrap(),
        expected
    );
    let mut blocked = component.clone();
    for reason in [
        a::Reason::UncertainRequest,
        a::Reason::OtherReservation,
        a::Reason::ChangedEvidence,
    ] {
        blocked.reasons.insert(c::Reason::Allocation(reason));
        assert_eq!(
            plan(&blocked, &decision, &[], &[]),
            Err(r::Error::UnresolvedContext)
        );
    }
}

#[test]
fn decision_and_allocation_codecs_reject_truncation_mutation_and_noncanonical_bytes() {
    let (component, decision) = input();
    let plan = plan(&component, &decision, &[], &[]).unwrap();
    let bytes = plan.encode();
    assert_eq!(r::Plan::decode(&bytes).unwrap(), plan);
    let canonical = plan.decision();
    let decision_bytes = canonical.encode();
    assert_eq!(r::Decision::decode(&decision_bytes).unwrap(), *canonical);
    for end in 0..bytes.len() {
        assert!(r::Plan::decode(&bytes[..end]).is_err());
    }
    for end in 0..decision_bytes.len() {
        assert!(r::Decision::decode(&decision_bytes[..end]).is_err());
    }
    for offset in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[offset] ^= 255;
        if let Ok(decoded) = r::Plan::decode(&changed) {
            assert_eq!(decoded.encode(), changed);
            // Metadata-only mutations may still form a different plan, but they
            // cannot validate as a different case against the original evidence.
            assert!(
                decoded
                    .validate_for(r::Case {
                        id: canonical.case,
                        evidence_digest: canonical.evidence_digest,
                        component: &component,
                    })
                    .is_err()
            );
        }
    }
    for mut bad in [bytes.clone(), decision_bytes.clone()] {
        bad.push(0);
        assert!(r::Plan::decode(&bad).is_err());
        assert!(r::Decision::decode(&bad).is_err());
    }
    let mut duplicates = decision.clone();
    duplicates.choices.push(duplicates.choices[0].clone());
    assert!(r::Decision::decode(&duplicates.encode()).is_err());
}

// ---- Settlements (M5, after the owner's decisions of 2026-11-25: Pins are
// merged by their content and two Pins of one identity whose content differs
// are both kept; the design below is the implementer's) ----

fn case(component: &c::Component) -> r::Case<'_> {
    r::Case {
        id: OperationId::from_bytes([3; 16]),
        evidence_digest: [4; 32],
        component,
    }
}

/// One component: a split pair `pair-a`/`pair-b` (rows 1 and 2, reciprocal
/// partners) under the App owner.
fn pair_input() -> (c::Component, r::Decision) {
    let keys: Vec<_> = ["pair-a", "pair-b"]
        .iter()
        .map(|l| Key::new((*l).into(), PinOwner::App).unwrap())
        .collect();
    let partners = [Some(1usize), Some(0)];
    let context = a::Context {
        operation: OperationId::from_bytes([1; 16]),
        generation: Generation::new(4).unwrap(),
        evidence_digest: [2; 32],
    };
    let signature = |i: usize| {
        a::Signature::new(
            format!("title-{i}"),
            format!("https://pin{i}.test/"),
            partners[i].map(|p| keys[p].lineage().to_owned()),
        )
    };
    let candidates: Vec<_> = (0..2)
        .map(|i| a::Candidate {
            id: i as u64 + 1,
            row: row(i as u8 + 1),
            source_row: row(i as u8 + 1),
            source_revision: StoreRevision::new(7).unwrap(),
            source_identity: keys[i].clone(),
            base: keys[i].clone(),
            index: i as i64,
            signature: signature(i),
        })
        .collect();
    let sources: Vec<_> = (0..2)
        .map(|i| c::RowEvidence {
            row: row(i as u8 + 1),
            revision: StoreRevision::new(7).unwrap(),
            identity: keys[i].clone(),
            signature: signature(i),
            partner: partners[i].map(|p| row(p as u8 + 1)),
            original: vec![i as u8, 255],
            comparable: vec![i as u8],
        })
        .collect();
    let bindings: Vec<_> = (0..2)
        .map(|i| c::Binding {
            candidate: i as u64 + 1,
            sources: vec![row(i as u8 + 1)],
        })
        .collect();
    let proposals = a::plan(&context, &candidates, &[], &[]).unwrap();
    let mut components = c::plan(&proposals, &bindings, &sources, &[]).unwrap();
    assert_eq!(components.len(), 1, "{components:?}");
    let pair = components.remove(0);
    assert_eq!(pair.pins.len(), 2);
    let decision = r::Decision {
        case: OperationId::from_bytes([3; 16]),
        evidence_digest: [4; 32],
        generation: context.generation,
        sources: pair
            .sources
            .iter()
            .map(|s| (s.row.clone(), s.revision))
            .collect(),
        choices: vec![],
    };
    (pair, decision)
}

fn settle(
    component: &c::Component,
    mut decision: r::Decision,
    differing: &[u64],
    preferred: &std::collections::BTreeMap<r::Contribution, PinLineage>,
    keys: &[Key],
) -> Result<r::Plan, r::Error> {
    decision.choices = r::automatic_choices(component, &differing.iter().copied().collect())?;
    r::plan_minting(
        StoreId::from_bytes([5; 16]),
        r::automatic_operation(decision.case),
        case(component),
        &decision,
        &[],
        keys,
        preferred,
    )
}

#[test]
fn a_settlement_archives_equal_copies_and_keeps_differing_ones() {
    let (component, decision) = input();
    // Candidate 1 has two sources (rows 1 and 3), candidate 2 one (row 2).
    let choices = r::automatic_choices(&component, &[2].into()).unwrap();
    let actions: Vec<_> = choices
        .iter()
        .map(|c| (c.contribution.candidate, c.action.clone()))
        .collect();
    assert_eq!(
        actions,
        [
            (1, r::Action::Archive),
            (1, r::Action::Archive),
            (2, r::Action::KeepNew { partner: None }),
        ]
    );
    // Nothing differs: nothing is kept apart, so nothing is created.
    let none = settle(&component, decision.clone(), &[], &Default::default(), &[]).unwrap();
    assert!(none.created().is_empty());
    assert!(
        none.decision()
            .choices
            .iter()
            .all(|c| c.action == r::Action::Archive)
    );
    // A candidate the component does not have is refused.
    assert_eq!(
        r::automatic_choices(&component, &[9].into()),
        Err(r::Error::InvalidComponent)
    );
    // The choices cover every contribution in the canonical order, so the
    // accepted planner takes them as a complete decision.
    let kept = settle(&component, decision, &[2], &Default::default(), &[]).unwrap();
    assert_eq!(kept.created().len(), 1);
    assert_eq!(kept.created()[0].contribution.candidate, 2);
}

#[test]
fn a_settlement_keeps_a_split_pair_whole_with_reciprocal_new_partners() {
    let (pair, decision) = pair_input();
    // Only the first half differs; the pair is compared whole.
    for differing in [[1u64].as_slice(), &[2], &[1, 2]] {
        let choices = r::automatic_choices(&pair, &differing.iter().copied().collect()).unwrap();
        assert_eq!(choices.len(), 2);
        for (choice, other) in [(&choices[0], &choices[1]), (&choices[1], &choices[0])] {
            assert_eq!(
                choice.action,
                r::Action::KeepNew {
                    partner: Some(other.contribution.clone())
                },
                "{differing:?}"
            );
        }
        let plan = settle(&pair, decision.clone(), differing, &Default::default(), &[]).unwrap();
        assert_eq!(plan.created().len(), 2);
        assert_eq!(
            plan.created()[0].partner.as_ref(),
            Some(&plan.created()[1].row)
        );
        assert_eq!(
            plan.created()[1].partner_identity.as_ref(),
            Some(&plan.created()[0].identity)
        );
    }
    let archived = r::automatic_choices(&pair, &Default::default()).unwrap();
    assert!(archived.iter().all(|c| c.action == r::Action::Archive));
}

#[test]
fn a_kept_copy_lineage_depends_on_the_identity_and_the_content_only() {
    use phi_core::pins::scope::{ContentSignature, VariantSignature};
    let signature = |title: &str| VariantSignature {
        content: ContentSignature {
            title: title.into(),
            url: "https://kept.test/".into(),
        },
        partner_lineage: None,
        partner_content: None,
        layout: None,
        pane_lineages: vec![],
        wire_class: vec![1, 2],
    };
    let key = |lineage: &str, owner: PinOwner| Key::new(lineage.into(), owner).unwrap();
    let base = key("ab-lineage", PinOwner::App);
    let content = signature("Caf\u{e9}").canonical_bytes();
    let lineage = r::kept_copy_lineage(&base, &content);
    // An independent SHA-256 calculation of the documented domain and framing
    // (scratchpad, Python): a change of either shows here.
    assert_eq!(lineage.as_str(), "fcdb3ac3-5402-8be9-ba13-d26f3ff3e812");
    assert!(phi_core::pin_identity::accepts_lineage(lineage.as_str()));
    assert_eq!(lineage.as_str(), lineage.as_str().to_lowercase());
    // Canonically equal content and the native lookup spelling of the
    // lineage give the same lineage.
    assert_eq!(
        r::kept_copy_lineage(&base, &signature("Cafe\u{301}").canonical_bytes()).as_str(),
        lineage.as_str()
    );
    assert_eq!(
        r::kept_copy_lineage(&key("AB-LINEAGE", PinOwner::App), &content).as_str(),
        lineage.as_str()
    );
    // Another title, URL, owner or lineage gives another lineage.
    let mut other_url = signature("Caf\u{e9}");
    other_url.content.url = "https://other.test/".into();
    for different in [
        r::kept_copy_lineage(&base, &signature("Other").canonical_bytes()),
        r::kept_copy_lineage(&base, &other_url.canonical_bytes()),
        r::kept_copy_lineage(&key("ab-lineage", PinOwner::Profile("p".into())), &content),
        r::kept_copy_lineage(&key("cd-lineage", PinOwner::App), &content),
    ] {
        assert_ne!(different.as_str(), lineage.as_str());
    }
    // Other domains: the store-specific allocation and derived ordinals.
    for ordinal in 0..4 {
        assert_ne!(
            phi_core::pin_identity::derived_lineage("ab-lineage", ordinal).as_str(),
            lineage.as_str()
        );
    }
}

#[test]
fn canonical_signature_bytes_are_equal_exactly_when_signatures_are_equivalent() {
    use phi_core::pins::scope::{ContentSignature, VariantSignature};
    let base = VariantSignature {
        content: ContentSignature {
            title: "Caf\u{e9}".into(),
            url: "https://a.test/".into(),
        },
        partner_lineage: Some("partner-\u{e9}".into()),
        partner_content: Some(ContentSignature {
            title: "P".into(),
            url: "https://p.test/".into(),
        }),
        layout: Some("horizontal".into()),
        pane_lineages: vec!["x".into(), "y".into()],
        wire_class: vec![7],
    };
    let mut equal = base.clone();
    equal.content.title = "Cafe\u{301}".into();
    equal.partner_lineage = Some("partner-e\u{301}".into());
    assert!(base.equivalent(&equal));
    assert_eq!(base.canonical_bytes(), equal.canonical_bytes());
    type Change = Box<dyn Fn(&mut VariantSignature)>;
    let changes: Vec<Change> = vec![
        Box::new(|s| s.content.title = "Other".into()),
        Box::new(|s| s.content.url = "https://b.test/".into()),
        Box::new(|s| s.partner_lineage = None),
        Box::new(|s| s.partner_content = None),
        Box::new(|s| s.partner_content.as_mut().unwrap().title = "Q".into()),
        Box::new(|s| s.layout = None),
        Box::new(|s| s.layout = Some("vertical".into())),
        Box::new(|s| s.pane_lineages = vec!["y".into(), "x".into()]),
        Box::new(|s| s.pane_lineages.clear()),
        Box::new(|s| s.wire_class = vec![]),
        // Framing: moving bytes between adjacent fields changes the encoding.
        Box::new(|s| {
            s.pane_lineages = vec!["xy".into()];
        }),
    ];
    for change in changes {
        let mut other = base.clone();
        change(&mut other);
        assert!(!base.equivalent(&other));
        assert_ne!(base.canonical_bytes(), other.canonical_bytes());
    }
}

#[test]
fn a_settlement_prefers_the_content_lineage_and_falls_back_when_it_is_taken() {
    let (component, decision) = input();
    let ordinary = settle(&component, decision.clone(), &[2], &Default::default(), &[]).unwrap();
    let contribution = ordinary.created()[0].contribution.clone();
    let wanted = r::kept_copy_lineage(
        &Key::new("old-lineage".into(), PinOwner::App).unwrap(),
        b"content",
    );
    let preferred = [(contribution.clone(), wanted.clone())].into();
    let plan = settle(&component, decision.clone(), &[2], &preferred, &[]).unwrap();
    assert_eq!(plan.created()[0].identity.lineage(), wanted.as_str());
    // Same rows as the ordinary allocation; only the lineage differs.
    assert_eq!(plan.created()[0].row, ordinary.created()[0].row);
    assert!(r::minted_as_planned(&plan, &preferred));
    assert!(r::minted_as_planned(&ordinary, &preferred));
    assert!(!r::minted_as_planned(&plan, &Default::default()));
    plan.validate_settlement_for(case(&component), &preferred)
        .unwrap();
    assert_eq!(
        plan.validate_settlement_for(case(&component), &Default::default()),
        Err(r::Error::Encoding)
    );
    // The accepted validation of a decision plan refuses it: a settlement's
    // plan is never mistaken for a host decision's.
    assert_eq!(plan.validate_for(case(&component)), Err(r::Error::Encoding));
    // Taken (an alias spelling of it is reserved): one step back to the
    // ordinary allocation, never a search.
    let taken = Key::new(wanted.as_str().to_uppercase(), PinOwner::App).unwrap();
    let fallback = settle(&component, decision.clone(), &[2], &preferred, &[taken]).unwrap();
    assert_eq!(fallback.created(), ordinary.created());
    assert!(r::minted_as_planned(&fallback, &preferred));
    // Another store keeping the same content mints the same lineage, with
    // its own rows: the copies of two devices meet at one identity.
    let mut other = decision;
    other.choices = r::automatic_choices(&component, &[2].into()).unwrap();
    let elsewhere = r::plan_minting(
        StoreId::from_bytes([9; 16]),
        r::automatic_operation(other.case),
        case(&component),
        &other,
        &[],
        &[],
        &preferred,
    )
    .unwrap();
    assert_eq!(elsewhere.created()[0].identity, plan.created()[0].identity);
    assert_ne!(elsewhere.created()[0].row, plan.created()[0].row);
}

#[test]
fn the_settlement_operation_is_a_function_of_the_case_in_its_own_domain() {
    let case = OperationId::from_bytes([3; 16]);
    assert_eq!(r::automatic_operation(case), r::automatic_operation(case));
    assert_ne!(r::automatic_operation(case), case);
    assert_ne!(
        r::automatic_operation(case),
        r::automatic_operation(OperationId::from_bytes([4; 16]))
    );
}
