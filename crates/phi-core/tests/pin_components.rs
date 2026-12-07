use phi_core::{
    ids::{Generation, LocalTabId, OperationId, ServerEntityId, ServerVersion, StoreRevision},
    pin_identity::{Key, allocation as a, components as c},
    wire::PinOwner,
};
use std::collections::BTreeSet;

fn row(i: u64) -> LocalTabId {
    LocalTabId::new(format!("row-{i}")).unwrap()
}
fn key(s: &str) -> Key {
    Key::new(s.into(), PinOwner::App).unwrap()
}
fn context() -> a::Context {
    a::Context {
        operation: OperationId::from_bytes([1; 16]),
        generation: Generation::new(3).unwrap(),
        evidence_digest: [2; 32],
    }
}
fn signature(title: &str, partner: Option<&str>) -> a::Signature {
    a::Signature::new(
        title.into(),
        "https://example.test/".into(),
        partner.map(String::from),
    )
}
fn input(duplicates: bool) -> (Vec<a::Candidate>, Vec<c::Binding>, Vec<c::RowEvidence>) {
    let mut candidates = Vec::new();
    let mut bindings = Vec::new();
    let mut evidence = Vec::new();
    for (id, lineage, partner, partner_lineage) in [
        (1, "a", 2, "b"),
        (2, "b", 1, "a"),
        (3, "a", 4, "b"),
        (4, "b", 3, "a"),
    ] {
        let title = if duplicates {
            lineage.to_owned()
        } else {
            format!("{lineage}-{id}")
        };
        let candidate = a::Candidate {
            id,
            row: row(id),
            source_row: row(id),
            source_revision: StoreRevision::new(7).unwrap(),
            source_identity: key(lineage),
            base: key(lineage),
            index: id as i64,
            signature: signature(&title, Some(partner_lineage)),
        };
        evidence.push(c::RowEvidence {
            row: row(id),
            revision: candidate.source_revision,
            identity: key(lineage),
            signature: candidate.signature.clone(),
            partner: Some(row(partner)),
            original: format!("full-synthetic-row-and-assets-{id}").into_bytes(),
            comparable: format!("synthetic-local-fields-and-assets-{title}").into_bytes(),
        });
        bindings.push(c::Binding {
            candidate: id,
            sources: vec![row(id)],
        });
        candidates.push(candidate);
    }
    (candidates, bindings, evidence)
}
fn selected(p: &[a::Proposal], id: u64) -> &a::Proposal {
    p.iter()
        .find(|p| p.allocation.members.iter().any(|c| c.id == id))
        .unwrap()
}
fn component(p: &[c::Component], id: u64) -> &c::Component {
    p.iter()
        .find(|p| {
            p.pins
                .iter()
                .any(|p| p.allocation.members.iter().any(|c| c.id == id))
        })
        .unwrap()
}
fn incoming(key: Key, signature: a::Signature) -> a::Arrival {
    a::Arrival {
        key,
        server_id: ServerEntityId::new("server-pin".into()).unwrap(),
        version: ServerVersion::new(4).unwrap(),
        payload_digest: [9; 32],
        signature,
    }
}

#[test]
fn final_partner_identity_can_accept_a_match_rejected_by_the_original_signature() {
    let (candidates, bindings, evidence) = input(false);
    let initial = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let target_a = selected(&initial, 3).allocation.target.clone();
    let target_b = selected(&initial, 4).allocation.target.clone();
    let arrival = incoming(
        target_a.clone(),
        candidates[2]
            .signature
            .with_partner(Some(target_b.lineage())),
    );
    let proposals = a::plan(&context(), &candidates, &[], std::slice::from_ref(&arrival)).unwrap();
    assert!(
        matches!(&selected(&proposals,3).disposition,a::Disposition::Repair(r) if r.contains(&a::Reason::SignatureMismatch))
    );
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    let matched = component(&result, 3);
    assert!(matched.reasons.is_empty(), "{:?}", matched.reasons);
    assert_eq!(matched.pins.len(), 2);
    let pin = matched
        .pins
        .iter()
        .find(|p| p.allocation.candidate == 3)
        .unwrap();
    assert_eq!(pin.match_arrival, Some(arrival.clone()));
    assert_eq!(pin.arrivals, vec![arrival]);
    assert_eq!(pin.partner_candidate, Some(4));
    assert_eq!(pin.allocation.target, target_a);
    assert_eq!(pin.allocation.ordinal, 1); // Reference validation never derives another ID.
    assert_eq!(
        matched.sources,
        vec![evidence[2].clone(), evidence[3].clone()]
    );
}

#[test]
fn preallocation_signature_match_cannot_attach_to_the_wrong_final_split_partner() {
    let (candidates, bindings, evidence) = input(false);
    let initial = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let arrival = incoming(
        selected(&initial, 3).allocation.target.clone(),
        candidates[2].signature.clone(),
    );
    let proposals = a::plan(&context(), &candidates, &[], std::slice::from_ref(&arrival)).unwrap();
    assert!(matches!(
        selected(&proposals, 3).disposition,
        a::Disposition::MatchPendingLosslessness(_)
    ));
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    let blocked = component(&result, 3);
    assert!(blocked.reasons.contains(&c::Reason::FinalSignatureMismatch));
    assert!(blocked.pins.iter().all(|p| p.match_arrival.is_none()));
    assert_eq!(
        blocked
            .pins
            .iter()
            .find(|p| p.allocation.candidate == 3)
            .unwrap()
            .arrivals,
        vec![arrival]
    );
    // The incoming link points at the original pair, so both original and
    // derived pairs must stay in the same refused component.
    assert_eq!(result.len(), 1);
    assert_eq!(blocked.sources.len(), 4);
    assert_eq!(blocked.pins.len(), 4);
}

#[test]
fn incoming_dependencies_join_unpaired_sources_without_changing_physical_partners() {
    for (left, right, reference) in [("a", "b", "b"), ("é", "à", "a\u{300}")] {
        let (mut candidates, mut bindings, mut evidence) = input(false);
        candidates.truncate(3);
        bindings.truncate(3);
        evidence.truncate(3);
        for (i, lineage) in [left, right, "unrelated"].iter().enumerate() {
            candidates[i].base = key(lineage);
            candidates[i].source_identity = key(lineage);
            candidates[i].signature = signature(lineage, None);
            evidence[i].identity = key(lineage);
            evidence[i].signature = candidates[i].signature.clone();
            evidence[i].partner = None;
        }
        let arrival = incoming(key(left), signature("incoming", Some(reference)));
        let proposals = a::plan(&context(), &candidates, &[], &[arrival]).unwrap();
        let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
        assert_eq!(result.len(), 2);
        let joined = component(&result, 1);
        assert_eq!(joined.sources, evidence[..2]);
        assert_eq!(joined.pins.len(), 2);
        assert!(joined.pins.iter().all(|p| p.partner_candidate.is_none()
            && p.final_signature.parts().2.is_none()
            && p.match_arrival.is_none()));
        assert!(component(&result, 3).reasons.is_empty());
        let mut reverse = proposals;
        reverse.reverse();
        bindings.reverse();
        evidence.reverse();
        assert_eq!(
            c::plan(&reverse, &bindings, &evidence, &[]).unwrap(),
            result
        );
    }
}

#[test]
fn incoming_dependency_retains_unbound_peer_but_cannot_borrow_another_owner() {
    for different_owner in [false, true] {
        let (mut candidates, mut bindings, mut evidence) = input(false);
        candidates.truncate(1);
        bindings.truncate(1);
        evidence.truncate(2);
        candidates[0].signature = signature("a", None);
        evidence[0].signature = candidates[0].signature.clone();
        evidence[0].partner = None;
        evidence[1].signature = signature("b", None);
        evidence[1].partner = None;
        if different_owner {
            evidence[1].identity = Key::new("b".into(), PinOwner::Space("app".into())).unwrap();
        }
        let arrival = incoming(key("a"), signature("incoming", Some("b")));
        let proposals = a::plan(&context(), &candidates, &[], &[arrival]).unwrap();
        let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
        assert_eq!(result.len(), 1);
        assert!(result[0].reasons.contains(&c::Reason::MissingPartner));
        assert_eq!(
            result[0].sources,
            evidence[..if different_owner { 1 } else { 2 }]
        );
        assert!(result[0].pins[0].match_arrival.is_none());
        assert!(result[0].pins[0].partner_candidate.is_none());
    }
}

#[test]
fn duplicate_components_retain_every_original_image_and_require_equal_local_fields_and_assets() {
    let (candidates, bindings, mut evidence) = input(true);
    let proposals = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].pins.len(), 2);
    assert!(result[0].reasons.is_empty(), "{:?}", result[0].reasons);
    assert_eq!(result[0].sources, evidence);
    evidence[2]
        .comparable
        .extend_from_slice(b"different-favicon-or-raw-date");
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    assert!(result[0].reasons.contains(&c::Reason::LocalFieldsDiffer));
    assert_eq!(result[0].sources, evidence);
}

#[test]
fn one_ambiguous_half_blocks_its_entire_component_and_retains_unbound_neighbors() {
    for case in 0..4 {
        let (candidates, bindings, mut evidence) = input(false);
        let proposals = a::plan(&context(), &candidates, &[], &[]).unwrap();
        match case {
            0 => evidence[2].partner = Some(row(999)),
            1 => evidence[3].partner = None,
            2 => evidence[2].partner = Some(row(3)),
            3 => {
                let mut extra = evidence[2].clone();
                extra.row = row(99);
                extra.identity = key("extra");
                extra.partner = Some(row(3));
                extra.original = b"unbound-inbound-neighbor".to_vec();
                evidence.push(extra);
            }
            _ => unreachable!(),
        }
        let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
        let blocked = component(&result, 3);
        assert!(!blocked.reasons.is_empty());
        assert_eq!(
            blocked
                .pins
                .iter()
                .map(|p| p.allocation.candidate)
                .collect::<Vec<_>>(),
            vec![3, 4]
        );
        assert!(component(&result, 1).reasons.is_empty());
        assert!(blocked.pins.iter().all(|p| p.match_arrival.is_none()));
        if case == 3 {
            assert!(blocked.sources.iter().any(|r| r.row == row(99)));
        }
    }
}

#[test]
fn conflicting_collapsed_edges_and_cross_owner_pairs_are_not_silently_rewired() {
    let (mut candidates, bindings, mut evidence) = input(true);
    candidates[3].signature = signature("different-b", Some("a"));
    evidence[3].signature = candidates[3].signature.clone();
    let proposals = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    assert_eq!(result.len(), 1);
    assert!(result[0].reasons.contains(&c::Reason::ConflictingPartners));
    assert_eq!(result[0].sources, evidence);
    let (mut candidates, bindings, evidence) = input(false);
    candidates[2].base = Key::new("a".into(), PinOwner::Profile("another".into())).unwrap();
    let proposals = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    let blocked = component(&result, 3);
    assert_eq!(blocked.pins.len(), 2);
    assert!(blocked.reasons.contains(&c::Reason::MissingPartner));
}

#[test]
fn history_and_external_references_gate_every_match_without_losing_arrival_descriptors() {
    let (candidates, bindings, evidence) = input(false);
    let initial = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let target = selected(&initial, 3).allocation.target.clone();
    let arrival = incoming(
        target.clone(),
        candidates[2]
            .signature
            .with_partner(Some(selected(&initial, 4).allocation.target.lineage())),
    );
    let occupied = a::Occupant {
        key: target,
        state: a::Occupancy::DeletionHistory,
    };
    let proposals = a::plan(
        &context(),
        &candidates,
        &[occupied],
        std::slice::from_ref(&arrival),
    )
    .unwrap();
    let external = c::ExternalReference {
        source: b"bookmark-ref".to_vec(),
        target: row(4),
        original: b"exact-original-reference".to_vec(),
    };
    let result = c::plan(
        &proposals,
        &bindings,
        &evidence,
        std::slice::from_ref(&external),
    )
    .unwrap();
    let blocked = component(&result, 3);
    assert!(
        blocked
            .reasons
            .contains(&c::Reason::Allocation(a::Reason::OccupiedIdentity))
    );
    assert!(blocked.reasons.contains(&c::Reason::ExternalReference));
    assert_eq!(blocked.external, vec![external]);
    assert!(blocked.pins.iter().all(|p| p.match_arrival.is_none()));
    assert_eq!(blocked.pins[0].arrivals, vec![arrival]);
    assert!(component(&result, 1).reasons.is_empty());
}

#[test]
fn missing_or_changed_source_bindings_and_mixed_plans_never_produce_a_partial_success() {
    let (candidates, mut bindings, mut evidence) = input(false);
    let mut proposals = a::plan(&context(), &candidates, &[], &[]).unwrap();
    bindings.pop();
    assert_eq!(
        c::plan(&proposals, &bindings, &evidence, &[]),
        Err(c::Error::InvalidBinding)
    );
    let (_, bindings, _) = input(false);
    evidence[2].revision = StoreRevision::new(8).unwrap();
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    assert!(
        component(&result, 3)
            .reasons
            .contains(&c::Reason::ChangedSource)
    );
    evidence[2].original.clear();
    assert_eq!(
        c::plan(&proposals, &bindings, &evidence, &[]),
        Err(c::Error::InvalidEvidence)
    );
    let (_, _, evidence) = input(false);
    proposals[0].allocation.context.generation = Generation::new(99).unwrap();
    assert_eq!(
        c::plan(&proposals, &bindings, &evidence, &[]),
        Err(c::Error::MixedContext)
    );
}

#[test]
fn permutations_preserve_components_evidence_and_conflicting_arrival_order() {
    let (mut candidates, mut bindings, mut evidence) = input(false);
    let initial = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let target = selected(&initial, 3).allocation.target.clone();
    let first = incoming(target, candidates[2].signature.clone());
    let mut second = first.clone();
    second.payload_digest[0] ^= 1;
    let mut arrivals = vec![first, second];
    let mut external = vec![
        c::ExternalReference {
            source: b"z".to_vec(),
            target: row(4),
            original: b"z".to_vec(),
        },
        c::ExternalReference {
            source: b"a".to_vec(),
            target: row(3),
            original: b"a".to_vec(),
        },
    ];
    let proposals = a::plan(&context(), &candidates, &[], &arrivals).unwrap();
    let expected = c::plan(&proposals, &bindings, &evidence, &external).unwrap();
    for bits in 0..32 {
        if bits & 1 != 0 {
            candidates.reverse();
        }
        if bits & 2 != 0 {
            bindings.reverse();
        }
        if bits & 4 != 0 {
            evidence.reverse();
        }
        if bits & 8 != 0 {
            arrivals.reverse();
        }
        if bits & 16 != 0 {
            external.reverse();
        }
        let mut p = a::plan(&context(), &candidates, &[], &arrivals).unwrap();
        p.reverse();
        assert_eq!(
            c::plan(&p, &bindings, &evidence, &external).unwrap(),
            expected
        );
    }
    assert_eq!(
        expected
            .iter()
            .flat_map(|c| c.sources.iter().map(|s| s.row.clone()))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([row(1), row(2), row(3), row(4)])
    );
}

#[test]
fn normalized_partner_ambiguity_includes_competing_bound_and_unbound_source_evidence() {
    let (mut candidates, mut bindings, mut evidence) = input(false);
    candidates.truncate(2);
    bindings.truncate(2);
    evidence.truncate(2);
    candidates[0].signature = signature("a-1", Some("ǅ"));
    evidence[0].signature = candidates[0].signature.clone();
    candidates[1].base = key("ǅ");
    candidates[1].source_identity = key("ǅ");
    evidence[1].identity = key("ǅ");
    let mut extra = candidates[1].clone();
    extra.id = 99;
    extra.row = row(99);
    extra.source_row = row(99);
    extra.base = key("ǆ");
    extra.source_identity = key("ǆ");
    extra.signature = signature("extra", None);
    let mut image = evidence[1].clone();
    image.row = row(99);
    image.identity = key("ǆ");
    image.partner = None;
    image.signature = extra.signature.clone();
    image.original = b"ambiguous-unbound-original".to_vec();
    evidence.push(image);
    let proposals = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].sources.len(), 3);
    assert!(
        result[0]
            .reasons
            .contains(&c::Reason::AmbiguousPartnerIdentity)
    );
    candidates.push(extra);
    bindings.push(c::Binding {
        candidate: 99,
        sources: vec![row(99)],
    });
    let proposals = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].pins.len(), 3);
    assert_eq!(result[0].sources.len(), 3);
    assert!(
        result[0]
            .reasons
            .contains(&c::Reason::AmbiguousPartnerIdentity)
    );
}

#[test]
fn identity_collision_joins_otherwise_disconnected_components_and_retains_the_occupant() {
    let (mut candidates, mut bindings, mut evidence) = input(false);
    let initial = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let occupied = selected(&initial, 3).allocation.target.clone();
    let mut extra = candidates[2].clone();
    extra.id = 99;
    extra.row = row(99);
    extra.source_row = row(99);
    extra.base = occupied.clone();
    extra.source_identity = occupied;
    extra.signature = signature("occupant", None);
    let mut image = evidence[2].clone();
    image.row = row(99);
    image.identity = extra.source_identity.clone();
    image.signature = extra.signature.clone();
    image.partner = None;
    image.original = b"original-occupied-identity".to_vec();
    candidates.push(extra);
    evidence.push(image);
    bindings.push(c::Binding {
        candidate: 99,
        sources: vec![row(99)],
    });
    let proposals = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    let blocked = component(&result, 3);
    assert_eq!(
        blocked
            .pins
            .iter()
            .map(|p| p.allocation.candidate)
            .collect::<Vec<_>>(),
        vec![3, 4, 99]
    );
    assert_eq!(blocked.sources.len(), 3);
    assert!(
        blocked
            .reasons
            .contains(&c::Reason::Allocation(a::Reason::CompetingCandidate))
    );
    assert!(component(&result, 1).reasons.is_empty());
}

#[test]
fn lookup_alias_components_retain_each_physical_source_and_unbound_occupant() {
    for (left, right) in [("é", "e\u{301}"), ("ǅ", "ǆ")] {
        let mut candidates = Vec::new();
        let mut bindings = Vec::new();
        let mut evidence = Vec::new();
        for (id, lineage) in [(1, left), (2, right), (3, "independent"), (4, right)] {
            let candidate = a::Candidate {
                id,
                row: row(id),
                source_row: row(id),
                source_revision: StoreRevision::new(7).unwrap(),
                source_identity: key(lineage),
                base: key(lineage),
                index: id as i64,
                signature: signature(&format!("pin-{id}"), None),
            };
            evidence.push(c::RowEvidence {
                row: row(id),
                revision: candidate.source_revision,
                identity: candidate.source_identity.clone(),
                signature: candidate.signature.clone(),
                partner: None,
                original: vec![id as u8],
                comparable: vec![id as u8],
            });
            if id != 4 {
                bindings.push(c::Binding {
                    candidate: id,
                    sources: vec![row(id)],
                });
                candidates.push(candidate);
            }
        }
        let held = a::Occupant {
            key: key(right),
            state: a::Occupancy::Local { row: row(4) },
        };
        let proposals = a::plan(&context(), &candidates, std::slice::from_ref(&held), &[]).unwrap();
        let result = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
        assert_eq!(
            result.len(),
            2,
            "lookup aliases share one complete repair component"
        );
        let repair = component(&result, 1);
        assert_eq!(
            repair
                .pins
                .iter()
                .map(|p| p.allocation.candidate)
                .collect::<Vec<_>>(),
            [1, 2]
        );
        assert_eq!(
            repair
                .sources
                .iter()
                .map(|s| s.row.clone())
                .collect::<Vec<_>>(),
            [row(1), row(2), row(4)]
        );
        assert!(
            repair
                .reasons
                .contains(&c::Reason::Allocation(a::Reason::ClientTagAlias))
        );
        assert!(repair.pins.iter().all(|p| p.match_arrival.is_none()));
        assert!(component(&result, 3).reasons.is_empty());
        for source in &repair.sources {
            assert_eq!(
                source,
                evidence.iter().find(|e| e.row == source.row).unwrap()
            );
        }
        assert_eq!(repair.pins[0].allocation.target, key(left));
        assert_eq!(repair.pins[1].allocation.target, key(right));
        candidates.reverse();
        bindings.reverse();
        evidence.reverse();
        let reversed = a::plan(&context(), &candidates, &[held], &[]).unwrap();
        assert_eq!(
            c::plan(&reversed, &bindings, &evidence, &[]).unwrap(),
            result
        );
    }
}

#[test]
fn aliased_arrivals_are_exact_repair_evidence_never_automatic_matches() {
    for (local, remote) in [("é", "e\u{301}"), ("ǆ", "ǅ")] {
        let (mut candidates, mut bindings, mut evidence) = input(false);
        candidates.truncate(1);
        bindings.truncate(1);
        evidence.truncate(1);
        candidates[0].base = key(local);
        candidates[0].source_identity = key(local);
        candidates[0].signature = signature("same", None);
        evidence[0].identity = key(local);
        evidence[0].signature = signature("same", None);
        evidence[0].partner = None;
        let arrival = incoming(key(remote), signature("same", None));
        let mut proposals =
            a::plan(&context(), &candidates, &[], std::slice::from_ref(&arrival)).unwrap();
        let components = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
        assert_eq!(components.len(), 1);
        assert_eq!(components[0].pins[0].arrivals, [arrival]);
        assert_eq!(components[0].pins[0].allocation.target, key(local));
        assert!(components[0].pins[0].match_arrival.is_none());
        assert!(
            components[0]
                .reasons
                .contains(&c::Reason::Allocation(a::Reason::ClientTagAlias))
        );
        proposals[0].disposition = a::Disposition::Established;
        assert_eq!(
            c::plan(&proposals, &bindings, &evidence, &[]),
            Err(c::Error::InvalidProposal)
        );
    }
}

#[test]
fn materialized_derived_pair_rechecks_current_complete_component_before_matching() {
    let (original, _, _) = input(false);
    let old = a::plan(&context(), &original, &[], &[]).unwrap();
    let left = selected(&old, 3).allocation.clone();
    let right = selected(&old, 4).allocation.clone();
    let mut current = Vec::new();
    let mut origins = Vec::new();
    let mut bindings = Vec::new();
    let mut sources = Vec::new();
    let mut occupied = Vec::new();
    for (a, peer) in [(&left, &right), (&right, &left)] {
        let mut candidate = a.members[0].clone();
        candidate.base = a.target.clone();
        candidate.source_identity = a.target.clone();
        candidate.source_revision = StoreRevision::new(19).unwrap();
        candidate.signature = candidate
            .signature
            .with_partner(Some(peer.target.lineage()));
        origins.push(a::MaterializedOrigin {
            row: candidate.row.clone(),
            base: a.base.clone(),
            target: a.target.clone(),
            ordinal: a.ordinal,
            rule_version: a.rule_version,
        });
        bindings.push(c::Binding {
            candidate: candidate.id,
            sources: vec![candidate.row.clone()],
        });
        sources.push(c::RowEvidence {
            row: candidate.row.clone(),
            revision: candidate.source_revision,
            identity: candidate.source_identity.clone(),
            signature: candidate.signature.clone(),
            partner: Some(peer.row.clone()),
            original: vec![a.candidate as u8, 1, 2, 3],
            comparable: vec![a.candidate as u8, 4, 5, 6],
        });
        occupied.push(a::Occupant {
            key: a.target.clone(),
            state: a::Occupancy::Local {
                row: candidate.row.clone(),
            },
        });
        current.push(candidate);
    }
    let arriving = incoming(left.target.clone(), current[0].signature.clone());
    let proposals = a::continuations(
        &context(),
        &current,
        &origins,
        &occupied,
        std::slice::from_ref(&arriving),
    )
    .unwrap();
    let result = c::plan(&proposals, &bindings, &sources, &[]).unwrap();
    assert_eq!(result.len(), 1);
    assert!(result[0].reasons.is_empty());
    assert_eq!(result[0].sources, sources);
    assert_eq!(result[0].pins[0].match_arrival, Some(arriving));
    assert_eq!(result[0].pins[0].partner_candidate, Some(4));
    let mut broken = sources.clone();
    broken[1].partner = None;
    let result = c::plan(&proposals, &bindings, &broken, &[]).unwrap();
    assert!(!result[0].reasons.is_empty());
    assert!(result[0].pins.iter().all(|p| p.match_arrival.is_none()));
    let mut different = sources.clone();
    different[0].revision = StoreRevision::new(20).unwrap();
    let result = c::plan(&proposals, &bindings, &different, &[]).unwrap();
    assert!(result[0].reasons.contains(&c::Reason::ChangedSource));
    assert!(result[0].pins.iter().all(|p| p.match_arrival.is_none()));
}

// Owner policy 2026-10-30 (G1-F2): ordinal-zero scope fan-in matches without a
// prompt; the whole split component must still be lossless.
fn zero_staged(
    candidates: &[a::Candidate],
    arrivals: &[a::Arrival],
) -> (Vec<a::Proposal>, Vec<a::Proposal>) {
    let fixed = a::plan(&context(), candidates, &[], &[])
        .unwrap()
        .iter()
        .flat_map(|p| {
            p.allocation.members.iter().map(|m| a::StagedAllocation {
                candidate: m.id,
                target: p.allocation.target.clone(),
                ordinal: p.allocation.ordinal,
                rule_version: p.allocation.rule_version,
            })
        })
        .collect::<Vec<_>>();
    // A converted source that holds an accepted association discloses its
    // lineage, which rule (a) requires.
    let published = candidates
        .iter()
        .filter(|c| c.source_identity != c.base)
        .map(|c| a::Occupant {
            key: c.source_identity.clone(),
            state: a::Occupancy::Established {
                row: c.source_row.clone(),
                server_id: Some(ServerEntityId::new(format!("source-{}", c.id)).unwrap()),
            },
        })
        .collect::<Vec<_>>();
    let run = |policy| {
        a::staged_with(policy, &context(), candidates, &fixed, &published, arrivals).unwrap()
    };
    (run(a::OrdinalZero::Refuse), run(a::OrdinalZero::Automatic))
}
fn zero_pin(components: &[c::Component], id: u64) -> (&c::Component, &c::PlannedPin) {
    let found = component(components, id);
    (
        found,
        found
            .pins
            .iter()
            .find(|p| p.allocation.candidate == id)
            .unwrap(),
    )
}
#[test]
fn ordinal_zero_sole_candidate_split_pair_matches_only_under_the_automatic_policy() {
    let (mut candidates, mut bindings, mut evidence) = input(false);
    candidates.truncate(2);
    bindings.truncate(2);
    evidence.truncate(2);
    // Converted from published Profile-owned sources to the App target.
    for (c, e) in candidates.iter_mut().zip(&mut evidence) {
        let old = Key::new(c.base.lineage().into(), PinOwner::Profile("old".into())).unwrap();
        c.source_identity = old.clone();
        c.row = row(100 + c.id); // A new staged row; the source stays a backup.
        e.identity = old;
    }
    // Remote titles differ from both local rows: rule (a) needs no signature.
    let left = incoming(key("a"), signature("remote a", Some("b")));
    let mut right = incoming(key("b"), signature("remote b", Some("a")));
    right.server_id = ServerEntityId::new("server-peer".into()).unwrap();
    let (refuse, automatic) = zero_staged(&candidates, &[left.clone(), right.clone()]);
    let refused = c::plan(&refuse, &bindings, &evidence, &[]).unwrap();
    assert!(
        refused[0]
            .reasons
            .contains(&c::Reason::Allocation(a::Reason::UnexpectedArrival))
    );
    // The default component entry point keeps the original refusal.
    let refused = c::plan(&automatic, &bindings, &evidence, &[]).unwrap();
    assert!(
        refused[0]
            .reasons
            .contains(&c::Reason::Allocation(a::Reason::UnexpectedArrival))
    );
    let result = c::plan_with(
        a::OrdinalZero::Automatic,
        &automatic,
        &bindings,
        &evidence,
        &[],
    )
    .unwrap();
    assert_eq!(result.len(), 1);
    assert!(result[0].reasons.is_empty(), "{:?}", result[0].reasons);
    assert_eq!(zero_pin(&result, 1).1.match_arrival, Some(left.clone()));
    assert_eq!(zero_pin(&result, 2).1.match_arrival, Some(right));
    assert_eq!(zero_pin(&result, 1).1.allocation.ordinal, 0);
    // An unresolved incoming reference still blocks the whole component.
    let dangling = incoming(key("a"), signature("remote a", Some("missing")));
    let (_, automatic) = zero_staged(&candidates, std::slice::from_ref(&dangling));
    let result = c::plan_with(
        a::OrdinalZero::Automatic,
        &automatic,
        &bindings,
        &evidence,
        &[],
    )
    .unwrap();
    let (blocked, pin) = zero_pin(&result, 1);
    assert!(blocked.reasons.contains(&c::Reason::MissingPartner));
    assert_eq!(pin.match_arrival, None);
    // Different local-only fields of grouped sources still block.
    let mut changed = evidence.clone();
    changed[0].revision = StoreRevision::new(20).unwrap();
    let (_, automatic) = zero_staged(&candidates, std::slice::from_ref(&left));
    let result = c::plan_with(
        a::OrdinalZero::Automatic,
        &automatic,
        &bindings,
        &changed,
        &[],
    )
    .unwrap();
    assert!(
        zero_pin(&result, 1)
            .0
            .reasons
            .contains(&c::Reason::ChangedSource)
    );
}
#[test]
fn ordinal_zero_fan_in_requires_the_final_zero_variant_signature() {
    let (candidates, bindings, evidence) = input(false);
    let equal = incoming(key("a"), candidates[0].signature.clone());
    let (_, automatic) = zero_staged(&candidates, std::slice::from_ref(&equal));
    let result = c::plan_with(
        a::OrdinalZero::Automatic,
        &automatic,
        &bindings,
        &evidence,
        &[],
    )
    .unwrap();
    let (matched, pin) = zero_pin(&result, 1);
    assert!(matched.reasons.is_empty(), "{:?}", matched.reasons);
    assert_eq!(pin.allocation.ordinal, 0);
    assert_eq!(pin.match_arrival, Some(equal));
    // The sibling copy's signature at the shared lineage is not admitted.
    let sibling = incoming(key("a"), candidates[2].signature.clone());
    let (_, automatic) = zero_staged(&candidates, std::slice::from_ref(&sibling));
    let result = c::plan_with(
        a::OrdinalZero::Automatic,
        &automatic,
        &bindings,
        &evidence,
        &[],
    )
    .unwrap();
    let (blocked, pin) = zero_pin(&result, 1);
    assert!(blocked.reasons.contains(&c::Reason::FinalSignatureMismatch));
    assert_eq!(pin.match_arrival, None);
}
