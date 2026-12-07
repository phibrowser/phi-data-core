//! P4 dead-partner equality (review R-g2-1b, 2026-11-04): the awaiting map
//! of `components::plan_awaiting`. Synthetic planner inputs only.
use phi_core::{
    ids::{Generation, LocalTabId, OperationId, ServerEntityId, ServerVersion, StoreRevision},
    pin_identity::{Key, allocation as a, components as c},
    wire::PinOwner,
};
use std::collections::BTreeMap;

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
/// Unpaired candidates `(id, lineage, title)`, one source each.
fn input(pins: &[(u64, &str, &str)]) -> (Vec<a::Candidate>, Vec<c::Binding>, Vec<c::RowEvidence>) {
    let mut candidates = Vec::new();
    let mut bindings = Vec::new();
    let mut evidence = Vec::new();
    for &(id, lineage, title) in pins {
        let candidate = a::Candidate {
            id,
            row: row(id),
            source_row: row(id),
            source_revision: StoreRevision::new(7).unwrap(),
            source_identity: key(lineage),
            base: key(lineage),
            index: id as i64,
            signature: signature(title, None),
        };
        evidence.push(c::RowEvidence {
            row: row(id),
            revision: candidate.source_revision,
            identity: key(lineage),
            signature: candidate.signature.clone(),
            partner: None,
            original: format!("full-synthetic-row-{id}").into_bytes(),
            comparable: format!("synthetic-local-fields-{title}").into_bytes(),
        });
        bindings.push(c::Binding {
            candidate: id,
            sources: vec![row(id)],
        });
        candidates.push(candidate);
    }
    (candidates, bindings, evidence)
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
fn pin(result: &[c::Component], id: u64) -> (&c::Component, &c::PlannedPin) {
    result
        .iter()
        .find_map(|c| {
            c.pins
                .iter()
                .find(|p| p.allocation.candidate == id)
                .map(|p| (c, p))
        })
        .unwrap()
}
/// Rule (a) needs a disclosed lineage: an accepted association of the same
/// lineage under another owner (a converted source's backup).
fn disclosed(lineage: &str) -> Vec<a::Occupant> {
    vec![a::Occupant {
        key: Key::new(lineage.into(), PinOwner::Profile("account-backup".into())).unwrap(),
        state: a::Occupancy::Established {
            row: row(99),
            server_id: Some(ServerEntityId::new("server-backup".into()).unwrap()),
        },
    }]
}
fn awaiting(entries: &[(u64, &str)]) -> BTreeMap<LocalTabId, String> {
    entries
        .iter()
        .map(|(id, l)| (row(*id), l.to_string()))
        .collect()
}

/// D1 under rule (a): the arrival's split reference names no proposal, so
/// the planner records `MissingPartner` unless the bound source awaits that
/// exact dead lineage. The final signature then carries it.
#[test]
fn awaiting_map_clears_missing_partner_for_the_sole_candidate() {
    let (candidates, bindings, evidence) = input(&[(1, "s", "survivor")]);
    let target = a::plan(&context(), &candidates, &[], &[]).unwrap()[0]
        .allocation
        .target
        .clone();
    let arrival = incoming(target, signature("survivor", Some("dead")));
    let proposals = a::plan_with(
        a::OrdinalZero::SoleCandidate,
        &context(),
        &candidates,
        &disclosed("s"),
        std::slice::from_ref(&arrival),
    )
    .unwrap();
    let plain = c::plan_with(
        a::OrdinalZero::SoleCandidate,
        &proposals,
        &bindings,
        &evidence,
        &[],
    )
    .unwrap();
    assert!(
        pin(&plain, 1)
            .0
            .reasons
            .contains(&c::Reason::MissingPartner)
    );
    assert_eq!(pin(&plain, 1).1.match_arrival, None);
    let dead = c::plan_awaiting(
        a::OrdinalZero::SoleCandidate,
        &proposals,
        &bindings,
        &evidence,
        &[],
        &awaiting(&[(1, "dead")]),
    )
    .unwrap();
    let (component, planned) = pin(&dead, 1);
    assert!(component.reasons.is_empty(), "{:?}", component.reasons);
    assert_eq!(planned.match_arrival, Some(arrival));
    assert_eq!(planned.partner_candidate, None);
    assert_eq!(planned.final_signature.parts().2, Some("dead"));
    // The awaited lineage compares in native local-lineage form.
    let upper = c::plan_awaiting(
        a::OrdinalZero::SoleCandidate,
        &proposals,
        &bindings,
        &evidence,
        &[],
        &awaiting(&[(1, "DEAD")]),
    )
    .unwrap();
    assert!(pin(&upper, 1).0.reasons.is_empty());
}

/// D2 under a positive ordinal: the final signature needs the awaited
/// partner reference to equal the arrival's.
#[test]
fn awaiting_map_restores_final_signature_equality_for_a_positive_ordinal() {
    let (candidates, bindings, evidence) = input(&[(1, "s", "first"), (2, "s", "second")]);
    let initial = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let positive = initial
        .iter()
        .find(|p| p.allocation.ordinal > 0)
        .unwrap()
        .allocation
        .clone();
    let title = candidates[positive.candidate as usize - 1]
        .signature
        .parts()
        .0;
    let arrival = incoming(positive.target.clone(), signature(title, Some("dead")));
    let proposals = a::plan(&context(), &candidates, &[], std::slice::from_ref(&arrival)).unwrap();
    let plain = c::plan(&proposals, &bindings, &evidence, &[]).unwrap();
    let reasons = &pin(&plain, positive.candidate).0.reasons;
    assert!(reasons.contains(&c::Reason::MissingPartner), "{reasons:?}");
    assert!(
        reasons.contains(&c::Reason::FinalSignatureMismatch),
        "{reasons:?}"
    );
    let dead = c::plan_awaiting(
        a::OrdinalZero::Refuse,
        &proposals,
        &bindings,
        &evidence,
        &[],
        &awaiting(&[(positive.candidate, "dead")]),
    )
    .unwrap();
    let (component, planned) = pin(&dead, positive.candidate);
    assert!(component.reasons.is_empty(), "{:?}", component.reasons);
    assert_eq!(planned.match_arrival, Some(arrival));
    // A different awaited lineage is not equal state.
    let other = c::plan_awaiting(
        a::OrdinalZero::Refuse,
        &proposals,
        &bindings,
        &evidence,
        &[],
        &awaiting(&[(positive.candidate, "other")]),
    )
    .unwrap();
    let reasons = &pin(&other, positive.candidate).0.reasons;
    assert!(reasons.contains(&c::Reason::MissingPartner), "{reasons:?}");
}

/// A live `L` anywhere in the planner input (a proposal target or arrival, or
/// an evidence source, under any owner) makes the awaiting entry inert: the
/// result equals the planner without the map, so the ordinary reasons decide.
/// Matching one side of an unresolved split is not enough. (Held input not
/// attached to any proposal is outside the planner; the Store's lineage
/// death test refuses an awaiting entry for it.)
#[test]
fn a_live_partner_keeps_missing_partner_despite_the_awaiting_map() {
    // L is a proposal target.
    let (candidates, bindings, evidence) = input(&[(1, "s", "survivor"), (2, "dead", "partner")]);
    let initial = a::plan(&context(), &candidates, &[], &[]).unwrap();
    let target = initial
        .iter()
        .find(|p| p.allocation.candidate == 1)
        .unwrap()
        .allocation
        .target
        .clone();
    let arrival = incoming(target.clone(), signature("survivor", Some("dead")));
    let proposals = a::plan_with(
        a::OrdinalZero::SoleCandidate,
        &context(),
        &candidates,
        &disclosed("s"),
        std::slice::from_ref(&arrival),
    )
    .unwrap();
    let result = c::plan_awaiting(
        a::OrdinalZero::SoleCandidate,
        &proposals,
        &bindings,
        &evidence,
        &[],
        &awaiting(&[(1, "dead")]),
    )
    .unwrap();
    assert_eq!(
        result,
        c::plan_with(
            a::OrdinalZero::SoleCandidate,
            &proposals,
            &bindings,
            &evidence,
            &[]
        )
        .unwrap()
    );
    assert_eq!(pin(&result, 1).1.final_signature.parts().2, None);
    // L is an evidence source that is not a candidate of this pass.
    let (candidates, bindings, mut evidence) = input(&[(1, "s", "survivor")]);
    evidence.push(c::RowEvidence {
        row: row(9),
        revision: StoreRevision::new(7).unwrap(),
        identity: key("dead"),
        signature: signature("partner", None),
        partner: None,
        original: b"full-synthetic-row-9".to_vec(),
        comparable: b"synthetic-local-fields-partner".to_vec(),
    });
    let proposals = a::plan_with(
        a::OrdinalZero::SoleCandidate,
        &context(),
        &candidates,
        &disclosed("s"),
        std::slice::from_ref(&arrival),
    )
    .unwrap();
    let result = c::plan_awaiting(
        a::OrdinalZero::SoleCandidate,
        &proposals,
        &bindings,
        &evidence,
        &[],
        &awaiting(&[(1, "dead")]),
    )
    .unwrap();
    assert!(
        pin(&result, 1)
            .0
            .reasons
            .contains(&c::Reason::MissingPartner)
    );
    assert_eq!(pin(&result, 1).1.match_arrival, None);
}

/// Every source bound to the candidate must await the lineage; a partial
/// binding awaits nothing.
#[test]
fn a_partial_binding_keeps_missing_partner() {
    let (candidates, mut bindings, mut evidence) = input(&[(1, "s", "survivor")]);
    evidence.push(c::RowEvidence {
        row: row(5),
        revision: StoreRevision::new(7).unwrap(),
        identity: Key::new("s".into(), PinOwner::Profile("account-p".into())).unwrap(),
        signature: signature("survivor", None),
        partner: None,
        original: b"full-synthetic-row-5".to_vec(),
        comparable: b"synthetic-local-fields-survivor".to_vec(),
    });
    bindings[0].sources.push(row(5));
    let target = a::plan(&context(), &candidates, &[], &[]).unwrap()[0]
        .allocation
        .target
        .clone();
    let arrival = incoming(target, signature("survivor", Some("dead")));
    let proposals = a::plan_with(
        a::OrdinalZero::SoleCandidate,
        &context(),
        &candidates,
        &disclosed("s"),
        std::slice::from_ref(&arrival),
    )
    .unwrap();
    let partial = c::plan_awaiting(
        a::OrdinalZero::SoleCandidate,
        &proposals,
        &bindings,
        &evidence,
        &[],
        &awaiting(&[(1, "dead")]),
    )
    .unwrap();
    assert!(
        pin(&partial, 1)
            .0
            .reasons
            .contains(&c::Reason::MissingPartner)
    );
    let complete = c::plan_awaiting(
        a::OrdinalZero::SoleCandidate,
        &proposals,
        &bindings,
        &evidence,
        &[],
        &awaiting(&[(1, "dead"), (5, "dead")]),
    )
    .unwrap();
    assert!(pin(&complete, 1).0.reasons.is_empty());
}

/// With an empty map the planner is `plan_with` byte for byte; an entry for
/// an unknown source or an empty lineage is invalid evidence.
#[test]
fn an_empty_awaiting_map_equals_plan_with_and_bad_entries_are_refused() {
    let (candidates, bindings, evidence) =
        input(&[(1, "s", "same"), (2, "s", "same"), (3, "t", "other")]);
    let initial = a::plan(&context(), &candidates, &[], &[]).unwrap();
    for policy in [
        a::OrdinalZero::Refuse,
        a::OrdinalZero::SoleCandidate,
        a::OrdinalZero::PageFanIn,
        a::OrdinalZero::Automatic,
    ] {
        for proposal in &initial {
            for partner in [None, Some("dead"), Some("t")] {
                let arrival = incoming(
                    proposal.allocation.target.clone(),
                    signature("same", partner),
                );
                let Ok(proposals) = a::plan_with(
                    policy,
                    &context(),
                    &candidates,
                    &[],
                    std::slice::from_ref(&arrival),
                ) else {
                    continue;
                };
                assert_eq!(
                    c::plan_with(policy, &proposals, &bindings, &evidence, &[]),
                    c::plan_awaiting(
                        policy,
                        &proposals,
                        &bindings,
                        &evidence,
                        &[],
                        &BTreeMap::new()
                    ),
                );
            }
        }
    }
    let proposals = a::plan(&context(), &candidates, &[], &[]).unwrap();
    for bad in [awaiting(&[(8, "dead")]), awaiting(&[(1, "")])] {
        assert_eq!(
            c::plan_awaiting(
                a::OrdinalZero::Refuse,
                &proposals,
                &bindings,
                &evidence,
                &[],
                &bad
            ),
            Err(c::Error::InvalidEvidence)
        );
    }
}
