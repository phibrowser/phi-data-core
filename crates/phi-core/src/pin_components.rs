//! Whole-component reference and local-evidence planning after finite allocation.
//!
//! Inputs are account-worker snapshots, not host-supplied assertions. The store
//! must capture complete original rows/assets and canonical comparison images,
//! bind the evidence digest and validate the resulting transaction. A component
//! plan is not permission to attach a cursor or discard its retained evidence.
use super::{Key, allocation as ids, conflicts};
use crate::ids::{LocalTabId, StoreRevision};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RowEvidence {
    pub row: LocalTabId,
    pub revision: StoreRevision,
    pub identity: Key,
    pub signature: ids::Signature,
    pub partner: Option<LocalTabId>,
    /// Complete original row and both asset panes, including exact raw values.
    pub original: Vec<u8>,
    /// Canonical complete row/assets excluding only mechanical identity,
    /// owner, index, dormant, partner and revision fields. The store owns this
    /// encoding/coverage; an image containing only visible fields is invalid.
    pub comparable: Vec<u8>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    pub candidate: u64,
    /// Scope candidates can have multiple physical sources. All must be bound,
    /// not just the representative used for the allocation's provenance.
    pub sources: Vec<LocalTabId>,
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ExternalReference {
    pub source: Vec<u8>,
    pub target: LocalTabId,
    pub original: Vec<u8>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Reason {
    Allocation(ids::Reason),
    ChangedSource,
    LocalFieldsDiffer,
    MissingPartner,
    ConflictingPartners,
    SelfPartner,
    NonReciprocal,
    ExternalReference,
    AmbiguousPartnerIdentity,
    FinalSignatureMismatch,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlannedPin {
    pub allocation: ids::Allocation,
    pub partner_candidate: Option<u64>,
    pub final_signature: ids::Signature,
    pub arrivals: Vec<ids::Arrival>,
    /// Preliminary identity signatures are re-evaluated after partner remapping.
    /// Ordinary field merging and durable match provenance must still follow.
    pub match_arrival: Option<ids::Arrival>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Component {
    pub pins: Vec<PlannedPin>,
    /// Retained source-to-candidate bindings, including non-representative copies.
    pub bindings: Vec<Binding>,
    pub sources: Vec<RowEvidence>,
    pub external: Vec<ExternalReference>,
    /// Any reason gates the whole connected component, never only one half.
    pub reasons: BTreeSet<Reason>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidProposal,
    MixedContext,
    DuplicateSource,
    InvalidEvidence,
    InvalidBinding,
}

fn owner(key: &Key) -> Vec<u8> {
    // A fixed valid lineage frames owner kind/name without delimiter aliases.
    Key::new("x".into(), key.owner().clone())
        .expect("shorter valid key")
        .encode()
}
fn connect(edges: &mut [BTreeSet<usize>], a: usize, b: usize) {
    edges[a].insert(b);
    edges[b].insert(a);
}

pub fn plan(
    proposals: &[ids::Proposal],
    bindings: &[Binding],
    evidence: &[RowEvidence],
    external: &[ExternalReference],
) -> Result<Vec<Component>, Error> {
    plan_with(
        ids::OrdinalZero::Refuse,
        proposals,
        bindings,
        evidence,
        external,
    )
}

/// [`plan`] with an explicit ordinal-zero policy. `proposals` must be the
/// complete set from one allocation pass so the group size proves rule (a).
pub fn plan_with(
    policy: ids::OrdinalZero,
    proposals: &[ids::Proposal],
    bindings: &[Binding],
    evidence: &[RowEvidence],
    external: &[ExternalReference],
) -> Result<Vec<Component>, Error> {
    plan_awaiting(
        policy,
        proposals,
        bindings,
        evidence,
        external,
        &BTreeMap::new(),
    )
}

/// [`plan_with`] plus P4 dead-partner equality (review R-g2-1b, 2026-11-04).
/// `awaiting` maps a source row to the split partner lineage `L` it awaits.
/// The caller admits an entry only after proving locally, from captured or
/// recorded evidence, that `L`'s remote death is matched and that nothing live
/// carries `L`; the planner additionally ignores an entry whose lineage a
/// proposal, arrival or bound source of this input carries. An arrival whose split reference is `L` and names no
/// proposal or evidence source is then equal state rather than a missing
/// partner, when every source bound to the candidate awaits `L`; the final
/// signature carries `L` exactly as the awaiting projection publishes it. With
/// an empty map this is [`plan_with`] byte for byte.
pub fn plan_awaiting(
    policy: ids::OrdinalZero,
    proposals: &[ids::Proposal],
    bindings: &[Binding],
    evidence: &[RowEvidence],
    external: &[ExternalReference],
    awaiting: &BTreeMap<LocalTabId, String>,
) -> Result<Vec<Component>, Error> {
    if awaiting
        .iter()
        .any(|(row, partner)| partner.is_empty() || !evidence.iter().any(|e| &e.row == row))
    {
        return Err(Error::InvalidEvidence);
    }
    let sources: BTreeMap<_, _> = evidence.iter().map(|e| (&e.row, e)).collect();
    if sources.len() != evidence.len() {
        return Err(Error::DuplicateSource);
    }
    if evidence
        .iter()
        .any(|e| e.original.is_empty() || e.comparable.is_empty())
        || external
            .iter()
            .any(|e| e.original.is_empty() || e.source.is_empty())
    {
        return Err(Error::InvalidEvidence);
    }
    let mut candidates = BTreeMap::new();
    for (i, proposal) in proposals.iter().enumerate() {
        let a = &proposal.allocation;
        if proposals
            .first()
            .is_some_and(|p| p.allocation.context != a.context)
        {
            return Err(Error::MixedContext);
        }
        if a.members.is_empty() || a.members[0].id != a.candidate || a.members[0].row != a.row {
            return Err(Error::InvalidProposal);
        }
        if proposal.arrivals.iter().any(|arrival| {
            arrival.key != a.target
                && (!conflicts(&arrival.key, &a.target)
                    || !(matches!(&proposal.disposition, ids::Disposition::Repair(why)
                            if why.contains(&ids::Reason::ClientTagAlias))
                        || (policy == ids::OrdinalZero::Automatic
                            && a.ordinal == 0
                            && ids::canonical_alias(&arrival.key, &a.target)
                            && matches!(
                                proposal.disposition,
                                ids::Disposition::MatchPendingLosslessness(_)
                            ))))
        }) {
            return Err(Error::InvalidProposal);
        }
        for candidate in &a.members {
            if candidates.insert(candidate.id, (i, candidate)).is_some() {
                return Err(Error::InvalidProposal);
            }
        }
    }
    let mut bound = BTreeSet::new();
    let mut by_proposal: Vec<BTreeSet<LocalTabId>> = vec![BTreeSet::new(); proposals.len()];
    let mut mapping = BTreeMap::new();
    let mut reasons = vec![BTreeSet::new(); proposals.len()];
    let mut edges = vec![BTreeSet::new(); proposals.len()];
    let mut extra_sources = vec![BTreeSet::new(); proposals.len()];
    for binding in bindings {
        let Some(&(i, candidate)) = candidates.get(&binding.candidate) else {
            return Err(Error::InvalidBinding);
        };
        if !bound.insert(binding.candidate)
            || binding.sources.is_empty()
            || !binding.sources.contains(&candidate.source_row)
        {
            return Err(Error::InvalidBinding);
        }
        let owner = owner(&proposals[i].allocation.target);
        for id in &binding.sources {
            let Some(source) = sources.get(id) else {
                return Err(Error::InvalidBinding);
            };
            if mapping.insert((id.clone(), owner.clone()), i).is_some() {
                return Err(Error::InvalidBinding);
            }
            by_proposal[i].insert(id.clone());
            if !source.signature.equivalent(&candidate.signature)
                || (id == &candidate.source_row
                    && (source.revision != candidate.source_revision
                        || source.identity != candidate.source_identity))
            {
                reasons[i].insert(Reason::ChangedSource);
            }
        }
    }
    if bound.len() != candidates.len() {
        return Err(Error::InvalidBinding);
    }
    // The awaited partner lineage of a candidate: every bound source has no
    // physical partner and awaits the same lineage, and no proposal target,
    // arrival or bound source of this input carries that lineage under any
    // owner. A partial binding or a live carrier awaits nothing, so its
    // arrival keeps every existing reason. (An unbound evidence source under
    // the arrival's owner keeps `MissingPartner` below; other unbound
    // evidence, such as another scope's retained backup, is the caller's to
    // classify.)
    let live = |lineage: &str| {
        proposals.iter().any(|p| {
            super::local_lineages_equal(p.allocation.target.lineage(), lineage)
                || p.arrivals
                    .iter()
                    .any(|a| super::local_lineages_equal(a.key.lineage(), lineage))
        }) || mapping
            .keys()
            .any(|(id, _)| super::local_lineages_equal(sources[id].identity.lineage(), lineage))
    };
    let awaited: Vec<Option<&str>> = by_proposal
        .iter()
        .map(|rows| {
            let mut lineages = rows.iter().map(|row| {
                awaiting
                    .get(row)
                    .filter(|_| sources[row].partner.is_none())
                    .map(String::as_str)
            });
            let first = lineages.next().flatten()?;
            (lineages.all(|l| l.is_some_and(|l| super::local_lineages_equal(l, first)))
                && !live(first))
            .then_some(first)
        })
        .collect();
    for (i, proposal) in proposals.iter().enumerate() {
        if let ids::Disposition::Repair(why) = &proposal.disposition {
            // This one preliminary reason must be re-evaluated using final
            // partner identities. All other identity/history gates persist.
            reasons[i].extend(
                why.iter()
                    .filter(|r| **r != ids::Reason::SignatureMismatch)
                    .map(|r| Reason::Allocation(*r)),
            );
        }
        let mut images = by_proposal[i].iter().map(|id| &sources[id].comparable);
        if let Some(first) = images.next()
            && images.any(|bytes| bytes != first)
        {
            reasons[i].insert(Reason::LocalFieldsDiffer);
        }
    }
    let mut partners = vec![BTreeSet::new(); proposals.len()];
    for ((source_id, owner), &i) in &mapping {
        let source = sources[source_id];
        match &source.partner {
            None => {
                partners[i].insert(None);
            }
            Some(id) => match mapping.get(&(id.clone(), owner.clone())).copied() {
                Some(j) => {
                    partners[i].insert(Some(j));
                    connect(&mut edges, i, j);
                    if i == j {
                        reasons[i].insert(Reason::SelfPartner);
                    }
                }
                None => {
                    reasons[i].insert(Reason::MissingPartner);
                    for ((other, _), &j) in &mapping {
                        if other == id {
                            connect(&mut edges, i, j);
                        }
                    }
                }
            },
        }
    }
    // Include inbound references from every retained pin, even those absent
    // from this operation's candidates. A one-sided sample is not closed.
    for source in evidence {
        let Some(target) = &source.partner else {
            continue;
        };
        for ((id, owner), &i) in &mapping {
            if id == target && !mapping.contains_key(&(source.row.clone(), owner.clone())) {
                reasons[i].insert(Reason::MissingPartner);
            }
        }
    }
    for (i, links) in partners.iter().enumerate() {
        if links.len() > 1 {
            reasons[i].insert(Reason::ConflictingPartners);
        }
        for j in links.iter().flatten() {
            if partners[*j] != BTreeSet::from([Some(i)]) {
                reasons[i].insert(Reason::NonReciprocal);
                reasons[*j].insert(Reason::NonReciprocal);
            }
            let wanted = &proposals[*j].allocation.target;
            for (k, p) in proposals.iter().enumerate() {
                if k != *j && conflicts(&p.allocation.target, wanted) {
                    reasons[i].insert(Reason::AmbiguousPartnerIdentity);
                    connect(&mut edges, i, k);
                }
            }
            for source in evidence {
                if !mapping.contains_key(&(source.row.clone(), owner(wanted)))
                    && conflicts(&source.identity, wanted)
                {
                    reasons[i].insert(Reason::AmbiguousPartnerIdentity);
                    extra_sources[i].insert(source.row.clone());
                }
            }
        }
    }
    // Incoming links are dependencies even when the original rows were unpaired
    // or paired differently. Join all possible targets for evidence retention;
    // this neither changes the physical partner plan nor authorizes a match.
    for (i, proposal) in proposals.iter().enumerate() {
        for arrival in &proposal.arrivals {
            let Some(partner) = arrival.signature.parts().2 else {
                continue;
            };
            let refers_to = |key: &Key| {
                key.owner() == arrival.key.owner()
                    && super::local_lineages_equal(key.lineage(), partner)
            };
            let targets: Vec<_> = proposals
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    refers_to(&p.allocation.target) || p.arrivals.iter().any(|a| refers_to(&a.key))
                })
                .map(|(j, _)| j)
                .collect();
            // P4 dead-partner equality: the arrival names exactly the dead
            // lineage every bound source awaits, and nothing in this input
            // carries it. Any live carrier keeps the reasons below.
            let dead_partner = awaited[i].is_some_and(|l| super::local_lineages_equal(l, partner));
            if targets.is_empty() {
                if !dead_partner {
                    reasons[i].insert(Reason::MissingPartner);
                }
            } else if targets.len() > 1 {
                reasons[i].insert(Reason::AmbiguousPartnerIdentity);
            }
            for j in targets {
                connect(&mut edges, i, j);
                if i == j {
                    reasons[i].insert(Reason::SelfPartner);
                }
            }
            for source in evidence.iter().filter(|s| refers_to(&s.identity)) {
                if !mapping.contains_key(&(source.row.clone(), owner(&arrival.key))) {
                    reasons[i].insert(Reason::MissingPartner);
                    extra_sources[i].insert(source.row.clone());
                    for ((id, _), &j) in &mapping {
                        if id == &source.row {
                            connect(&mut edges, i, j);
                        }
                    }
                }
            }
        }
    }
    // Identity collisions are component dependencies even without split edges.
    // Retain any existing physical occupant needed to inspect that collision.
    for (i, p) in proposals.iter().enumerate() {
        for (j, other) in proposals.iter().enumerate().skip(i + 1) {
            if conflicts(&p.allocation.target, &other.allocation.target)
                || p.arrivals
                    .iter()
                    .any(|a| other.arrivals.iter().any(|b| a.key == b.key))
            {
                connect(&mut edges, i, j);
            }
        }
        if let ids::Disposition::Repair(why) = &p.disposition
            && why.iter().any(|r| {
                matches!(
                    r,
                    ids::Reason::OccupiedIdentity
                        | ids::Reason::ConflictingClaim
                        | ids::Reason::ClientTagAlias
                        | ids::Reason::CompetingCandidate
                )
            })
        {
            for source in evidence
                .iter()
                .filter(|s| conflicts(&s.identity, &p.allocation.target))
            {
                extra_sources[i].insert(source.row.clone());
                for ((id, _), &j) in &mapping {
                    if id == &source.row {
                        connect(&mut edges, i, j);
                    }
                }
            }
        }
    }
    let mut external_by_pin: Vec<Vec<ExternalReference>> = vec![vec![]; proposals.len()];
    for reference in external {
        for ((id, _), &i) in &mapping {
            if id == &reference.target {
                reasons[i].insert(Reason::ExternalReference);
                external_by_pin[i].push(reference.clone());
            }
        }
    }
    let mut pins = Vec::new();
    for (i, proposal) in proposals.iter().enumerate() {
        let a = &proposal.allocation;
        let partner = (partners[i].len() == 1)
            .then(|| *partners[i].first().unwrap())
            .flatten();
        // Without a physical partner, an awaited dead lineage is the partner
        // reference the awaiting projection publishes.
        let signature = a.members[0].signature.with_partner(
            partner
                .map(|j| proposals[j].allocation.target.lineage())
                .or(if partners[i] == BTreeSet::from([None]) {
                    awaited[i]
                } else {
                    None
                }),
        );
        let mut matched = None;
        let incoming = &proposal.arrivals;
        if incoming.len() > 1 {
            reasons[i].insert(Reason::Allocation(ids::Reason::ConflictingArrivals));
        }
        if let Some(arrival) = incoming.first() {
            if proposal.disposition != ids::Disposition::Established {
                // Owner policy 2026-10-30: rule (a) needs no final signature
                // equality; rule (b) and positive ordinals do.
                let rule = (a.ordinal == 0)
                    .then(|| ids::zero_rule(policy, ids::group_size(proposals, &a.base)));
                // Rule (c) is admitted only as rule (a) by the allocation pass.
                if arrival.key != a.target && rule != Some(Some(ids::ZeroRule::SoleCandidate)) {
                    reasons[i].insert(Reason::Allocation(ids::Reason::ClientTagAlias));
                } else if rule == Some(None) {
                    reasons[i].insert(Reason::Allocation(ids::Reason::UnexpectedArrival));
                } else if rule != Some(Some(ids::ZeroRule::SoleCandidate))
                    && !signature.equivalent(&arrival.signature)
                {
                    reasons[i].insert(Reason::FinalSignatureMismatch);
                } else {
                    matched = Some(arrival.clone());
                }
            }
        } else if matches!(
            proposal.disposition,
            ids::Disposition::MatchPendingLosslessness(_)
        ) {
            return Err(Error::InvalidEvidence);
        }
        pins.push(PlannedPin {
            allocation: a.clone(),
            partner_candidate: partner.map(|j| proposals[j].allocation.candidate),
            final_signature: signature,
            arrivals: proposal.arrivals.clone(),
            match_arrival: matched,
        });
    }
    let mut remaining: BTreeSet<_> = (0..proposals.len()).collect();
    let mut result = Vec::new();
    while let Some(&root) = remaining.first() {
        let mut pending = vec![root];
        let mut members = BTreeSet::new();
        while let Some(i) = pending.pop() {
            if !members.insert(i) {
                continue;
            }
            remaining.remove(&i);
            pending.extend(edges[i].iter().copied());
        }
        let all_reasons: BTreeSet<_> = members
            .iter()
            .flat_map(|i| reasons[*i].iter().copied())
            .collect();
        let mut planned: Vec<_> = members.iter().map(|i| pins[*i].clone()).collect();
        if !all_reasons.is_empty() {
            for pin in &mut planned {
                pin.match_arrival = None;
            }
        }
        planned.sort_by_key(|p| p.allocation.candidate);
        let mut source_ids: BTreeSet<_> = members
            .iter()
            .flat_map(|i| by_proposal[*i].iter().chain(extra_sources[*i].iter()))
            .collect();
        // Retain the complete original physical component for repair, including
        // unbound inbound neighbors; a refusal must not truncate its evidence.
        loop {
            let old_len = source_ids.len();
            for source in evidence {
                if let Some(partner) = &source.partner
                    && (source_ids.contains(&source.row) || source_ids.contains(partner))
                {
                    source_ids.insert(&source.row);
                    if let Some(neighbor) = sources.get(partner) {
                        source_ids.insert(&neighbor.row);
                    }
                }
            }
            if source_ids.len() == old_len {
                break;
            }
        }
        let mut references: Vec<_> = members
            .iter()
            .flat_map(|i| external_by_pin[*i].iter().cloned())
            .collect();
        references.sort();
        references.dedup();
        let candidate_ids: BTreeSet<_> = planned
            .iter()
            .flat_map(|p| p.allocation.members.iter().map(|m| m.id))
            .collect();
        let mut retained_bindings: Vec<_> = bindings
            .iter()
            .filter(|b| candidate_ids.contains(&b.candidate))
            .cloned()
            .collect();
        for binding in &mut retained_bindings {
            binding.sources.sort();
        }
        retained_bindings.sort_by_key(|b| b.candidate);
        result.push(Component {
            pins: planned,
            bindings: retained_bindings,
            sources: source_ids
                .into_iter()
                .map(|id| sources[id].clone())
                .collect(),
            external: references,
            reasons: all_reasons,
        });
    }
    result.sort_by_key(|c| c.pins[0].allocation.candidate);
    Ok(result)
}
