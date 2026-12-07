//! Explicit choices for staged scope contributions in the local owner domain.
//! This cannot grant a wire claim or apply a conversion. The Store binds a
//! complete immutable scope case and checks current runtime reservations before
//! persisting the decision; final application is one whole-scope transaction.
use super::{Owner, PartnerTarget, ScopeRow, ScopeStaging, allocation};
use crate::{
    ids::*,
    pin_identity::{local_lineage_key, resolution},
};
pub use resolution::{Action, Choice, Contribution, Decision, Error};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalIdentity {
    pub owner: Owner,
    pub lineage: PinLineage,
}
impl LocalIdentity {
    /// Canonical local identity index; it grants no wire association.
    pub fn canonical_key(&self) -> (u8, String, String) {
        let (kind, owner) = self.owner.canonical_key();
        (
            kind,
            owner.into(),
            local_lineage_key(self.lineage.as_str()).nfd().collect(),
        )
    }
    pub fn conflicts(&self, other: &Self) -> bool {
        self.canonical_key() == other.canonical_key()
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewPin {
    pub contribution: Contribution,
    pub row: LocalTabId,
    pub identity: LocalIdentity,
    pub partner: Option<LocalTabId>,
    pub partner_identity: Option<LocalIdentity>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    store: StoreId,
    operation: OperationId,
    decision: Decision,
    created: Vec<NewPin>,
    retained_targets: Vec<LocalTabId>,
}
impl Plan {
    pub fn store(&self) -> StoreId {
        self.store
    }
    pub fn operation(&self) -> OperationId {
        self.operation
    }
    pub fn decision(&self) -> &Decision {
        &self.decision
    }
    pub fn retained_targets(&self) -> &[LocalTabId] {
        &self.retained_targets
    }
    pub fn created(&self) -> &[NewPin] {
        &self.created
    }
}
/// The complete physical source view belongs to the whole conversion, including
/// inactive backups. Members select one closed affected staged component. Every
/// source revision remains part of the decision fence, even for unchanged rows.
pub struct Case<'a> {
    pub id: OperationId,
    pub evidence_digest: [u8; 32],
    pub transition: OperationId,
    pub rows: &'a [ScopeRow],
    pub staging: &'a ScopeStaging,
    pub members: &'a [u64],
    /// Complete original target components retained by the Store's claim proof.
    pub retained_targets: &'a [LocalTabId],
    pub source_revisions: &'a [(LocalTabId, StoreRevision)],
}

/// No local owner is converted to a synthetic wire name. Generated IDs are
/// fixed by the canonical complete choice index, including archived choices.
/// Current mapped wire aliases, claims, requests, history and other cases need
/// the separate Store admission check; these local reservations cannot waive it.
pub fn plan(
    store: StoreId,
    operation: OperationId,
    case: Case<'_>,
    decision: &Decision,
    occupied_rows: &[LocalTabId],
    occupied_identities: &[LocalIdentity],
) -> Result<Plan, Error> {
    if decision.case != case.id
        || decision.evidence_digest != case.evidence_digest
        || decision.generation != case.staging.generation
    {
        return Err(Error::StaleEvidence);
    }
    let proposals =
        allocation::diagnose(case.rows, case.staging).map_err(|_| Error::InvalidComponent)?;
    let selected: BTreeSet<_> = case.members.iter().copied().collect();
    if (selected.is_empty() && case.retained_targets.is_empty())
        || selected.len() != case.members.len()
        || selected
            .iter()
            .any(|i| usize::try_from(*i).map_or(true, |i| i >= case.staging.candidates.len()))
    {
        return Err(Error::InvalidComponent);
    }
    let mut targets = BTreeMap::new();
    for proposal in &proposals {
        let count = proposal
            .members
            .iter()
            .filter(|i| selected.contains(i))
            .count();
        if count != 0 && count != proposal.members.len() {
            return Err(Error::InvalidComponent);
        }
        let target = LocalIdentity {
            owner: proposal.allocation.owner.clone(),
            lineage: proposal.allocation.target.clone(),
        };
        let included = count != 0;
        if targets
            .insert(target.canonical_key(), included)
            .is_some_and(|old| old != included)
        {
            return Err(Error::InvalidComponent);
        }
    }
    // Neither a grouped duplicate nor the opposite side of a staged split may
    // escape the recorded choices. Explicitly kept pairs are checked below.
    // Membership in a split of three or four panes joins a component exactly
    // as a partner edge does (wider splits, slice 4).
    for (i, candidate) in case.staging.candidates.iter().enumerate() {
        let members = candidate
            .units
            .iter()
            .flat_map(|u| u.panes.iter().flatten())
            .filter_map(|t| match t {
                PartnerTarget::Candidate(other) => Some(other),
                PartnerTarget::Unresolved(_) => None,
            });
        for other in candidate
            .partners
            .iter()
            .filter_map(|edge| match &edge.target {
                Some(PartnerTarget::Candidate(other)) => Some(other),
                _ => None,
            })
            .chain(members)
        {
            if *other >= case.staging.candidates.len()
                || selected.contains(&(i as u64)) != selected.contains(&(*other as u64))
            {
                return Err(Error::InvalidComponent);
            }
        }
    }
    let retained: BTreeSet<_> = case.retained_targets.iter().collect();
    let retired: BTreeSet<_> = case.staging.retired_backups.iter().collect();
    if retained.len() != case.retained_targets.len()
        || !retained.is_subset(&retired)
        || retained.iter().any(|id| {
            !case.rows.iter().any(|r| {
                &r.row.id == *id && r.row.owner.scope() == case.staging.target && !r.row.dormant
            })
        })
        || case.rows.iter().any(|r| {
            r.row
                .split_partner
                .as_ref()
                .is_some_and(|p| retained.contains(&r.row.id) != retained.contains(p))
        })
    {
        return Err(Error::InvalidComponent);
    }
    let row_ids: BTreeSet<_> = case.rows.iter().map(|r| r.row.id.clone()).collect();
    let mut sources = case.source_revisions.to_vec();
    sources.sort();
    if sources.len() != row_ids.len() || !row_ids.iter().eq(sources.iter().map(|(id, _)| id)) {
        return Err(Error::InvalidComponent);
    }
    let mut decision = decision.clone();
    decision.sources.sort();
    decision
        .choices
        .sort_by(|a, b| a.contribution.cmp(&b.contribution));
    if decision.sources != sources {
        return Err(Error::StaleEvidence);
    }
    if decision
        .choices
        .windows(2)
        .any(|c| c[0].contribution == c[1].contribution)
    {
        return Err(Error::DuplicateChoice);
    }
    let mut contributions = BTreeMap::new();
    for id in &selected {
        let candidate = &case.staging.candidates[*id as usize];
        for source in &candidate.sources {
            if contributions
                .insert(
                    Contribution {
                        candidate: *id,
                        source: source.clone(),
                    },
                    &candidate.owner,
                )
                .is_some()
            {
                return Err(Error::InvalidComponent);
            }
        }
    }
    if !contributions
        .keys()
        .eq(decision.choices.iter().map(|c| &c.contribution))
    {
        return Err(Error::IncompleteDecision);
    }
    // A new copy of a member of a split of three or four panes would be a solo:
    // the decision vocabulary has no member-list choice, so keeping such a
    // contribution new would dissolve its unit. Only archiving it is lossless
    // (its source unit stays whole as retained input).
    if decision.choices.iter().any(|c| {
        matches!(c.action, Action::KeepNew { .. })
            && case
                .staging
                .candidates
                .get(c.contribution.candidate as usize)
                .is_some_and(|candidate| candidate.units.iter().any(|u| u.panes.is_some()))
    }) {
        return Err(Error::InvalidComponent);
    }
    let mut rows = row_ids;
    rows.extend(occupied_rows.iter().cloned());
    rows.extend(
        (0..case.staging.candidates.len())
            .map(|i| generate_local_tab_id(store, case.transition, i as u64)),
    );
    let mut reserved: BTreeSet<_> = occupied_identities
        .iter()
        .map(LocalIdentity::canonical_key)
        .collect();
    reserved.extend(case.rows.iter().map(|r| {
        LocalIdentity {
            owner: r.row.owner.clone(),
            lineage: r.row.lineage.clone(),
        }
        .canonical_key()
    }));
    reserved.extend(case.staging.candidates.iter().map(|c| {
        LocalIdentity {
            owner: c.owner.clone(),
            lineage: c.lineage.clone(),
        }
        .canonical_key()
    }));
    reserved.extend(proposals.iter().map(|p| {
        LocalIdentity {
            owner: p.allocation.owner.clone(),
            lineage: p.allocation.target.clone(),
        }
        .canonical_key()
    }));
    let mut created = Vec::new();
    for (ordinal, choice) in decision.choices.iter().enumerate() {
        if matches!(choice.action, Action::Archive) {
            continue;
        }
        let row = generate_local_tab_id(store, operation, ordinal as u64);
        if !rows.insert(row.clone()) {
            return Err(Error::OccupiedRow);
        }
        let identity = LocalIdentity {
            owner: (*contributions[&choice.contribution]).clone(),
            lineage: generate_pin_lineage(store, operation, ordinal as u64),
        };
        if !reserved.insert(identity.canonical_key()) {
            return Err(Error::OccupiedIdentity);
        }
        created.push(NewPin {
            contribution: choice.contribution.clone(),
            row,
            identity,
            partner: None,
            partner_identity: None,
        });
    }
    let by_contribution: BTreeMap<_, _> = created
        .iter()
        .map(|p| (p.contribution.clone(), (p.row.clone(), p.identity.clone())))
        .collect();
    let choices: BTreeMap<_, _> = decision
        .choices
        .iter()
        .map(|c| (&c.contribution, &c.action))
        .collect();
    for pin in &mut created {
        let Action::KeepNew {
            partner: Some(partner),
        } = choices[&pin.contribution]
        else {
            continue;
        };
        let (row, identity) = by_contribution.get(partner).ok_or(Error::InvalidPartner)?;
        if partner == &pin.contribution
            || identity.owner != pin.identity.owner
            || choices.get(partner)
                != Some(&&Action::KeepNew {
                    partner: Some(pin.contribution.clone()),
                })
        {
            return Err(Error::InvalidPartner);
        }
        pin.partner = Some(row.clone());
        pin.partner_identity = Some(identity.clone());
    }
    Ok(Plan {
        store,
        operation,
        decision,
        created,
        retained_targets: retained.into_iter().cloned().collect(),
    })
}

/// Decode a retained-target choice body. This is not permission to apply: only
/// a complete versioned scope case may authorize an empty contribution list.
pub fn decode_retained_decision(raw: &[u8]) -> Result<Decision, Error> {
    Decision::decode_scope_confirmation(raw)
}
