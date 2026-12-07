//! Explicit decisions over every retained physical contribution to a repair
//! component. Recording a plan does not apply arrivals or complete conversion.
pub use super::conflicts;
use super::{Key, allocation, components};
use crate::ids::*;
use std::collections::{BTreeMap, BTreeSet};
#[path = "pin_resolution_codec.rs"]
mod codec;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Contribution {
    pub candidate: u64,
    pub source: LocalTabId,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    /// Archive only this staged extra; never delete its original live source.
    Archive,
    /// Explicitly choose the new pair, or explicitly unpair with None.
    KeepNew { partner: Option<Contribution> },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Choice {
    pub contribution: Contribution,
    pub action: Action,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decision {
    pub case: OperationId,
    pub evidence_digest: [u8; 32],
    pub generation: Generation,
    pub sources: Vec<(LocalTabId, StoreRevision)>,
    pub choices: Vec<Choice>,
}
/// Apply a previously recorded decision against its immutable evidence. Scope
/// conversions must use their whole-conversion transaction instead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Apply {
    pub case: OperationId,
    pub evidence_digest: [u8; 32],
    pub decision: OperationId,
    pub generation: Generation,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewPin {
    pub contribution: Contribution,
    pub row: LocalTabId,
    pub identity: Key,
    pub partner: Option<LocalTabId>,
    pub partner_identity: Option<Key>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    store: StoreId,
    operation: OperationId,
    decision: Decision,
    created: Vec<NewPin>,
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
    pub fn created(&self) -> &[NewPin] {
        &self.created
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    StaleEvidence,
    IncompleteDecision,
    DuplicateChoice,
    InvalidComponent,
    UnresolvedContext,
    InvalidPartner,
    OccupiedIdentity,
    OccupiedRow,
    Encoding,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "pin repair decision refused: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Uninterpreted dependencies cannot become safe by omitting their attachments.
pub fn unresolved(component: &components::Component) -> bool {
    !component.external.is_empty()
        || component.reasons.iter().any(|reason| {
            matches!(
                reason,
                components::Reason::ExternalReference
                    | components::Reason::Allocation(
                        allocation::Reason::UncertainRequest
                            | allocation::Reason::OtherReservation
                            | allocation::Reason::ChangedEvidence
                    )
            )
        })
}

pub struct Case<'a> {
    pub id: OperationId,
    pub evidence_digest: [u8; 32],
    pub component: &'a components::Component,
}

/// The store supplies an immutable, validated component and complete current
/// physical/identity reservations, including cursors, history and other cases.
/// No claim is transferred, no source image discarded and no ordinal probed.
pub fn plan(
    store: StoreId,
    operation: OperationId,
    case: Case<'_>,
    decision: &Decision,
    occupied_rows: &[LocalTabId],
    occupied_keys: &[Key],
) -> Result<Plan, Error> {
    plan_minting(
        store,
        operation,
        case,
        decision,
        occupied_rows,
        occupied_keys,
        &BTreeMap::new(),
    )
}

/// The operation of the decision that the Store records for a case by itself
/// (a settlement; M5, after the owner's decisions of 2026-11-25, the design is
/// the implementer's). It is a function of the case alone, in a domain of its
/// own, so a retry or a recomputation at mount derives the same operation and
/// the same new row IDs, and no host request can name it by accident.
pub fn automatic_operation(case: OperationId) -> OperationId {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"phi-pin-auto-settle-v1\0");
    hash.update(case.as_bytes());
    let digest = hash.finalize();
    OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"))
}

/// The lineage a settlement prefers for the copy of a source at `identity`
/// whose content is `content` (`VariantSignature::canonical_bytes`). It
/// depends only on the identity (native lookup form: lower-case lineage in
/// canonical decomposition, exact owner) and the content, so every device
/// that keeps the same content apart from the same identity derives the same
/// lineage. Pairs pass a signature that carries the partner's content, so
/// both halves change together.
pub fn kept_copy_lineage(identity: &Key, content: &[u8]) -> PinLineage {
    use unicode_normalization::UnicodeNormalization;
    let canonical = Key::new(
        super::local_lineage_key(identity.lineage()).nfd().collect(),
        identity.owner().clone(),
    )
    .map_or_else(|_| identity.encode(), |key| key.encode());
    generate_kept_copy_lineage(&canonical, content)
}

/// The choices of a settlement (M5, after the owner's decisions of
/// 2026-11-25: Pins are merged by their content; two Pins of one identity
/// whose content differs are both kept; the design is the implementer's).
/// `differing` names the candidates whose copy's content differs from the
/// account's copy. A split pair is compared whole: a candidate whose source is
/// physically paired with a differing candidate's source differs too. Every
/// differing contribution keeps a new copy, linked to the copy of its source's
/// reciprocal partner under the same target owner, otherwise unpaired; every
/// other contribution is archived (no extra; the arrival lands into its row).
/// A function of the component alone, so a mount recomputes it from a record.
pub fn automatic_choices(
    component: &components::Component,
    differing: &BTreeSet<u64>,
) -> Result<Vec<Choice>, Error> {
    let mut owners = BTreeMap::new();
    for pin in &component.pins {
        for member in &pin.allocation.members {
            owners.insert(member.id, pin.allocation.target.owner().clone());
        }
    }
    let mut bound: BTreeMap<&LocalTabId, Vec<u64>> = BTreeMap::new();
    let mut contributions = Vec::new();
    for binding in &component.bindings {
        if !owners.contains_key(&binding.candidate) {
            return Err(Error::InvalidComponent);
        }
        for source in &binding.sources {
            bound.entry(source).or_default().push(binding.candidate);
            contributions.push(Contribution {
                candidate: binding.candidate,
                source: source.clone(),
            });
        }
    }
    if differing.iter().any(|c| !owners.contains_key(c)) {
        return Err(Error::InvalidComponent);
    }
    let partner_of: BTreeMap<&LocalTabId, &LocalTabId> = component
        .sources
        .iter()
        .filter_map(|s| s.partner.as_ref().map(|p| (&s.row, p)))
        .collect();
    let joined = |row: &LocalTabId| bound.get(row).cloned().unwrap_or_default();
    let mut kept = differing.clone();
    loop {
        let before = kept.len();
        for (row, partner) in &partner_of {
            let both: Vec<u64> = joined(row).into_iter().chain(joined(partner)).collect();
            if both.iter().any(|c| kept.contains(c)) {
                kept.extend(both);
            }
        }
        if kept.len() == before {
            break;
        }
    }
    contributions.sort();
    let mut choices = Vec::with_capacity(contributions.len());
    for contribution in &contributions {
        let action = if kept.contains(&contribution.candidate) {
            let partner = partner_of.get(&contribution.source).and_then(|partner| {
                // Reciprocal, kept, one binding, and under the same owner.
                let back = partner_of.get(partner) == Some(&&contribution.source);
                let theirs = bound.get(partner).filter(|c| c.len() == 1)?;
                let candidate = theirs[0];
                (back
                    && kept.contains(&candidate)
                    && owners[&candidate] == owners[&contribution.candidate])
                    .then(|| Contribution {
                        candidate,
                        source: (*partner).clone(),
                    })
            });
            Action::KeepNew { partner }
        } else {
            Action::Archive
        };
        choices.push(Choice {
            contribution: contribution.clone(),
            action,
        });
    }
    Ok(choices)
}

/// Whether every new Pin of `plan` has the row and lineage that
/// [`plan_minting`] gives it with `preferred`: the ordinary row for its
/// ordinal, and either its preferred lineage or the ordinary lineage for its
/// ordinal. The choice between the two depended on the occupancy at the
/// application; a recorded settlement is checked against both, since that
/// occupancy is not part of the record.
pub fn minted_as_planned(plan: &Plan, preferred: &BTreeMap<Contribution, PinLineage>) -> bool {
    let mut created = plan.created.iter();
    for (ordinal, choice) in plan.decision.choices.iter().enumerate() {
        if matches!(choice.action, Action::Archive) {
            continue;
        }
        let Some(pin) = created.next() else {
            return false;
        };
        let ordinal = ordinal as u64;
        let lineage = pin.identity.lineage();
        if pin.contribution != choice.contribution
            || pin.row != generate_local_tab_id(plan.store, plan.operation, ordinal)
            || !(preferred
                .get(&choice.contribution)
                .is_some_and(|l| l.as_str() == lineage)
                || generate_pin_lineage(plan.store, plan.operation, ordinal).as_str() == lineage)
        {
            return false;
        }
    }
    created.next().is_none()
}

/// [`plan`] for a settlement: a kept copy takes the lineage in `preferred`
/// for its contribution when that identity is free, otherwise the ordinary
/// store-specific allocation for its ordinal (one step, no search). Row IDs
/// are always the ordinary allocation. With an empty map this is [`plan`].
pub fn plan_minting(
    store: StoreId,
    operation: OperationId,
    case: Case<'_>,
    decision: &Decision,
    occupied_rows: &[LocalTabId],
    occupied_keys: &[Key],
    preferred: &BTreeMap<Contribution, PinLineage>,
) -> Result<Plan, Error> {
    let component = case.component;
    let first = component.pins.first().ok_or(Error::InvalidComponent)?;
    if decision.case != case.id
        || decision.evidence_digest != case.evidence_digest
        || decision.generation != first.allocation.context.generation
    {
        return Err(Error::StaleEvidence);
    }
    if unresolved(component) {
        return Err(Error::UnresolvedContext);
    }
    let mut expected_sources: Vec<_> = component
        .sources
        .iter()
        .map(|s| (s.row.clone(), s.revision))
        .collect();
    expected_sources.sort();
    if expected_sources.is_empty() || expected_sources.windows(2).any(|s| s[0].0 == s[1].0) {
        return Err(Error::InvalidComponent);
    }
    let mut decision = decision.clone();
    decision.sources.sort();
    decision
        .choices
        .sort_by(|a, b| a.contribution.cmp(&b.contribution));
    if decision.sources != expected_sources {
        return Err(Error::StaleEvidence);
    }
    if decision
        .choices
        .windows(2)
        .any(|c| c[0].contribution == c[1].contribution)
    {
        return Err(Error::DuplicateChoice);
    }
    let mut members = BTreeMap::new();
    let mut reserved: Vec<_> = component
        .sources
        .iter()
        .map(|s| s.identity.clone())
        .collect();
    for pin in &component.pins {
        if pin.allocation.context != first.allocation.context {
            return Err(Error::InvalidComponent);
        }
        reserved.extend([
            pin.allocation.target.clone(),
            pin.allocation.base.clone(),
            pin.allocation.source_identity.clone(),
        ]);
        reserved.extend(pin.arrivals.iter().map(|a| a.key.clone()));
        for member in &pin.allocation.members {
            if members
                .insert(member.id, pin.allocation.target.owner())
                .is_some()
            {
                return Err(Error::InvalidComponent);
            }
        }
    }
    let mut contributions = BTreeMap::new();
    for binding in &component.bindings {
        let owner = members
            .get(&binding.candidate)
            .ok_or(Error::InvalidComponent)?;
        if binding.sources.is_empty() {
            return Err(Error::InvalidComponent);
        }
        for source in &binding.sources {
            if !component.sources.iter().any(|s| &s.row == source)
                || contributions
                    .insert(
                        Contribution {
                            candidate: binding.candidate,
                            source: source.clone(),
                        },
                        *owner,
                    )
                    .is_some()
            {
                return Err(Error::InvalidComponent);
            }
        }
    }
    if members
        .keys()
        .any(|id| !component.bindings.iter().any(|b| &b.candidate == id))
    {
        return Err(Error::InvalidComponent);
    }
    if !contributions
        .keys()
        .eq(decision.choices.iter().map(|c| &c.contribution))
    {
        return Err(Error::IncompleteDecision);
    }
    let mut rows: BTreeSet<_> = occupied_rows.iter().cloned().collect();
    rows.extend(component.sources.iter().map(|s| s.row.clone()));
    rows.extend(
        component
            .pins
            .iter()
            .flat_map(|p| p.allocation.members.iter().map(|m| m.row.clone())),
    );
    reserved.extend_from_slice(occupied_keys);
    let mut created = Vec::new();
    // Ordinal is the complete canonical contribution index, including archived
    // choices. Its fixed allocation is persisted before any new pin is applied.
    for (ordinal, choice) in decision.choices.iter().enumerate() {
        if matches!(choice.action, Action::Archive) {
            continue;
        }
        let row = generate_local_tab_id(store, operation, ordinal as u64);
        let owner = (*contributions[&choice.contribution]).clone();
        let preferred = preferred
            .get(&choice.contribution)
            .map(|lineage| Key::new(lineage.as_str().into(), owner.clone()))
            .transpose()
            .map_err(|_| Error::InvalidComponent)?
            .filter(|key| !reserved.iter().any(|k| conflicts(k, key)));
        let identity = match preferred {
            Some(key) => key,
            None => Key::new(
                generate_pin_lineage(store, operation, ordinal as u64)
                    .as_str()
                    .into(),
                owner,
            )
            .map_err(|_| Error::InvalidComponent)?,
        };
        if !rows.insert(row.clone()) {
            return Err(Error::OccupiedRow);
        }
        if reserved.iter().any(|k| conflicts(k, &identity)) {
            return Err(Error::OccupiedIdentity);
        }
        reserved.push(identity.clone());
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
    for pin in &mut created {
        let choice = decision
            .choices
            .iter()
            .find(|c| c.contribution == pin.contribution)
            .ok_or(Error::InvalidComponent)?;
        let Action::KeepNew {
            partner: Some(partner),
        } = &choice.action
        else {
            continue;
        };
        let (row, key) = by_contribution.get(partner).ok_or(Error::InvalidPartner)?;
        let other = decision
            .choices
            .iter()
            .find(|c| &c.contribution == partner)
            .ok_or(Error::InvalidPartner)?;
        if partner == &pin.contribution
            || key.owner() != pin.identity.owner()
            || other.action
                != (Action::KeepNew {
                    partner: Some(pin.contribution.clone()),
                })
        {
            return Err(Error::InvalidPartner);
        }
        pin.partner = Some(row.clone());
        pin.partner_identity = Some(key.clone());
    }
    Ok(Plan {
        store,
        operation,
        decision,
        created,
    })
}
