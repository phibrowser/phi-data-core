//! Finite A11 identity proposals over a complete staged account view.
//!
//! This is not a write capability. The account worker supplies all current rows,
//! arrivals, cursor/deletion history, requests and repair reservations from one
//! coherent view. Complete-component losslessness and durable evidence storage
//! must validate these proposals before any row, claim or scope is changed.
use super::{Key, accepts_lineage, conflicts, derived_lineage, local_lineage_key};
use crate::{
    ids::{
        BatchId, Generation, LocalTabId, OperationId, ServerEntityId, ServerVersion, StoreRevision,
    },
    text,
};
use std::collections::{BTreeMap, BTreeSet};

pub const RULE_VERSION: u8 = 1;

/// How a live arrival at an ordinal-zero target is treated. `Refuse` is the
/// original allocation-v1 meaning used by durable page repair records,
/// coupled explicit scope repair and every existing record. `Automatic` is the
/// owner-approved (2026-10-30) scope-conversion policy: ordinal zero is the
/// Pin's own creation lineage, so a device converting the same Pins after
/// another device must not be prompted. `SoleCandidate` is the page owner's
/// subset: only rule (a), for a device that converted before receiving the
/// other device's Pins. `PageFanIn` is the page owner's fan-in rule (D3,
/// kind-32 plan v3): rule (a) for a group of one and rule (b) for a larger
/// group, and both require a disclosed lineage. It never admits rule (c).
/// `Rejoin` is the page owner's rule in a merge after a cleanup of the sync
/// setup (owner decision 2026-11-25, option B; the design is the
/// implementer's, kind-32 plan v5): only rule (a), and the sole candidate's
/// lineage counts as disclosed, because the cleanup retired the store's own
/// accepted association. The Store passes it only while a cleanup of the
/// store has completed and the current enrollment's first replay is not
/// complete, and admits its match only when the two copies' content is equal
/// by the widening merge's rule. Every other gate is unchanged.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OrdinalZero {
    #[default]
    Refuse,
    Automatic,
    SoleCandidate,
    PageFanIn,
    Rejoin,
}

/// The rule that admitted an ordinal-zero association under
/// [`OrdinalZero::Automatic`]. Positive ordinals keep the P4 signature rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ZeroRule {
    /// (a) The base identity has exactly one candidate on this device and its
    /// source row holds an accepted server association (a disclosed lineage).
    /// The shared creation lineage is the proof of common origin: no signature
    /// equality is required and fields merge by the ordinary per-identity merge.
    SoleCandidate,
    /// (b) Several local copies share the lineage. The ordinal-zero variant
    /// associates only when its pinned signature equals the arrival's.
    SignatureFanIn,
    /// (c) Owner decision 2026-10-31: rule (a) for an arrival whose tuple is a
    /// same-owner canonical alias of the sole candidate's target (for example
    /// `e\u{301}` against local `é`). The same predicates as (a) apply; the
    /// incoming tuple becomes the wire identity and the row keeps its spelling.
    CanonicalAlias,
}

/// A same-owner tuple whose lineage is natively lookup-equal but spelled
/// differently. This relation never authorizes a merge by itself.
pub fn canonical_alias(a: &Key, b: &Key) -> bool {
    a != b && a.owner() == b.owner() && super::local_lineages_equal(a.lineage(), b.lineage())
}

/// Select the ordinal-zero rule from the complete candidate count (all
/// variants) of one base identity. `None` permits no automatic association.
pub fn zero_rule(policy: OrdinalZero, group: usize) -> Option<ZeroRule> {
    match (policy, group) {
        (OrdinalZero::Refuse, _) | (_, 0) => None,
        (
            OrdinalZero::Automatic
            | OrdinalZero::SoleCandidate
            | OrdinalZero::PageFanIn
            | OrdinalZero::Rejoin,
            1,
        ) => Some(ZeroRule::SoleCandidate),
        (OrdinalZero::Automatic | OrdinalZero::PageFanIn, _) => Some(ZeroRule::SignatureFanIn),
        (OrdinalZero::SoleCandidate | OrdinalZero::Rejoin, _) => None,
    }
}

/// Number of candidates, across all variants, sharing `base` in one complete
/// proposal set. A filtered subset of proposals cannot prove rule (a).
pub fn group_size(proposals: &[Proposal], base: &Key) -> usize {
    proposals
        .iter()
        .filter(|p| p.allocation.base == *base)
        .map(|p| p.allocation.members.len())
        .sum()
}

/// The native A11 signature differs from the local scope-conversion signature:
/// title, serialized URL String and normalized optional partner lineage only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    title: String,
    url: String,
    partner: Option<String>,
}
impl Signature {
    /// Exact retained title/URL and the already-normalized optional partner.
    pub fn parts(&self) -> (&str, &str, Option<&str>) {
        (&self.title, &self.url, self.partner.as_deref())
    }
    pub fn new(title: String, url: String, partner: Option<String>) -> Self {
        Self {
            title,
            url,
            partner: partner
                .filter(|p| !p.is_empty())
                .map(|p| local_lineage_key(&p)),
        }
    }
    pub fn equivalent(&self, other: &Self) -> bool {
        text::content_equal(&self.title, &other.title)
            && text::content_equal(&self.url, &other.url)
            && match (&self.partner, &other.partner) {
                (Some(a), Some(b)) => text::content_equal(a, b),
                (None, None) => true,
                _ => false,
            }
    }
    /// Re-evaluate a signature after the finite identity pass remaps the entire
    /// physical split component. This does not allocate another identity.
    pub fn with_partner(&self, partner: Option<&str>) -> Self {
        Self::new(
            self.title.clone(),
            self.url.clone(),
            partner.map(String::from),
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Context {
    pub operation: OperationId,
    pub generation: Generation,
    /// Digest of the complete retained evidence, not just visible signatures.
    /// The storage boundary must compute/recheck it in the coherent transaction.
    pub evidence_digest: [u8; 32],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// Stable within this operation; scope clones each get a distinct ID/row.
    pub id: u64,
    pub row: LocalTabId,
    pub source_row: LocalTabId,
    pub source_revision: StoreRevision,
    pub source_identity: Key,
    /// Resolved exact target tuple, before variant derivation. Existing claims
    /// retain their exact spelling; never lower-case an incoming/claimed key.
    pub base: Key,
    pub index: i64,
    pub signature: Signature,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Allocation {
    pub context: Context,
    pub candidate: u64,
    pub row: LocalTabId,
    pub source_row: LocalTabId,
    pub source_revision: StoreRevision,
    pub source_identity: Key,
    pub base: Key,
    pub target: Key,
    pub ordinal: u64,
    pub rule_version: u8,
    /// All typed candidate evidence participates in reservation equality;
    /// grouping does not authorize discarding any non-representative member.
    pub members: Vec<Candidate>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Occupancy {
    Local {
        row: LocalTabId,
    },
    Established {
        row: LocalTabId,
        server_id: Option<ServerEntityId>,
    },
    /// Includes a prepared request whose dispatch/response outcome is unknown.
    Uncertain {
        row: LocalTabId,
        batch: BatchId,
    },
    /// Proven local identity ownership without an accepted server association.
    /// It blocks adoption even when a same-tag remote arrival looks identical.
    LocalReservation {
        row: LocalTabId,
    },
    /// Published tombstones and never-sent cancellation history both reserve.
    DeletionHistory,
    /// Only unresolved reservations occupy an identity. Resolved allocation/
    /// automatic-match provenance stays retained without recreating its gate.
    Reservation(Box<Allocation>),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Occupant {
    pub key: Key,
    pub state: Occupancy,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Arrival {
    pub key: Key,
    pub server_id: ServerEntityId,
    pub version: ServerVersion,
    pub payload_digest: [u8; 32],
    /// Only a fully decoded, validated live payload can supply this signature.
    /// Tombstones, malformed/encrypted data and unknown outcomes cannot match.
    pub signature: Signature,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Reason {
    ConflictingClaim,
    OccupiedIdentity,
    OtherReservation,
    ChangedEvidence,
    UncertainRequest,
    CompetingCandidate,
    ConflictingArrivals,
    SignatureMismatch,
    UnexpectedArrival,
    ClientTagAlias,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Disposition {
    Unclaimed,
    Established,
    /// The identity/signature gates pass. This cannot attach a cursor: complete
    /// reference/asset/local-field losslessness and atomic persistence follow.
    MatchPendingLosslessness(Arrival),
    Repair(BTreeSet<Reason>),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub allocation: Allocation,
    /// Retained arrival descriptors from this exact staged view, including
    /// signature mismatches that must be rechecked after partner remapping.
    pub arrivals: Vec<Arrival>,
    pub disposition: Disposition,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    DuplicateCandidate,
    DuplicateRow,
    InvalidIdentity,
    InvalidSignature,
    InvalidReservation,
    InvalidOrigin,
    ChangedPlan,
    Exhausted,
}

fn claimed_row(state: &Occupancy) -> Option<&LocalTabId> {
    match state {
        Occupancy::Established { row, .. }
        | Occupancy::Uncertain { row, .. }
        | Occupancy::LocalReservation { row } => Some(row),
        _ => None,
    }
}
fn make(context: &Context, members: Vec<Candidate>, ordinal: u64) -> Result<Proposal, Error> {
    let first = &members[0];
    let target = if ordinal == 0 {
        first.base.clone()
    } else {
        Key::new(
            derived_lineage(&local_lineage_key(first.base.lineage()), ordinal)
                .as_str()
                .into(),
            first.base.owner().clone(),
        )
        .map_err(|_| Error::InvalidIdentity)?
    };
    Ok(Proposal {
        allocation: Allocation {
            context: context.clone(),
            candidate: first.id,
            row: first.row.clone(),
            source_row: first.source_row.clone(),
            source_revision: first.source_revision,
            source_identity: first.source_identity.clone(),
            base: first.base.clone(),
            target,
            ordinal,
            rule_version: RULE_VERSION,
            members,
        },
        disposition: Disposition::Unclaimed,
        arrivals: vec![],
    })
}

/// One bounded pass: each distinct variant receives at most one derived ID.
/// All proposals are checked against all original identities and each other;
/// their order cannot release a reservation or erase deletion history.
pub fn plan(
    context: &Context,
    candidates: &[Candidate],
    occupants: &[Occupant],
    arrivals: &[Arrival],
) -> Result<Vec<Proposal>, Error> {
    plan_with(
        OrdinalZero::Refuse,
        context,
        candidates,
        occupants,
        arrivals,
    )
}

/// [`plan`] with an explicit ordinal-zero policy (page owner: `SoleCandidate`).
pub fn plan_with(
    policy: OrdinalZero,
    context: &Context,
    candidates: &[Candidate],
    occupants: &[Occupant],
    arrivals: &[Arrival],
) -> Result<Vec<Proposal>, Error> {
    let groups = validated_groups(context, candidates, occupants, arrivals)?;
    let mut proposals = Vec::new();
    for mut group in groups.into_values() {
        group.sort_by(|a, b| {
            a.index
                .cmp(&b.index)
                .then_with(|| text::source_order(a.row.as_str(), b.row.as_str()))
        });
        let base = &group[0].base;
        let claimed: BTreeSet<_> = occupants
            .iter()
            .filter(|o| o.key == *base)
            .filter_map(|o| claimed_row(&o.state))
            .collect();
        if claimed.len() > 1
            || claimed
                .iter()
                .any(|row| !group.iter().any(|c| &c.row == *row))
        {
            // Preserve every conflicting claim at its existing tuple. Even
            // assigning an unused derived ID would silently choose a loser.
            for candidate in group {
                let mut proposal = make(context, vec![candidate.clone()], 0)?;
                proposal.disposition =
                    Disposition::Repair(BTreeSet::from([Reason::ConflictingClaim]));
                proposals.push(proposal);
            }
            continue;
        }
        // Existing/possibly dispatched association wins ordinal zero. Within
        // unclaimed variants, preserve the pinned index/GUID order.
        if let Some(row) = claimed.first() {
            let index = group.iter().position(|c| &c.row == *row).unwrap();
            let retained = group.remove(index);
            group.insert(0, retained);
        }
        let mut variants: Vec<Vec<Candidate>> = Vec::new();
        for candidate in group {
            if let Some(v) = variants
                .iter_mut()
                .find(|v| v[0].signature.equivalent(&candidate.signature))
            {
                v.push(candidate.clone());
            } else {
                variants.push(vec![candidate.clone()]);
            }
        }
        for (ordinal, members) in variants.into_iter().enumerate() {
            proposals.push(make(
                context,
                members,
                u64::try_from(ordinal).map_err(|_| Error::Exhausted)?,
            )?);
        }
    }
    check_proposals(
        context,
        candidates,
        occupants,
        arrivals,
        &BTreeSet::new(),
        policy,
        proposals,
    )
}

/// A fixed allocation from the complete physical scope plan. The Store must bind
/// every descriptor to that recomputed plan's source, target owner and ordinal.
/// This is not a materialized origin, a reservation or an identity claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedAllocation {
    pub candidate: u64,
    pub target: Key,
    pub ordinal: u64,
    pub rule_version: u8,
}

/// Revalidate each candidate's finite scope allocation before checking runtime
/// occupancy. Identical A11 signatures cannot manufacture an extra ordinal for
/// a layout-only difference: all grouped members must name the same frozen
/// target and ordinal. Sources remain original rows and candidate rows remain
/// staged; full component losslessness and one atomic scope transaction must
/// follow. Runtime claims/refusals never reshuffle the frozen allocation.
pub fn staged(
    context: &Context,
    candidates: &[Candidate],
    allocations: &[StagedAllocation],
    occupants: &[Occupant],
    arrivals: &[Arrival],
) -> Result<Vec<Proposal>, Error> {
    staged_with(
        OrdinalZero::Refuse,
        context,
        candidates,
        allocations,
        occupants,
        arrivals,
    )
}

/// [`staged`] with an explicit ordinal-zero policy. Only the scope-conversion
/// owner that records ordinal-zero provenance may pass `Automatic`.
pub fn staged_with(
    policy: OrdinalZero,
    context: &Context,
    candidates: &[Candidate],
    allocations: &[StagedAllocation],
    occupants: &[Occupant],
    arrivals: &[Arrival],
) -> Result<Vec<Proposal>, Error> {
    validated_groups(context, candidates, occupants, arrivals)?;
    let fixed: BTreeMap<_, _> = allocations.iter().map(|a| (a.candidate, a)).collect();
    let proposals = plan(context, candidates, &[], &[])?;
    if fixed.len() != allocations.len() || fixed.len() != candidates.len() {
        return Err(Error::InvalidOrigin);
    }
    for proposal in &proposals {
        let allocation = &proposal.allocation;
        for member in &allocation.members {
            let fixed = fixed.get(&member.id).ok_or(Error::InvalidOrigin)?;
            if fixed.rule_version != allocation.rule_version
                || fixed.ordinal != allocation.ordinal
                || fixed.target != allocation.target
            {
                return Err(Error::InvalidOrigin);
            }
        }
    }
    check_proposals(
        context,
        candidates,
        occupants,
        arrivals,
        &BTreeSet::new(),
        policy,
        proposals,
    )
}

/// A previously materialized positive-ordinal candidate, not a new allocation.
/// The Store must bind this descriptor to validated immutable completion history
/// and the actual current row/owner. UUID shape or the formula alone is no proof.
/// Current field/reference evidence and all occupancy gates still apply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterializedOrigin {
    pub row: LocalTabId,
    pub base: Key,
    pub target: Key,
    pub ordinal: u64,
    pub rule_version: u8,
}

/// Recheck existing physical candidates without deriving or collapsing any new
/// identities. A historical origin only preserves its finite positive ordinal;
/// it never supplies a claim, stale signature, stale source image or old context.
/// Full component losslessness and atomic match provenance are still required.
pub fn continuations(
    context: &Context,
    candidates: &[Candidate],
    origins: &[MaterializedOrigin],
    occupants: &[Occupant],
    arrivals: &[Arrival],
) -> Result<Vec<Proposal>, Error> {
    continuations_with(
        OrdinalZero::Refuse,
        context,
        candidates,
        origins,
        occupants,
        arrivals,
    )
}

/// [`continuations`] with an explicit policy for its ordinal-zero (non-origin)
/// rows. Materialized positive ordinals keep the P4 signature rule.
pub fn continuations_with(
    policy: OrdinalZero,
    context: &Context,
    candidates: &[Candidate],
    origins: &[MaterializedOrigin],
    occupants: &[Occupant],
    arrivals: &[Arrival],
) -> Result<Vec<Proposal>, Error> {
    validated_groups(context, candidates, occupants, arrivals)?;
    if candidates
        .iter()
        .any(|c| c.row != c.source_row || c.base != c.source_identity)
    {
        return Err(Error::InvalidOrigin);
    }
    let by_row: BTreeMap<_, _> = candidates.iter().map(|c| (&c.row, c)).collect();
    let mut materialized = BTreeSet::new();
    let mut selected = BTreeMap::new();
    for origin in origins {
        let current = by_row.get(&origin.row).ok_or(Error::InvalidOrigin)?;
        if !materialized.insert(origin.row.clone())
            || origin.ordinal == 0
            || origin.rule_version != RULE_VERSION
            || !accepts_lineage(origin.base.lineage())
            || origin.target != current.source_identity
        {
            return Err(Error::InvalidOrigin);
        }
        let mut candidate = (*current).clone();
        candidate.base = origin.base.clone();
        let proposal = make(context, vec![candidate], origin.ordinal)?;
        if proposal.allocation.target != origin.target {
            return Err(Error::InvalidOrigin);
        }
        selected.insert(origin.row.clone(), proposal);
    }
    let mut proposals: Vec<_> = candidates
        .iter()
        .map(|c| {
            selected
                .remove(&c.row)
                .map_or_else(|| make(context, vec![c.clone()], 0), Ok)
        })
        .collect::<Result<_, _>>()?;
    proposals.sort_by_key(|p| p.allocation.candidate);
    let current: Vec<_> = proposals
        .iter()
        .map(|p| p.allocation.members[0].clone())
        .collect();
    check_proposals(
        context,
        &current,
        occupants,
        arrivals,
        &materialized,
        policy,
        proposals,
    )
}

fn validated_groups<'a>(
    context: &Context,
    candidates: &'a [Candidate],
    occupants: &[Occupant],
    arrivals: &[Arrival],
) -> Result<BTreeMap<Vec<u8>, Vec<&'a Candidate>>, Error> {
    let mut ids = BTreeSet::new();
    let mut rows = BTreeSet::new();
    let mut groups: BTreeMap<Vec<u8>, Vec<&Candidate>> = BTreeMap::new();
    for candidate in candidates {
        if !ids.insert(candidate.id) {
            return Err(Error::DuplicateCandidate);
        }
        if !rows.insert(&candidate.row) {
            return Err(Error::DuplicateRow);
        }
        groups
            .entry(candidate.base.encode())
            .or_default()
            .push(candidate);
    }
    for key in candidates
        .iter()
        .flat_map(|c| [&c.base, &c.source_identity])
        .chain(occupants.iter().map(|o| &o.key))
        .chain(arrivals.iter().map(|a| &a.key))
    {
        if !accepts_lineage(key.lineage()) {
            return Err(Error::InvalidIdentity);
        }
    }
    for occupant in occupants {
        if let Occupancy::Reservation(record) = &occupant.state {
            if record.target != occupant.key
                || record.members.is_empty()
                || record.members.iter().any(|c| {
                    c.base != record.base
                        || !c.signature.equivalent(&record.members[0].signature)
                        || !accepts_lineage(c.base.lineage())
                        || !accepts_lineage(c.source_identity.lineage())
                        || !crate::url_input::is_serialized(&c.signature.url)
                })
                || record
                    .members
                    .iter()
                    .map(|c| c.id)
                    .collect::<BTreeSet<_>>()
                    .len()
                    != record.members.len()
                || record
                    .members
                    .iter()
                    .map(|c| &c.row)
                    .collect::<BTreeSet<_>>()
                    .len()
                    != record.members.len()
                || make(&record.context, record.members.clone(), record.ordinal)?.allocation
                    != **record
            {
                return Err(Error::InvalidReservation);
            }
            if record.context.operation == context.operation
                && record.members.iter().any(|c| !ids.contains(&c.id))
            {
                return Err(Error::ChangedPlan);
            }
        }
    }
    for signature in candidates
        .iter()
        .map(|c| &c.signature)
        .chain(arrivals.iter().map(|a| &a.signature))
    {
        if !crate::url_input::is_serialized(&signature.url) {
            return Err(Error::InvalidSignature);
        }
    }
    Ok(groups)
}

fn check_proposals(
    context: &Context,
    candidates: &[Candidate],
    occupants: &[Occupant],
    arrivals: &[Arrival],
    materialized: &BTreeSet<LocalTabId>,
    policy: OrdinalZero,
    mut proposals: Vec<Proposal>,
) -> Result<Vec<Proposal>, Error> {
    let targets: Vec<_> = proposals
        .iter()
        .map(|p| p.allocation.target.clone())
        .collect();
    for (index, proposal) in proposals.iter_mut().enumerate() {
        let a = &proposal.allocation;
        let mut reasons = match &proposal.disposition {
            Disposition::Repair(reasons) => reasons.clone(),
            _ => BTreeSet::new(),
        };
        let mut established = false;
        let server_claims: BTreeSet<_> = occupants
            .iter()
            .filter(|o| o.key == a.target)
            .filter_map(|o| match &o.state {
                Occupancy::Established {
                    server_id: Some(id),
                    ..
                } => Some(id),
                _ => None,
            })
            .collect();
        if server_claims.len() > 1 {
            reasons.insert(Reason::ConflictingClaim);
        }
        if a.ordinal > 0
            && candidates.iter().any(|c| {
                (c.base == a.target || c.source_identity == a.target)
                    && !(materialized.contains(&a.row) && c.row == a.row)
            })
        {
            reasons.insert(Reason::OccupiedIdentity);
        }
        for (_, target) in targets.iter().enumerate().filter(|(i, _)| *i != index) {
            if target == &a.target {
                reasons.insert(Reason::CompetingCandidate);
            } else if conflicts(target, &a.target) {
                reasons.insert(Reason::ClientTagAlias);
            }
        }
        for key in candidates
            .iter()
            .flat_map(|c| [&c.base, &c.source_identity])
        {
            if key != &a.target && conflicts(key, &a.target) {
                reasons.insert(Reason::ClientTagAlias);
            }
        }
        for occupant in occupants {
            if let Occupancy::Reservation(record) = &occupant.state
                && record.context.operation == context.operation
                && record
                    .members
                    .iter()
                    .any(|old| a.members.iter().any(|new| old.id == new.id))
                && record.as_ref() != a
            {
                reasons.insert(Reason::ChangedEvidence);
            }
            if occupant.key != a.target {
                if conflicts(&occupant.key, &a.target) {
                    reasons.insert(Reason::ClientTagAlias);
                }
                // A known target row may not leave any established old claim.
                if claimed_row(&occupant.state)
                    .is_some_and(|row| a.members.iter().any(|c| &c.row == row))
                {
                    reasons.insert(Reason::ConflictingClaim);
                }
                continue;
            }
            match &occupant.state {
                Occupancy::Local { row }
                    if (a.ordinal == 0
                        && candidates.iter().any(|c| &c.row == row && c.base == a.base))
                        || (materialized.contains(&a.row) && row == &a.row) => {}
                Occupancy::Established { row, server_id } if row == &a.row => {
                    established = server_id.is_some();
                    if server_id.as_ref().is_some_and(|id| {
                        arrivals
                            .iter()
                            .any(|v| v.key == a.target && &v.server_id != id)
                    }) {
                        reasons.insert(Reason::ConflictingClaim);
                    }
                }
                Occupancy::Uncertain { .. } => {
                    reasons.insert(Reason::UncertainRequest);
                }
                Occupancy::Reservation(record) if record.as_ref() == a => {}
                Occupancy::Reservation(record) => {
                    reasons.insert(
                        if record.context.operation == context.operation
                            && record.candidate == a.candidate
                        {
                            Reason::ChangedEvidence
                        } else {
                            Reason::OtherReservation
                        },
                    );
                }
                Occupancy::Established { .. } => {
                    reasons.insert(Reason::ConflictingClaim);
                }
                Occupancy::Local { .. }
                | Occupancy::LocalReservation { .. }
                | Occupancy::DeletionHistory => {
                    reasons.insert(Reason::OccupiedIdentity);
                }
            }
        }
        let mut incoming: Vec<&Arrival> = Vec::new();
        // Rule (c) candidates: only whole-scope conversion may associate a
        // same-owner canonical alias at ordinal zero, under rule (a) predicates.
        let mut alias = false;
        for arrival in arrivals {
            if !conflicts(&arrival.key, &a.target) {
                continue;
            }
            if arrival.key != a.target {
                if policy == OrdinalZero::Automatic
                    && a.ordinal == 0
                    && canonical_alias(&arrival.key, &a.target)
                {
                    alias = true;
                } else {
                    reasons.insert(Reason::ClientTagAlias);
                }
            }
            if !incoming.contains(&arrival) {
                incoming.push(arrival);
            }
        }
        if incoming.len() > 1 {
            reasons.insert(Reason::ConflictingArrivals);
        }
        incoming.sort_by(|a, b| {
            a.key
                .cmp(&b.key)
                .then_with(|| a.server_id.cmp(&b.server_id))
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| a.payload_digest.cmp(&b.payload_digest))
                .then_with(|| a.signature.title.cmp(&b.signature.title))
                .then_with(|| a.signature.url.cmp(&b.signature.url))
                .then_with(|| a.signature.partner.cmp(&b.signature.partner))
        });
        proposal.arrivals = incoming.iter().map(|a| (*a).clone()).collect();
        if !established && let Some(arrival) = incoming.first() {
            // Ordinal zero: owner policy 2026-10-30. Rule (a) needs no signature
            // equality; rule (b) applies the P4 signature rule; `Refuse` keeps
            // the original no-association meaning. Every gate above still holds.
            let rule = (a.ordinal == 0).then(|| {
                zero_rule(
                    policy,
                    candidates.iter().filter(|c| c.base == a.base).count(),
                )
            });
            // Rule (a) waives signature equality only when the lineage is
            // proven disclosed: some row holds an accepted server association
            // (with a server ID) for the same lineage under any owner, e.g. the
            // converted source itself or, at the page owner, its retained
            // source-scope backup. A never-published local Pin cannot share its
            // random lineage with an honest arrival, so that collision keeps
            // the original refusal and explicit repair. Under `Rejoin` a
            // cleanup retired the store's own association of the lineage.
            let disclosed = || {
                policy == OrdinalZero::Rejoin
                    || occupants.iter().any(|o| {
                        super::local_lineages_equal(o.key.lineage(), a.base.lineage())
                            && matches!(
                                &o.state,
                                Occupancy::Established {
                                    server_id: Some(_),
                                    ..
                                }
                            )
                    })
            };
            if alias && (rule != Some(Some(ZeroRule::SoleCandidate)) || !disclosed()) {
                // Several copies, or an undisclosed lineage: explicit repair.
                reasons.insert(Reason::ClientTagAlias);
            } else if rule == Some(None)
                || (rule == Some(Some(ZeroRule::SoleCandidate)) && !disclosed())
                // D3-a: the page owner's rule (b) also needs a disclosed
                // lineage. Its local row was never published at this identity,
                // so this is stricter than the conversion-path rule (b).
                || (policy == OrdinalZero::PageFanIn
                    && rule == Some(Some(ZeroRule::SignatureFanIn))
                    && !disclosed())
            {
                reasons.insert(Reason::UnexpectedArrival);
            } else if rule != Some(Some(ZeroRule::SoleCandidate))
                && !a.members[0].signature.equivalent(&arrival.signature)
            {
                reasons.insert(Reason::SignatureMismatch);
            }
        }
        if alias && established {
            reasons.insert(Reason::ClientTagAlias);
        }
        proposal.disposition = if !reasons.is_empty() {
            Disposition::Repair(reasons)
        } else if established {
            Disposition::Established
        } else if let Some(arrival) = incoming.first() {
            Disposition::MatchPendingLosslessness((*arrival).clone())
        } else {
            Disposition::Unclaimed
        };
    }
    Ok(proposals)
}
