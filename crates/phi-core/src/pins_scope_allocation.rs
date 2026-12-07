//! Finite proposals in the local owner domain, including unmapped offline owners.
//! These are not wire keys or permission to discard rows, remap intent or claim
//! arrivals. The transaction must prove complete component losslessness.
use super::{ScopeRow, ScopeStaging};
use crate::{
    ids::{LocalTabId, PinLineage},
    pin_identity::{
        allocation::{RULE_VERSION, Signature},
        derived_lineage, local_lineage_key,
    },
    pins::Owner,
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Allocation {
    pub candidate: u64,
    pub source: LocalTabId,
    pub source_owner: Owner,
    pub source_lineage: PinLineage,
    pub owner: Owner,
    pub base: PinLineage,
    pub target: PinLineage,
    pub ordinal: u64,
    pub rule_version: u8,
}
/// A finite proposal in the local owner domain. Every member is an original
/// staging candidate; equal A11 signatures share one ordinal even when local
/// layout or partner content differs. This is diagnostic evidence, not a write
/// or wire-identity capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub allocation: Allocation,
    pub members: Vec<u64>,
    pub reasons: BTreeSet<Reason>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Reason {
    Alias,
    LocalDifference,
    OccupiedIdentity,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidStaging,
    LocalDifference,
    OccupiedIdentity,
    Alias,
    Exhausted,
}

/// Ordinal order of one whole-scope conversion (A27). `Legacy` is the order
/// recorded before kind-31 v22 and kind-35 source v6: display index (local
/// owner IDs and the initiator's preferred collection), then the first source
/// row. `OwnerIdentity` is replica-independent: within a (target owner,
/// lineage) group a candidate ranks by the minimum [`SourceRank`] over all of
/// its source rows, then display index, then the first source row. The
/// preferred collection keeps ordering display only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OrdinalOrder {
    #[default]
    Legacy,
    OwnerIdentity,
}
/// Account identity of bound source owners, from the conversion's recorded
/// runtime bindings: App = empty; Profile = wire Profile UUID; Space = wire
/// Profile UUID, NUL, wire Space UUID. Unbound owners are absent.
pub type BoundOwners = BTreeMap<Owner, Vec<u8>>;
/// Rank of one source row under [`OrdinalOrder::OwnerIdentity`]. Class 0:
/// bound owner (its account identity). Class 1: unbound live owner (canonical
/// local key). Class 2: dormant Profile backup row of a Space-source
/// conversion (canonical local key); replica-local, never ahead of a live row.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SourceRank {
    pub class: u8,
    pub key: Vec<u8>,
}
pub fn source_rank(row: &ScopeRow, source: super::Scope, bound: &BoundOwners) -> SourceRank {
    let local = || {
        let (kind, key) = row.row.owner.canonical_key();
        let mut out = vec![kind];
        out.extend(key.as_bytes());
        out
    };
    if source == super::Scope::Space
        && row.row.dormant
        && matches!(row.row.owner, Owner::Profile(_))
    {
        return SourceRank {
            class: 2,
            key: local(),
        };
    }
    match bound.get(&row.row.owner) {
        Some(key) => SourceRank {
            class: 0,
            key: key.clone(),
        },
        None => SourceRank {
            class: 1,
            key: local(),
        },
    }
}
/// Per-candidate rank keys; all equal (empty) under the legacy order.
fn ranks(
    rows: &[ScopeRow],
    staged: &ScopeStaging,
    order: OrdinalOrder,
    bound: &BoundOwners,
) -> Result<Vec<Option<SourceRank>>, Error> {
    let by_id: BTreeMap<_, _> = rows.iter().map(|r| (&r.row.id, r)).collect();
    staged
        .candidates
        .iter()
        .map(|c| match order {
            OrdinalOrder::Legacy => Ok(None),
            OrdinalOrder::OwnerIdentity => c
                .sources
                .iter()
                .map(|id| {
                    by_id
                        .get(id)
                        .map(|r| source_rank(r, staged.source, bound))
                        .ok_or(Error::InvalidStaging)
                })
                .collect::<Result<Vec<_>, _>>()
                .map(|v| v.into_iter().min()),
        })
        .collect()
}
fn compare(
    staged: &ScopeStaging,
    ranks: &[Option<SourceRank>],
    a: usize,
    b: usize,
) -> std::cmp::Ordering {
    let (ca, cb) = (&staged.candidates[a], &staged.candidates[b]);
    ranks[a]
        .cmp(&ranks[b])
        .then_with(|| ca.index.cmp(&cb.index))
        .then_with(|| super::source_order(ca.sources[0].as_str(), cb.sources[0].as_str()))
}
/// Position of every staged candidate in the total ordinal order. Scope
/// matching hands these to the P4 owner as candidate indices so it reproduces
/// the same ordinals.
pub fn positions(
    rows: &[ScopeRow],
    staged: &ScopeStaging,
    order: OrdinalOrder,
    bound: &BoundOwners,
) -> Result<Vec<u64>, Error> {
    if staged.candidates.iter().any(|c| c.sources.is_empty()) {
        return Err(Error::InvalidStaging);
    }
    let ranks = ranks(rows, staged, order, bound)?;
    let mut sorted: Vec<usize> = (0..staged.candidates.len()).collect();
    sorted.sort_by(|a, b| compare(staged, &ranks, *a, *b));
    let mut result = vec![0; sorted.len()];
    for (position, i) in sorted.into_iter().enumerate() {
        result[i] = u64::try_from(position).map_err(|_| Error::Exhausted)?;
    }
    Ok(result)
}

/// [`plan_ordered`] under the legacy order.
pub fn plan(rows: &[ScopeRow], staged: &ScopeStaging) -> Result<Vec<Allocation>, Error> {
    plan_ordered(rows, staged, OrdinalOrder::Legacy, &BoundOwners::new())
}
pub fn plan_ordered(
    rows: &[ScopeRow],
    staged: &ScopeStaging,
    order: OrdinalOrder,
    bound: &BoundOwners,
) -> Result<Vec<Allocation>, Error> {
    plan_ordered_by(rows, staged, order, bound, VariantRule::Wire)
}
/// How a lineage's candidates of one owner become variants, each with its own
/// ordinal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VariantRule {
    /// Up to kind-31 v9 and kind-35 (M4, wider splits slice 4): candidates
    /// with one wire-visible A11 signature (title, URL, partner lineage) share
    /// one ordinal; a split layout, the partner's content or a unit's members
    /// alone are a `LocalDifference`, which the strict plan refuses.
    Wire,
    /// Kind-31 v23 (slice 4b; owner decisions of 2026-11-19, the legacy
    /// client's merge key): every staged candidate is its own variant. Staging
    /// already merged the copies whose merge key (content, partner lineage,
    /// partner content, layout, unit members in pane order) is equal, so
    /// copies that differ in layout or members stay separate Pins, ordinal
    /// zero keeping the lineage and later ones a derived lineage, as content
    /// variants get.
    Merge,
}
/// [`plan_ordered`] under an explicit [`VariantRule`].
pub fn plan_ordered_by(
    rows: &[ScopeRow],
    staged: &ScopeStaging,
    order: OrdinalOrder,
    bound: &BoundOwners,
    rule: VariantRule,
) -> Result<Vec<Allocation>, Error> {
    let proposals = diagnose_ordered_by(rows, staged, order, bound, rule)?;
    for proposal in &proposals {
        if let Some(reason) = proposal.reasons.first() {
            return Err(match reason {
                Reason::LocalDifference => Error::LocalDifference,
                Reason::OccupiedIdentity => Error::OccupiedIdentity,
                Reason::Alias => Error::Alias,
            });
        }
    }
    Ok(proposals.into_iter().map(|p| p.allocation).collect())
}

/// Retain the finite proposals and all grouped membership when automatic scope
/// allocation is unsafe. The caller must bind a recomputed complete staging,
/// original images/assets, revision and runtime evidence before recording a
/// repair. Missing mappings never become invented wire-owner names here.
pub fn diagnose(rows: &[ScopeRow], staged: &ScopeStaging) -> Result<Vec<Proposal>, Error> {
    diagnose_ordered(rows, staged, OrdinalOrder::Legacy, &BoundOwners::new())
}
/// [`diagnose`] under an explicit ordinal order.
pub fn diagnose_ordered(
    rows: &[ScopeRow],
    staged: &ScopeStaging,
    order: OrdinalOrder,
    bound: &BoundOwners,
) -> Result<Vec<Proposal>, Error> {
    diagnose_ordered_by(rows, staged, order, bound, VariantRule::Wire)
}
/// [`diagnose_ordered`] under an explicit [`VariantRule`].
pub fn diagnose_ordered_by(
    rows: &[ScopeRow],
    staged: &ScopeStaging,
    order: OrdinalOrder,
    bound: &BoundOwners,
    rule: VariantRule,
) -> Result<Vec<Proposal>, Error> {
    let by_id: BTreeMap<_, _> = rows.iter().map(|r| (&r.row.id, r)).collect();
    if by_id.len() != rows.len()
        || staged.source == staged.target
        || !staged.unrepresented.is_empty()
    {
        return Err(Error::InvalidStaging);
    }
    let mut groups: BTreeMap<(u8, String, String), Vec<usize>> = BTreeMap::new();
    for (i, c) in staged.candidates.iter().enumerate() {
        if c.owner.scope() != staged.target || c.sources.is_empty() {
            return Err(Error::InvalidStaging);
        }
        for id in &c.sources {
            let r = by_id.get(id).ok_or(Error::InvalidStaging)?;
            if !crate::text::content_equal(r.row.lineage.as_str(), c.lineage.as_str())
                || !r.content.equivalent(&c.signature.content)
                || (r.row.owner.scope() != staged.source
                    && !(staged.source == super::Scope::Space
                        && r.row.dormant
                        && matches!(r.row.owner, Owner::Profile(_))))
            {
                return Err(Error::InvalidStaging);
            }
        }
        let (kind, owner) = c.owner.canonical_key();
        groups
            .entry((kind, owner.into(), local_lineage_key(c.lineage.as_str())))
            .or_default()
            .push(i);
    }
    let ranks = ranks(rows, staged, order, bound)?;
    let mut result = Vec::new();
    for mut indices in groups.into_values() {
        indices.sort_by(|a, b| compare(staged, &ranks, *a, *b));
        let base = &staged.candidates[indices[0]].lineage;
        let alias = indices
            .iter()
            .any(|i| staged.candidates[*i].lineage != *base);
        let mut signatures = BTreeMap::new();
        let mut variants: Vec<Vec<usize>> = Vec::new();
        for i in indices {
            let c = &staged.candidates[i];
            let signature = Signature::new(
                c.signature.content.title.clone(),
                c.signature.content.url.clone(),
                c.signature.partner_lineage.clone(),
            );
            let (title, url, partner) = signature.parts();
            let key = (
                title.nfd().collect::<String>(),
                url.nfd().collect::<String>(),
                partner.map(|p| p.nfd().collect::<String>()),
                // Under the merge rule each candidate is a variant of its own.
                match rule {
                    VariantRule::Wire => None,
                    VariantRule::Merge => Some(i),
                },
            );
            let ordinal = *signatures.entry(key).or_insert_with(|| {
                variants.push(Vec::new());
                variants.len() - 1
            });
            variants[ordinal].push(i);
        }
        for (ordinal, members) in variants.into_iter().enumerate() {
            let i = members[0];
            let c = &staged.candidates[i];
            let ordinal = u64::try_from(ordinal).map_err(|_| Error::Exhausted)?;
            let source = &by_id[&c.sources[0]].row;
            let mut reasons = BTreeSet::new();
            if alias {
                reasons.insert(Reason::Alias);
            }
            if members.len() > 1 {
                reasons.insert(Reason::LocalDifference);
            }
            result.push(Proposal {
                allocation: Allocation {
                    candidate: u64::try_from(i).map_err(|_| Error::Exhausted)?,
                    source: source.id.clone(),
                    source_owner: source.owner.clone(),
                    source_lineage: source.lineage.clone(),
                    owner: c.owner.clone(),
                    base: base.clone(),
                    target: if ordinal == 0 {
                        base.clone()
                    } else {
                        derived_lineage(&local_lineage_key(base.as_str()), ordinal)
                    },
                    ordinal,
                    rule_version: RULE_VERSION,
                },
                members: members
                    .into_iter()
                    .map(|i| u64::try_from(i).map_err(|_| Error::Exhausted))
                    .collect::<Result<_, _>>()?,
                reasons,
            });
        }
    }
    result.sort_by_key(|p| p.allocation.candidate);
    let key = |owner: &Owner, lineage: &PinLineage| {
        let (kind, owner) = owner.canonical_key();
        (
            kind,
            owner.to_owned(),
            local_lineage_key(lineage.as_str())
                .nfd()
                .collect::<String>(),
        )
    };
    let occupied: BTreeSet<_> = rows
        .iter()
        .map(|r| key(&r.row.owner, &r.row.lineage))
        .chain(staged.candidates.iter().map(|c| key(&c.owner, &c.lineage)))
        .collect();
    let mut proposed = BTreeMap::new();
    for (i, proposal) in result.iter_mut().enumerate() {
        let a = &proposal.allocation;
        let identity = key(&a.owner, &a.target);
        if a.ordinal > 0 && occupied.contains(&identity) {
            proposal.reasons.insert(Reason::OccupiedIdentity);
        }
        proposed.entry(identity).or_insert_with(Vec::new).push(i);
    }
    for colliding in proposed.values().filter(|indices| indices.len() > 1) {
        for i in colliding {
            result[*i].reasons.insert(Reason::OccupiedIdentity);
        }
    }
    Ok(result)
}
