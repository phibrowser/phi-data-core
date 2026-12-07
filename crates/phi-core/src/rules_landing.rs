//! Pure URL-rule page planning. Inputs are captured under the serialized account
//! owner after wire admission, normalization, M1 pairing and partner lookup.
//! Output is not a write permit: the Store must recheck transfer sources/targets,
//! keep original evidence, and commit materialization, cursors and marker together.
use super::{
    Content, Target,
    convergence::{MAX_INPUT_BYTES, MAX_ROWS},
};
use crate::{
    ids::{LocalRuleId, RuleUuid, SpaceUuid},
    merge, pin_identity, rank, text,
    wire::{EntityKind, Message, PhiEntity, UrlRuleEntity, value},
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;
use unicode_segmentation::UnicodeSegmentation;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Arrival {
    pub payload: Vec<u8>,
    pub server_id: String,
    pub version: i64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Parked {
    pub payload: Vec<u8>,
    /// Raw unresolved wire name, including empty/unsupported names. Not a claim.
    pub owner: Option<String>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Cursor {
    pub baseline: Option<Vec<u8>>,
    pub pending_delete: bool,
    pub delete_decided_at: i64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Owner {
    pub target: Target,
    /// Current Space membership, mapping and visible/nonpurged cursor gates.
    /// Reserved virtual targets are explicitly supplied by the owner too.
    pub eligible: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    pub host: String,
    pub path: Option<String>,
    pub owner: SpaceUuid,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Input {
    pub arrivals: Vec<Arrival>,
    pub parked: BTreeMap<RuleUuid, Parked>,
    pub cursors: BTreeMap<RuleUuid, Cursor>,
    /// Already stamped current projections, never substitutes for a baseline.
    pub local: BTreeMap<RuleUuid, Vec<u8>>,
    pub pairs: BTreeMap<RuleUuid, LocalRuleId>,
    pub adopted: BTreeMap<RuleUuid, Vec<u8>>,
    pub adopted_field_writes: BTreeSet<RuleUuid>,
    pub tombstones: BTreeSet<RuleUuid>,
    /// Domains already establish a live signed local row with unposted intent.
    pub edits: BTreeSet<RuleUuid>,
    pub unpublished: BTreeSet<RuleUuid>,
    /// Proven quiescent destinations; beta includes soft-deleted sources.
    pub partners: BTreeMap<RuleUuid, RuleUuid>,
    pub busy: BTreeSet<RuleUuid>,
    pub owners: BTreeMap<SpaceUuid, Owner>,
    /// Exact pre-application local signatures, not recomputed from merged values.
    pub signatures: BTreeMap<RuleUuid, Signature>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidProjection,
    InvalidContext,
    CanonicalIdentityAlias,
    ConflictingServerIdentity,
    /// The generic native planner confuses these separate identity namespaces
    /// with parent edges. Retain the page for explicit resolution; never lift,
    /// invent a rule parent or discard a purported cycle.
    AmbiguousOwnerIdentity,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    InvalidIdentity,
    IllegalRank,
    EmptyHost,
    DegenerateHost,
    MalformedHost,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Refused {
    pub identity: String,
    pub payload: Vec<u8>,
    pub reason: Refusal,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Harvest {
    pub server_id: String,
    pub version: i64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferReason {
    /// Alpha: frozen local projection, followed by a linked remote deletion.
    RemoteDeletion,
    /// Beta: merged live inbound entity; keep the existing local soft deletion.
    PendingLocalDeletion,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferSource {
    pub content: Content,
    pub owner: String,
    pub target: Option<Target>,
    /// Exact wire values. Zero projects to missing native Date, but stays zero
    /// here; no f64 roundtrip and no newly authored timestamp is permitted.
    pub content_stamp: i64,
    pub target_stamp: i64,
    /// Complete source envelope, including unknown fields, for unit provenance.
    /// Rank is retained evidence only; it is never transferred.
    pub payload: Vec<u8>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    Claim {
        local: LocalRuleId,
        payload: Vec<u8>,
        rank: String,
    },
    Create {
        payload: Vec<u8>,
        rank: String,
    },
    Move {
        payload: Vec<u8>,
        rank: String,
        owner: String,
    },
    Update {
        payload: Vec<u8>,
    },
    Transfer {
        to: RuleUuid,
        source: TransferSource,
        reason: TransferReason,
    },
    Delete,
}
impl Action {
    fn phase(&self) -> u8 {
        match self {
            Self::Claim { .. } | Self::Create { .. } | Self::Move { .. } => 0,
            Self::Update { .. } => 1,
            Self::Transfer { .. } => 2,
            Self::Delete => 3,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Step {
    pub identity: RuleUuid,
    pub action: Action,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub parked: BTreeMap<RuleUuid, Parked>,
    pub refused: Vec<Refused>,
    pub superseded_by_delete: BTreeSet<RuleUuid>,
    pub cancelled_deletes: BTreeSet<RuleUuid>,
    pub harvest: BTreeMap<RuleUuid, Harvest>,
    pub must_republish: BTreeSet<RuleUuid>,
    pub parked_tombstones: BTreeSet<RuleUuid>,
    pub yielded_tombstones: BTreeSet<RuleUuid>,
    pub rebaselined: BTreeMap<RuleUuid, Vec<u8>>,
    pub before: BTreeMap<RuleUuid, Signature>,
}

#[derive(Clone)]
struct Wire(PhiEntity);
impl Wire {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let e = PhiEntity::decode(bytes).ok()?;
        matches!(&e.kind, Some(EntityKind::UrlRule(_))).then_some(Self(e))
    }
    fn rule(&self) -> &UrlRuleEntity {
        let Some(EntityKind::UrlRule(rule)) = &self.0.kind else {
            unreachable!()
        };
        rule
    }
    fn owner(&self) -> &str {
        value(&self.rule().target_space_uuid).str()
    }
    fn rank(&self) -> &str {
        value(&self.rule().rank).str()
    }
    fn bytes(&self) -> Vec<u8> {
        self.0.encode()
    }
    fn merge(&self, remote: &Self) -> Result<Self, Error> {
        merge::envelope(&self.0, &remote.0)
            .map(Self)
            .map_err(|_| Error::InvalidProjection)
    }
    fn refuses(&self) -> Option<Refusal> {
        let r = self.rule();
        if !pin_identity::accepts_owned_id(&r.rule_uuid) {
            return Some(Refusal::InvalidIdentity);
        }
        if !rank::is_legal(self.rank()) {
            return Some(Refusal::IllegalRank);
        }
        let host = value(&r.host).str();
        if host.is_empty() {
            Some(Refusal::EmptyHost)
        } else if host == "*" || host == "*." {
            Some(Refusal::DegenerateHost)
        } else if host.graphemes(true).any(|g| g == "/") {
            Some(Refusal::MalformedHost)
        } else if super::is_source_app_host(host) {
            // Mac 48d4c4a6: the App rule prefix colon is the only one accepted
            // outside a bracketed IPv6 literal. Bytes are preserved unchanged.
            None
        } else if host.graphemes(true).any(|g| g == ":")
            && !(host.graphemes(true).next() == Some("[")
                && host.graphemes(true).next_back() == Some("]"))
        {
            Some(Refusal::MalformedHost)
        } else {
            None
        }
    }
    fn transfer(&self, input: &Input) -> Option<TransferSource> {
        let r = self.rule();
        let host = value(&r.host).str();
        if host.is_empty() {
            return None;
        }
        let path = value(&r.path_prefix).str();
        Some(TransferSource {
            content: Content {
                host: host.into(),
                path: (!path.is_empty()).then(|| path.into()),
                ask: value(&r.ask).flag(),
            },
            owner: self.owner().into(),
            // Reverse resolution does not repeat the eligibility predicate. The
            // Store checks writability when deciding whether this unit can land.
            target: if self.owner() == "incognito-space" {
                Some(Target::Incognito)
            } else {
                resolve(input, self.owner()).map(|v| v.target.clone())
            },
            content_stamp: value(&r.host).updated_at_ms,
            target_stamp: value(&r.target_space_uuid).updated_at_ms,
            payload: self.bytes(),
        })
    }
}
fn resolve<'a>(input: &'a Input, owner: &str) -> Option<&'a Owner> {
    SpaceUuid::new(owner.into())
        .ok()
        .and_then(|key| input.owners.get(&key))
}

#[derive(Default)]
struct Validation {
    bytes: usize,
    aliases: BTreeMap<(u8, String), String>,
    rules: BTreeSet<String>,
    owners: BTreeSet<String>,
}
impl Validation {
    fn charge(&mut self, n: usize) -> Result<(), Error> {
        self.bytes = self.bytes.checked_add(n).ok_or(Error::Limit)?;
        if self.bytes > MAX_INPUT_BYTES {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn name(&mut self, kind: u8, name: &str) -> Result<(), Error> {
        self.charge(name.len())?;
        let canonical: String = name.nfc().collect();
        if let Some(old) = self.aliases.insert((kind, canonical.clone()), name.into())
            && old != name
        {
            return Err(Error::CanonicalIdentityAlias);
        }
        if !name.is_empty() {
            if kind == 0 {
                self.rules.insert(canonical);
            } else if kind == 1 {
                self.owners.insert(canonical);
            }
        }
        Ok(())
    }
    fn wire(&mut self, bytes: &[u8], key: Option<&RuleUuid>) -> Result<Option<Wire>, Error> {
        self.charge(bytes.len())?;
        let Some(wire) = Wire::parse(bytes) else {
            return Ok(None);
        };
        self.name(0, &wire.rule().rule_uuid)?;
        self.name(1, wire.owner())?;
        if key.is_some_and(|key| key.as_str() != wire.rule().rule_uuid) {
            return Err(Error::InvalidProjection);
        }
        Ok(Some(wire))
    }
    fn input(&mut self, input: &Input) -> Result<(), Error> {
        for n in [
            input.arrivals.len(),
            input.parked.len(),
            input.cursors.len(),
            input.local.len(),
            input.pairs.len(),
            input.adopted.len(),
            input.adopted_field_writes.len(),
            input.tombstones.len(),
            input.edits.len(),
            input.unpublished.len(),
            input.partners.len(),
            input.busy.len(),
            input.owners.len(),
            input.signatures.len(),
        ] {
            if n > MAX_ROWS {
                return Err(Error::Limit);
            }
        }
        for key in input
            .parked
            .keys()
            .chain(input.cursors.keys())
            .chain(input.local.keys())
            .chain(input.pairs.keys())
            .chain(input.adopted.keys())
            .chain(&input.adopted_field_writes)
            .chain(&input.tombstones)
            .chain(&input.edits)
            .chain(&input.unpublished)
            .chain(input.partners.keys())
            .chain(input.partners.values())
            .chain(&input.busy)
            .chain(input.signatures.keys())
        {
            self.name(0, key.as_str())?;
        }
        let mut local_claims = BTreeSet::new();
        for local in input.pairs.values() {
            self.name(2, local.as_str())?;
            if !local_claims.insert(local) {
                return Err(Error::InvalidContext);
            }
        }
        if input.pairs.keys().any(|k| !input.adopted.contains_key(k))
            || input.adopted.keys().any(|k| !input.pairs.contains_key(k))
            || input
                .adopted_field_writes
                .iter()
                .any(|k| !input.pairs.contains_key(k))
            || input
                .partners
                .iter()
                .any(|(k, v)| k == v || input.busy.contains(k))
        {
            return Err(Error::InvalidContext);
        }
        for (key, owner) in &input.owners {
            self.name(1, key.as_str())?;
            if let Target::Space(local) = &owner.target {
                self.name(3, local.as_str())?
            }
            if (key.as_str() == "incognito-space") != (owner.target == Target::Incognito) {
                return Err(Error::InvalidContext);
            }
        }
        for signature in input.signatures.values() {
            self.name(1, signature.owner.as_str())?;
            self.charge(signature.host.len())?;
            self.charge(signature.path.as_ref().map_or(0, String::len))?;
        }
        Ok(())
    }
}

/// Plans all live arrivals and pending tombstones, including parked values from
/// earlier pages. Four stable phases preserve native working-set order: parked
/// identities in native order, replacements in their original slots, then new
/// arrivals in input order. Never sort all writes by identity. Errors return no
/// partial plan; the caller keeps the page/evidence without advancing its marker.
/// Alpha source mismatch or transfer admission failure must defer BOTH transfer
/// and linked delete. Beta must not clear soft deletion or its merge pointer.
pub fn plan(input: &Input) -> Result<Plan, Error> {
    let mut validation = Validation::default();
    validation.input(input)?;
    let mut out = Plan::default();
    let mut baselines = BTreeMap::new();
    let mut local = BTreeMap::new();
    let mut adopted = BTreeMap::new();
    for (id, cursor) in &input.cursors {
        if let Some(raw) = &cursor.baseline {
            baselines.insert(
                id,
                validation
                    .wire(raw, Some(id))?
                    .ok_or(Error::InvalidProjection)?,
            );
        }
    }
    for (id, raw) in &input.local {
        local.insert(id, validation.wire(raw, Some(id))?);
    }
    for (id, raw) in &input.adopted {
        adopted.insert(
            id,
            validation
                .wire(raw, Some(id))?
                .ok_or(Error::InvalidProjection)?,
        );
    }
    let mut working = Vec::<(RuleUuid, Wire)>::new();
    let mut slots = BTreeMap::new();
    let mut parked: Vec<_> = input.parked.iter().collect();
    parked.sort_by(|(a, _), (b, _)| text::source_order(a.as_str(), b.as_str()));
    for (id, item) in parked {
        if let Some(owner) = &item.owner {
            validation.name(1, owner)?
        }
        if let Some(wire) = validation.wire(&item.payload, Some(id))? {
            slots.insert(id.clone(), working.len());
            working.push((id.clone(), wire));
        } else {
            out.parked.insert(id.clone(), item.clone());
        }
    }
    for arrival in &input.arrivals {
        validation.charge(arrival.server_id.len())?;
        if arrival.version < 0 {
            return Err(Error::InvalidContext);
        }
        let wire = validation
            .wire(&arrival.payload, None)?
            .ok_or(Error::InvalidProjection)?;
        let raw_id = &wire.rule().rule_uuid;
        if raw_id.is_empty() {
            out.refused.push(Refused {
                identity: raw_id.clone(),
                payload: arrival.payload.clone(),
                reason: Refusal::InvalidIdentity,
            });
            continue;
        }
        let id = RuleUuid::new(raw_id.clone()).map_err(|_| Error::InvalidProjection)?;
        let harvest = out.harvest.entry(id.clone()).or_insert(Harvest {
            server_id: String::new(),
            version: 0,
        });
        if !arrival.server_id.is_empty() {
            if !harvest.server_id.is_empty() && harvest.server_id != arrival.server_id {
                return Err(Error::ConflictingServerIdentity);
            }
            harvest.server_id = arrival.server_id.clone();
        }
        harvest.version = harvest.version.max(arrival.version);
        if let Some(&slot) = slots.get(&id) {
            working[slot] = (id, wire)
        } else {
            slots.insert(id.clone(), working.len());
            working.push((id, wire));
        }
    }
    if !validation.rules.is_disjoint(&validation.owners) {
        return Err(Error::AmbiguousOwnerIdentity);
    }

    for (id, incoming) in working {
        if input.tombstones.contains(&id) {
            continue;
        }
        if let Some(reason) = incoming.refuses() {
            out.refused.push(Refused {
                identity: id.as_str().into(),
                payload: incoming.bytes(),
                reason,
            });
            continue;
        }
        if resolve(input, incoming.owner()).is_none_or(|v| !v.eligible) {
            out.parked.insert(
                id,
                Parked {
                    payload: incoming.bytes(),
                    owner: Some(incoming.owner().into()),
                },
            );
            continue;
        }
        let baseline = baselines.get(&id);
        let projection = match local.get(&id) {
            Some(None) => return Err(Error::InvalidProjection),
            Some(Some(value)) => Some(value),
            None => None,
        };
        let adopted = adopted.get(&id);
        let merged = if let Some(adopted) = adopted {
            (*adopted).clone()
        } else if let Some(left) = projection.or(baseline) {
            left.merge(&incoming)?
        } else {
            incoming.clone()
        };
        if let Some(cursor) = input.cursors.get(&id).filter(|v| v.pending_delete) {
            if let Some(to) = input.partners.get(&id)
                && let Some(source) = merged.transfer(input)
            {
                out.steps.push(Step {
                    identity: id,
                    action: Action::Transfer {
                        to: to.clone(),
                        source,
                        reason: TransferReason::PendingLocalDeletion,
                    },
                });
                continue;
            }
            if input.busy.contains(&id) {
                out.parked.insert(
                    id,
                    Parked {
                        payload: incoming.bytes(),
                        owner: Some(incoming.owner().into()),
                    },
                );
                continue;
            }
            let rule = merged.rule();
            if value(&rule.host)
                .updated_at_ms
                .max(value(&rule.target_space_uuid).updated_at_ms)
                <= cursor.delete_decided_at
            {
                out.superseded_by_delete.insert(id);
                continue;
            }
            out.cancelled_deletes.insert(id.clone());
        }
        let payload = merged.bytes();
        if adopted.is_none() && projection.is_some() && payload != incoming.bytes() {
            out.must_republish.insert(id.clone());
        }
        if let Some(local) = input.pairs.get(&id) {
            out.steps.push(Step {
                identity: id.clone(),
                action: Action::Claim {
                    local: local.clone(),
                    payload: payload.clone(),
                    rank: merged.rank().into(),
                },
            });
            if input.adopted_field_writes.contains(&id) {
                out.steps.push(Step {
                    identity: id,
                    action: Action::Update { payload },
                });
            }
            continue;
        }
        let Some(baseline) = baseline else {
            out.steps.push(Step {
                identity: id,
                action: Action::Create {
                    payload,
                    rank: merged.rank().into(),
                },
            });
            continue;
        };
        let moved = merged.owner() != baseline.owner()
            || !text::content_equal(merged.rank(), baseline.rank());
        let changed = merge::url_rule_content_signature(merged.rule())
            != merge::url_rule_content_signature(baseline.rule());
        if moved {
            out.steps.push(Step {
                identity: id.clone(),
                action: Action::Move {
                    payload: payload.clone(),
                    rank: merged.rank().into(),
                    owner: merged.owner().into(),
                },
            });
        }
        if changed {
            out.steps.push(Step {
                identity: id.clone(),
                action: Action::Update {
                    payload: payload.clone(),
                },
            });
        }
        if (moved || changed)
            && let Some(signature) = input.signatures.get(&id)
        {
            out.before.insert(id.clone(), signature.clone());
        }
        if !moved && !changed && input.cursors[&id].baseline.as_ref() != Some(&payload) {
            out.rebaselined.insert(id, payload);
        }
    }
    let mut tombstones: Vec<_> = input.tombstones.iter().collect();
    tombstones.sort_by(|a, b| text::source_order(a.as_str(), b.as_str()));
    for id in tombstones {
        if input.edits.contains(id) || input.unpublished.contains(id) {
            if let Some(to) = input.partners.get(id) {
                let source = local
                    .get(id)
                    .and_then(|v| v.as_ref())
                    .and_then(|v| v.transfer(input));
                let Some(source) = source else {
                    out.yielded_tombstones.insert(id.clone());
                    continue;
                };
                out.steps.push(Step {
                    identity: id.clone(),
                    action: Action::Transfer {
                        to: to.clone(),
                        source,
                        reason: TransferReason::RemoteDeletion,
                    },
                });
            } else if input.busy.contains(id) {
                out.parked_tombstones.insert(id.clone());
                continue;
            } else {
                out.yielded_tombstones.insert(id.clone());
                continue;
            }
        }
        out.steps.push(Step {
            identity: id.clone(),
            action: Action::Delete,
        });
    }
    out.steps.sort_by_key(|s| s.action.phase());
    // A page can carry the same bytes in separate move/update effects. Bound
    // that result as well as the input, before the caller receives any effects.
    let mut output_budget = Validation::default();
    for step in &out.steps {
        output_budget.charge(step.identity.as_str().len())?;
        match &step.action {
            Action::Claim { payload, .. }
            | Action::Create { payload, .. }
            | Action::Move { payload, .. }
            | Action::Update { payload } => output_budget.charge(payload.len())?,
            Action::Transfer { source, .. } => output_budget.charge(source.payload.len())?,
            Action::Delete => {}
        }
    }
    for raw in out
        .rebaselined
        .values()
        .chain(out.parked.values().map(|v| &v.payload))
        .chain(out.refused.iter().map(|v| &v.payload))
    {
        output_budget.charge(raw.len())?;
    }
    Ok(out)
}
