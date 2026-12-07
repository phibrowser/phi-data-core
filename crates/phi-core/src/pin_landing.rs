//! Stable-scope Pin page policy, captured under one serialized account owner.
//! No content adoption, identity allocation, split-link write or repair decision
//! is authorized here. The Store must gate complete identity/repair components
//! and atomically materialize the proposal with raw evidence and the page marker.
use super::Scope;
use crate::{
    merge,
    pin_identity::{self, Key},
    rank, text, url_input,
    wire::{self, EntityKind, Message, PhiEntity, PinOwner, PinTabEntity, value},
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

pub const MAX_ROWS: usize = 200_000;
pub const MAX_INPUT_BYTES: usize = wire::MAX_MESSAGE_BYTES;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Arrival {
    pub payload: Vec<u8>,
    pub server_id: String,
    pub version: i64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Parked {
    pub payload: Vec<u8>,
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
    pub identity: PinOwner,
    pub eligible: bool,
    pub permanently_deleted: bool,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Input {
    pub arrivals: Vec<Arrival>,
    pub parked: BTreeMap<Key, Parked>,
    pub cursors: BTreeMap<Key, Cursor>,
    pub local: BTreeMap<Key, Vec<u8>>,
    pub tombstones: BTreeSet<Key>,
    /// Derived from actual rows; includes hidden claims and missing projections.
    pub live_identities: BTreeSet<Key>,
    pub edits: BTreeSet<Key>,
    pub unpublished: BTreeSet<Key>,
    pub deleted_subtree: BTreeSet<Key>,
    pub owners: Vec<Owner>,
    pub local_scope: Option<Scope>,
    pub account_scope: Option<Scope>,
    pub scope_moved: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidProjection,
    InvalidContext,
    CanonicalIdentityAlias,
    ClientTagAlias,
    ConflictingServerIdentity,
    ConflictingArrival,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    InvalidIdentity,
    IllegalRank,
    InvalidUrl,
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    Create { payload: Vec<u8>, rank: String },
    Move { payload: Vec<u8>, rank: String },
    Update { payload: Vec<u8> },
    Delete,
}
impl Action {
    fn phase(&self) -> u8 {
        match self {
            Self::Create { .. } | Self::Move { .. } => 0,
            Self::Update { .. } => 1,
            Self::Delete => 2,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Step {
    pub key: Key,
    pub action: Action,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub parked: BTreeMap<Key, Parked>,
    pub refused: Vec<Refused>,
    pub superseded_by_delete: BTreeSet<Key>,
    pub cancelled_deletes: BTreeSet<Key>,
    pub harvest: BTreeMap<Key, Harvest>,
    pub must_republish: BTreeSet<Key>,
    pub parked_tombstones: BTreeSet<Key>,
    pub yielded_tombstones: BTreeSet<Key>,
    pub discarded_for_dead_owner: BTreeMap<Key, PinOwner>,
    pub rebaselined: BTreeMap<Key, Vec<u8>>,
}
#[derive(Clone)]
struct Wire(PhiEntity);
impl Wire {
    fn parse(raw: &[u8]) -> Option<Self> {
        let e = PhiEntity::decode(raw).ok()?;
        matches!(e.kind, Some(EntityKind::PinTab(_))).then_some(Self(e))
    }
    fn pin(&self) -> &PinTabEntity {
        let Some(EntityKind::PinTab(e)) = &self.0.kind else {
            unreachable!()
        };
        e
    }
    fn key(&self) -> Result<Key, Error> {
        Key::from_entity(self.pin()).map_err(|_| Error::InvalidProjection)
    }
    fn rank(&self) -> &str {
        value(&self.pin().rank).str()
    }
    fn bytes(&self) -> Vec<u8> {
        self.0.encode()
    }
    fn merge(&self, remote: &Self) -> Result<Self, Error> {
        if self.key()? != remote.key()? {
            return Err(Error::InvalidProjection);
        }
        merge::envelope(&self.0, &remote.0)
            .map(Self)
            .map_err(|_| Error::InvalidProjection)
    }
    fn refuses(&self) -> Option<Refusal> {
        if !pin_identity::accepts_lineage(&self.pin().pin_uuid) {
            Some(Refusal::InvalidIdentity)
        } else if !rank::is_legal(self.rank()) {
            Some(Refusal::IllegalRank)
        } else if !url_input::accepts_legacy_wire(value(&self.pin().url).str()) {
            Some(Refusal::InvalidUrl)
        } else {
            None
        }
    }
}
fn owner_tuple(owner: &PinOwner) -> (u8, &str) {
    match owner {
        PinOwner::App => (0, ""),
        PinOwner::Profile(s) => (1, s),
        PinOwner::Space(s) => (2, s),
    }
}
#[derive(Default)]
struct Validation {
    bytes: usize,
    names: BTreeMap<(u8, String), String>,
    tags: BTreeMap<String, Key>,
}
impl Validation {
    fn charge(&mut self, n: usize) -> Result<(), Error> {
        self.bytes = self.bytes.checked_add(n).ok_or(Error::Limit)?;
        (self.bytes <= MAX_INPUT_BYTES)
            .then_some(())
            .ok_or(Error::Limit)
    }
    fn name(&mut self, kind: u8, s: &str) -> Result<(), Error> {
        self.charge(s.len())?;
        if let Some(old) = self.names.insert((kind, s.nfc().collect()), s.into())
            && old != s
        {
            return Err(Error::CanonicalIdentityAlias);
        }
        Ok(())
    }
    fn key(&mut self, k: &Key) -> Result<(), Error> {
        self.name(0, k.lineage())?;
        let (kind, name) = owner_tuple(k.owner());
        self.name(1 + kind, name)?;
        if let Some(old) = self.tags.insert(k.client_tag(), k.clone())
            && old != *k
        {
            return Err(Error::ClientTagAlias);
        }
        Ok(())
    }
    fn wire(&mut self, raw: &[u8], expected: Option<&Key>) -> Result<Option<Wire>, Error> {
        self.charge(raw.len())?;
        let Some(w) = Wire::parse(raw) else {
            return Ok(None);
        };
        self.name(0, &w.pin().pin_uuid)?;
        if !w.pin().pin_uuid.is_empty() {
            let k = w.key()?;
            self.key(&k)?;
            if expected.is_some_and(|e| e != &k) {
                return Err(Error::InvalidProjection);
            }
        } else if expected.is_some() {
            return Err(Error::InvalidProjection);
        }
        Ok(Some(w))
    }
}

/// No partial plan is returned on a validation/identity error. The account owner
/// must retain the original inputs and use the existing component repair gate;
/// this function cannot convert a conflict into cursor transfer or a blind create.
/// Arrivals must already be version-selected by the durable raw ledger. Exact
/// repeats are harmless; competing versions/payloads require that earlier gate.
pub fn plan(input: &Input) -> Result<Plan, Error> {
    let mut v = Validation::default();
    for n in [
        input.arrivals.len(),
        input.parked.len(),
        input.cursors.len(),
        input.local.len(),
        input.tombstones.len(),
        input.live_identities.len(),
        input.edits.len(),
        input.unpublished.len(),
        input.deleted_subtree.len(),
        input.owners.len(),
    ] {
        if n > MAX_ROWS {
            return Err(Error::Limit);
        }
    }
    for k in input
        .parked
        .keys()
        .chain(input.cursors.keys())
        .chain(input.local.keys())
        .chain(&input.tombstones)
        .chain(&input.live_identities)
        .chain(&input.edits)
        .chain(&input.unpublished)
        .chain(&input.deleted_subtree)
    {
        v.key(k)?;
    }
    if input
        .edits
        .iter()
        .chain(&input.unpublished)
        .any(|k| !input.live_identities.contains(k))
    {
        return Err(Error::InvalidContext);
    }
    let mut owners = BTreeMap::new();
    for o in &input.owners {
        let (kind, name) = owner_tuple(&o.identity);
        v.name(1 + kind, name)?;
        if (kind != 0 && name.is_empty()) || (o.permanently_deleted && (o.eligible || kind == 0)) {
            return Err(Error::InvalidContext);
        }
        if owners.insert((kind, name), o).is_some() {
            return Err(Error::InvalidContext);
        }
    }
    let mut baselines = BTreeMap::new();
    let mut locals = BTreeMap::new();
    for (key, c) in &input.cursors {
        if let Some(raw) = &c.baseline {
            baselines.insert(
                key,
                v.wire(raw, Some(key))?.ok_or(Error::InvalidProjection)?,
            );
        }
    }
    for (key, raw) in &input.local {
        locals.insert(
            key,
            v.wire(raw, Some(key))?.ok_or(Error::InvalidProjection)?,
        );
    }
    let mismatch = input.scope_moved
        || matches!((input.local_scope,input.account_scope),(Some(a),Some(b)) if a!=b);
    let mut out = Plan::default();
    let mut working = Vec::new();
    let mut slots = BTreeMap::new();
    let mut parked: Vec<_> = input.parked.iter().collect();
    parked.sort_by(|(a, _), (b, _)| text::source_order(&a.client_tag(), &b.client_tag()));
    for (key, p) in parked {
        if let Some(owner) = &p.owner {
            v.charge(owner.len())?;
        }
        let decoded = v.wire(&p.payload, Some(key))?;
        if mismatch || decoded.is_none() {
            out.parked.insert(key.clone(), p.clone());
        } else {
            slots.insert(key.clone(), working.len());
            working.push((key.clone(), decoded.ok_or(Error::InvalidProjection)?));
        }
    }
    let mut selected = BTreeMap::new();
    for a in &input.arrivals {
        v.charge(a.server_id.len())?;
        if a.version < 0 {
            return Err(Error::InvalidContext);
        }
        let w = v.wire(&a.payload, None)?.ok_or(Error::InvalidProjection)?;
        if w.pin().pin_uuid.is_empty() {
            if !mismatch {
                out.refused.push(Refused {
                    identity: String::new(),
                    payload: a.payload.clone(),
                    reason: Refusal::InvalidIdentity,
                });
            }
            continue;
        }
        let key = w.key()?;
        let h = out.harvest.entry(key.clone()).or_insert(Harvest {
            server_id: String::new(),
            version: 0,
        });
        if !a.server_id.is_empty() {
            if !h.server_id.is_empty() && h.server_id != a.server_id {
                return Err(Error::ConflictingServerIdentity);
            }
            h.server_id = a.server_id.clone();
        }
        if let Some((version, payload)) = selected.insert(key.clone(), (a.version, &a.payload))
            && (version != a.version || payload != &a.payload)
        {
            return Err(Error::ConflictingArrival);
        }
        h.version = h.version.max(a.version);
        if mismatch {
            out.parked.insert(
                key.clone(),
                Parked {
                    payload: a.payload.clone(),
                    owner: Some(key.owner_key().into()),
                },
            );
            continue;
        }
        if let Some(&slot) = slots.get(&key) {
            working[slot] = (key, w)
        } else {
            slots.insert(key.clone(), working.len());
            working.push((key, w));
        }
    }
    if mismatch {
        out.parked_tombstones = input.tombstones.clone();
        return bounded(out);
    }
    for (key, incoming) in working {
        if input.tombstones.contains(&key) {
            continue;
        }
        if let Some(reason) = incoming.refuses() {
            out.refused.push(Refused {
                identity: pin_identity::wire_identity(incoming.pin()),
                payload: incoming.bytes(),
                reason,
            });
            continue;
        }
        let owner = owners.get(&owner_tuple(key.owner()));
        if owner.is_some_and(|o| o.permanently_deleted) && !input.live_identities.contains(&key) {
            if input
                .cursors
                .get(&key)
                .is_some_and(|c| c.baseline.is_some() || c.pending_delete)
            {
                out.superseded_by_delete.insert(key);
            } else {
                out.discarded_for_dead_owner
                    .insert(key.clone(), key.owner().clone());
                out.steps.push(Step {
                    key,
                    action: Action::Delete,
                });
            }
            continue;
        }
        if owner.is_none_or(|o| !o.eligible) {
            out.parked.insert(
                key.clone(),
                Parked {
                    payload: incoming.bytes(),
                    owner: Some(key.owner_key().into()),
                },
            );
            continue;
        }
        let baseline = baselines.get(&key);
        let local = locals.get(&key);
        let merged = if let Some(l) = local.or(baseline) {
            l.merge(&incoming)?
        } else {
            incoming.clone()
        };
        if let Some(c) = input.cursors.get(&key).filter(|c| c.pending_delete) {
            if merge::pin_content_stamp(merged.pin()).max(merge::pin_location_stamp(merged.pin()))
                <= c.delete_decided_at
                || input.deleted_subtree.contains(&key)
            {
                out.superseded_by_delete.insert(key);
                continue;
            }
            out.cancelled_deletes.insert(key.clone());
        }
        let payload = merged.bytes();
        if local.is_some() && payload != incoming.bytes() {
            out.must_republish.insert(key.clone());
        }
        let Some(baseline) = baseline else {
            out.steps.push(Step {
                key,
                action: Action::Create {
                    payload,
                    rank: merged.rank().into(),
                },
            });
            continue;
        };
        let moved = !text::content_equal(merged.rank(), baseline.rank());
        let changed = merge::pin_content_signature(merged.pin())
            != merge::pin_content_signature(baseline.pin());
        if moved {
            out.steps.push(Step {
                key: key.clone(),
                action: Action::Move {
                    payload: payload.clone(),
                    rank: merged.rank().into(),
                },
            });
        }
        if changed {
            out.steps.push(Step {
                key: key.clone(),
                action: Action::Update {
                    payload: payload.clone(),
                },
            });
        }
        if !moved && !changed && input.cursors[&key].baseline.as_ref() != Some(&payload) {
            out.rebaselined.insert(key, payload);
        }
    }
    let mut deaths: Vec<_> = input.tombstones.iter().collect();
    deaths.sort_by(|a, b| text::source_order(&a.client_tag(), &b.client_tag()));
    for key in deaths {
        if input.edits.contains(key) || input.unpublished.contains(key) {
            out.yielded_tombstones.insert(key.clone());
        } else {
            out.steps.push(Step {
                key: key.clone(),
                action: Action::Delete,
            });
        }
    }
    out.steps.sort_by_key(|s| s.action.phase());
    bounded(out)
}
fn bounded(out: Plan) -> Result<Plan, Error> {
    let mut v = Validation::default();
    for s in &out.steps {
        v.key(&s.key)?;
        match &s.action {
            Action::Create { payload, rank } | Action::Move { payload, rank } => {
                v.charge(payload.len())?;
                v.charge(rank.len())?;
            }
            Action::Update { payload } => v.charge(payload.len())?,
            Action::Delete => {}
        }
    }
    for (key, parked) in &out.parked {
        v.key(key)?;
        v.charge(parked.payload.len())?;
        v.charge(parked.owner.as_ref().map_or(0, String::len))?;
    }
    for (key, raw) in &out.rebaselined {
        v.key(key)?;
        v.charge(raw.len())?;
    }
    for r in &out.refused {
        v.charge(r.identity.len())?;
        v.charge(r.payload.len())?;
    }
    for (key, h) in &out.harvest {
        v.key(key)?;
        v.charge(h.server_id.len())?;
    }
    for key in out
        .superseded_by_delete
        .iter()
        .chain(&out.cancelled_deletes)
        .chain(&out.must_republish)
        .chain(&out.parked_tombstones)
        .chain(&out.yielded_tombstones)
    {
        v.key(key)?;
    }
    for (key, owner) in &out.discarded_for_dead_owner {
        v.key(key)?;
        v.charge(owner_tuple(owner).1.len())?;
    }
    Ok(out)
}
