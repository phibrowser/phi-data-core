//! Physical Pin projection after claim and whole-component repair admission.
//! This proposal grants no identity adoption and allocates no edit timestamps.
//! The transaction owner must apply rows, payloads and cursor changes together.
use super::{
    Owner, Scope,
    landing::{self, Action, Step},
};
use crate::{
    commands::SpaceRef,
    ids::{LocalTabId, PinLineage},
    pin_identity::{self, Key},
    rank, text, url_input,
    wire::{EntityKind, Message, PhiEntity, PinOwner, PinTabEntity, value},
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

fn lookup_lineage(value: &str) -> String {
    pin_identity::local_lineage_key(value).nfc().collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub pin: super::Row,
    /// An already admitted exact tuple; a similar local row is not a claim.
    pub identity: Option<Key>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerBinding {
    pub identity: PinOwner,
    pub local: Owner,
    pub writable: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Input {
    pub scope: Scope,
    pub scope_blocked: bool,
    pub rows: Vec<Row>,
    pub owners: Vec<OwnerBinding>,
    pub baselines: BTreeMap<Key, Vec<u8>>,
    pub pending_partners: BTreeMap<Key, String>,
    /// Fresh IDs reserved by the account transaction, disjoint from all rows.
    /// A reservation never replaces an existing claim.
    pub reserved: BTreeMap<Key, LocalTabId>,
    pub steps: Vec<Step>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub rows: Vec<Row>,
    /// Explicit physical unlink clears layout even if the link was already
    /// absent (for example a missing replacement partner). Other metadata stays.
    pub clear_layout: BTreeSet<LocalTabId>,
    pub applied: BTreeSet<Key>,
    pub parked: BTreeSet<Key>,
    pub deleted: BTreeSet<Key>,
    /// Cursor patches only: empty clears a wait, absent preserves its old value.
    pub pending_partners: BTreeMap<Key, String>,
    /// Exact admitted bytes, including unknown fields. Mechanical reverse-link
    /// repair does not synthesize another entity or a new user edit.
    pub payloads: BTreeMap<Key, Vec<u8>>,
    /// Wider splits slice 6: the local orientation of every member of a split
    /// that an arrival names, decided by the split's anchor (the first member,
    /// or a pair's smaller lineage): its payload in this batch, else its
    /// baseline, when it carries `split_layout`. Written after the links, only
    /// where the wire value differs.
    pub set_layout: BTreeMap<LocalTabId, Option<String>>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidContext,
    InvalidPayload,
    IdentityAlias,
    ConflictingClaim,
    InconsistentSplit,
}
fn owner_tuple(owner: &PinOwner) -> (u8, &str) {
    match owner {
        PinOwner::App => (0, ""),
        PinOwner::Profile(id) => (1, id),
        PinOwner::Space(id) => (2, id),
    }
}
fn scope(owner: &PinOwner) -> Scope {
    match owner {
        PinOwner::App => Scope::App,
        PinOwner::Profile(_) => Scope::Profile,
        PinOwner::Space(_) => Scope::Space,
    }
}
#[derive(Default)]
struct Validation {
    bytes: usize,
    names: BTreeMap<(u8, String), String>,
    tags: BTreeMap<String, Key>,
    /// The actual scope. A row outside it is a retained backup that projects
    /// no live identity, so its spelling never vetoes an identity in this scope.
    scope: Option<Scope>,
}
impl Validation {
    fn charge(&mut self, n: usize) -> Result<(), Error> {
        self.bytes = self.bytes.checked_add(n).ok_or(Error::Limit)?;
        (self.bytes <= landing::MAX_INPUT_BYTES)
            .then_some(())
            .ok_or(Error::Limit)
    }
    fn name(&mut self, kind: u8, name: &str) -> Result<(), Error> {
        self.charge(name.len())?;
        if self
            .names
            .insert((kind, name.nfc().collect()), name.into())
            .is_some_and(|old| old != name)
        {
            return Err(Error::IdentityAlias);
        }
        Ok(())
    }
    fn wire_owner(&mut self, owner: &PinOwner) -> Result<(), Error> {
        let (kind, name) = owner_tuple(owner);
        if kind != 0 && name.is_empty() {
            return Err(Error::InvalidContext);
        }
        self.name(kind + 1, name)
    }
    fn key(&mut self, key: &Key) -> Result<(), Error> {
        self.name(0, key.lineage())?;
        self.wire_owner(key.owner())?;
        if !pin_identity::accepts_lineage(key.lineage()) {
            return Err(Error::InvalidContext);
        }
        if self
            .tags
            .insert(key.client_tag(), key.clone())
            .is_some_and(|old| old != *key)
        {
            return Err(Error::IdentityAlias);
        }
        Ok(())
    }
    fn local_owner(&mut self, owner: &Owner) -> Result<(), Error> {
        match owner {
            Owner::App => (),
            Owner::Profile(id) => self.name(5, id.as_str())?,
            Owner::Space { profile, space } => {
                self.name(5, profile.as_str())?;
                if let SpaceRef::Space(id) = space {
                    self.name(6, id.as_str())?;
                }
            }
        }
        Ok(())
    }
    fn row(&mut self, row: &Row) -> Result<(), Error> {
        self.name(4, row.pin.id.as_str())?;
        self.local_owner(&row.pin.owner)?;
        self.charge(row.pin.lineage.as_str().len())?;
        let lineage = pin_identity::local_lineage_key(row.pin.lineage.as_str());
        // An already bound claim may retain a different canonical spelling in
        // its physical row. Register its exact wire identity below; registering
        // both spellings as unrelated identities would park every later page.
        // Owner, lineage and unique-claim validation still run in plan().
        if row.identity.is_none() && self.scope.is_none_or(|s| row.pin.owner.scope() == s) {
            self.name(0, &lineage)?;
        }
        if !pin_identity::accepts_lineage(&lineage) {
            return Err(Error::InvalidContext);
        }
        if let Some(id) = &row.pin.split_partner {
            self.name(4, id.as_str())?;
        }
        if let Some(rank) = &row.pin.rank {
            self.charge(rank.encode().len())?;
            if rank.legal_value().is_none() {
                return Err(Error::InvalidContext);
            }
        }
        if let Some(key) = &row.identity {
            self.key(key)?;
        }
        Ok(())
    }
    fn payload(&mut self, key: &Key, bytes: &[u8]) -> Result<PinTabEntity, Error> {
        self.key(key)?;
        self.charge(bytes.len())?;
        let envelope = PhiEntity::decode(bytes).map_err(|_| Error::InvalidPayload)?;
        crate::projection::validate_known_scalars(&envelope).map_err(|_| Error::InvalidPayload)?;
        let Some(EntityKind::PinTab(pin)) = envelope.kind else {
            return Err(Error::InvalidPayload);
        };
        if Key::from_entity(&pin).as_ref() != Ok(key)
            || !rank::is_legal(value(&pin.rank).str())
            || !url_input::accepts_legacy_wire(value(&pin.url).str())
        {
            return Err(Error::InvalidPayload);
        }
        let partner = pin_identity::local_lineage_key(value(&pin.split_partner_uuid).str());
        if !partner.is_empty() && !pin_identity::accepts_lineage(&partner) {
            return Err(Error::InvalidPayload);
        }
        // A reference is not a second declaration of the target's identity.
        // Resolution below requires a unique same-owner admitted physical row.
        self.charge(partner.len())?;
        Ok(pin)
    }
}

/// A validation error returns no partial plan. Retain the original component
/// for repair; it must not become an account-wide destructive reset or a retry
/// that transfers a cursor to an unsigned row.
pub fn plan(input: &Input) -> Result<Plan, Error> {
    for len in [
        input.rows.len(),
        input.owners.len(),
        input.baselines.len(),
        input.pending_partners.len(),
        input.reserved.len(),
        input.steps.len(),
    ] {
        if len > landing::MAX_ROWS {
            return Err(Error::Limit);
        }
    }
    let mut v = Validation {
        scope: Some(input.scope),
        ..Validation::default()
    };
    let mut owners = BTreeMap::new();
    let mut local_owners = BTreeSet::new();
    for binding in &input.owners {
        v.wire_owner(&binding.identity)?;
        v.local_owner(&binding.local)?;
        if scope(&binding.identity) != binding.local.scope()
            || owners
                .insert(owner_tuple(&binding.identity), binding)
                .is_some()
            || !local_owners.insert(binding.local.canonical_key())
        {
            return Err(Error::InvalidContext);
        }
    }
    let mut rows = BTreeMap::new();
    let mut claims = BTreeMap::new();
    let mut lineages = BTreeMap::new();
    let mut owner_shapes = BTreeMap::new();
    for row in &input.rows {
        v.row(row)?;
        if rows.insert(row.pin.id.clone(), row.clone()).is_some() {
            return Err(Error::ConflictingClaim);
        }
        if owner_shapes
            .insert(row.pin.owner.canonical_key(), &row.pin.owner)
            .is_some_and(|old| old != &row.pin.owner)
        {
            return Err(Error::InvalidContext);
        }
        if !row.pin.dormant
            && lineages
                .insert(
                    (
                        row.pin.owner.clone(),
                        lookup_lineage(row.pin.lineage.as_str()),
                    ),
                    row.pin.id.clone(),
                )
                .is_some()
        {
            return Err(Error::ConflictingClaim);
        }
        if let Some(key) = &row.identity {
            let binding = owners
                .get(&owner_tuple(key.owner()))
                .ok_or(Error::ConflictingClaim)?;
            if row.pin.dormant
                || row.pin.owner.scope() != input.scope
                || binding.local != row.pin.owner
                || !pin_identity::local_lineages_equal(key.lineage(), row.pin.lineage.as_str())
                || claims.insert(key.clone(), row.pin.id.clone()).is_some()
            {
                return Err(Error::ConflictingClaim);
            }
        }
    }
    for binding in &input.owners {
        if owner_shapes
            .get(&binding.local.canonical_key())
            .is_some_and(|o| **o != binding.local)
        {
            return Err(Error::InvalidContext);
        }
    }
    validate_links(&rows)?;
    validate_units(&rows)?;
    let mut reservations = BTreeSet::new();
    for (key, id) in &input.reserved {
        v.key(key)?;
        v.name(4, id.as_str())?;
        if rows.contains_key(id) || !reservations.insert(id) {
            return Err(Error::ConflictingClaim);
        }
    }
    let mut ranks = BTreeMap::new();
    for (key, bytes) in &input.baselines {
        let pin = v.payload(key, bytes)?;
        ranks.insert(key.clone(), value(&pin.rank).str().to_owned());
    }
    for (key, partner) in &input.pending_partners {
        v.key(key)?;
        v.charge(partner.len())?;
        if !input.baselines.contains_key(key)
            || (!partner.is_empty() && !pin_identity::accepts_lineage(partner))
        {
            return Err(Error::InvalidContext);
        }
    }
    let mut phases = BTreeMap::new();
    let mut order = Vec::new();
    let mut payloads = BTreeMap::new();
    let mut entities = BTreeMap::new();
    let mut placed = BTreeMap::new();
    let mut deleting = BTreeSet::new();
    for step in &input.steps {
        v.key(&step.key)?;
        let (bytes, phase) = match &step.action {
            Action::Create { payload, rank } | Action::Move { payload, rank } => {
                v.charge(rank.len())?;
                if !rank::is_legal(rank) {
                    return Err(Error::InvalidPayload);
                }
                placed.insert(step.key.clone(), rank.clone());
                (Some(payload), 1)
            }
            Action::Update { payload } => (Some(payload), 2),
            Action::Delete => {
                deleting.insert(step.key.clone());
                (None, 4)
            }
        };
        let seen = phases.entry(step.key.clone()).or_insert(0);
        if *seen == 0 {
            order.push(step.key.clone());
        }
        if *seen & phase != 0
            || *seen & 4 != 0
            || (*seen != 0 && phase == 4)
            || (*seen & 2 != 0 && phase == 1)
        {
            return Err(Error::InvalidContext);
        }
        *seen |= phase;
        if let Some(bytes) = bytes {
            let pin = v.payload(&step.key, bytes)?;
            if let Some(rank) = placed.get(&step.key)
                && rank != value(&pin.rank).str()
            {
                return Err(Error::InvalidPayload);
            }
            if payloads
                .insert(step.key.clone(), bytes.clone())
                .is_some_and(|old| old != *bytes)
            {
                return Err(Error::InvalidPayload);
            }
            entities.insert(step.key.clone(), pin);
        }
    }
    if input.scope_blocked {
        return finish(
            input.scope,
            Plan {
                rows: input.rows.clone(),
                parked: phases.into_keys().collect(),
                ..Plan::default()
            },
        );
    }
    let mut out = Plan::default();
    let mut touched = BTreeSet::new();
    let mut reconstructed: BTreeMap<Owner, Vec<LocalTabId>> = BTreeMap::new();
    let mut absent_deletes = BTreeSet::new();
    for key in &order {
        if deleting.contains(key) && !claims.contains_key(key) {
            absent_deletes.insert(key.clone());
            out.applied.insert(key.clone());
            out.deleted.insert(key.clone());
            continue;
        }
        let Some(binding) = owners
            .get(&owner_tuple(key.owner()))
            .filter(|o| o.local.scope() == input.scope)
        else {
            out.parked.insert(key.clone());
            continue;
        };
        if deleting.contains(key) {
            // Absence finalizes an admitted tombstone without inventing a row.
            if let Some(id) = claims.get(key) {
                touched.insert(rows[id].pin.owner.clone());
            }
            out.applied.insert(key.clone());
            out.deleted.insert(key.clone());
            continue;
        }
        if !claims.contains_key(key) {
            let lineage = lookup_lineage(key.lineage());
            if lineages.contains_key(&(binding.local.clone(), lineage.clone())) {
                out.parked.insert(key.clone());
                continue;
            }
            let id = input
                .reserved
                .get(key)
                .ok_or(Error::InvalidContext)?
                .clone();
            if rows.len() >= landing::MAX_ROWS {
                return Err(Error::Limit);
            }
            rows.insert(
                id.clone(),
                Row {
                    identity: Some(key.clone()),
                    pin: super::Row {
                        id: id.clone(),
                        lineage: PinLineage::new(key.lineage().into())
                            .map_err(|_| Error::InvalidContext)?,
                        owner: binding.local.clone(),
                        dormant: false,
                        index: 0,
                        split_partner: None,
                        split_unit: None,
                        rank: None,
                    },
                },
            );
            claims.insert(key.clone(), id.clone());
            if !placed.contains_key(key) {
                reconstructed
                    .entry(binding.local.clone())
                    .or_default()
                    .push(id.clone());
            }
            lineages.insert((binding.local.clone(), lineage), id);
        }
        if placed.contains_key(key) {
            touched.insert(binding.local.clone());
        }
        out.applied.insert(key.clone());
        out.payloads.insert(key.clone(), payloads[key].clone());
    }
    // Native import refusal rolls back the entire batch, including sibling
    // placements and reverse links. A scope/owner gate is not an edit.
    if out.applied.iter().any(|key| {
        claims.contains_key(key)
            && owners
                .get(&owner_tuple(key.owner()))
                .is_some_and(|o| !o.writable)
    }) {
        return finish(
            input.scope,
            Plan {
                rows: input.rows.clone(),
                parked: phases
                    .into_keys()
                    .filter(|key| !absent_deletes.contains(key))
                    .collect(),
                applied: absent_deletes.clone(),
                deleted: absent_deletes,
                ..Plan::default()
            },
        );
    }
    // An update can reconstruct a missing physical row. Without an explicit
    // ordering step the native writer inserts each such row at zero in step
    // order, shifting existing siblings; this does not mint rank intent.
    let mut existing: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for row in input.rows.iter().filter(|r| {
        !r.pin.dormant
            && reconstructed.contains_key(&r.pin.owner)
            && !touched.contains(&r.pin.owner)
    }) {
        existing.entry(&row.pin.owner).or_default().push(row);
    }
    for (owner, created) in reconstructed.iter().filter(|(o, _)| !touched.contains(*o)) {
        let mut old = existing.remove(owner).unwrap_or_default();
        old.sort_by(|a, b| (a.pin.index, &a.pin.id).cmp(&(b.pin.index, &b.pin.id)));
        for (index, id) in created
            .iter()
            .rev()
            .chain(old.iter().map(|r| &r.pin.id))
            .enumerate()
        {
            rows.get_mut(id).ok_or(Error::InvalidContext)?.pin.index =
                i64::try_from(index).map_err(|_| Error::Limit)?;
        }
    }
    let deleted_ids: BTreeSet<_> = out
        .deleted
        .iter()
        .filter_map(|k| claims.get(k).cloned())
        .collect();
    let mut requests = BTreeMap::new();
    // Rows whose arriving partner is non-empty but not yet landed (the wait).
    let mut waiting = BTreeSet::new();
    for key in out.applied.difference(&out.deleted) {
        let id = &claims[key];
        let partner = crate::split_wire::effective_partner(&entities[key]);
        // A pair stated by a member list of two (the coordinator's decision of
        // 2026-11-22) has no partner field to wait on: a missing member leaves
        // the row unlinked and a later arrival forms the pair.
        let listed = value(&entities[key].split_partner_uuid).str().is_empty();
        if pin_identity::local_lineages_equal(&partner, key.lineage()) {
            return Err(Error::InconsistentSplit);
        }
        let target = lineages
            .get(&(rows[id].pin.owner.clone(), lookup_lineage(&partner)))
            .filter(|p| !deleted_ids.contains(*p));
        if partner.is_empty() {
            requests.insert(id.clone(), None);
            if rows[id].pin.split_partner.is_some() {
                out.clear_layout.insert(id.clone());
            }
            out.pending_partners.insert(key.clone(), String::new());
        } else if let Some(target) = target {
            // An unsigned sibling cannot gain attachment authority from a
            // matching lineage. Its complete component must be admitted first.
            let other = rows[target]
                .identity
                .as_ref()
                .ok_or(Error::ConflictingClaim)?;
            if out.parked.contains(other) {
                return Err(Error::InconsistentSplit);
            }
            requests.insert(id.clone(), Some(target.clone()));
            out.pending_partners.insert(key.clone(), String::new());
            if input
                .pending_partners
                .get(other)
                .is_some_and(|p| pin_identity::local_lineages_equal(p, key.lineage()))
            {
                out.pending_partners.insert(other.clone(), String::new());
            }
        } else if listed {
            requests.insert(id.clone(), None);
            if rows[id].pin.split_partner.is_some() {
                out.clear_layout.insert(id.clone());
            }
            out.pending_partners.insert(key.clone(), String::new());
        } else {
            // The native writer clears the old physical pair even when the
            // requested replacement is absent. Preserve the waiting wire
            // lineage so publication cannot advertise that temporary unlink.
            requests.insert(id.clone(), None);
            out.clear_layout.insert(id.clone());
            out.pending_partners.insert(key.clone(), partner);
            waiting.insert(id.clone());
        }
    }
    // Reject competing intent before changing any edge. Repointing an occupied
    // target is a whole-component repair, never implicit content adoption.
    // M5 slice S6j1 (the implementer's design under the coordinator's ruling):
    // a target whose own copy on this page names the requester is not
    // repointed by the requester; the page carries the complete re-pair, and
    // the loop below unlinks the target's old partner. Only a target without a
    // request of its own stays occupied.
    for (id, target) in &requests {
        if let Some(target) = target
            && (requests
                .get(target)
                .is_some_and(|back| back.as_ref() != Some(id))
                || (!requests.contains_key(target)
                    && rows[target]
                        .pin
                        .split_partner
                        .as_ref()
                        .is_some_and(|old| old != id)))
        {
            return Err(Error::InconsistentSplit);
        }
    }
    for id in requests.keys().chain(&deleted_ids) {
        if let Some(old) = rows.get(id).and_then(|r| r.pin.split_partner.clone())
            && requests.get(id).and_then(Option::as_ref) != Some(&old)
            && rows[&old].pin.split_partner.as_ref() == Some(id)
        {
            rows.get_mut(&old)
                .ok_or(Error::InconsistentSplit)?
                .pin
                .split_partner = None;
            // Slice S6j1: an old partner that this page re-links to another
            // Pin is not left solo, so its layout is not cleared here; which
            // of the two rows comes first in this loop must not decide it.
            if !matches!(requests.get(&old), Some(Some(_))) {
                out.clear_layout.insert(old);
            }
        }
        if let Some(row) = rows.get_mut(id) {
            row.pin.split_partner = None;
        }
    }
    for (id, target) in requests {
        if let Some(target) = target {
            rows.get_mut(&id)
                .ok_or(Error::InconsistentSplit)?
                .pin
                .split_partner = Some(target.clone());
            rows.get_mut(&target)
                .ok_or(Error::InconsistentSplit)?
                .pin
                .split_partner = Some(id);
        }
    }
    let (formed, leaving) = listed_units(
        input,
        &out,
        &entities,
        &claims,
        &lineages,
        &rows,
        &deleted_ids,
    )?;
    normalize_units(
        &input.rows,
        &mut rows,
        &deleted_ids,
        &waiting,
        &leaving,
        &mut out,
    )?;
    for members in &formed {
        for (slot, id) in members.iter().enumerate() {
            if let Some(old) = rows.get(id).and_then(|r| r.pin.split_partner.clone())
                && rows[&old].pin.split_partner.as_ref() == Some(id)
            {
                rows.get_mut(&old)
                    .ok_or(Error::InconsistentSplit)?
                    .pin
                    .split_partner = None;
                out.clear_layout.insert(old);
            }
            let row = rows.get_mut(id).ok_or(Error::InconsistentSplit)?;
            row.pin.split_partner = None;
            row.pin.split_unit = Some((members[0].clone(), slot as u8));
            out.clear_layout.remove(id);
        }
    }
    split_layouts(input, &mut out, &entities, &claims, &lineages, &rows)?;
    for id in deleted_ids {
        rows.remove(&id);
        out.clear_layout.remove(&id);
    }
    validate_links(&rows)?;
    validate_units(&rows)?;
    let mut groups: BTreeMap<Owner, Vec<LocalTabId>> = BTreeMap::new();
    for row in rows
        .values()
        .filter(|r| !r.pin.dormant && touched.contains(&r.pin.owner))
    {
        groups
            .entry(row.pin.owner.clone())
            .or_default()
            .push(row.pin.id.clone());
    }
    for ids in groups.values_mut() {
        let effective: BTreeMap<_, _> = ids
            .iter()
            .map(|id| {
                let row = &rows[id];
                let rank = row
                    .identity
                    .as_ref()
                    .and_then(|k| placed.get(k))
                    .map(String::as_str)
                    .or_else(|| {
                        row.pin
                            .rank
                            .as_ref()
                            .and_then(rank::StoredRank::legal_value)
                    })
                    .or_else(|| {
                        row.identity
                            .as_ref()
                            .and_then(|k| ranks.get(k))
                            .map(String::as_str)
                    });
                (id.clone(), rank)
            })
            .collect();
        ids.sort_by(|a, b| match (effective[a], effective[b]) {
            (Some(a_rank), Some(b_rank)) => text::source_order(a_rank, b_rank).then_with(|| {
                text::source_order(
                    &pin_identity::local_lineage_key(rows[a].pin.lineage.as_str()),
                    &pin_identity::local_lineage_key(rows[b].pin.lineage.as_str()),
                )
            }),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => (rows[a].pin.index, a).cmp(&(rows[b].pin.index, b)),
        });
        for (index, id) in ids.iter().enumerate() {
            rows.get_mut(id).ok_or(Error::InvalidContext)?.pin.index =
                i64::try_from(index).map_err(|_| Error::Limit)?;
        }
    }
    out.rows = rows.into_values().collect();
    finish(input.scope, out)
}
/// Whole-unit normalization of landing (wider splits, slice 4; the design is
/// the implementer's). A member of a split of three or four panes leaves its
/// unit when a remote deletion removes it, when an arriving non-empty partner
/// (landed or still waiting) is set on it, or when an arriving partner names
/// it (the mechanical reverse link). The rest re-forms in the same plan: three
/// members stay a unit (slots compacted in pane order, the anchor re-pointed
/// when pane 0 left); two or one become solos with their layout cleared (the
/// rule for every row a split change leaves alone, as an unsplit pair's
/// landing and `SetPinSplit` clear it). Landing writes no split intent: the
/// survivors keep publishing `""`. An ordinary update of a member (empty
/// partner) keeps its unit.
fn normalize_units(
    initial: &[Row],
    rows: &mut BTreeMap<LocalTabId, Row>,
    deleted: &BTreeSet<LocalTabId>,
    waiting: &BTreeSet<LocalTabId>,
    leaving: &BTreeSet<LocalTabId>,
    out: &mut Plan,
) -> Result<(), Error> {
    let mut units: BTreeMap<&LocalTabId, Vec<(u8, &LocalTabId)>> = BTreeMap::new();
    for row in initial {
        if let Some((anchor, slot)) = &row.pin.split_unit {
            units.entry(anchor).or_default().push((*slot, &row.pin.id));
        }
    }
    for members in units.values_mut() {
        members.sort();
        let members: Vec<LocalTabId> = members.iter().map(|(_, id)| (*id).clone()).collect();
        let leaves = |id: &LocalTabId| {
            deleted.contains(id)
                || waiting.contains(id)
                || leaving.contains(id)
                || rows.get(id).is_some_and(|r| r.pin.split_partner.is_some())
        };
        // Slice 6: every member may leave at once (the Mac's close of one pane
        // of three republishes the two survivors as a pair), which leaves no
        // rest to re-form; the members' membership is still cleared.
        if !members.iter().any(leaves) {
            continue;
        }
        let reformed = super::reform_unit(&members, leaves);
        for id in &members {
            if let Some(row) = rows.get_mut(id) {
                row.pin.split_unit = None;
                // A member that an arrival takes out of every split (slice 6)
                // is a solo: its layout is cleared like the rest's. A later
                // formation or a partner keeps it.
                if leaving.contains(id) && row.pin.split_partner.is_none() {
                    out.clear_layout.insert(id.clone());
                }
            }
        }
        for (id, unit) in reformed {
            if unit.is_none() {
                out.clear_layout.insert(id.clone());
            }
            rows.get_mut(&id)
                .ok_or(Error::InconsistentSplit)?
                .pin
                .split_unit = unit;
        }
    }
    Ok(())
}
/// The entity a member states for this landing: its payload in this batch,
/// else its baseline.
fn stated<'a>(
    input: &'a Input,
    entities: &'a BTreeMap<Key, PinTabEntity>,
    key: &Key,
) -> Option<std::borrow::Cow<'a, PinTabEntity>> {
    if let Some(e) = entities.get(key) {
        return Some(std::borrow::Cow::Borrowed(e));
    }
    let bytes = input.baselines.get(key)?;
    match PhiEntity::decode(bytes).ok()?.kind {
        Some(EntityKind::PinTab(pin)) => Some(std::borrow::Cow::Owned(pin)),
        _ => None,
    }
}

/// Wider splits slice 6 (the wire of Mac 461fd42d): the splits of three or four
/// panes that arrivals state by `split_pane_uuids`. A list forms its unit when
/// every member exists under the owner and every member's stated entity (its
/// payload in this batch, else its baseline) names exactly this list, so the
/// members that arrive in parts or out of order stay as they are until the
/// last one: the core form of the Mac's wait on the missing member and of its
/// completer, without a stored wait. An arrival that states an explicit `""`
/// (or any list that is no such split) leaves the unit it is in; an absent
/// field leaves the row alone (no device published one).
#[allow(clippy::too_many_arguments)]
fn listed_units(
    input: &Input,
    out: &Plan,
    entities: &BTreeMap<Key, PinTabEntity>,
    claims: &BTreeMap<Key, LocalTabId>,
    lineages: &BTreeMap<(Owner, String), LocalTabId>,
    rows: &BTreeMap<LocalTabId, Row>,
    deleted: &BTreeSet<LocalTabId>,
) -> Result<(Vec<Vec<LocalTabId>>, BTreeSet<LocalTabId>), Error> {
    let mut formed: Vec<Vec<LocalTabId>> = Vec::new();
    let mut leaving = BTreeSet::new();
    for key in out.applied.difference(&out.deleted) {
        let Some(id) = claims.get(key) else { continue };
        let entity = &entities[key];
        let members = crate::split_wire::unit_members(entity);
        if members.is_empty() {
            if entity.split_pane_uuids.is_some() && rows[id].pin.split_unit.is_some() {
                leaving.insert(id.clone());
            }
            continue;
        }
        let owner = rows[id].pin.owner.clone();
        let ids: Option<Vec<LocalTabId>> = members
            .iter()
            .map(|l| {
                lineages
                    .get(&(owner.clone(), lookup_lineage(l)))
                    .filter(|m| !deleted.contains(*m))
                    .cloned()
            })
            .collect();
        let Some(ids) = ids else { continue };
        let agree = ids.iter().all(|m| {
            rows[m].identity.as_ref().is_some_and(|k| {
                stated(input, entities, k)
                    .is_some_and(|e| crate::split_wire::unit_members(&e) == members)
            })
        });
        if !agree {
            continue;
        }
        let current = ids
            .iter()
            .enumerate()
            .all(|(slot, m)| rows[m].pin.split_unit == Some((ids[0].clone(), slot as u8)));
        if current || formed.iter().any(|f| f == &ids) {
            continue;
        }
        if formed.iter().any(|f| f.iter().any(|m| ids.contains(m))) {
            return Err(Error::InconsistentSplit);
        }
        leaving.extend(ids.iter().cloned());
        formed.push(ids);
    }
    Ok((formed, leaving))
}

/// Wider splits slice 6: the orientation of every split an arrival names is
/// its anchor's (`split_wire::layout_anchor`): the anchor's stated entity, when
/// it carries `split_layout`, decides the local layout of each member that ends
/// the landing in a split. An anchor that carries no field decides nothing.
fn split_layouts(
    input: &Input,
    out: &mut Plan,
    entities: &BTreeMap<Key, PinTabEntity>,
    claims: &BTreeMap<Key, LocalTabId>,
    lineages: &BTreeMap<(Owner, String), LocalTabId>,
    rows: &BTreeMap<LocalTabId, Row>,
) -> Result<(), Error> {
    let applied: Vec<Key> = out.applied.difference(&out.deleted).cloned().collect();
    for key in applied {
        let Some(id) = claims.get(&key) else { continue };
        let entity = &entities[&key];
        let members = crate::split_wire::split_members(entity);
        let Some(anchor) = members.first() else {
            continue;
        };
        let owner = rows[id].pin.owner.clone();
        let anchor_key = Key::new(anchor.clone(), key.owner().clone()).ok();
        let Some(anchor_entity) = anchor_key.as_ref().and_then(|k| stated(input, entities, k))
        else {
            continue;
        };
        let Some(field) = &anchor_entity.split_layout else {
            continue;
        };
        let wanted = crate::split_wire::local_layout(field.str()).map(str::to_owned);
        for lineage in &members {
            if let Some(m) = lineages.get(&(owner.clone(), lookup_lineage(lineage)))
                && rows
                    .get(m)
                    .is_some_and(|r| r.pin.split_partner.is_some() || r.pin.split_unit.is_some())
            {
                out.set_layout.insert(m.clone(), wanted.clone());
            }
        }
    }
    Ok(())
}

/// A split of three or four panes is whole: three or four rows of one owner
/// and dormancy, slots exactly `0..n`, the anchor in slot 0, no partner link.
fn validate_units(rows: &BTreeMap<LocalTabId, Row>) -> Result<(), Error> {
    let mut units: BTreeMap<&LocalTabId, Vec<&Row>> = BTreeMap::new();
    for row in rows.values() {
        if let Some((anchor, _)) = &row.pin.split_unit {
            units.entry(anchor).or_default().push(row);
        }
    }
    for (anchor, mut members) in units {
        members.sort_by_key(|r| r.pin.split_unit.as_ref().map(|(_, s)| *s));
        let first = members[0];
        if !(3..=4).contains(&members.len())
            || &first.pin.id != anchor
            || members.iter().enumerate().any(|(i, r)| {
                r.pin.split_unit.as_ref().map(|(_, s)| usize::from(*s)) != Some(i)
                    || r.pin.split_partner.is_some()
                    || r.pin.owner != first.pin.owner
                    || r.pin.dormant != first.pin.dormant
            })
        {
            return Err(Error::InconsistentSplit);
        }
    }
    Ok(())
}
fn validate_links(rows: &BTreeMap<LocalTabId, Row>) -> Result<(), Error> {
    let mut inbound = BTreeSet::new();
    for row in rows.values() {
        if let Some(id) = &row.pin.split_partner {
            let other = rows.get(id).ok_or(Error::InconsistentSplit)?;
            if id == &row.pin.id
                || row.pin.owner != other.pin.owner
                || row.pin.dormant != other.pin.dormant
                || other
                    .pin
                    .split_partner
                    .as_ref()
                    .is_some_and(|id| id != &row.pin.id)
                || !inbound.insert(id)
            {
                return Err(Error::InconsistentSplit);
            }
        }
    }
    Ok(())
}
fn finish(scope: Scope, out: Plan) -> Result<Plan, Error> {
    let mut v = Validation {
        scope: Some(scope),
        ..Validation::default()
    };
    for row in &out.rows {
        v.row(row)?;
    }
    for id in &out.clear_layout {
        v.name(4, id.as_str())?;
    }
    for key in out.applied.iter().chain(&out.parked).chain(&out.deleted) {
        v.key(key)?;
    }
    for (key, partner) in &out.pending_partners {
        v.key(key)?;
        v.name(0, partner)?;
    }
    for (key, bytes) in &out.payloads {
        v.key(key)?;
        v.charge(bytes.len())?;
    }
    Ok(out)
}
