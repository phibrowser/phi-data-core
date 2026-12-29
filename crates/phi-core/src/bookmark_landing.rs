//! Pure Bookmark page planning from one serialized account snapshot. The result
//! is a proposal, never a physical-tree write permit. The Store must validate
//! actual folder kinds, final parent reachability and account ownership, apply
//! descendant lifting, and commit rows, retained evidence and marker together.
use crate::{
    clock,
    ids::{BookmarkUuid, LocalSpaceId, LocalTabId, SpaceUuid},
    merge, pin_identity, rank, text, url_input,
    wire::{self, BookmarkEntity, EntityKind, Message, PhiEntity, SettingValue, value},
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

pub const MAX_ROWS: usize = 200_000;
pub const MAX_INPUT_BYTES: usize = wire::MAX_MESSAGE_BYTES;
/// Caps graph work as well as bytes; exhaustion returns no partial plan.
pub const MAX_GRAPH_WORK: usize = 2_000_000;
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
    pub deleted_at: Option<i64>,
    pub owner: Option<SpaceUuid>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Owner {
    pub local: LocalSpaceId,
    pub eligible: bool,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Input {
    pub arrivals: Vec<Arrival>,
    pub parked: BTreeMap<BookmarkUuid, Parked>,
    pub cursors: BTreeMap<BookmarkUuid, Cursor>,
    /// Current stamped projections; previous baselines must not replace them.
    pub local: BTreeMap<BookmarkUuid, Vec<u8>>,
    /// Only established imported/unclaimed matches. No content matching here.
    pub pairs: BTreeMap<BookmarkUuid, LocalTabId>,
    pub adopted: BTreeMap<BookmarkUuid, Vec<u8>>,
    pub adopted_field_writes: BTreeSet<BookmarkUuid>,
    pub tombstones: BTreeSet<BookmarkUuid>,
    pub edits: BTreeSet<BookmarkUuid>,
    pub unpublished: BTreeSet<BookmarkUuid>,
    /// Proven live folders and live rows, including locally hidden claims.
    pub live_parents: BTreeSet<BookmarkUuid>,
    pub live_identities: BTreeSet<BookmarkUuid>,
    pub deleted_subtree: BTreeSet<BookmarkUuid>,
    pub dead_owners: BTreeSet<SpaceUuid>,
    pub owners: BTreeMap<SpaceUuid, Owner>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidProjection,
    InvalidContext,
    CanonicalIdentityAlias,
    ConflictingServerIdentity,
    AmbiguousOwnerIdentity,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    InvalidIdentity,
    IllegalRank,
    SelfReference,
    InvalidUrl,
    FolderKindMismatch,
    UnresolvedCycle,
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
    /// `parent`: None uses merged location; Some("") is a confirmed root lift.
    Claim {
        local: LocalTabId,
        payload: Vec<u8>,
        rank: String,
        parent: Option<String>,
    },
    Create {
        payload: Vec<u8>,
        rank: String,
        parent: Option<String>,
    },
    Move {
        payload: Vec<u8>,
        rank: String,
        parent: Option<String>,
    },
    Update {
        payload: Vec<u8>,
    },
    Delete,
}
impl Action {
    fn phase(&self) -> u8 {
        match self {
            Self::Claim { .. } | Self::Create { .. } | Self::Move { .. } => 0,
            Self::Update { .. } => 1,
            Self::Delete => 2,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Step {
    pub identity: BookmarkUuid,
    pub action: Action,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub parked: BTreeMap<BookmarkUuid, Parked>,
    pub refused: Vec<Refused>,
    pub lifted: BTreeSet<BookmarkUuid>,
    pub cycles_broken: BTreeSet<BookmarkUuid>,
    pub cycle_stamp: i64,
    pub superseded_by_delete: BTreeSet<BookmarkUuid>,
    pub cancelled_deletes: BTreeSet<BookmarkUuid>,
    pub discarded_for_dead_owner: BTreeMap<BookmarkUuid, SpaceUuid>,
    pub harvest: BTreeMap<BookmarkUuid, Harvest>,
    pub must_republish: BTreeSet<BookmarkUuid>,
    pub yielded_tombstones: BTreeSet<BookmarkUuid>,
    pub rebaselined: BTreeMap<BookmarkUuid, Vec<u8>>,
}
#[derive(Clone)]
struct Wire(PhiEntity);
impl Wire {
    fn parse(raw: &[u8]) -> Option<Self> {
        let e = PhiEntity::decode(raw).ok()?;
        matches!(e.kind, Some(EntityKind::Bookmark(_))).then_some(Self(e))
    }
    fn entity(&self) -> &BookmarkEntity {
        let Some(EntityKind::Bookmark(e)) = &self.0.kind else {
            unreachable!()
        };
        e
    }
    fn entity_mut(&mut self) -> &mut BookmarkEntity {
        let Some(EntityKind::Bookmark(e)) = &mut self.0.kind else {
            unreachable!()
        };
        e
    }
    fn owner(&self) -> Option<&str> {
        let e = self.entity();
        let parent = value(&e.parent_uuid).str();
        let owner = if parent.is_empty() {
            value(&e.space_uuid).str()
        } else {
            parent
        };
        (!owner.is_empty()).then_some(owner)
    }
    fn rank(&self) -> &str {
        value(&self.entity().rank).str()
    }
    fn bytes(&self) -> Vec<u8> {
        self.0.encode()
    }
    fn merge(&self, other: &Self) -> Result<Self, Error> {
        merge::envelope(&self.0, &other.0)
            .map(Self)
            .map_err(|_| Error::InvalidProjection)
    }
    fn refuses(&self, baseline: Option<&Self>) -> Option<Refusal> {
        let e = self.entity();
        if !pin_identity::accepts_owned_id(&e.bookmark_uuid) {
            Some(Refusal::InvalidIdentity)
        } else if !rank::is_legal(self.rank()) {
            Some(Refusal::IllegalRank)
        } else if text::content_equal(value(&e.parent_uuid).str(), &e.bookmark_uuid) {
            Some(Refusal::SelfReference)
        } else if (!e.is_folder && !url_input::accepts_legacy_wire(value(&e.url).str()))
            // Mac 461fd42d: an extra pane whose URL does not form a URL is
            // refused, because landing stores every pane URL.
            || crate::split_wire::refuses_extra_panes(e)
        {
            Some(Refusal::InvalidUrl)
        } else if baseline.is_some_and(|b| b.entity().is_folder != e.is_folder) {
            Some(Refusal::FolderKindMismatch)
        } else {
            None
        }
    }
    fn reverted(&self, baseline: Option<&Self>, stamp: i64) -> Self {
        let mut out = self.clone();
        let e = out.entity_mut();
        if let Some(b) = baseline {
            e.space_uuid = Some(value(&b.entity().space_uuid).clone());
            e.parent_uuid = Some(value(&b.entity().parent_uuid).clone());
            if rank::is_legal(b.rank()) {
                e.rank = Some(value(&b.entity().rank).clone());
            }
        } else {
            e.parent_uuid = Some(SettingValue::string("", 0));
        }
        e.space_uuid.get_or_insert_default().updated_at_ms = stamp;
        e.parent_uuid.get_or_insert_default().updated_at_ms = stamp;
        out
    }
}
#[derive(Default)]
struct Validation {
    bytes: usize,
    aliases: BTreeMap<(u8, String), String>,
    bookmarks: BTreeSet<String>,
    spaces: BTreeSet<String>,
}
impl Validation {
    fn charge(&mut self, n: usize) -> Result<(), Error> {
        self.bytes = self.bytes.checked_add(n).ok_or(Error::Limit)?;
        if self.bytes > MAX_INPUT_BYTES {
            Err(Error::Limit)
        } else {
            Ok(())
        }
    }
    fn name(&mut self, kind: u8, s: &str) -> Result<(), Error> {
        self.charge(s.len())?;
        let normalized: String = s.nfc().collect();
        if let Some(old) = self.aliases.insert((kind, normalized.clone()), s.into())
            && old != s
        {
            return Err(Error::CanonicalIdentityAlias);
        }
        if !s.is_empty() {
            match kind {
                0 => {
                    self.bookmarks.insert(normalized);
                }
                1 => {
                    self.spaces.insert(normalized);
                }
                _ => {}
            }
        }
        Ok(())
    }
    fn wire(&mut self, bytes: &[u8], key: Option<&BookmarkUuid>) -> Result<Option<Wire>, Error> {
        self.charge(bytes.len())?;
        let Some(w) = Wire::parse(bytes) else {
            return Ok(None);
        };
        let e = w.entity();
        self.name(0, &e.bookmark_uuid)?;
        self.name(0, value(&e.parent_uuid).str())?;
        self.name(1, value(&e.space_uuid).str())?;
        if key.is_some_and(|key| key.as_str() != e.bookmark_uuid) {
            return Err(Error::InvalidProjection);
        }
        Ok(Some(w))
    }
    fn input(&mut self, i: &Input) -> Result<(), Error> {
        for n in [
            i.arrivals.len(),
            i.parked.len(),
            i.cursors.len(),
            i.local.len(),
            i.pairs.len(),
            i.adopted.len(),
            i.adopted_field_writes.len(),
            i.tombstones.len(),
            i.edits.len(),
            i.unpublished.len(),
            i.live_parents.len(),
            i.live_identities.len(),
            i.deleted_subtree.len(),
            i.dead_owners.len(),
            i.owners.len(),
        ] {
            if n > MAX_ROWS {
                return Err(Error::Limit);
            }
        }
        for key in i
            .parked
            .keys()
            .chain(i.cursors.keys())
            .chain(i.local.keys())
            .chain(i.pairs.keys())
            .chain(i.adopted.keys())
            .chain(&i.adopted_field_writes)
            .chain(&i.tombstones)
            .chain(&i.edits)
            .chain(&i.unpublished)
            .chain(&i.live_parents)
            .chain(&i.live_identities)
            .chain(&i.deleted_subtree)
        {
            self.name(0, key.as_str())?;
        }
        for key in i
            .owners
            .keys()
            .chain(&i.dead_owners)
            .chain(i.cursors.values().filter_map(|c| c.owner.as_ref()))
        {
            self.name(1, key.as_str())?;
        }
        for owner in i.owners.values() {
            self.name(2, owner.local.as_str())?;
        }
        let mut claims = BTreeSet::new();
        for local in i.pairs.values() {
            self.name(3, local.as_str())?;
            if !claims.insert(local) {
                return Err(Error::InvalidContext);
            }
        }
        if i.pairs.keys().any(|id| !i.adopted.contains_key(id))
            || i.adopted.keys().any(|id| !i.pairs.contains_key(id))
            || i.adopted_field_writes
                .iter()
                .any(|id| !i.pairs.contains_key(id))
        {
            return Err(Error::InvalidContext);
        }
        Ok(())
    }
}
#[derive(Clone)]
enum OwnerState {
    Item(BookmarkUuid),
    Lift,
    External,
    Unresolved,
    Dead(SpaceUuid),
}
struct Context<'a> {
    input: &'a Input,
    survivors: BTreeSet<BookmarkUuid>,
}
impl Context<'_> {
    fn classify(&self, name: &str) -> OwnerState {
        let Ok(id) = BookmarkUuid::new(name.into()) else {
            return OwnerState::Unresolved;
        };
        let i = self.input;
        if self.survivors.contains(&id) {
            return OwnerState::Item(id);
        }
        let cursor = i.cursors.get(&id);
        if i.tombstones.contains(&id)
            || cursor.is_some_and(|c| c.deleted_at.is_some() || c.pending_delete)
        {
            if let Some(owner) = cursor
                .and_then(|c| c.owner.as_ref())
                .filter(|o| i.dead_owners.contains(o))
            {
                return OwnerState::Dead(owner.clone());
            }
            return OwnerState::Lift;
        }
        if i.live_parents.contains(&id) {
            return OwnerState::External;
        }
        let space = SpaceUuid::new(name.into()).expect("nonempty");
        if i.dead_owners.contains(&space) {
            return OwnerState::Dead(space);
        }
        if i.owners.get(&space).is_some_and(|o| o.eligible) {
            OwnerState::External
        } else {
            OwnerState::Unresolved
        }
    }
}
struct Work(usize);
impl Work {
    fn step(&mut self) -> Result<(), Error> {
        self.0 = self.0.checked_sub(1).ok_or(Error::Limit)?;
        Ok(())
    }
}

struct Cycle {
    identities: Vec<BookmarkUuid>,
    nodes: BTreeMap<BookmarkUuid, Wire>,
}

/// Cycle walking is iterative; incomplete recovery knowledge never licenses
/// reverting a different/newer member. Such a result still needs Store forest
/// validation before any materialization.
fn first_cycle(
    context: &Context<'_>,
    entities: &BTreeMap<BookmarkUuid, Wire>,
    local: &BTreeMap<BookmarkUuid, Wire>,
    work: &mut Work,
) -> Result<Option<Cycle>, Error> {
    let mut nodes = BTreeMap::new();
    for (id, e) in entities {
        work.step()?;
        nodes.insert(
            id.clone(),
            match local.get(id) {
                Some(l) => l.merge(e)?,
                None => e.clone(),
            },
        );
    }
    for (id, e) in local {
        work.step()?;
        if !nodes.contains_key(id) && matches!(context.classify(id.as_str()), OwnerState::External)
        {
            nodes.insert(id.clone(), e.clone());
        }
    }
    let mut starts: Vec<_> = entities.keys().collect();
    starts.sort_by(|a, b| text::source_order(a.as_str(), b.as_str()));
    let mut settled = BTreeSet::new();
    for start in starts {
        if settled.contains(start) {
            continue;
        }
        let mut path = Vec::new();
        let mut visited = BTreeMap::new();
        let mut current = Some(start.clone());
        while let Some(id) = current {
            work.step()?;
            if let Some(&at) = visited.get(&id) {
                return Ok(Some(Cycle {
                    identities: path[at..].to_vec(),
                    nodes,
                }));
            }
            if settled.contains(&id) {
                break;
            }
            visited.insert(id.clone(), path.len());
            path.push(id.clone());
            current = nodes
                .get(&id)
                .and_then(Wire::owner)
                .filter(|name| *name != id.as_str())
                .and_then(|name| BookmarkUuid::new(name.into()).ok())
                .filter(|key| nodes.contains_key(key));
        }
        settled.extend(path);
    }
    Ok(None)
}

/// Equivalent to the native repeated stable scan without its quadratic reverse
/// chain traversal. A child unlocked after its position waits until next pass.
fn ordered_indices(
    context: &Context<'_>,
    rows: &[(BookmarkUuid, Wire)],
) -> (Vec<usize>, Vec<usize>) {
    let slots: BTreeMap<_, _> = rows
        .iter()
        .enumerate()
        .map(|(n, (id, _))| (id, n))
        .collect();
    let mut children = BTreeMap::<usize, Vec<usize>>::new();
    let mut ready = BTreeSet::new();
    for (n, (id, e)) in rows.iter().enumerate() {
        let parent = e.owner().and_then(|owner| match context.classify(owner) {
            OwnerState::Item(parent) if parent != *id => slots.get(&parent).copied(),
            _ => None,
        });
        if let Some(parent) = parent {
            children.entry(parent).or_default().push(n);
        } else {
            ready.insert((0usize, n));
        }
    }
    let mut ordered = Vec::new();
    let mut placed = BTreeSet::new();
    while let Some((pass, n)) = ready.pop_first() {
        ordered.push(n);
        placed.insert(n);
        for &child in children.get(&n).into_iter().flatten() {
            ready.insert((pass + usize::from(child < n), child));
        }
    }
    (
        ordered,
        (0..rows.len()).filter(|n| !placed.contains(n)).collect(),
    )
}

/// Native depth counts all edges and caps cycles at the number of parent links.
/// Memoization keeps long tombstone chains linear apart from ordered-map costs.
fn depths(
    ids: &BTreeSet<BookmarkUuid>,
    parents: &BTreeMap<BookmarkUuid, BookmarkUuid>,
) -> BTreeMap<BookmarkUuid, usize> {
    let mut result = BTreeMap::new();
    let limit = parents.len();
    for id in ids {
        let mut path = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = id.clone();
        let mut depth = loop {
            if let Some(&depth) = result.get(&current) {
                break depth;
            }
            if !seen.insert(current.clone()) {
                break limit;
            }
            if let Some(parent) = parents.get(&current) {
                path.push(current);
                current = parent.clone();
            } else {
                result.insert(current, 0);
                break 0;
            }
        };
        for node in path.into_iter().rev() {
            depth = (depth + 1).min(limit);
            result.insert(node, depth);
        }
    }
    result
}

/// What the account already holds, decoded and charged against the bound.
struct Current {
    validation: Validation,
    baselines: BTreeMap<BookmarkUuid, Wire>,
    local: BTreeMap<BookmarkUuid, Wire>,
    adopted: BTreeMap<BookmarkUuid, Wire>,
}
fn current(input: &Input) -> Result<Current, Error> {
    let mut validation = Validation::default();
    validation.input(input)?;
    let mut baselines = BTreeMap::new();
    let mut local = BTreeMap::new();
    let mut adopted = BTreeMap::new();
    for (id, c) in &input.cursors {
        if let Some(raw) = &c.baseline {
            baselines.insert(
                id.clone(),
                validation
                    .wire(raw, Some(id))?
                    .ok_or(Error::InvalidProjection)?,
            );
        }
    }
    for (id, raw) in &input.local {
        local.insert(
            id.clone(),
            validation
                .wire(raw, Some(id))?
                .ok_or(Error::InvalidProjection)?,
        );
    }
    for (id, raw) in &input.adopted {
        adopted.insert(
            id.clone(),
            validation
                .wire(raw, Some(id))?
                .ok_or(Error::InvalidProjection)?,
        );
    }
    Ok(Current {
        validation,
        baselines,
        local,
        adopted,
    })
}

/// What `plan` charges against [`MAX_INPUT_BYTES`] for what the account holds,
/// before any parked value or arrival. [`Error::Limit`] when that alone is
/// beyond the bound.
pub fn charged(input: &Input) -> Result<usize, Error> {
    Ok(current(input)?.validation.bytes)
}

/// Plans live arrivals, retained parked payloads and tombstones atomically.
/// Identity ambiguity, corrupt supplied projections or exhausted limits return
/// no partial output; the owner must retain the page without advancing marker.
pub fn plan(input: &Input) -> Result<Plan, Error> {
    let Current {
        mut validation,
        baselines,
        local,
        adopted,
    } = current(input)?;
    let mut out = Plan::default();
    let mut working = Vec::<(BookmarkUuid, Wire)>::new();
    let mut slots = BTreeMap::new();
    let mut parked: Vec<_> = input.parked.iter().collect();
    parked.sort_by(|(a, _), (b, _)| text::source_order(a.as_str(), b.as_str()));
    for (id, item) in parked {
        if let Some(owner) = &item.owner {
            validation.charge(owner.len())?;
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
        let raw_id = &wire.entity().bookmark_uuid;
        if raw_id.is_empty() {
            out.refused.push(Refused {
                identity: raw_id.clone(),
                payload: arrival.payload.clone(),
                reason: Refusal::InvalidIdentity,
            });
            continue;
        }
        let id = BookmarkUuid::new(raw_id.clone()).map_err(|_| Error::InvalidProjection)?;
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
            working[slot] = (id, wire);
        } else {
            slots.insert(id.clone(), working.len());
            working.push((id, wire));
        }
    }
    if !validation.bookmarks.is_disjoint(&validation.spaces) {
        return Err(Error::AmbiguousOwnerIdentity);
    }
    let mut rows = Vec::new();
    for (id, e) in &working {
        if input.tombstones.contains(id) {
            continue;
        }
        if let Some(reason) = e.refuses(baselines.get(id)) {
            out.refused.push(Refused {
                identity: id.as_str().into(),
                payload: e.bytes(),
                reason,
            });
            continue;
        }
        rows.push((id.clone(), e.clone()));
    }
    // Keep the original classification domain: native cycle repair may append a
    // local-only row, whose existence remains justified by live_parents.
    let context = Context {
        input,
        survivors: rows.iter().map(|(id, _)| id.clone()).collect(),
    };
    let mut entities: BTreeMap<_, _> = rows.iter().cloned().collect();
    let mut row_slots: BTreeMap<_, _> = rows
        .iter()
        .enumerate()
        .map(|(n, (id, _))| (id.clone(), n))
        .collect();
    let mut work = Work(MAX_GRAPH_WORK);
    while let Some(Cycle {
        identities: cycle,
        nodes,
    }) = first_cycle(&context, &entities, &local, &mut work)?
    {
        let stamp = clock::edit_stamp(
            0,
            cycle
                .iter()
                .map(|id| merge::bookmark_location_stamp(nodes[id].entity()))
                .max()
                .unwrap_or(0),
        );
        let loser = cycle
            .into_iter()
            .min_by(|a, b| {
                merge::bookmark_location_stamp(nodes[a].entity())
                    .cmp(&merge::bookmark_location_stamp(nodes[b].entity()))
                    .then_with(|| text::source_order(a.as_str(), b.as_str()))
            })
            .expect("nonempty cycle");
        let landing = &nodes[&loser];
        let restored = entities
            .get(&loser)
            .unwrap_or(landing)
            .reverted(baselines.get(&loser), stamp);
        if restored.owner() == landing.owner() || !out.cycles_broken.insert(loser.clone()) {
            break;
        }
        if let Some(&slot) = row_slots.get(&loser) {
            rows[slot].1 = restored.clone();
        } else {
            row_slots.insert(loser.clone(), rows.len());
            rows.push((loser.clone(), restored.clone()));
        }
        entities.insert(loser, restored);
        out.cycle_stamp = out.cycle_stamp.max(stamp);
    }
    let (ordered, remaining) = ordered_indices(&context, &rows);
    for n in remaining {
        let (id, e) = &rows[n];
        out.refused.push(Refused {
            identity: id.as_str().into(),
            payload: e.bytes(),
            reason: Refusal::UnresolvedCycle,
        });
    }
    let mut landed = BTreeSet::new();
    let mut dead_this_round = BTreeMap::<BookmarkUuid, SpaceUuid>::new();
    for n in ordered {
        let (id, incoming) = &rows[n];
        let mut parent = None;
        let mut lifted = false;
        let mut blocked = None;
        let mut dead = None;
        if let Some(owner) = incoming.owner() {
            match context.classify(owner) {
                OwnerState::Item(p) => {
                    if landed.contains(&p) {
                        parent = Some(p.as_str().to_owned());
                    } else if let Some(space) = dead_this_round.get(&p) {
                        dead = Some(space.clone());
                    } else {
                        blocked = Some(owner.to_owned());
                    }
                }
                OwnerState::Lift => {
                    lifted = true;
                    parent = Some(String::new());
                }
                OwnerState::External => {}
                OwnerState::Unresolved => {
                    blocked = Some(owner.to_owned());
                }
                OwnerState::Dead(space) => {
                    dead = Some(space);
                }
            }
        }
        if let Some(space) = dead {
            dead_this_round.insert(id.clone(), space.clone());
            if input.live_identities.contains(id) || input.pairs.contains_key(id) {
                blocked = Some(space.as_str().into());
            } else if input
                .cursors
                .get(id)
                .is_some_and(|c| c.baseline.is_some() || c.pending_delete)
            {
                out.superseded_by_delete.insert(id.clone());
                continue;
            } else {
                out.discarded_for_dead_owner.insert(id.clone(), space);
                out.steps.push(Step {
                    identity: id.clone(),
                    action: Action::Delete,
                });
                continue;
            }
        }
        if let Some(owner) = blocked {
            out.parked.insert(
                id.clone(),
                Parked {
                    payload: incoming.bytes(),
                    owner: Some(owner),
                },
            );
            continue;
        }
        let baseline = baselines.get(id);
        let projection = local.get(id);
        let adoption = adopted.get(id);
        let merged = if let Some(adopted) = adoption {
            adopted.clone()
        } else if let Some(left) = projection.or(baseline) {
            left.merge(incoming)?
        } else {
            incoming.clone()
        };
        if !lifted && parent.is_some() && merged.owner() != incoming.owner() {
            parent = None;
        }
        if let Some(cursor) = input.cursors.get(id).filter(|c| c.pending_delete) {
            let newer = merge::bookmark_location_stamp(merged.entity())
                .max(merge::bookmark_content_stamp(merged.entity()))
                > cursor.delete_decided_at;
            let parent_live = parent.as_ref().is_none_or(|p| {
                p.is_empty()
                    || BookmarkUuid::new(p.clone())
                        .is_ok_and(|id| landed.contains(&id) || input.live_parents.contains(&id))
            });
            let outside = !input.deleted_subtree.contains(id)
                && !parent.as_ref().is_some_and(|p| {
                    BookmarkUuid::new(p.clone()).is_ok_and(|id| input.deleted_subtree.contains(&id))
                });
            if !newer || !parent_live || !outside {
                out.superseded_by_delete.insert(id.clone());
                continue;
            }
            out.cancelled_deletes.insert(id.clone());
        }
        if lifted {
            out.lifted.insert(id.clone());
        }
        landed.insert(id.clone());
        let payload = merged.bytes();
        let rank = merged.rank().to_owned();
        if adoption.is_none() && projection.is_some() && payload != incoming.bytes()
            || out.cycles_broken.contains(id)
        {
            out.must_republish.insert(id.clone());
        }
        if let Some(local) = input.pairs.get(id) {
            out.steps.push(Step {
                identity: id.clone(),
                action: Action::Claim {
                    local: local.clone(),
                    payload: payload.clone(),
                    rank,
                    parent,
                },
            });
            if input.adopted_field_writes.contains(id) {
                out.steps.push(Step {
                    identity: id.clone(),
                    action: Action::Update { payload },
                });
            }
            continue;
        }
        let Some(baseline) = baseline else {
            out.steps.push(Step {
                identity: id.clone(),
                action: Action::Create {
                    payload,
                    rank,
                    parent,
                },
            });
            continue;
        };
        let moved = lifted
            || out.cycles_broken.contains(id)
            || merged.owner() != baseline.owner()
            || !text::content_equal(merged.rank(), baseline.rank());
        let changed = merge::bookmark_content_signature(merged.entity())
            != merge::bookmark_content_signature(baseline.entity());
        if moved {
            out.steps.push(Step {
                identity: id.clone(),
                action: Action::Move {
                    payload: payload.clone(),
                    rank,
                    parent,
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
        if !moved && !changed && input.cursors[id].baseline.as_ref() != Some(&payload) {
            out.rebaselined.insert(id.clone(), payload);
        }
    }
    let mut parents = BTreeMap::new();
    for id in &input.tombstones {
        let e = slots
            .get(id)
            .map(|&slot| &working[slot].1)
            .or_else(|| baselines.get(id));
        if let Some(parent) = e
            .and_then(Wire::owner)
            .and_then(|name| BookmarkUuid::new(name.into()).ok())
            .filter(|parent| {
                input.tombstones.contains(parent) || input.cursors.contains_key(parent)
            })
        {
            parents.insert(id.clone(), parent);
        }
    }
    let depth = depths(&input.tombstones, &parents);
    let mut tombstones: Vec<_> = input.tombstones.iter().collect();
    tombstones.sort_by(|a, b| {
        depth
            .get(b)
            .unwrap_or(&0)
            .cmp(depth.get(a).unwrap_or(&0))
            .then_with(|| text::source_order(a.as_str(), b.as_str()))
    });
    for id in tombstones {
        if input.edits.contains(id) || input.unpublished.contains(id) {
            out.yielded_tombstones.insert(id.clone());
            continue;
        }
        out.steps.push(Step {
            identity: id.clone(),
            action: Action::Delete,
        });
    }
    out.steps.sort_by_key(|s| s.action.phase());
    Ok(out)
}
