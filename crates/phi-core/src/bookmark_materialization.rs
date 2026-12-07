//! Physical Bookmark forest planning inside the serialized account transaction.
//! Landing proposals do not authorize incremental user moves: a cycle repair can
//! temporarily point at a descendant. Validate the complete resulting forest,
//! then write it with its cursor dispositions atomically. Content and edit stamps
//! are deliberately separate from these mechanical placements.
use super::{
    BookmarkForest, Kind, LocalBookmarkId, Node,
    landing::{self, Action, Step},
    movement::{self, Owner, TreeRoot, TreeRow},
};
use crate::{
    ids::{BookmarkUuid, LocalTabId, SpaceUuid},
    rank, text,
    wire::{BookmarkEntity, EntityKind, Message, PhiEntity, value},
};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub tree: TreeRow,
    pub identity: Option<BookmarkUuid>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Input {
    pub rows: Vec<Row>,
    pub roots: Vec<TreeRoot>,
    pub steps: Vec<Step>,
    pub owners: BTreeMap<SpaceUuid, Owner>,
    /// Historical rank fallback only. An explicit landed rank or accepted
    /// current row rank takes precedence when a sibling group is reordered.
    pub baselines: BTreeMap<BookmarkUuid, Vec<u8>>,
    pub pending_delete: BTreeSet<BookmarkUuid>,
    pub yielded: BTreeSet<BookmarkUuid>,
    /// Fresh physical IDs reserved by the transaction owner. Existing identities
    /// always resolve to their established row, even when a reservation exists.
    pub reserved: BTreeMap<BookmarkUuid, LocalTabId>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub rows: Vec<Row>,
    pub applied: BTreeSet<BookmarkUuid>,
    pub parked: BTreeSet<BookmarkUuid>,
    pub refused: BTreeSet<BookmarkUuid>,
    pub deleted: BTreeSet<BookmarkUuid>,
    /// Every surviving row physically lifted out of a deleted ancestor. The
    /// Store derives logical location intent separately from new raw edit dates.
    pub lifted: BTreeSet<LocalTabId>,
    /// Only a lifted tombstone yield requests a new raw location-repair date.
    /// Ordinary lifts preserve raw dates, but their owner may still need to
    /// freeze a logical location projection according to baseline/history.
    pub location_repairs: BTreeSet<LocalTabId>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidContext,
    InvalidPayload,
    InvalidTree,
    IdentityAlias,
    ConflictingClaim,
    InconsistentDeletion,
}
#[derive(Default)]
struct Validation {
    bytes: usize,
    names: BTreeMap<(u8, String), String>,
}
impl Validation {
    fn charge(&mut self, n: usize) -> Result<(), Error> {
        self.bytes = self.bytes.checked_add(n).ok_or(Error::Limit)?;
        (self.bytes <= landing::MAX_INPUT_BYTES)
            .then_some(())
            .ok_or(Error::Limit)
    }
    fn name(&mut self, kind: u8, s: &str) -> Result<(), Error> {
        self.charge(s.len())?;
        if let Some(previous) = self.names.insert((kind, s.nfc().collect()), s.into())
            && previous != s
        {
            return Err(Error::IdentityAlias);
        }
        Ok(())
    }
    fn owner(&mut self, o: &Owner) -> Result<(), Error> {
        self.name(3, o.profile.as_str())?;
        if let crate::commands::SpaceRef::Space(s) = &o.space {
            self.name(4, s.as_str())?;
        }
        Ok(())
    }
    fn payload(&mut self, id: &BookmarkUuid, bytes: &[u8]) -> Result<BookmarkEntity, Error> {
        self.charge(bytes.len())?;
        let envelope = PhiEntity::decode(bytes).map_err(|_| Error::InvalidPayload)?;
        let Some(EntityKind::Bookmark(e)) = envelope.kind else {
            return Err(Error::InvalidPayload);
        };
        if e.bookmark_uuid != id.as_str() {
            return Err(Error::InvalidPayload);
        }
        self.name(0, &e.bookmark_uuid)?;
        self.name(0, value(&e.parent_uuid).str())?;
        self.name(1, value(&e.space_uuid).str())?;
        Ok(e)
    }
}

/// A result is only a transaction-local proposal. Any error discards the whole
/// result; no partial forest or durable cursor advancement is returned.
pub fn plan(input: &Input) -> Result<Plan, Error> {
    for len in [
        input.rows.len(),
        input.roots.len(),
        input.steps.len(),
        input.owners.len(),
        input.baselines.len(),
        input.pending_delete.len(),
        input.yielded.len(),
        input.reserved.len(),
    ] {
        if len > landing::MAX_ROWS {
            return Err(Error::Limit);
        }
    }
    let mut validation = Validation::default();
    let mut rows = BTreeMap::new();
    let mut claims = BTreeMap::new();
    let mut claimed_rows = BTreeMap::new();
    for row in &input.rows {
        validation.name(2, row.tree.id.as_str())?;
        validation.owner(&row.tree.owner)?;
        if let Some(p) = &row.tree.parent {
            validation.name(2, p.as_str())?;
        }
        if let Some(r) = &row.tree.rank {
            validation.charge(r.encode().len())?;
        }
        if rows.insert(row.tree.id.clone(), row.clone()).is_some() {
            return Err(Error::InvalidTree);
        }
        if let Some(id) = &row.identity {
            validation.name(0, id.as_str())?;
            claimed_rows.insert(row.tree.id.clone(), id.clone());
            if claims.insert(id.clone(), row.tree.id.clone()).is_some() {
                return Err(Error::ConflictingClaim);
            }
        }
    }
    let tree: Vec<_> = input.rows.iter().map(|r| r.tree.clone()).collect();
    movement::validated_forest(&tree, &input.roots).map_err(|_| Error::InvalidTree)?;
    let mut root_for = BTreeMap::new();
    let mut root_ids = BTreeSet::new();
    for root in &input.roots {
        validation.name(2, root.id.as_str())?;
        validation.owner(&root.owner)?;
        if rows[&root.id].identity.is_some() {
            return Err(Error::ConflictingClaim);
        }
        root_ids.insert(root.id.clone());
        root_for.insert(root.owner.clone(), root.id.clone());
    }
    let mut mapped = BTreeSet::new();
    for (id, owner) in &input.owners {
        validation.name(1, id.as_str())?;
        validation.owner(owner)?;
        if !mapped.insert(owner) {
            return Err(Error::InvalidContext);
        }
    }
    for id in input.pending_delete.iter().chain(&input.yielded) {
        validation.name(0, id.as_str())?;
    }
    let mut reservations = BTreeSet::new();
    for (id, local) in &input.reserved {
        validation.name(0, id.as_str())?;
        validation.name(2, local.as_str())?;
        if rows.contains_key(local) || !reservations.insert(local) {
            return Err(Error::ConflictingClaim);
        }
    }
    let mut baseline_ranks = BTreeMap::new();
    for (id, bytes) in &input.baselines {
        let e = validation.payload(id, bytes)?;
        baseline_ranks.insert(id.clone(), value(&e.rank).str().to_owned());
    }
    let mut decoded = Vec::new();
    let mut phases: BTreeMap<BookmarkUuid, u8> = BTreeMap::new();
    let mut kinds = BTreeMap::new();
    for step in &input.steps {
        validation.name(0, step.identity.as_str())?;
        let (payload, phase) = match &step.action {
            Action::Claim {
                local,
                payload,
                rank,
                parent,
            } => {
                validation.name(2, local.as_str())?;
                validate_location(&mut validation, rank, parent)?;
                let row = rows.get(local).ok_or(Error::ConflictingClaim)?;
                if root_ids.contains(local)
                    || row.identity.as_ref().is_some_and(|id| id != &step.identity)
                    || claims.get(&step.identity).is_some_and(|old| old != local)
                    || claimed_rows
                        .get(local)
                        .is_some_and(|id| id != &step.identity)
                {
                    return Err(Error::ConflictingClaim);
                }
                claims.insert(step.identity.clone(), local.clone());
                claimed_rows.insert(local.clone(), step.identity.clone());
                (Some(payload), 1)
            }
            Action::Create {
                payload,
                rank,
                parent,
            }
            | Action::Move {
                payload,
                rank,
                parent,
            } => {
                validate_location(&mut validation, rank, parent)?;
                (Some(payload), 1)
            }
            Action::Update { payload } => (Some(payload), 2),
            Action::Delete => (None, 4),
        };
        let seen = phases.entry(step.identity.clone()).or_default();
        if *seen & phase != 0
            || (*seen != 0 && phase == 4)
            || *seen & 4 != 0
            || (*seen & 2 != 0 && phase == 1)
        {
            return Err(Error::InvalidContext);
        }
        *seen |= phase;
        let entity = payload
            .map(|p| validation.payload(&step.identity, p))
            .transpose()?;
        if let Some(e) = &entity
            && kinds
                .insert(step.identity.clone(), e.is_folder)
                .is_some_and(|old| old != e.is_folder)
        {
            return Err(Error::InvalidPayload);
        }
        decoded.push(entity);
    }
    let mut out = Plan::default();
    let mut work = Vec::new();
    for (step, entity) in input.steps.iter().zip(decoded) {
        if let Some(e) = &entity
            && let Some(local) = claims.get(&step.identity)
            && rows
                .get(local)
                .is_some_and(|row| row.tree.folder != e.is_folder)
        {
            out.refused.insert(step.identity.clone());
            continue;
        }
        if !claims.contains_key(&step.identity)
            && (matches!(step.action, Action::Create { .. })
                || (!matches!(step.action, Action::Delete)
                    && input.pending_delete.contains(&step.identity)))
        {
            let id = input
                .reserved
                .get(&step.identity)
                .ok_or(Error::InvalidContext)?;
            claims.insert(step.identity.clone(), id.clone());
        }
        work.push((step, entity));
    }
    let deleted_ids: BTreeSet<_> = work
        .iter()
        .filter(|(s, _)| matches!(s.action, Action::Delete))
        .filter_map(|(s, _)| claims.get(&s.identity).cloned())
        .collect();
    let mut touched = BTreeSet::new();
    let mut old_groups = BTreeSet::new();
    let mut indexed = BTreeSet::new();
    let mut placed_ranks = BTreeMap::new();
    for (step, entity) in work {
        let identity = &step.identity;
        if out.parked.contains(identity) {
            continue;
        }
        let local = claims.get(identity);
        if matches!(step.action, Action::Delete) {
            if let Some(row) = local.and_then(|id| rows.get(id))
                && let Some(parent) = &row.tree.parent
            {
                old_groups.insert(parent.clone());
            }
            out.applied.insert(identity.clone());
            out.deleted.insert(identity.clone());
            continue;
        }
        let Some(local) = local else {
            return Err(Error::InvalidContext);
        };
        let entity = entity.ok_or(Error::InvalidPayload)?;
        if matches!(step.action, Action::Update { .. }) && rows.contains_key(local) {
            out.applied.insert(identity.clone());
            continue;
        }
        let (rank, parent) = match &step.action {
            Action::Claim { rank, parent, .. }
            | Action::Create { rank, parent, .. }
            | Action::Move { rank, parent, .. } => (Some(rank), parent.as_deref()),
            Action::Update { .. } => (None, None),
            Action::Delete => unreachable!(),
        };
        let parent_identity = parent.unwrap_or_else(|| value(&entity.parent_uuid).str());
        let destination = if parent_identity.is_empty() {
            SpaceUuid::new(value(&entity.space_uuid).str().to_owned())
                .ok()
                .and_then(|id| input.owners.get(&id))
                .and_then(|o| root_for.get(o))
                .cloned()
        } else {
            BookmarkUuid::new(parent_identity.to_owned())
                .ok()
                .and_then(|id| {
                    claims
                        .get(&id)
                        .filter(|local| {
                            rows.get(*local)
                                .is_some_and(|r| r.identity.as_ref() == Some(&id))
                        })
                        .cloned()
                })
        };
        let Some(destination) = destination.filter(|id| rows.contains_key(id)) else {
            out.parked.insert(identity.clone());
            continue;
        };
        let parent = &rows[&destination].tree;
        if !parent.folder || &destination == local {
            return Err(Error::InvalidTree);
        }
        let owner = parent.owner.clone();
        if let Some(row) = rows.get_mut(local) {
            if let Some(old) = &row.tree.parent {
                old_groups.insert(old.clone());
            }
            row.tree.parent = Some(destination.clone());
            row.tree.owner = owner;
            row.identity = Some(identity.clone());
        } else {
            if rows.len() >= landing::MAX_ROWS {
                return Err(Error::Limit);
            }
            rows.insert(
                local.clone(),
                Row {
                    identity: Some(identity.clone()),
                    tree: TreeRow {
                        id: local.clone(),
                        parent: Some(destination.clone()),
                        folder: entity.is_folder,
                        owner,
                        index: 0,
                        rank: None,
                    },
                },
            );
        }
        if !matches!(step.action, Action::Claim { .. }) {
            indexed.insert(local.clone());
        }
        // A parked proposal has not changed any local ordering intent. Its
        // rank cannot leak into the old group when another arrival touches it.
        if let Some(rank) = rank {
            placed_ranks.insert(identity.clone(), rank.clone());
        }
        touched.insert(destination);
        out.applied.insert(identity.clone());
    }
    // Check final edges before walking deleted subtrees. Ownership is propagated
    // below; a folder move has not yet retagged its descendants in this projection.
    structure(&rows, &root_ids)?;
    let mut children: BTreeMap<LocalTabId, Vec<LocalTabId>> = BTreeMap::new();
    for (id, row) in &rows {
        if let Some(parent) = &row.tree.parent {
            children.entry(parent.clone()).or_default().push(id.clone());
        }
    }
    let mut seen = BTreeSet::new();
    let mut stack: Vec<_> = deleted_ids
        .iter()
        .filter(|id| rows.get(*id).is_some_and(|r| r.tree.folder))
        .flat_map(|id| children.get(id).into_iter().flatten().cloned())
        .collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        stack.extend(children.get(&id).into_iter().flatten().cloned());
        if deleted_ids.contains(&id) {
            continue;
        }
        // Existing explicit moves keep their requested destination in the native
        // batch and may leave a deleted folder nonempty. New or reconstructed
        // rows are created from the final projection, so their survivor lift is
        // part of creation. Reservations were proven disjoint from initial rows.
        if indexed.contains(&id) && !reservations.contains(&id) {
            let parent = rows[&id].tree.parent.as_ref().ok_or(Error::InvalidTree)?;
            if deleted_ids.contains(parent) {
                return Err(Error::InconsistentDeletion);
            }
            // Its explicit destination survives and is lifted independently.
            // Keep this move, but still visit its untargeted descendants above.
            continue;
        }
        let row = rows.get_mut(&id).ok_or(Error::InvalidTree)?;
        let root = root_for
            .get(&row.tree.owner)
            .ok_or(Error::InvalidTree)?
            .clone();
        if let Some(old) = &row.tree.parent {
            old_groups.insert(old.clone());
        }
        row.tree.parent = Some(root.clone());
        out.lifted.insert(id.clone());
        touched.insert(root);
        if row
            .identity
            .as_ref()
            .is_some_and(|id| input.yielded.contains(id))
        {
            out.location_repairs.insert(id);
        }
    }
    for id in &deleted_ids {
        rows.remove(id);
    }
    structure(&rows, &root_ids)?;
    // Resolve each node's final root once, iteratively. This handles deep and
    // cross-Space subtrees without quadratic per-descendant ancestry scans.
    let mut owners: BTreeMap<_, _> = input
        .roots
        .iter()
        .map(|r| (r.id.clone(), r.owner.clone()))
        .collect();
    for id in rows.keys() {
        let mut cursor = id.clone();
        let mut path = Vec::new();
        while !owners.contains_key(&cursor) {
            path.push(cursor.clone());
            cursor = rows[&cursor]
                .tree
                .parent
                .clone()
                .ok_or(Error::InvalidTree)?;
        }
        let owner = owners[&cursor].clone();
        for id in path {
            owners.insert(id, owner.clone());
        }
    }
    for (id, row) in &mut rows {
        row.tree.owner = owners[id].clone();
    }
    let mut groups: BTreeMap<LocalTabId, Vec<LocalTabId>> = BTreeMap::new();
    for (id, row) in &rows {
        if let Some(parent) = &row.tree.parent {
            groups.entry(parent.clone()).or_default().push(id.clone());
        }
    }
    for (parent, mut siblings) in groups {
        if touched.contains(&parent) {
            let ranks = siblings
                .iter()
                .map(|id| {
                    let row = &rows[id];
                    let rank = if let Some(rank) =
                        row.identity.as_ref().and_then(|id| placed_ranks.get(id))
                    {
                        rank.as_str()
                    } else {
                        standing_rank(
                            row,
                            row.identity
                                .as_ref()
                                .and_then(|id| baseline_ranks.get(id))
                                .map(String::as_str),
                        )?
                    };
                    Ok((id.clone(), rank.to_owned()))
                })
                .collect::<Result<BTreeMap<_, _>, Error>>()?;
            siblings.sort_by(|a, b| {
                let a = &rows[a];
                let b = &rows[b];
                sibling_order(a, &ranks[&a.tree.id], b, &ranks[&b.tree.id])
            });
        } else if old_groups.contains(&parent) {
            siblings.sort_by(|a, b| (rows[a].tree.index, a).cmp(&(rows[b].tree.index, b)));
        } else {
            continue;
        }
        for (index, id) in siblings.iter().enumerate() {
            rows.get_mut(id).ok_or(Error::InvalidTree)?.tree.index =
                i64::try_from(index).map_err(|_| Error::Limit)?;
        }
    }
    out.rows = rows.into_values().collect();
    let tree: Vec<_> = out.rows.iter().map(|r| r.tree.clone()).collect();
    movement::validated_forest(&tree, &input.roots).map_err(|_| Error::InvalidTree)?;
    out.parked.retain(|id| !out.applied.contains(id));
    out.refused.retain(|id| !out.applied.contains(id));
    Ok(out)
}
/// The rank of a row that no arrival places: its current rank intent, else
/// the rank of its baseline, else none.
pub fn standing_rank<'a>(row: &'a Row, baseline: Option<&'a str>) -> Result<&'a str, Error> {
    if let Some(rank) = &row.tree.rank {
        // Core persists accepted local rank intent separately from historical
        // wire baselines, including unsigned rows. Unsupported evidence is not
        // an empty rank.
        rank.legal_value().ok_or(Error::InvalidContext)
    } else {
        Ok(baseline.unwrap_or(""))
    }
}
/// The order of two siblings of a group that is ordered by rank: the rank,
/// then the identity (the local ID stands in for a row that has none), then
/// the local ID. A landing orders a touched group by it, and the Store orders
/// the rows of one rank by it again when one of them gains its published
/// identity, so that the stand-in decides no lasting order.
pub fn sibling_order(a: &Row, a_rank: &str, b: &Row, b_rank: &str) -> std::cmp::Ordering {
    text::source_order(a_rank, b_rank)
        .then_with(|| {
            text::source_order(
                a.identity
                    .as_ref()
                    .map_or(a.tree.id.as_str(), BookmarkUuid::as_str),
                b.identity
                    .as_ref()
                    .map_or(b.tree.id.as_str(), BookmarkUuid::as_str),
            )
        })
        .then_with(|| a.tree.id.cmp(&b.tree.id))
}
fn validate_location(v: &mut Validation, rank: &str, parent: &Option<String>) -> Result<(), Error> {
    v.charge(rank.len())?;
    if !rank::is_legal(rank) {
        return Err(Error::InvalidPayload);
    }
    if let Some(p) = parent {
        v.name(0, p)?;
    }
    Ok(())
}
fn structure(rows: &BTreeMap<LocalTabId, Row>, roots: &BTreeSet<LocalTabId>) -> Result<(), Error> {
    BookmarkForest::new(
        rows.values().map(|r| Node {
            id: LocalBookmarkId(r.tree.id.as_str()),
            parent: r.tree.parent.as_ref().map(|p| LocalBookmarkId(p.as_str())),
            kind: if r.tree.folder {
                Kind::Folder
            } else {
                Kind::Bookmark
            },
        }),
        roots.iter().map(|r| LocalBookmarkId(r.as_str())),
    )
    .map(|_| ())
    .map_err(|_| Error::InvalidTree)
}
