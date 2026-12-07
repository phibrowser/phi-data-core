//! Atomic batch-move planning over a complete, immutable bookmark snapshot.
use super::{BookmarkForest, Kind, LocalBookmarkId, Node};
use crate::{
    commands::{Rejection, SpaceRef},
    ids::{LocalProfileId, LocalTabId},
    rank::{self, RankedItem, StoredRank},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Owner {
    pub profile: LocalProfileId,
    pub space: SpaceRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreeRow {
    pub id: LocalTabId,
    pub parent: Option<LocalTabId>,
    pub folder: bool,
    pub owner: Owner,
    pub index: i64,
    pub rank: Option<StoredRank>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreeRoot {
    pub id: LocalTabId,
    pub owner: Owner,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Parent {
    UseRoot,
    Explicit(LocalTabId),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Destination {
    pub owner: Owner,
    pub parent: Parent,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Selection(Vec<LocalTabId>);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmptySelection;
impl Selection {
    pub fn new(ids: Vec<LocalTabId>) -> Result<Self, EmptySelection> {
        if ids.is_empty() {
            Err(EmptySelection)
        } else {
            Ok(Self(ids))
        }
    }
    pub fn items(&self) -> &[LocalTabId] {
        &self.0
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MoveRequest {
    pub selection: Selection,
    pub source: Owner,
    pub destination: Destination,
    pub index: Option<i64>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Placement {
    pub id: LocalTabId,
    pub parent: LocalTabId,
    pub owner: Owner,
    pub index: i64,
    pub rank: Option<String>,
    pub rank_changed: bool,
    pub rank_derived: bool,
    pub location_changed: bool,
    pub owner_changed: bool,
    pub moved: bool,
}

/// Input selection order is preserved after removing duplicates and descendants
/// of selected ancestors. Selecting a folder always includes its entire subtree.
/// Destination index refers to the original sibling list, before removals.
pub fn plan_move(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    request: &MoveRequest,
) -> Result<Vec<Placement>, Rejection> {
    let forest = validated_forest(rows, roots)?;
    let index: BTreeMap<_, _> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.clone(), i))
        .collect();
    let get = |id: &LocalTabId| {
        index
            .get(id)
            .map(|i| &rows[*i])
            .ok_or(Rejection::InvalidTree)
    };
    let root_ids: BTreeSet<_> = roots.iter().map(|r| r.id.clone()).collect();
    let root_owners: BTreeMap<_, _> = roots
        .iter()
        .map(|r| (r.owner.clone(), r.id.clone()))
        .collect();
    let destination = match &request.destination.parent {
        Parent::UseRoot => root_owners
            .get(&request.destination.owner)
            .ok_or(Rejection::InvalidParent)?,
        Parent::Explicit(id) => id,
    };
    let parent = get(destination).map_err(|_| Rejection::InvalidParent)?;
    if !parent.folder {
        return Err(Rejection::InvalidParent);
    }
    if parent.owner != request.destination.owner {
        return Err(Rejection::WrongOwner);
    }
    let requested: BTreeSet<_> = request.selection.items().iter().cloned().collect();
    for id in &requested {
        let row = get(id).map_err(|_| Rejection::NotFound)?;
        if row.owner != request.source {
            return Err(Rejection::WrongOwner);
        }
        if root_ids.contains(id) {
            return Err(Rejection::ProtectedRoot);
        }
        forest
            .validate_move(
                LocalBookmarkId(id.as_str()),
                LocalBookmarkId(destination.as_str()),
            )
            .map_err(|_| Rejection::WouldCycle)?;
    }
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for id in request.selection.items() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let mut ancestor = get(id)?.parent.as_ref();
        let mut covered = false;
        while let Some(parent) = ancestor {
            if requested.contains(parent) {
                covered = true;
                break;
            }
            ancestor = get(parent)?.parent.as_ref();
        }
        if !covered {
            selected.push(id.clone());
        }
    }
    let selected_set: BTreeSet<_> = selected.iter().cloned().collect();
    let mut children: BTreeMap<LocalTabId, Vec<LocalTabId>> = BTreeMap::new();
    for row in rows {
        if let Some(parent) = &row.parent {
            children
                .entry(parent.clone())
                .or_default()
                .push(row.id.clone());
        }
    }
    for siblings in children.values_mut() {
        siblings.sort_by(|a, b| {
            let a = &rows[index[a]];
            let b = &rows[index[b]];
            (a.index, &a.id).cmp(&(b.index, &b.id))
        });
    }
    let original = children.get(destination).cloned().unwrap_or_default();
    let bounded = match request.index {
        None => original.len(),
        Some(i) => usize::try_from(i.max(0))
            .unwrap_or(usize::MAX)
            .min(original.len()),
    };
    let removed = original[..bounded]
        .iter()
        .filter(|id| selected_set.contains(*id))
        .count();
    let mut ordered: Vec<_> = original
        .iter()
        .filter(|id| !selected_set.contains(*id))
        .cloned()
        .collect();
    let insertion = (bounded - removed).min(ordered.len());
    ordered.splice(insertion..insertion, selected.iter().cloned());
    if ordered == original
        && selected.iter().all(|id| {
            get(id).is_ok_and(|r| r.parent.as_ref() == Some(destination) && r.owner == parent.owner)
        })
    {
        return Ok(vec![]);
    }

    let mut affected_owners = BTreeSet::new();
    let mut stack = selected.clone();
    while let Some(id) = stack.pop() {
        if affected_owners.insert(id.clone())
            && let Some(child_ids) = children.get(&id)
        {
            stack.extend(child_ids.iter().cloned());
        }
    }
    let mut indexes = BTreeMap::new();
    let old_parents: BTreeSet<_> = selected
        .iter()
        .filter_map(|id| rows[index[id]].parent.clone())
        .collect();
    for old_parent in old_parents {
        if &old_parent == destination {
            continue;
        }
        for (i, id) in children
            .get(&old_parent)
            .into_iter()
            .flatten()
            .filter(|id| !selected_set.contains(*id))
            .enumerate()
        {
            indexes.insert(
                id.clone(),
                i64::try_from(i).map_err(|_| Rejection::InvalidState)?,
            );
        }
    }
    let mut ranked = Vec::new();
    for (i, id) in ordered.iter().enumerate() {
        indexes.insert(
            id.clone(),
            i64::try_from(i).map_err(|_| Rejection::InvalidState)?,
        );
        let row = get(id)?;
        let rank = row
            .rank
            .as_ref()
            .map(|r| r.legal_value().ok_or(Rejection::InvalidRank))
            .transpose()?;
        ranked.push(RankedItem {
            uuid: id.as_str().into(),
            rank: if row.parent.as_ref() == Some(destination) {
                rank.map(str::to_owned)
            } else {
                None
            },
        });
    }
    let ranks = rank::assign(&ranked).map_err(|_| Rejection::InvalidRank)?;
    let mut changes = Vec::new();
    for row in rows {
        let moved = selected_set.contains(&row.id);
        let next_parent = if moved {
            Some(destination.clone())
        } else {
            row.parent.clone()
        };
        let owner = if affected_owners.contains(&row.id) {
            parent.owner.clone()
        } else {
            row.owner.clone()
        };
        let index = indexes.get(&row.id).copied().unwrap_or(row.index);
        let previous_rank = row.rank.as_ref().and_then(StoredRank::legal_value);
        let rank = ranks
            .get(row.id.as_str())
            .map(String::as_str)
            .or(previous_rank);
        let rank_changed = rank != previous_rank;
        let location_changed = moved && next_parent != row.parent;
        let owner_changed = owner != row.owner;
        if index != row.index || rank_changed || location_changed || owner_changed {
            changes.push(Placement {
                id: row.id.clone(),
                parent: next_parent.ok_or(Rejection::InvalidTree)?,
                owner,
                index,
                rank: rank.map(str::to_owned),
                rank_changed,
                rank_derived: !moved && !owner_changed && row.rank.is_none(),
                location_changed,
                owner_changed,
                moved,
            });
        }
    }
    changes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(changes)
}

// Shared complete structural/ownership validation for local tree commands.
pub(super) fn validated_forest<'a>(
    rows: &'a [TreeRow],
    roots: &'a [TreeRoot],
) -> Result<BookmarkForest<'a>, Rejection> {
    let mut index = BTreeMap::new();
    for (position, row) in rows.iter().enumerate() {
        if index.insert(row.id.clone(), position).is_some() {
            return Err(Rejection::InvalidTree);
        }
    }
    let get = |id: &LocalTabId| {
        index
            .get(id)
            .map(|i| &rows[*i])
            .ok_or(Rejection::InvalidTree)
    };
    let mut root_ids = BTreeSet::new();
    let mut root_owners = BTreeMap::new();
    for root in roots {
        if !root_ids.insert(root.id.clone())
            || root_owners
                .insert(root.owner.clone(), root.id.clone())
                .is_some()
            || get(&root.id)?.owner != root.owner
        {
            return Err(Rejection::InvalidTree);
        }
    }
    let forest = BookmarkForest::new(
        rows.iter().map(|r| Node {
            id: LocalBookmarkId(r.id.as_str()),
            parent: r.parent.as_ref().map(|p| LocalBookmarkId(p.as_str())),
            kind: if r.folder {
                Kind::Folder
            } else {
                Kind::Bookmark
            },
        }),
        roots.iter().map(|r| LocalBookmarkId(r.id.as_str())),
    )
    .map_err(|_| Rejection::InvalidTree)?;
    for row in rows {
        if let Some(parent) = &row.parent
            && get(parent)?.owner != row.owner
        {
            return Err(Rejection::InvalidTree);
        }
    }
    Ok(forest)
}
