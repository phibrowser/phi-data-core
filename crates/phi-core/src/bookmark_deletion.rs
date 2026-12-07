//! Explicit recursive local deletion, distinct from remote survivor lifting.
use super::movement::{self, Owner, Selection, TreeRoot, TreeRow};
use crate::{commands::Rejection, ids::LocalTabId};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeleteRequest {
    pub selection: Selection,
    pub owner: Owner,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Deletion {
    /// Children before parents; each selected descendant appears exactly once.
    pub deleted: Vec<LocalTabId>,
    /// Mechanical local indices only; no content/location/rank restamping.
    pub reindexed: Vec<(LocalTabId, i64)>,
}
pub fn plan_delete(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    request: &DeleteRequest,
) -> Result<Deletion, Rejection> {
    movement::validated_forest(rows, roots)?;
    let indexed: BTreeMap<_, _> = rows.iter().map(|r| (&r.id, r)).collect();
    let root_ids: BTreeSet<_> = roots.iter().map(|r| &r.id).collect();
    let selected: BTreeSet<_> = request.selection.items().iter().collect();
    for id in &selected {
        let row = indexed.get(id).ok_or(Rejection::NotFound)?;
        if row.owner != request.owner {
            return Err(Rejection::WrongOwner);
        }
        if root_ids.contains(id) {
            return Err(Rejection::ProtectedRoot);
        }
    }
    let mut children: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for row in rows {
        if let Some(parent) = &row.parent {
            children.entry(parent).or_default().push(row);
        }
    }
    for siblings in children.values_mut() {
        siblings.sort_by(|a, b| (a.index, &a.id).cmp(&(b.index, &b.id)));
    }
    // Traverse the forest once, propagating selection. This avoids walking a
    // deep ancestor chain independently for each selected descendant.
    let mut stack: Vec<_> = root_ids
        .into_iter()
        .rev()
        .map(|id| (id, false, false))
        .collect();
    let mut deleted = Vec::new();
    let mut deleted_set = BTreeSet::new();
    while let Some((id, inherited, visited)) = stack.pop() {
        let remove = inherited || selected.contains(id);
        if visited {
            if remove {
                deleted.push(id.clone());
                deleted_set.insert(id);
            }
            continue;
        }
        stack.push((id, remove, true));
        if let Some(siblings) = children.get(id) {
            stack.extend(siblings.iter().rev().map(|r| (&r.id, remove, false)));
        }
    }
    let mut reindexed = Vec::new();
    for (parent, siblings) in children {
        if deleted_set.contains(parent) || !siblings.iter().any(|r| deleted_set.contains(&r.id)) {
            continue;
        }
        for (index, row) in siblings
            .iter()
            .filter(|r| !deleted_set.contains(&r.id))
            .enumerate()
        {
            let index = i64::try_from(index).map_err(|_| Rejection::InvalidState)?;
            if index != row.index {
                reindexed.push((row.id.clone(), index));
            }
        }
    }
    reindexed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Deletion { deleted, reindexed })
}
