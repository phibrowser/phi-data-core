//! Compatibility for the two native Mac batch gestures, over an admitted forest.
//!
//! This is deliberately separate from the strict whole-subtree movement command.
//! No root repair, Profile creation or owner authorization occurs in this planner.
use super::movement::{self, Destination, Owner, Parent, TreeRoot, TreeRow};
use crate::{
    commands::{Rejection, SpaceRef},
    ids::{LocalProfileId, LocalTabId},
    rank::{self, RankedItem, StoredRank},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gesture {
    /// Visual selection within one explicit owner; deduplicates before filtering.
    Selection,
    /// Cross-Space batch; raw requested IDs also participate in ancestor filtering.
    SpaceBatch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub gesture: Gesture,
    pub selection: Vec<LocalTabId>,
    pub source_profile: LocalProfileId,
    /// Required for Selection; None permits multiple admitted Spaces of a Profile
    /// for SpaceBatch. It never permits another Profile's rows.
    pub source_space: Option<SpaceRef>,
    pub destination: Destination,
    /// Original destination sibling index, before removing selected roots.
    pub index: Option<i64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Change {
    pub id: LocalTabId,
    pub parent: Option<LocalTabId>,
    pub owner: Owner,
    pub index: i64,
    pub rank: Option<String>,
    pub rank_changed: bool,
    pub rank_derived: bool,
    /// Logical parent intent. A raw same-parent date write is not a new ballot.
    pub location_changed: bool,
    pub raw_updated: bool,
    pub raw_location: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub changes: Vec<Change>,
    /// Every actual source and destination owner touched, including neighbors.
    pub owners: BTreeSet<Owner>,
}

struct Row {
    value: TreeRow,
    updated: bool,
    location: bool,
    authored: bool,
}
struct Work {
    rows: BTreeMap<LocalTabId, Row>,
    children: BTreeMap<LocalTabId, BTreeSet<(i64, LocalTabId)>>,
    groups: BTreeSet<LocalTabId>,
    remaining: usize,
}

impl Work {
    fn spend(&mut self, count: usize) -> Result<(), Rejection> {
        self.remaining = self
            .remaining
            .checked_sub(count)
            .ok_or(Rejection::InvalidState)?;
        Ok(())
    }
    fn children(&mut self, parent: &LocalTabId) -> Result<Vec<LocalTabId>, Rejection> {
        let count = self.children.get(parent).map_or(0, BTreeSet::len);
        self.spend(count)?;
        Ok(self
            .children
            .get(parent)
            .into_iter()
            .flatten()
            .map(|(_, id)| id.clone())
            .collect())
    }
    fn ancestor(
        &mut self,
        id: &LocalTabId,
        selected: &BTreeSet<LocalTabId>,
    ) -> Result<bool, Rejection> {
        let mut parent = self.rows[id].value.parent.clone();
        while let Some(id) = parent {
            self.spend(1)?;
            if selected.contains(&id) {
                return Ok(true);
            }
            parent = self.rows[&id].value.parent.clone();
        }
        Ok(false)
    }
    fn selected_descendants(
        &mut self,
        id: &LocalTabId,
        selected: &BTreeSet<LocalTabId>,
        first: bool,
    ) -> Result<Vec<LocalTabId>, Rejection> {
        if !self.rows[id].value.folder {
            return Ok(vec![]);
        }
        let mut stack = self.children(id)?;
        stack.reverse();
        let mut found = Vec::new();
        while let Some(child) = stack.pop() {
            self.spend(1)?;
            if selected.contains(&child) {
                found.push(child);
                if first {
                    return Ok(found);
                }
            } else if self.rows[&child].value.folder {
                stack.extend(self.children(&child)?.into_iter().rev());
            }
        }
        Ok(found)
    }
    fn reparent(&mut self, id: &LocalTabId, parent: &LocalTabId) {
        let row = &self.rows[id].value;
        if let Some(old) = &row.parent {
            self.children
                .entry(old.clone())
                .or_default()
                .remove(&(row.index, id.clone()));
            self.groups.insert(old.clone());
        }
        self.children
            .entry(parent.clone())
            .or_default()
            .insert((row.index, id.clone()));
        self.groups.insert(parent.clone());
        self.rows.get_mut(id).expect("validated row").value.parent = Some(parent.clone());
    }
    fn normalize(&mut self, ids: &[LocalTabId]) -> Result<(), Rejection> {
        self.spend(ids.len())?;
        for (index, id) in ids.iter().enumerate() {
            let index = i64::try_from(index).map_err(|_| Rejection::InvalidState)?;
            let row = self.rows.get_mut(id).ok_or(Rejection::InvalidTree)?;
            if row.value.index == index {
                continue;
            }
            if let Some(parent) = &row.value.parent {
                let children = self.children.entry(parent.clone()).or_default();
                children.remove(&(row.value.index, id.clone()));
                children.insert((index, id.clone()));
                self.groups.insert(parent.clone());
            }
            row.value.index = index;
            row.updated = true;
        }
        Ok(())
    }
    fn move_one(
        &mut self,
        id: &LocalTabId,
        parent: &LocalTabId,
        index: usize,
    ) -> Result<(), Rejection> {
        let old = self.rows[id].value.parent.clone();
        self.reparent(id, parent);
        let row = self.rows.get_mut(id).expect("validated row");
        row.updated = true;
        row.authored = true;
        row.location |= old.as_ref() != Some(parent);
        if let Some(old) = old.filter(|old| old != parent) {
            let siblings = self.children(&old)?;
            self.normalize(&siblings)?;
        }
        let mut siblings = self.children(parent)?;
        siblings.retain(|child| child != id);
        siblings.insert(index.min(siblings.len()), id.clone());
        self.normalize(&siblings)
    }
    fn retag(&mut self, id: &LocalTabId, owner: &Owner) -> Result<(), Rejection> {
        let mut stack = vec![id.clone()];
        while let Some(id) = stack.pop() {
            self.spend(1)?;
            let row = self.rows.get_mut(&id).expect("validated row");
            row.value.owner = owner.clone();
            row.updated = true;
            stack.extend(self.children(&id)?);
        }
        Ok(())
    }
    /// Explicit continuations preserve the native original-children snapshot and
    /// recursive ordering, without allowing input depth to exhaust the call stack.
    fn lift(
        &mut self,
        folder: LocalTabId,
        selected: &BTreeSet<LocalTabId>,
    ) -> Result<(), Rejection> {
        enum Step {
            Enter(LocalTabId),
            Child {
                folder: LocalTabId,
                child: LocalTabId,
                offset: usize,
            },
            Extract {
                folder: LocalTabId,
                child: LocalTabId,
                offset: usize,
                roots: Vec<LocalTabId>,
                next: usize,
                index: usize,
            },
            Lift {
                folder: LocalTabId,
                child: LocalTabId,
                offset: usize,
            },
            Finish(LocalTabId),
        }
        let mut stack = vec![Step::Enter(folder)];
        while let Some(step) = stack.pop() {
            self.spend(1)?;
            match step {
                Step::Enter(folder) => {
                    let children = self.children(&folder)?;
                    stack.push(Step::Finish(folder.clone()));
                    let mut offset = 1;
                    let mut steps = Vec::new();
                    for child in children {
                        steps.push(Step::Child {
                            folder: folder.clone(),
                            child: child.clone(),
                            offset,
                        });
                        if !selected.contains(&child) {
                            offset += 1;
                        }
                    }
                    stack.extend(steps.into_iter().rev());
                }
                Step::Child {
                    folder,
                    child,
                    offset,
                } => {
                    if selected.contains(&child) {
                        if !self
                            .selected_descendants(&child, selected, true)?
                            .is_empty()
                        {
                            stack.push(Step::Enter(child));
                        }
                    } else {
                        let roots = self.selected_descendants(&child, selected, false)?;
                        let children = self.children(&folder)?;
                        let index = children
                            .iter()
                            .position(|id| id == &child)
                            .unwrap_or(children.len());
                        stack.push(Step::Extract {
                            folder,
                            child,
                            offset,
                            roots,
                            next: 0,
                            index,
                        });
                    }
                }
                Step::Extract {
                    folder,
                    child,
                    offset,
                    roots,
                    next,
                    index,
                } => {
                    if let Some(id) = roots.get(next).cloned() {
                        self.move_one(&id, &folder, index)?;
                        stack.push(Step::Extract {
                            folder,
                            child,
                            offset,
                            roots,
                            next: next + 1,
                            index: index + 1,
                        });
                        if !self.selected_descendants(&id, selected, true)?.is_empty() {
                            stack.push(Step::Enter(id));
                        }
                    } else {
                        stack.push(Step::Lift {
                            folder,
                            child,
                            offset,
                        });
                    }
                }
                Step::Lift {
                    folder,
                    child,
                    offset,
                } => {
                    let parent = self.rows[&folder]
                        .value
                        .parent
                        .clone()
                        .ok_or(Rejection::InvalidTree)?;
                    let siblings = self.children(&parent)?;
                    let index = siblings
                        .iter()
                        .position(|id| id == &folder)
                        .ok_or(Rejection::InvalidTree)?;
                    self.move_one(&child, &parent, index + offset)?;
                }
                Step::Finish(folder) => {
                    let children = self.children(&folder)?;
                    self.normalize(&children)?;
                }
            }
        }
        Ok(())
    }
}

pub fn plan(rows: &[TreeRow], roots: &[TreeRoot], request: &Request) -> Result<Plan, Rejection> {
    movement::validated_forest(rows, roots)?;
    // Dynamic native selection can revisit ancestors/children. Refuse an overly
    // expensive plan atomically; never recurse or perform unbounded quadratic work.
    const WORK_LIMIT: usize = 8_000_000;
    if rows.len().saturating_add(request.selection.len()) > WORK_LIMIT {
        return Err(Rejection::InvalidState);
    }
    let selection_mode = request.gesture == Gesture::Selection;
    if selection_mode
        && (request.source_space.as_ref() != Some(&request.destination.owner.space)
            || request.source_profile != request.destination.owner.profile
            || request.index.is_some_and(|v| v < 0))
    {
        return Err(Rejection::InvalidState);
    }
    let mut work = Work {
        rows: BTreeMap::new(),
        children: BTreeMap::new(),
        groups: BTreeSet::new(),
        remaining: WORK_LIMIT - rows.len() - request.selection.len(),
    };
    for row in rows {
        if let Some(parent) = &row.parent {
            work.children
                .entry(parent.clone())
                .or_default()
                .insert((row.index, row.id.clone()));
        }
        work.rows.insert(
            row.id.clone(),
            Row {
                value: row.clone(),
                updated: false,
                location: false,
                authored: false,
            },
        );
    }
    let root_ids: BTreeSet<_> = roots.iter().map(|r| r.id.clone()).collect();
    let mut selected: BTreeSet<_> = request.selection.iter().cloned().collect();
    let mut candidates = Vec::new();
    if selection_mode {
        let mut seen = BTreeSet::new();
        for id in &request.selection {
            if seen.insert(id.clone())
                && work
                    .rows
                    .get(id)
                    .is_some_and(|r| r.value.owner == request.destination.owner)
                && !root_ids.contains(id)
            {
                candidates.push(id.clone());
            }
        }
        selected = candidates.iter().cloned().collect();
        if candidates.is_empty() {
            return Ok(Plan::default());
        }
    } else if request.selection.is_empty() {
        return Err(Rejection::NotFound);
    }

    let root = roots
        .iter()
        .find(|r| r.owner == request.destination.owner)
        .ok_or(Rejection::InvalidParent)?;
    let destination = match &request.destination.parent {
        Parent::UseRoot => root.id.clone(),
        Parent::Explicit(id) => match work.rows.get(id) {
            Some(row) if row.value.folder => id.clone(),
            _ if selection_mode => root.id.clone(),
            _ => return Err(Rejection::InvalidParent),
        },
    };
    if work.rows[&destination].value.owner != request.destination.owner {
        return Err(Rejection::WrongOwner);
    }
    if selected.contains(&destination) || work.ancestor(&destination, &selected)? {
        return if selection_mode {
            Ok(Plan::default())
        } else {
            Err(Rejection::WouldCycle)
        };
    }
    if selection_mode {
        let mut filtered = Vec::new();
        for id in candidates {
            if !work.ancestor(&id, &selected)? {
                filtered.push(id);
            }
        }
        candidates = filtered;
    } else {
        candidates.clone_from(&request.selection);
    }
    let original = work.children(&destination)?;
    let mut old_parents = BTreeSet::new();
    let mut moved = Vec::new();
    for id in candidates {
        if !selection_mode {
            let Some(row) = work.rows.get(&id) else {
                continue;
            };
            if row.value.owner.profile != request.source_profile
                || request
                    .source_space
                    .as_ref()
                    .is_some_and(|s| s != &row.value.owner.space)
                || root_ids.contains(&id)
            {
                continue;
            }
            if work.ancestor(&id, &selected)? {
                continue;
            }
            if work.rows[&id].value.owner == request.destination.owner
                && request.destination.parent == Parent::UseRoot
                && request.index.is_none()
            {
                continue;
            }
        }
        let old = work.rows[&id]
            .value
            .parent
            .clone()
            .ok_or(Rejection::InvalidTree)?;
        old_parents.insert(old.clone());
        work.reparent(&id, &destination);
        let row = work.rows.get_mut(&id).expect("validated row");
        row.updated = true;
        row.authored = true;
        row.location |= !selection_mode || old != destination;
        if !selection_mode {
            work.retag(&id, &request.destination.owner)?;
        }
        moved.push(id);
    }
    if moved.is_empty() {
        return if selection_mode {
            Ok(Plan::default())
        } else {
            Err(Rejection::NotFound)
        };
    }
    let moved_set: BTreeSet<_> = moved.iter().cloned().collect();
    for parent in old_parents {
        if parent != destination {
            let siblings = work.children(&parent)?;
            work.normalize(&siblings)?;
        }
    }
    let mut siblings = work.children(&destination)?;
    siblings.retain(|id| !moved_set.contains(id));
    let insertion = match request.index {
        None => siblings.len(),
        Some(index) => {
            let bounded = usize::try_from(index.max(0))
                .unwrap_or(usize::MAX)
                .min(original.len());
            let removed = original[..bounded]
                .iter()
                .filter(|id| moved_set.contains(*id))
                .count();
            // Selection subtracts removals before clamping the original request;
            // SpaceBatch clamps first. Both saturate at the final list length.
            let requested = if selection_mode {
                usize::try_from(index).unwrap_or(usize::MAX)
            } else {
                bounded
            };
            requested.saturating_sub(removed).min(siblings.len())
        }
    };
    siblings.splice(insertion..insertion, moved.iter().cloned());
    work.normalize(&siblings)?;
    for id in moved {
        if !work.selected_descendants(&id, &selected, true)?.is_empty() {
            work.lift(id, &selected)?;
        }
    }
    if !selection_mode {
        work.rows
            .get_mut(&destination)
            .expect("validated destination")
            .updated = true;
    }

    let originals: BTreeMap<_, _> = rows.iter().map(|r| (r.id.clone(), r)).collect();
    let mut ranks = BTreeMap::new();
    for parent in work.groups.clone() {
        let mut items = Vec::new();
        for id in work.children(&parent)? {
            let old = originals[&id];
            let rank = old
                .rank
                .as_ref()
                .map(|r| r.legal_value().ok_or(Rejection::InvalidRank))
                .transpose()?;
            items.push(RankedItem {
                uuid: id.as_str().into(),
                rank: if old.parent.as_ref() == Some(&parent) {
                    rank.map(str::to_owned)
                } else {
                    None
                },
            });
        }
        ranks.extend(rank::assign(&items).map_err(|_| Rejection::InvalidRank)?);
    }
    let final_rows: Vec<_> = work.rows.values().map(|r| r.value.clone()).collect();
    movement::validated_forest(&final_rows, roots)?;
    let mut plan = Plan::default();
    for (id, row) in work.rows {
        let old = originals[&id];
        let prior_rank = old.rank.as_ref().and_then(StoredRank::legal_value);
        let rank = ranks.get(id.as_str()).map(String::as_str).or(prior_rank);
        let rank_changed = rank != prior_rank;
        let location_changed = row.value.parent != old.parent;
        if row.updated || row.location || row.value != *old || rank_changed {
            plan.owners.insert(old.owner.clone());
            plan.owners.insert(row.value.owner.clone());
            plan.changes.push(Change {
                id,
                parent: row.value.parent,
                owner: row.value.owner.clone(),
                index: row.value.index,
                rank: rank.map(str::to_owned),
                rank_changed,
                rank_derived: !row.authored && row.value.owner == old.owner && old.rank.is_none(),
                location_changed,
                raw_updated: row.updated,
                raw_location: row.location,
            });
        }
    }
    Ok(plan)
}
