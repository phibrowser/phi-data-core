//! A copy ("clone") of bookmark rows to a destination in one transaction
//! (M5, 2026-11-17). The request lists the source rows to copy; each copy is
//! what `CreateFolder` or `CreateBookmark` creates for the row's members, so
//! the planners of those commands place every row.
use super::{
    creation::{
        BookmarkPlan, CreateFolder, CreationPlan, FolderBookmark, plan_bookmark, plan_folder,
    },
    movement::{Destination, Owner, Parent, TreeRoot, TreeRow},
};
use crate::{commands::Rejection, ids::LocalTabId, rank::StoredRank};
use std::collections::{BTreeMap, BTreeSet};

/// The most rows of one `CloneBookmarks`: no bound of the bookmark commands
/// existed to take over, and the bound of the folder with its bookmarks applies
/// for the same reason (appended ranks grow).
pub const MAX_CLONED_ROWS: usize = 1_000;

/// A source row to copy. `whole` is for a folder: its copy holds every live
/// descendant, and the request must then list all of them; a folder that is
/// not whole is copied as a shell that holds only its listed descendants.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClonedRow {
    pub id: LocalTabId,
    pub whole: bool,
}

/// Copies the listed rows of `source` to `destination`. The rows are listed in
/// the source tree's pre-order (children by index). A row's copy goes under the
/// copy of its nearest listed ancestor, or, without one, to the destination,
/// where the copies follow each other from `index` (absence appends). The new
/// rows' IDs follow the list, so the request alone fixes them, and position
/// maps each source row to its copy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloneBookmarks {
    pub rows: Vec<ClonedRow>,
    pub source: Owner,
    pub destination: Destination,
    pub index: Option<i64>,
}

/// The members of a listed row that its copy is created from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClonedMembers {
    Folder {
        title: String,
    },
    /// Boxed since the wider splits gave a bookmark its panes 3 and 4.
    Bookmark(Box<FolderBookmark>),
}

/// One copy, planned as its single command plans it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CloneStep {
    Folder(CreationPlan),
    Bookmark(BookmarkPlan),
}
impl CloneStep {
    pub fn id(&self) -> &LocalTabId {
        match self {
            Self::Folder(plan) => &plan.id,
            Self::Bookmark(plan) => &plan.node.id,
        }
    }
}

/// Plans the copies of `command` against the store's tree. `members` and `ids`
/// follow the list. Each copy is planned by `plan_folder` or `plan_bookmark`
/// as its single command, in list order, against a view that holds the
/// copy's parent as a root with that parent's current children: the existing
/// destination's children, or the copies already planned under a new folder.
/// An insertion's placement depends only on those, and the view keeps a large
/// destination cheap; a witness compares the plans with the single commands
/// planned against the whole tree.
pub fn plan_clone(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    command: &CloneBookmarks,
    members: &[ClonedMembers],
    ids: &[LocalTabId],
) -> Result<Vec<CloneStep>, Rejection> {
    let count = command.rows.len();
    if count == 0 || count > MAX_CLONED_ROWS || members.len() != count || ids.len() != count {
        return Err(Rejection::InvalidState);
    }
    let by_id: BTreeMap<&LocalTabId, &TreeRow> = rows.iter().map(|r| (&r.id, r)).collect();
    let root_ids: BTreeSet<&LocalTabId> = roots.iter().map(|r| &r.id).collect();
    let mut listed: BTreeMap<&LocalTabId, usize> = BTreeMap::new();
    for (position, row) in command.rows.iter().enumerate() {
        if listed.insert(&row.id, position).is_some() {
            return Err(Rejection::InvalidState);
        }
        let source = by_id.get(&row.id).ok_or(Rejection::NotFound)?;
        if root_ids.contains(&row.id) {
            return Err(Rejection::InvalidState);
        }
        if source.owner != command.source {
            return Err(Rejection::WrongOwner);
        }
        let folder = matches!(members[position], ClonedMembers::Folder { .. });
        if folder != source.folder || (row.whole && !source.folder) {
            return Err(Rejection::InvalidState);
        }
    }
    let taken: BTreeSet<&LocalTabId> = rows.iter().map(|r| &r.id).collect();
    let mut new_ids = BTreeSet::new();
    for id in ids {
        if taken.contains(id) || !new_ids.insert(id) {
            return Err(Rejection::InvalidState);
        }
    }
    // The source tree's children in index order, for the pre-order and the
    // closure of whole folders.
    let mut children: BTreeMap<&LocalTabId, Vec<&TreeRow>> = BTreeMap::new();
    for row in rows {
        if let Some(parent) = &row.parent {
            children.entry(parent).or_default().push(row);
        }
    }
    for siblings in children.values_mut() {
        siblings.sort_by(|a, b| (a.index, &a.id).cmp(&(b.index, &b.id)));
    }
    let source_root = roots
        .iter()
        .find(|r| r.owner == command.source)
        .ok_or(Rejection::InvalidParent)?;
    let mut order = BTreeMap::new();
    let mut stack = vec![&source_root.id];
    while let Some(id) = stack.pop() {
        let next = order.len();
        order.insert(id, next);
        if let Some(kids) = children.get(id) {
            stack.extend(kids.iter().rev().map(|r| &r.id));
        }
    }
    let mut previous = None;
    for row in &command.rows {
        let position = *order.get(&row.id).ok_or(Rejection::InvalidState)?;
        if previous.is_some_and(|p| p >= position) {
            return Err(Rejection::InvalidState);
        }
        previous = Some(position);
    }
    // A whole folder lists every live descendant, and its listed folders are
    // whole too.
    for row in command.rows.iter().filter(|r| r.whole) {
        let mut stack: Vec<&TreeRow> = children.get(&row.id).cloned().unwrap_or_default();
        while let Some(descendant) = stack.pop() {
            let Some(&position) = listed.get(&descendant.id) else {
                return Err(Rejection::InvalidState);
            };
            if descendant.folder && !command.rows[position].whole {
                return Err(Rejection::InvalidState);
            }
            stack.extend(children.get(&descendant.id).into_iter().flatten());
        }
    }
    // The copy's parent: the copy of the nearest listed ancestor, if any.
    let mut parents = Vec::with_capacity(count);
    for row in &command.rows {
        let mut ancestor = by_id[&row.id].parent.as_ref();
        let mut parent = None;
        while let Some(id) = ancestor {
            if let Some(&position) = listed.get(id) {
                parent = Some(position);
                break;
            }
            ancestor = by_id.get(id).and_then(|r| r.parent.as_ref());
        }
        parents.push(parent);
    }
    // The existing destination parent and its children.
    let destination_id = match &command.destination.parent {
        Parent::UseRoot => roots
            .iter()
            .find(|r| r.owner == command.destination.owner)
            .ok_or(Rejection::InvalidParent)?
            .id
            .clone(),
        Parent::Explicit(id) => id.clone(),
    };
    let destination = *by_id.get(&destination_id).ok_or(Rejection::InvalidParent)?;
    // As the single commands refuse it: a parent that is no folder.
    if !destination.folder {
        return Err(Rejection::InvalidParent);
    }
    let mut views: BTreeMap<LocalTabId, (TreeRow, Vec<TreeRow>)> = BTreeMap::new();
    views.insert(
        destination_id.clone(),
        (
            TreeRow {
                parent: None,
                ..destination.clone()
            },
            children
                .get(&destination_id)
                .map(|kids| kids.iter().map(|r| (*r).clone()).collect())
                .unwrap_or_default(),
        ),
    );
    let mut steps: Vec<CloneStep> = Vec::with_capacity(count);
    let mut placed_roots: i64 = 0;
    for (position, row_members) in members.iter().enumerate() {
        let (parent, index) = match parents[position] {
            Some(parent) => (steps[parent].id().clone(), None),
            None => {
                let index = command.index.map(|i| i.max(0).saturating_add(placed_roots));
                placed_roots += 1;
                (destination_id.clone(), index)
            }
        };
        let (parent_row, kids) = views.get(&parent).ok_or(Rejection::InvalidState)?;
        let mut view = Vec::with_capacity(kids.len() + 1);
        view.push(parent_row.clone());
        view.extend(kids.iter().cloned());
        let view_roots = [TreeRoot {
            id: parent_row.id.clone(),
            owner: parent_row.owner.clone(),
        }];
        let target = Destination {
            owner: command.destination.owner.clone(),
            parent: Parent::Explicit(parent.clone()),
        };
        let id = ids[position].clone();
        let step = match row_members {
            ClonedMembers::Folder { title } => CloneStep::Folder(plan_folder(
                &view,
                &view_roots,
                &CreateFolder {
                    title: title.clone(),
                    destination: target,
                    index,
                },
                id,
            )?),
            ClonedMembers::Bookmark(bookmark) => {
                let mut single = bookmark.appended_to(&target.owner, &parent);
                single.index = index;
                CloneStep::Bookmark(plan_bookmark(&view, &view_roots, &single, id)?)
            }
        };
        let node = match &step {
            CloneStep::Folder(plan) => plan,
            CloneStep::Bookmark(plan) => &plan.node,
        };
        // The view of the parent follows the plan: neighbors moved and
        // reranked, the new row inserted.
        let (_, kids) = views.get_mut(&parent).ok_or(Rejection::InvalidState)?;
        for moved in &node.neighbors {
            if let Some(kid) = kids.iter_mut().find(|k| k.id == moved.id) {
                kid.index = moved.index;
                if let Some(rank) = &moved.rank {
                    kid.rank =
                        Some(StoredRank::new(rank.clone(), 1).map_err(|_| Rejection::InvalidRank)?);
                }
            }
        }
        let new_row = TreeRow {
            id: node.id.clone(),
            parent: Some(parent.clone()),
            folder: matches!(step, CloneStep::Folder(_)),
            owner: node.owner.clone(),
            index: node.index,
            rank: Some(StoredRank::new(node.rank.clone(), 0).map_err(|_| Rejection::InvalidRank)?),
        };
        kids.push(new_row.clone());
        if new_row.folder {
            views.insert(
                new_row.id.clone(),
                (
                    TreeRow {
                        parent: None,
                        ..new_row
                    },
                    Vec::new(),
                ),
            );
        }
        steps.push(step);
    }
    Ok(steps)
}
