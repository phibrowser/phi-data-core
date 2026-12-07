//! The import of a browser's bookmarks, one chunk at a time (M5,
//! 2026-11-17). A chunk is a pre-order list of new folders and bookmarks, each
//! naming its parent by ordinal or standing at the destination. Each row is
//! what `CreateFolder` or `CreateBookmark` creates for its members, so the
//! planners of those commands place every row; a row also carries the
//! browser it was imported from (`source`).
//!
//! Unlike the other batch commands, a chunk skips a bookmark whose URL the
//! creation check refuses and drops a second pane whose URL it refuses, and
//! reports both. Which rows those are follows from the request alone
//! (`ImportBookmarks::fates`), so a repeated request answers the same.
use super::{
    creation::{
        BookmarkPlan, CreateBookmark, CreateFolder, CreationPlan, SecondaryBookmark, UrlInput,
        plan_bookmark, plan_folder,
    },
    movement::{Destination, Parent, TreeRoot, TreeRow},
};
use crate::{
    commands::{EmptyTitle, Rejection},
    ids::LocalTabId,
    rank::StoredRank,
};
use std::collections::{BTreeMap, BTreeSet};

/// The most rows of one chunk, folders and bookmarks together: the bound of
/// the other bookmark batches, for the same reason (appended ranks grow).
pub const MAX_IMPORTED_ROWS: usize = 1_000;

/// The `source` values an imported row may carry: the legacy values of the
/// browsers that the Mac client imports from (1 Chromium, 2 Safari, 3 Arc).
/// 0, a row the user made in Phi, is what the creation commands write.
pub const IMPORTED_SOURCES: [i64; 3] = [1, 2, 3];

/// The members of an imported bookmark: those of `CreateBookmark` without the
/// destination, the index and the local assets, which an import does not
/// carry (the host backfills images afterwards).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedBookmark {
    pub url: UrlInput,
    pub title: Option<String>,
    pub empty_title: EmptyTitle,
    pub secondary: Option<SecondaryBookmark>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImportedMembers {
    Folder { title: String },
    Bookmark(ImportedBookmark),
}

/// One row of a chunk. `parent` is the ordinal of an earlier folder of the
/// chunk; absent, the row stands at the destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedRow {
    pub parent: Option<u32>,
    pub members: ImportedMembers,
    pub source: i64,
}

/// Imports `rows` under `destination`. The rows are in pre-order: a row's
/// parent is a folder on the path of the row before it. The rows at the
/// destination follow each other from `index` (absence appends); a folder's
/// rows are appended to it in list order. The new rows' IDs follow the
/// ordinals, so the request alone fixes them, and a later chunk can name a
/// folder of an earlier one as its destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportBookmarks {
    pub rows: Vec<ImportedRow>,
    pub destination: Destination,
    pub index: Option<i64>,
}

/// What became of one row. A skipped row has no row in the store; its planned
/// ID is never used.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RowFate {
    /// A bookmark whose URL the creation check refuses.
    pub skipped: bool,
    /// A bookmark kept without the second pane whose URL the check refuses.
    pub second_pane_dropped: bool,
}

impl ImportBookmarks {
    /// The fate of each row, from the request alone.
    pub fn fates(&self) -> Vec<RowFate> {
        self.rows
            .iter()
            .map(|row| match &row.members {
                ImportedMembers::Folder { .. } => RowFate::default(),
                ImportedMembers::Bookmark(bookmark) => {
                    if bookmark.url.resolve().is_err() {
                        RowFate {
                            skipped: true,
                            second_pane_dropped: false,
                        }
                    } else {
                        RowFate {
                            skipped: false,
                            second_pane_dropped: bookmark
                                .secondary
                                .as_ref()
                                .is_some_and(|secondary| secondary.url.resolve().is_err()),
                        }
                    }
                }
            })
            .collect()
    }

    /// The checks of the request alone: the bound, the sources and the
    /// pre-order of the parent ordinals.
    pub fn check(&self) -> Result<(), Rejection> {
        if self.rows.is_empty() || self.rows.len() > MAX_IMPORTED_ROWS {
            return Err(Rejection::InvalidState);
        }
        // The folders on the path of the row before.
        let mut path: Vec<usize> = Vec::new();
        for (ordinal, row) in self.rows.iter().enumerate() {
            if !IMPORTED_SOURCES.contains(&row.source) {
                return Err(Rejection::InvalidState);
            }
            match row.parent {
                None => path.clear(),
                Some(parent) => {
                    let parent = parent as usize;
                    while path.last().is_some_and(|open| *open != parent) {
                        path.pop();
                    }
                    if path.is_empty() {
                        return Err(Rejection::InvalidState);
                    }
                }
            }
            if matches!(row.members, ImportedMembers::Folder { .. }) {
                path.push(ordinal);
            }
        }
        Ok(())
    }

    /// The `CreateBookmark` of a kept bookmark: its members, a dropped second
    /// pane left out, no assets.
    fn single(
        bookmark: &ImportedBookmark,
        fate: RowFate,
        destination: Destination,
        index: Option<i64>,
    ) -> CreateBookmark {
        CreateBookmark {
            url: bookmark.url.clone(),
            title: bookmark.title.clone(),
            empty_title: bookmark.empty_title,
            secondary: if fate.second_pane_dropped {
                None
            } else {
                bookmark.secondary.clone()
            },
            // An import stays a pair at most (wider splits): browser imports
            // write no panes after the second.
            extra_panes: Vec::new(),
            assets: [None, None],
            destination,
            index,
        }
    }
}

/// One new row, planned as its single command plans it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImportStep {
    Folder(CreationPlan),
    Bookmark(BookmarkPlan),
}
impl ImportStep {
    pub fn id(&self) -> &LocalTabId {
        &self.node().id
    }
    pub fn node(&self) -> &CreationPlan {
        match self {
            Self::Folder(plan) => plan,
            Self::Bookmark(plan) => &plan.node,
        }
    }
}

/// Plans the rows of `command` that are not skipped, in list order, with the
/// ordinal of each. `ids` holds one ID for each row, skipped or not. Each row
/// is planned by `plan_folder` or `plan_bookmark` as its single command,
/// against a view that holds the row's parent as a root with that parent's
/// current children: the destination's children, or the rows already planned
/// under a new folder. An insertion's placement depends only on those, and the
/// view keeps a large destination cheap; a witness compares the plans with the
/// single commands planned against the whole tree.
pub fn plan_import(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    command: &ImportBookmarks,
    ids: &[LocalTabId],
) -> Result<Vec<(usize, ImportStep)>, Rejection> {
    command.check()?;
    let count = command.rows.len();
    if ids.len() != count {
        return Err(Rejection::InvalidState);
    }
    let taken: BTreeSet<&LocalTabId> = rows.iter().map(|r| &r.id).collect();
    let mut new_ids = BTreeSet::new();
    for id in ids {
        if taken.contains(id) || !new_ids.insert(id) {
            return Err(Rejection::InvalidState);
        }
    }
    let destination_id = match &command.destination.parent {
        Parent::UseRoot => roots
            .iter()
            .find(|r| r.owner == command.destination.owner)
            .ok_or(Rejection::InvalidParent)?
            .id
            .clone(),
        Parent::Explicit(id) => id.clone(),
    };
    let destination = rows
        .iter()
        .find(|r| r.id == destination_id)
        .ok_or(Rejection::InvalidParent)?;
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
            rows.iter()
                .filter(|r| r.parent.as_ref() == Some(&destination_id))
                .cloned()
                .collect(),
        ),
    );
    let fates = command.fates();
    let mut steps: Vec<(usize, ImportStep)> = Vec::with_capacity(count);
    let mut placed_roots: i64 = 0;
    for (ordinal, row) in command.rows.iter().enumerate() {
        if fates[ordinal].skipped {
            continue;
        }
        let (parent, index) = match row.parent {
            Some(parent) => (ids[parent as usize].clone(), None),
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
        let id = ids[ordinal].clone();
        let step = match &row.members {
            ImportedMembers::Folder { title } => ImportStep::Folder(plan_folder(
                &view,
                &view_roots,
                &CreateFolder {
                    title: title.clone(),
                    destination: target,
                    index,
                },
                id,
            )?),
            ImportedMembers::Bookmark(bookmark) => ImportStep::Bookmark(plan_bookmark(
                &view,
                &view_roots,
                &ImportBookmarks::single(bookmark, fates[ordinal], target, index),
                id,
            )?),
        };
        let node = step.node();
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
            folder: matches!(step, ImportStep::Folder(_)),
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
        steps.push((ordinal, step));
    }
    Ok(steps)
}
