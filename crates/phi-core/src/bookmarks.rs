//! Structural checks for local bookmark commands, independent of persistence.
//!
//! This projection is not a storage model or a complete command validator. Build
//! it from one account's complete bookmark/folder snapshot and its Profile/Space
//! root references, inside the serialized transaction that will apply the command.
//! Rebuild after any tree change; a successful check cannot authorize a later or
//! asynchronous write. Ownership, ordering, stamps and publication are separate
//! command responsibilities. Corrupt trees require explicit repair, not implicit
//! reparenting or dropping rows during validation.

use std::collections::{BTreeMap, BTreeSet};

#[path = "bookmark_adoption.rs"]
pub mod adoption;
#[path = "bookmark_cloning.rs"]
pub mod cloning;
#[path = "bookmark_creation.rs"]
pub mod creation;
#[path = "bookmark_deletion.rs"]
pub mod deletion;
#[path = "bookmark_editing.rs"]
pub mod editing;
#[path = "bookmark_import.rs"]
pub mod import;
#[path = "bookmark_landing.rs"]
pub mod landing;
#[path = "bookmark_materialization.rs"]
pub mod materialization;
#[path = "bookmark_movement.rs"]
pub mod movement;
#[path = "bookmark_projection.rs"]
pub mod projection;
#[path = "bookmark_selection.rs"]
pub mod selection;
#[path = "bookmark_transfer.rs"]
pub mod transfer;

/// Local row identity, never a wire sync ID or a pin lineage ID.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LocalBookmarkId<'a>(pub &'a str);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Bookmark,
    Folder,
}

/// Only structural fields; pins and other tab kinds must not enter this view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Node<'a> {
    pub id: LocalBookmarkId<'a>,
    pub parent: Option<LocalBookmarkId<'a>>,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForestError<'a> {
    DuplicateNode(LocalBookmarkId<'a>),
    MissingRoot(LocalBookmarkId<'a>),
    RootIsBookmark(LocalBookmarkId<'a>),
    RootHasParent(LocalBookmarkId<'a>),
    UnrootedNode(LocalBookmarkId<'a>),
    MissingParent {
        node: LocalBookmarkId<'a>,
        parent: LocalBookmarkId<'a>,
    },
    ParentIsBookmark {
        node: LocalBookmarkId<'a>,
        parent: LocalBookmarkId<'a>,
    },
    Cycle(LocalBookmarkId<'a>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoveError {
    MissingNode,
    ProtectedRoot,
    MissingParent,
    ParentIsBookmark,
    WouldCreateCycle,
}

/// Immutable, structurally valid forest. Does not certify account or ownership
/// metadata, nor the state of any backing database after this view was built.
#[derive(Debug)]
pub struct BookmarkForest<'a> {
    nodes: BTreeMap<LocalBookmarkId<'a>, Node<'a>>,
    roots: BTreeSet<LocalBookmarkId<'a>>,
}

impl<'a> BookmarkForest<'a> {
    /// Require unique local IDs, folder roots with no parent, and a folder-only
    /// parent chain from every other node to a declared root. Duplicate root
    /// references are structurally harmless; owner uniqueness is checked elsewhere.
    /// Empty forests are valid when no roots have been created yet.
    ///
    /// Validation is iterative, O(n log n) time and O(n) memory. No caller-supplied
    /// depth can exhaust the call stack, and every disconnected cycle is rejected.
    pub fn new(
        nodes: impl IntoIterator<Item = Node<'a>>,
        roots: impl IntoIterator<Item = LocalBookmarkId<'a>>,
    ) -> Result<Self, ForestError<'a>> {
        let mut indexed = BTreeMap::new();
        for node in nodes {
            if indexed.insert(node.id, node).is_some() {
                return Err(ForestError::DuplicateNode(node.id));
            }
        }
        let roots: BTreeSet<_> = roots.into_iter().collect();
        for id in &roots {
            let root = indexed.get(id).ok_or(ForestError::MissingRoot(*id))?;
            if root.kind != Kind::Folder {
                return Err(ForestError::RootIsBookmark(*id));
            }
            if root.parent.is_some() {
                return Err(ForestError::RootHasParent(*id));
            }
        }
        for node in indexed.values() {
            if roots.contains(&node.id) {
                continue;
            }
            let parent = node.parent.ok_or(ForestError::UnrootedNode(node.id))?;
            let parent_node = indexed.get(&parent).ok_or(ForestError::MissingParent {
                node: node.id,
                parent,
            })?;
            if parent_node.kind != Kind::Folder {
                return Err(ForestError::ParentIsBookmark {
                    node: node.id,
                    parent,
                });
            }
        }

        // Memoize complete paths, so a deep tree is not walked once per leaf.
        let mut rooted = roots.clone();
        for id in indexed.keys() {
            let mut path = BTreeSet::new();
            let mut cursor = *id;
            while !rooted.contains(&cursor) {
                if !path.insert(cursor) {
                    return Err(ForestError::Cycle(cursor));
                }
                // Parent existence and folder kind were checked above.
                cursor = indexed[&cursor]
                    .parent
                    .ok_or(ForestError::UnrootedNode(cursor))?;
            }
            rooted.extend(path);
        }
        Ok(Self {
            nodes: indexed,
            roots,
        })
    }

    /// Check one reparent, including a same-parent reorder. The caller must first
    /// resolve an omitted destination to an existing root; this method never
    /// invents a root or falls back from an invalid explicit destination.
    ///
    /// Cross-root moves are structurally valid; the eventual command must retag
    /// the entire subtree's ownership in the same transaction. This method does
    /// not change IDs, nodes, stamps, ordering or any persistent state.
    pub fn validate_move(
        &self,
        node: LocalBookmarkId<'_>,
        parent: LocalBookmarkId<'_>,
    ) -> Result<(), MoveError> {
        if !self.nodes.contains_key(&node) {
            return Err(MoveError::MissingNode);
        }
        if self.roots.contains(&node) {
            return Err(MoveError::ProtectedRoot);
        }
        let destination = self.nodes.get(&parent).ok_or(MoveError::MissingParent)?;
        if destination.kind != Kind::Folder {
            return Err(MoveError::ParentIsBookmark);
        }
        let mut cursor = Some(destination.id);
        while let Some(id) = cursor {
            if id == node {
                return Err(MoveError::WouldCreateCycle);
            }
            // Construction established a finite chain terminating at a root.
            cursor = self.nodes[&id].parent;
        }
        Ok(())
    }
}
