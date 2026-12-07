//! New local bookmarks/folders: explicit URL input and atomic placement.
use super::movement::{self, Destination, Owner, Parent, Placement, TreeRoot, TreeRow};
use crate::{
    commands::{EmptyTitle, Rejection},
    ids::LocalTabId,
    rank::{self, RankedItem, StoredRank},
};

pub const FOLDER_URL: &str = "https://bookmark.phi/folder";
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateFolder {
    pub title: String,
    pub destination: Destination,
    pub index: Option<i64>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UrlInput {
    UserText(String),
    Serialized(String),
}
impl UrlInput {
    pub fn resolve(&self) -> Result<String, Rejection> {
        match self {
            Self::UserText(raw) => {
                crate::url_input::legacy_mac_input(Some(raw)).ok_or(Rejection::InvalidUrl)
            }
            Self::Serialized(raw) => crate::url_input::is_serialized(raw)
                .then(|| raw.clone())
                .ok_or(Rejection::InvalidUrl),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalAsset {
    Encoded(Vec<u8>),
    Bgra {
        bytes: Vec<u8>,
        width: u32,
        height: u32,
    },
}
impl LocalAsset {
    pub fn validate(&self) -> Result<(), Rejection> {
        if let Self::Bgra {
            bytes,
            width,
            height,
        } = self
        {
            let size = u64::from(*width)
                .checked_mul(u64::from(*height))
                .and_then(|n| n.checked_mul(4));
            if size != Some(bytes.len() as u64) {
                return Err(Rejection::InvalidAsset);
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecondaryBookmark {
    pub url: UrlInput,
    pub title: Option<String>,
    pub layout: Option<String>,
}
/// Pane 3 or 4 of a split bookmark (wider splits, changed after M4 by the
/// owner's decision of 2026-11-18; the design is the implementer's): a URL,
/// resolved as the second pane's URL is, and an optional title, where an
/// empty title is none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtraPane {
    pub url: UrlInput,
    pub title: Option<String>,
}
/// A stored pane 3 or 4: the resolved URL and a nonempty title or none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredPane {
    pub url: String,
    pub title: Option<String>,
}
/// The panes after the second that a split bookmark can hold: panes 3 and 4.
pub const MAX_EXTRA_PANES: usize = 2;
/// Resolves panes 3 and 4 of a bookmark that has (`second`) or lacks a second
/// pane. They exist only with a second pane, at most two, pane 4 only after
/// pane 3 (the list's order); more panes or panes without a second pane are
/// `InvalidState`, as a layout without a second pane is in `EditBookmark`.
/// Each URL resolves as the second pane's does, so a URL that the creation
/// check refuses is `InvalidUrl`; an empty title is stored as none.
pub fn resolve_extra_panes(
    panes: &[ExtraPane],
    second: bool,
) -> Result<Vec<StoredPane>, Rejection> {
    if panes.len() > MAX_EXTRA_PANES || (!panes.is_empty() && !second) {
        return Err(Rejection::InvalidState);
    }
    panes
        .iter()
        .map(|pane| {
            Ok(StoredPane {
                url: pane.url.resolve()?,
                title: pane.title.clone().filter(|title| !title.is_empty()),
            })
        })
        .collect()
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateBookmark {
    pub url: UrlInput,
    pub title: Option<String>,
    pub empty_title: EmptyTitle,
    pub secondary: Option<SecondaryBookmark>,
    /// Panes 3 and 4 of a split bookmark, in order; empty for a bookmark of
    /// one or two panes.
    pub extra_panes: Vec<ExtraPane>,
    /// Opaque encoded bytes or checked BGRA. These are local-only, never wire content.
    pub assets: [Option<LocalAsset>; 2],
    pub destination: Destination,
    pub index: Option<i64>,
}
/// A bookmark of `CreateFolderWithBookmarks`: the members of `CreateBookmark`
/// without its destination and index, which the new folder fixes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FolderBookmark {
    pub url: UrlInput,
    pub title: Option<String>,
    pub empty_title: EmptyTitle,
    pub secondary: Option<SecondaryBookmark>,
    /// Panes 3 and 4, as `CreateBookmark` has them.
    pub extra_panes: Vec<ExtraPane>,
    /// Opaque encoded bytes or checked BGRA. These are local-only, never wire content.
    pub assets: [Option<LocalAsset>; 2],
}
impl FolderBookmark {
    /// The `CreateBookmark` that appends this bookmark to `folder` of `owner`.
    pub fn appended_to(&self, owner: &Owner, folder: &LocalTabId) -> CreateBookmark {
        CreateBookmark {
            url: self.url.clone(),
            title: self.title.clone(),
            empty_title: self.empty_title,
            secondary: self.secondary.clone(),
            extra_panes: self.extra_panes.clone(),
            assets: self.assets.clone(),
            destination: Destination {
                owner: owner.clone(),
                parent: Parent::Explicit(folder.clone()),
            },
            index: None,
        }
    }
}
/// A new folder and the bookmarks in it, created together: the folder as
/// `CreateFolder` creates it, then each bookmark, in order, as the
/// `CreateBookmark` that appends it to the folder creates it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateFolderWithBookmarks {
    pub folder: CreateFolder,
    pub bookmarks: Vec<FolderBookmark>,
}
/// The most bookmarks of one `CreateFolderWithBookmarks`. Each bookmark is
/// placed as `CreateBookmark` appends it, and an append ranks after the last
/// sibling, which makes the rank about one character longer every six
/// appends; at this bound the last rank has about 170 characters. No bound of
/// the Store's bookmark commands existed to take over.
pub const MAX_FOLDER_BOOKMARKS: usize = 1_000;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FolderWithBookmarksPlan {
    pub folder: CreationPlan,
    pub bookmarks: Vec<BookmarkPlan>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BookmarkPlan {
    pub node: CreationPlan,
    pub url: String,
    pub secondary_url: Option<String>,
    pub secondary_title: Option<String>,
    pub layout: Option<String>,
    /// Panes 3 and 4, written to their columns.
    pub extra_panes: Vec<StoredPane>,
    pub assets: [Option<LocalAsset>; 2],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreationPlan {
    pub id: LocalTabId,
    pub title: String,
    pub parent: LocalTabId,
    pub owner: Owner,
    pub index: i64,
    pub rank: String,
    /// Missing legacy ranks are derived with stamp zero. A rewritten existing
    /// rank is an explicit ordering change and uses the command reservation.
    pub neighbors: Vec<Placement>,
}
pub fn plan_folder(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    command: &CreateFolder,
    id: LocalTabId,
) -> Result<CreationPlan, Rejection> {
    plan_position(
        rows,
        roots,
        &command.destination,
        command.index,
        &command.title,
        id,
    )
}

pub fn plan_bookmark(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    command: &CreateBookmark,
    id: LocalTabId,
) -> Result<BookmarkPlan, Rejection> {
    let url = command.url.resolve()?;
    let title = match command.title.as_deref() {
        Some(title) if !title.is_empty() || command.empty_title == EmptyTitle::Preserve => title,
        _ => &url,
    };
    let (secondary_url, secondary_title, layout) = match &command.secondary {
        None => (None, None, None),
        Some(secondary) => (
            Some(secondary.url.resolve()?),
            secondary.title.clone().filter(|s| !s.is_empty()),
            secondary.layout.clone(),
        ),
    };
    let extra_panes = resolve_extra_panes(&command.extra_panes, secondary_url.is_some())?;
    if secondary_url.is_none() && command.assets[1].is_some() {
        return Err(Rejection::InvalidAsset);
    }
    for asset in command.assets.iter().flatten() {
        asset.validate()?;
    }
    Ok(BookmarkPlan {
        node: plan_position(rows, roots, &command.destination, command.index, title, id)?,
        url,
        secondary_url,
        secondary_title,
        layout,
        extra_panes,
        assets: command.assets.clone(),
    })
}

/// `ids` are the folder's ID and then one ID for each bookmark, in order.
/// The folder is planned by `plan_folder` against the store's tree. Each
/// bookmark is planned by `plan_bookmark` as the `CreateBookmark` that appends
/// it to the folder after the bookmarks before it. The new folder holds
/// exactly those bookmarks, in order, each with the rank planned for it, so
/// that placement depends only on the folder, the rank of the bookmark before
/// it and their count: the plan sees the folder as a root with the previous
/// bookmark at index 0, and the bookmark's index is the count before it. This
/// keeps a large folder linear; a witness compares it with the plans of the
/// single commands against the whole tree.
pub fn plan_folder_with_bookmarks(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    command: &CreateFolderWithBookmarks,
    ids: &[LocalTabId],
) -> Result<FolderWithBookmarksPlan, Rejection> {
    if command.bookmarks.len() > MAX_FOLDER_BOOKMARKS || ids.len() != command.bookmarks.len() + 1 {
        return Err(Rejection::InvalidState);
    }
    let folder = plan_folder(rows, roots, &command.folder, ids[0].clone())?;
    let mut taken: std::collections::BTreeSet<&LocalTabId> = rows.iter().map(|r| &r.id).collect();
    for id in ids {
        if !taken.insert(id) {
            return Err(Rejection::InvalidState);
        }
    }
    let view_root = TreeRoot {
        id: folder.id.clone(),
        owner: folder.owner.clone(),
    };
    let folder_row = TreeRow {
        id: folder.id.clone(),
        parent: None,
        folder: true,
        owner: folder.owner.clone(),
        index: 0,
        rank: None,
    };
    let mut previous: Option<TreeRow> = None;
    let mut bookmarks = Vec::with_capacity(command.bookmarks.len());
    for (count, (bookmark, id)) in command.bookmarks.iter().zip(&ids[1..]).enumerate() {
        let mut view = vec![folder_row.clone()];
        view.extend(previous.take());
        let mut plan = plan_bookmark(
            &view,
            std::slice::from_ref(&view_root),
            &bookmark.appended_to(&folder.owner, &folder.id),
            id.clone(),
        )?;
        if !plan.node.neighbors.is_empty() {
            return Err(Rejection::InvalidState);
        }
        plan.node.index = i64::try_from(count).map_err(|_| Rejection::InvalidState)?;
        previous = Some(TreeRow {
            id: id.clone(),
            parent: Some(folder.id.clone()),
            folder: false,
            owner: folder.owner.clone(),
            index: 0,
            rank: Some(
                StoredRank::new(plan.node.rank.clone(), 0).map_err(|_| Rejection::InvalidRank)?,
            ),
        });
        bookmarks.push(plan);
    }
    Ok(FolderWithBookmarksPlan { folder, bookmarks })
}

fn plan_position(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    destination: &Destination,
    requested_index: Option<i64>,
    title: &str,
    id: LocalTabId,
) -> Result<CreationPlan, Rejection> {
    movement::validated_forest(rows, roots)?;
    if rows.iter().any(|row| row.id == id) {
        return Err(Rejection::InvalidState);
    }
    let parent = match &destination.parent {
        Parent::UseRoot => {
            &roots
                .iter()
                .find(|r| r.owner == destination.owner)
                .ok_or(Rejection::InvalidParent)?
                .id
        }
        Parent::Explicit(id) => id,
    };
    let parent = rows
        .iter()
        .find(|r| &r.id == parent)
        .ok_or(Rejection::InvalidParent)?;
    if !parent.folder {
        return Err(Rejection::InvalidParent);
    }
    if parent.owner != destination.owner {
        return Err(Rejection::WrongOwner);
    }
    let mut siblings: Vec<_> = rows
        .iter()
        .filter(|r| r.parent.as_ref() == Some(&parent.id))
        .collect();
    siblings.sort_by(|a, b| (a.index, &a.id).cmp(&(b.index, &b.id)));
    let insertion = requested_index.map_or(siblings.len(), |i| {
        usize::try_from(i.max(0))
            .unwrap_or(usize::MAX)
            .min(siblings.len())
    });
    let mut ranked = Vec::new();
    for row in &siblings {
        ranked.push(RankedItem {
            uuid: row.id.as_str().into(),
            rank: row
                .rank
                .as_ref()
                .map(|r| {
                    r.legal_value()
                        .map(str::to_owned)
                        .ok_or(Rejection::InvalidRank)
                })
                .transpose()?,
        });
    }
    ranked.insert(
        insertion,
        RankedItem {
            uuid: id.as_str().into(),
            rank: None,
        },
    );
    let assigned = rank::assign(&ranked).map_err(|_| Rejection::InvalidRank)?;
    let mut neighbors = Vec::new();
    for (old_index, row) in siblings.into_iter().enumerate() {
        let index = i64::try_from(old_index + usize::from(old_index >= insertion))
            .map_err(|_| Rejection::InvalidState)?;
        let previous = row.rank.as_ref().and_then(StoredRank::legal_value);
        let rank = assigned
            .get(row.id.as_str())
            .map(String::as_str)
            .or(previous);
        let changed = rank != previous;
        if index != row.index || changed {
            neighbors.push(Placement {
                id: row.id.clone(),
                parent: parent.id.clone(),
                owner: row.owner.clone(),
                index,
                rank: rank.map(str::to_owned),
                rank_changed: changed,
                rank_derived: row.rank.is_none(),
                location_changed: false,
                owner_changed: false,
                moved: false,
            });
        }
    }
    Ok(CreationPlan {
        title: title.to_owned(),
        rank: assigned
            .get(id.as_str())
            .ok_or(Rejection::InvalidRank)?
            .clone(),
        id,
        parent: parent.id.clone(),
        owner: parent.owner.clone(),
        index: i64::try_from(insertion).map_err(|_| Rejection::InvalidState)?,
        neighbors,
    })
}
