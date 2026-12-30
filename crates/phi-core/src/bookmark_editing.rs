//! Content patches preserve untouched data and distinguish sync from local edits.
use super::{
    creation::{ExtraPane, LocalAsset, StoredPane, UrlInput, resolve_extra_panes},
    movement::Owner,
};
use crate::{
    commands::{EmptyTitle, Rejection},
    ids::LocalTabId,
    row_icons::{self, RowIcons},
    text,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum Patch<T> {
    #[default]
    Keep,
    Clear,
    Set(T),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditBookmark {
    pub id: LocalTabId,
    pub owner: Owner,
    pub title: Option<String>,
    pub url: Option<UrlInput>,
    pub empty_title: EmptyTitle,
    pub secondary_url: Patch<UrlInput>,
    pub secondary_title: Patch<String>,
    pub layout: Patch<String>,
    pub icon: Option<String>,
    pub assets: [Patch<LocalAsset>; 2],
    /// Panes 3 and 4 (wider splits, changed after M4 by the owner's decision
    /// of 2026-11-18; the design is the implementer's): `Keep`, `Clear`, or
    /// `Set` one or two panes, which replace the stored ones. Clearing the
    /// second pane clears them and dominates; a set needs a second pane after
    /// the patch.
    pub extra_panes: Patch<Vec<ExtraPane>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Content {
    pub title: String,
    pub url: String,
    pub secondary_url: Option<String>,
    pub secondary_title: Option<String>,
    pub layout: Option<String>,
    /// The row's `icon` column (`row_icons`).
    pub icon: String,
    pub assets: [Option<LocalAsset>; 2],
    /// Panes 3 and 4, in order; empty without them.
    pub extra_panes: Vec<StoredPane>,
}

pub struct Target<'a> {
    pub owner: &'a Owner,
    pub folder: bool,
    pub protected_root: bool,
    pub content: &'a Content,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyncChanges {
    pub title: bool,
    pub url: bool,
    pub secondary_url: bool,
    pub secondary_title: bool,
    /// Panes 3 and 4 as the wire carries them (`split_extra_panes`, Mac
    /// `461fd42d`; wider splits slice 6): only with a second pane.
    pub extra_panes: bool,
    /// The split layout as the wire carries it (`split_layout`): `""` for side
    /// by side and for a bookmark without a second pane. Not a content edit.
    pub layout: bool,
}
impl SyncChanges {
    pub fn any(self) -> bool {
        self.content() || self.layout
    }
    /// A change of the bookmark's content, which moves its content edit date
    /// (the layout alone does not, as on the Mac).
    pub fn content(self) -> bool {
        self.title || self.url || self.secondary_url || self.secondary_title || self.extra_panes
    }
}
impl Content {
    /// The pages of a bookmark, in pane order.
    fn pages(&self) -> Vec<&str> {
        std::iter::once(self.url.as_str())
            .chain(self.secondary_url.as_deref())
            .chain(self.extra_panes.iter().map(|pane| pane.url.as_str()))
            .collect()
    }
}
/// The panes and layout that a bookmark's content puts on the wire.
fn wire_split(content: &Content) -> (&[crate::bookmarks::creation::StoredPane], &str) {
    if content.secondary_url.is_some() {
        (
            &content.extra_panes,
            crate::split_wire::wire_layout(content.layout.as_deref()),
        )
    } else {
        (&[], "")
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditPlan {
    pub content: Content,
    pub sync_changes: SyncChanges,
    pub assets_changed: [bool; 2],
}

fn string_equal(left: &Option<String>, right: &Option<String>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => text::content_equal(a, b),
        _ => false,
    }
}

fn update_string(value: &mut Option<String>, patch: &Patch<String>, empty_is_none: bool) {
    let next = match patch {
        Patch::Keep => return,
        Patch::Clear => None,
        Patch::Set(value) if empty_is_none && value.is_empty() => None,
        Patch::Set(value) => Some(value.clone()),
    };
    if !string_equal(value, &next) {
        *value = next;
    }
}

pub fn plan_edit(
    command: &EditBookmark,
    target: Target<'_>,
) -> Result<Option<EditPlan>, Rejection> {
    if &command.owner != target.owner {
        return Err(Rejection::WrongOwner);
    }
    if target.protected_root {
        return Err(Rejection::ProtectedRoot);
    }
    let old = target.content;
    let mut next = old.clone();
    if let Some(url) = &command.url {
        next.url = url.resolve()?;
    }
    if let Some(title) = &command.title {
        let title = if title.is_empty() && command.empty_title == EmptyTitle::UseUrl {
            &next.url
        } else {
            title
        };
        if !text::content_equal(title, &next.title) {
            next.title = title.clone();
        }
    }
    match &command.secondary_url {
        Patch::Keep => {}
        Patch::Clear => next.secondary_url = None,
        Patch::Set(url) => next.secondary_url = Some(url.resolve()?),
    }
    if matches!(command.secondary_url, Patch::Clear) {
        // Clearing a pane is one grouped intent. It dominates its title/layout
        // and secondary-asset patches, including redundant clears on old rows.
        next.secondary_title = None;
        next.layout = None;
        next.assets[1] = None;
        // Panes 3 and 4 exist only with a second pane (wider splits).
        next.extra_panes.clear();
    } else {
        update_string(&mut next.secondary_title, &command.secondary_title, true);
        update_string(&mut next.layout, &command.layout, false);
        if matches!(command.layout, Patch::Set(_)) && next.secondary_url.is_none() {
            return Err(Rejection::InvalidState);
        }
        match &command.extra_panes {
            Patch::Keep => {}
            Patch::Clear => next.extra_panes.clear(),
            // A set names one or two panes; no panes is `Clear`.
            Patch::Set(panes) if panes.is_empty() => return Err(Rejection::InvalidState),
            Patch::Set(panes) => {
                next.extra_panes = resolve_extra_panes(panes, next.secondary_url.is_some())?;
            }
        }
    }
    if target.folder {
        if let Some(icon) = &command.icon {
            let icon = row_icons::with_first(&next.icon, icon);
            if !text::content_equal(&icon, &next.icon) {
                next.icon = icon.into_owned();
            }
        }
    } else if next.pages() != old.pages() {
        let icons = RowIcons::from_column(&old.icon);
        let following = icons.clone().following(&old.pages(), &next.pages());
        if following != icons {
            next.icon = following.to_column();
        }
    }
    for (pane, patch) in command.assets.iter().enumerate() {
        if pane == 1 && matches!(command.secondary_url, Patch::Clear) {
            continue;
        }
        match patch {
            Patch::Keep => {}
            Patch::Clear => next.assets[pane] = None,
            Patch::Set(asset) => {
                if pane == 1 && next.secondary_url.is_none() {
                    return Err(Rejection::InvalidAsset);
                }
                asset.validate()?;
                next.assets[pane] = Some(asset.clone());
            }
        }
    }
    if &next == old {
        return Ok(None);
    }
    // None and an empty optional string publish the same legacy empty value.
    // Cleaning up that local representation must not outvote another device.
    let sync_changes = SyncChanges {
        title: next.title != old.title,
        url: next.url != old.url,
        secondary_url: next.secondary_url.as_deref().unwrap_or("")
            != old.secondary_url.as_deref().unwrap_or(""),
        secondary_title: !text::content_equal(
            next.secondary_title.as_deref().unwrap_or(""),
            old.secondary_title.as_deref().unwrap_or(""),
        ),
        extra_panes: wire_split(&next).0 != wire_split(old).0,
        layout: wire_split(&next).1 != wire_split(old).1,
    };
    let assets_changed = [
        next.assets[0] != old.assets[0],
        next.assets[1] != old.assets[1],
    ];
    Ok(Some(EditPlan {
        content: next,
        sync_changes,
        assets_changed,
    }))
}
