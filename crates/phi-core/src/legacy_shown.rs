//! What a user sees of the Spaces, bookmarks, Pins and URL rules, as one
//! neutral value, and the comparison of two such values
//! (`docs/import-as-shown.md`, "Comparison of what is shown").
//!
//! An import of a legacy store must show exactly what the legacy client
//! showed. Two values of [`Shown`] are compared: one computed from the sealed
//! legacy export with the legacy client's own selection rules
//! ([`export::from_export`]), and one read from the built store through the
//! Store's ordinary read path (`phi_store::migration_shown`). The first side
//! shares no code with the import's planner or normalization, so a wrong
//! mapping, a wrong read and a wrong normalization are all found.
//!
//! The value holds what a surface draws: displayed titles, addresses, icons,
//! the order, the folder structure, the cells of the Pin grid and the rules of
//! the rules editor. Row identities are kept only as handles for debugging and
//! never take part in a comparison, because the user cannot see them. Space and
//! Profile identities are part of the value: a window, its restore record and
//! Chromium's Profile directory name them, so an import has to keep them.
//!
//! The rules that turn stored values into shown ones and that both sides share
//! are the host's rules after its read (the Pin grid, the split layout, the
//! enabled state of a rule): they are in this file. The legacy store's
//! selection rules are in [`export`].
use std::collections::BTreeMap;

#[path = "legacy_shown_compare.rs"]
pub mod compare;
#[path = "legacy_shown_export.rs"]
pub mod export;

#[cfg(test)]
#[path = "legacy_shown_tests.rs"]
mod tests;

pub use compare::{Differences, Kind, Surface, compare};

/// `LocalStore.defaultSpaceId`: the legacy ID of the default Space, the core's
/// `SpaceRef::Default`.
pub const DEFAULT_SPACE: &str = "default-space";
/// `SpaceManager.incognitoSpaceIdPrefix`: a Space whose ID starts with it is
/// an Incognito Space and never part of the strip. The bare prefix is also the
/// generic Incognito rule target.
pub const INCOGNITO_PREFIX: &str = "space.incognito";
/// `LocalStore.kioskURLRuleTargetId`: the Kiosk rule target.
pub const KIOSK_TARGET: &str = "__phi_kiosk__";
/// The most members of one listed split that are read. No writer stores more
/// than four; the bound keeps a damaged list from costing quadratic time.
pub const MAX_LISTED_MEMBERS: usize = 4096;

/// Everything that the compared surfaces show.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Shown {
    /// The Space strip in its order, without Incognito and hidden Spaces.
    pub spaces: Vec<Space>,
    /// The bookmark tree of each Space of the strip, by Space ID. A Space
    /// whose tree is empty has an empty tree.
    pub trees: BTreeMap<String, Tree>,
    /// The Pin scope that decides which collections are shown.
    pub pin_scope: PinScope,
    /// The Pin grid of each collection that a window of the strip shows: one
    /// for the App scope, one per Profile of the strip for the Profile
    /// scope, one per Space of the strip for the Space scope.
    pub pins: BTreeMap<PinOwner, Vec<Cell>>,
    /// The live URL rules by target ID (a Space ID, [`DEFAULT_SPACE`],
    /// [`KIOSK_TARGET`], [`INCOGNITO_PREFIX`] or any other stored target).
    pub rules: BTreeMap<String, RuleGroup>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Space {
    pub id: String,
    /// The Profile that the Space belongs to, as the strip shows it.
    pub profile: String,
    pub name: String,
    pub color_hex: String,
    pub icon_name: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PinScope {
    App,
    /// The legacy client's fallback for an absent or unknown scope.
    #[default]
    Profile,
    Space,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PinOwner {
    App,
    Profile(String),
    Space { profile: String, space: String },
}

/// The owners whose collections a window of `spaces` shows under `scope`, in
/// a deterministic order: every Space of the strip has a window.
pub fn pin_owners(scope: PinScope, spaces: &[Space]) -> Vec<PinOwner> {
    let mut owners: Vec<PinOwner> = match scope {
        PinScope::App => vec![PinOwner::App],
        PinScope::Profile => spaces
            .iter()
            .map(|s| PinOwner::Profile(s.profile.clone()))
            .collect(),
        PinScope::Space => spaces
            .iter()
            .map(|s| PinOwner::Space {
                profile: s.profile.clone(),
                space: s.id.clone(),
            })
            .collect(),
    };
    owners.sort();
    owners.dedup();
    owners
}

/// A bookmark tree as an arena, so that neither its construction nor its
/// drop recurses: a chain of folders can be thousands of rows deep.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Tree {
    pub nodes: Vec<Node>,
    /// The top level of the tree in its order: the root's children and the
    /// other rows that the list shows at the top.
    pub top: Vec<usize>,
}

impl Tree {
    /// Every node in display order (depth first), with its depth.
    pub fn walk(&self) -> Vec<(usize, usize)> {
        let mut out = Vec::with_capacity(self.nodes.len());
        let mut stack: Vec<(usize, usize)> = self.top.iter().rev().map(|&i| (i, 0)).collect();
        while let Some((index, depth)) = stack.pop() {
            out.push((index, depth));
            stack.extend(
                self.nodes[index]
                    .children
                    .iter()
                    .rev()
                    .map(|&c| (c, depth + 1)),
            );
        }
        out
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Node {
    /// The row's ID, for debugging only.
    pub handle: String,
    pub item: Item,
    /// Indices into the tree's nodes, in order. Always empty for a bookmark.
    pub children: Vec<usize>,
}

/// One row of a bookmark list as it is drawn.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Item {
    Folder {
        /// The override title when it is not empty, else the title.
        title: String,
        /// The folder icon's stored name.
        icon: String,
    },
    Bookmark {
        /// The override title when it is not empty, else the title.
        title: String,
        url: String,
        favicon: Option<[u8; 32]>,
        split: Option<SplitPanes>,
    },
}

impl Item {
    pub fn is_folder(&self) -> bool {
        matches!(self, Self::Folder { .. })
    }
}

/// The panes after the first of a split bookmark.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SplitPanes {
    pub second_url: String,
    pub second_title: Option<String>,
    /// Panes 3 and later: address and title.
    pub extra: Vec<(String, Option<String>)>,
    pub layout: Layout,
}

/// The layout of a split as the host opens it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Layout {
    Vertical,
    Horizontal,
}

impl Layout {
    /// `SplitLayout(rawValue:) ?? .vertical`: a stored value that the host
    /// does not know opens side by side.
    pub fn shown(raw: Option<&str>) -> Self {
        match raw {
            Some("horizontal") => Self::Horizontal,
            _ => Self::Vertical,
        }
    }
}

/// The text of a title as a surface draws it: the override when it is not
/// empty.
pub fn displayed_title(title: &str, override_title: Option<&str>) -> String {
    match override_title {
        Some(text) if !text.is_empty() => text.to_owned(),
        _ => title.to_owned(),
    }
}

/// One cell of the Pin grid.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Cell {
    Single(Pin),
    Split { members: Vec<Pin>, layout: Layout },
}

impl Cell {
    pub fn is_split(&self) -> bool {
        matches!(self, Self::Split { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pin {
    /// The row's ID, for debugging only.
    pub handle: String,
    /// A Pin shows its title, never an override title.
    pub title: String,
    pub url: String,
    /// The custom icon's name; `None` when the Pin has none.
    pub icon: Option<String>,
    pub favicon: Option<[u8; 32]>,
}

impl Pin {
    fn content(&self) -> (&str, &str, Option<&str>, Option<&[u8; 32]>) {
        (
            &self.title,
            &self.url,
            self.icon.as_deref(),
            self.favicon.as_ref(),
        )
    }
}

/// One Pin of a collection in its order, with what the grid reads to group it.
#[derive(Clone, Debug)]
pub struct GridPin {
    /// The ID that the grid matches links against.
    pub id: String,
    /// The stored pair partner's ID.
    pub partner: Option<String>,
    /// The stored member list of a split of three or four.
    pub listed: Vec<String>,
    /// The stored layout.
    pub layout: Option<String>,
    pub pin: Pin,
}

/// The cells of the Pin grid of one collection, as the sidebar and the
/// Library card group the persisted Pins (`PinnedTabViewController`,
/// `buildTabSectionEntries`, without live splits): a member list of this Pin
/// or of the first Pin that names it decides the members, else a pair link
/// in either direction; a group of fewer than two Pins that are still free
/// is no group. The layout is the first member's whose own link or list is
/// set (`pinnedSplitLayout`).
pub fn cells(pins: Vec<GridPin>) -> Vec<Cell> {
    use std::collections::{BTreeSet, HashMap, HashSet};
    // Each link is mirrored, the first writer of a key wins for the mirror.
    let mut partner_of: HashMap<&str, &str> = HashMap::new();
    for pin in &pins {
        if let Some(partner) = pin.partner.as_deref().filter(|p| !p.is_empty()) {
            partner_of.insert(&pin.id, partner);
            partner_of.entry(partner).or_insert(&pin.id);
        }
    }
    let mut listing: HashMap<&str, usize> = HashMap::new();
    for (index, pin) in pins.iter().enumerate() {
        for member in &pin.listed {
            listing.entry(member.as_str()).or_insert(index);
        }
    }
    let mut by_id: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, pin) in pins.iter().enumerate() {
        by_id.entry(pin.id.as_str()).or_default().push(index);
    }
    let mut consumed: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    for pin in &pins {
        if consumed.contains(pin.id.as_str()) {
            continue;
        }
        let listed: &[String] = if pin.listed.is_empty() {
            listing
                .get(pin.id.as_str())
                .map_or(&[][..], |&i| &pins[i].listed)
        } else {
            &pin.listed
        };
        let mut wanted: BTreeSet<&str> = listed.iter().map(String::as_str).collect();
        if wanted.is_empty()
            && let Some(partner) = partner_of.get(pin.id.as_str())
        {
            wanted = [pin.id.as_str(), partner].into_iter().collect();
        }
        let mut members: Vec<usize> = wanted
            .iter()
            .flat_map(|id| by_id.get(id).into_iter().flatten().copied())
            .filter(|&i| !consumed.contains(pins[i].id.as_str()))
            .collect();
        members.sort_unstable();
        if members.len() >= 2 {
            let layout = members
                .iter()
                .find_map(|&i| {
                    let first = by_id[pins[i].id.as_str()][0];
                    let linked = pins[first]
                        .partner
                        .as_deref()
                        .is_some_and(|p| !p.is_empty())
                        || !pins[first].listed.is_empty();
                    linked.then(|| Layout::shown(pins[first].layout.as_deref()))
                })
                .unwrap_or(Layout::Vertical);
            for &i in &members {
                consumed.insert(pins[i].id.as_str());
            }
            out.push(Cell::Split {
                members: members.iter().map(|&i| pins[i].pin.clone()).collect(),
                layout,
            });
        } else {
            out.push(Cell::Single(pin.pin.clone()));
        }
        consumed.insert(pin.id.as_str());
    }
    out
}

/// The rules of one target as the rules editor lists them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RuleGroup {
    /// Whether the target is live, so that the rules route; otherwise the
    /// editor shows the target as unavailable.
    pub enabled: bool,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rule {
    /// The rule's ID, for debugging only.
    pub handle: String,
    pub host: String,
    pub path_prefix: Option<String>,
    pub ask: bool,
}

/// `SpaceManager.isLiveURLRuleTarget`: the generic Incognito target, the
/// Kiosk target and any Space of the strip route; any other target, a stale
/// runtime Incognito Space included, does not.
pub fn rule_target_live(target: &str, spaces: &[Space]) -> bool {
    target == INCOGNITO_PREFIX
        || target == KIOSK_TARGET
        || (!target.starts_with(INCOGNITO_PREFIX) && spaces.iter().any(|s| s.id == target))
}

/// The SHA-256 of an image's bytes; an absent or empty image is none.
pub fn image_digest(bytes: Option<&[u8]>) -> Option<[u8; 32]> {
    bytes
        .filter(|b| !b.is_empty())
        .map(crate::legacy_export::sha256)
}
