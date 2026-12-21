//! What the legacy Mac client showed, computed from a decoded legacy export
//! with the client's own selection rules (release 2.22.0). It reads the
//! records as they are and never refuses: a store that the import would
//! refuse or normalize still has an answer, the one the client drew.
//!
//! The rules, with the client's sources:
//!
//! - Spaces (`LocalStore.getAllSpaces`, `SpaceManager.handleSpacesUpdate`):
//!   every Space row, ordered by (sort order, Profile ID, creation date),
//!   without Incognito IDs and without the Spaces that the account's Space
//!   sync table holds hidden (resolved through the Space mapping, the
//!   smallest local ID for a sync ID that several name). No Profile row is
//!   needed. Agent Spaces are moved after the user Spaces by the host after
//!   its read on both sides, so neither side moves them here.
//! - Bookmarks (`LocalStore.bookmarksPublisher`,
//!   `BookmarkManager.mappedModels`): a window of Profile P and Space S lists
//!   the bookmarks and folders whose Profile relationship (not the Profile ID
//!   column) is P and whose Space ID is S, fetched by creation date, then
//!   sorted by (parent ID, index) with the parent ID of a row outside the
//!   list as a sentinel. The first parentless folder is the root. A row is at
//!   the top when its parent is the root, is outside the list or is none; it
//!   is inside its parent when that is a folder of the list, and nowhere
//!   (hidden with its subtree) when the parent is a bookmark of the list.
//!   Rows are matched by GUID, so of two rows with one GUID the later one's
//!   content is drawn at each place and takes the children of both.
//! - Pins (`LocalStore.pinnedTabs`, `BrowserState.dedupedPinnedRuntimeTabs`,
//!   the grid rule of [`super::cells`]): the stored scope, Profile scope when
//!   absent or unknown; a collection is the Pins whose Profile ID or Profile
//!   relationship is the owner's Profile and whose Space is the owner's (none
//!   for the Profile scope), or with neither for the App scope, ordered by
//!   (index, GUID); a second Pin with a non-empty GUID that is already listed
//!   is dropped. Dormancy, parent and lineage are not read.
//! - URL rules (`LocalStore.readableURLRules`,
//!   `SpaceManager.displayOrderedRules`, `isLiveURLRuleTarget`): every rule
//!   without a deletion date, grouped by target, ordered by (sort order, sync
//!   ID or ID); a group routes when its target is live.
//!
//! Strings that the client matches with Swift's `String` (GUIDs, parent IDs,
//! Pin links) are compared in Unicode canonical form, as Swift compares
//! them; strings that the store sorts (Profile IDs of Spaces, Pin GUIDs) are
//! compared by their bytes.
//!
//! Where the client's own order is undefined (two rows with one creation
//! date in one sibling place, two Spaces with one creation date), the export
//! order decides. The launch-time repairs of the client (duplicate Pin rows,
//! the reclaim of a second bookmark root when a window opens on a Space
//! without a linked root) are not applied: the export is read after the
//! launch-time ones ran, and the comparison takes the list as drawn before a
//! window repairs it.
use super::*;
use crate::legacy_export::{
    Body, DefaultsDomain, MacDataSettings, MacProfile, MacSpace, MacTab, MacUrlRule, Record,
};
use std::collections::{HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

/// `BrowserDataSettingsModel.singletonId`.
pub const SETTINGS_ID: &str = "browser-data-settings";
/// The account defaults key of the Space sync table.
pub const SPACE_TABLE_KEY: &str = "sync.phiSpaces";
/// The account defaults key of the Space mapping (local ID to sync ID).
pub const SPACE_MAPPINGS_KEY: &str = "sync.spaceGlobalUuids";
/// `PhiSpaceSyncTable.currentFormatVersion`: an older table is discarded.
const SPACE_TABLE_FORMAT: i64 = 2;
/// The parent ID that `mappedModels` gives a row whose parent is outside the
/// list.
const UNRESOLVED_PARENT: &str = "\u{0}unresolved-parent";
const PIN: i64 = 1;
const BOOKMARK: i64 = 2;
const FOLDER: i64 = 3;

/// Swift's `String` identity: canonical equivalence.
fn canonical(text: &str) -> String {
    if text.is_ascii() {
        text.to_owned()
    } else {
        text.nfc().collect()
    }
}

fn date(bits: u64) -> f64 {
    f64::from_bits(bits)
}

struct Export<'r> {
    profiles: HashMap<&'r [u8], &'r MacProfile>,
    spaces: Vec<&'r MacSpace>,
    /// Every Tab row in export order, with its handle.
    tabs: Vec<(&'r [u8], &'r MacTab)>,
    rules: Vec<&'r MacUrlRule>,
    settings: Option<&'r MacDataSettings>,
    space_table: Option<&'r [u8]>,
    space_mappings: Option<&'r [u8]>,
}

impl<'r> Export<'r> {
    fn new(records: &'r [Record]) -> Self {
        let mut export = Export {
            profiles: HashMap::new(),
            spaces: Vec::new(),
            tabs: Vec::new(),
            rules: Vec::new(),
            settings: None,
            space_table: None,
            space_mappings: None,
        };
        // The export's own order (kind, then handle), whatever order the
        // caller holds: where the client's order falls back to the store's
        // fetch order, which no export carries, the export's order stands
        // for it, and the handle of a Tab sorts by its GUID first.
        let mut ordered: Vec<&'r Record> = records.iter().collect();
        ordered.sort_by(|a, b| (a.body.kind(), &a.handle).cmp(&(b.body.kind(), &b.handle)));
        for record in ordered {
            match &record.body {
                Body::MacProfile(p) => {
                    export.profiles.entry(&record.handle).or_insert(p);
                }
                Body::MacSpace(s) => export.spaces.push(s),
                Body::MacTab(t) => export.tabs.push((&record.handle, t)),
                Body::MacUrlRule(r) => export.rules.push(r),
                Body::MacDataSettings(s) => {
                    if s.id == SETTINGS_ID && export.settings.is_none() {
                        export.settings = Some(s);
                    }
                }
                Body::Default(d) if d.domain == DefaultsDomain::Account => {
                    let slot = match d.key.as_str() {
                        SPACE_TABLE_KEY => &mut export.space_table,
                        SPACE_MAPPINGS_KEY => &mut export.space_mappings,
                        _ => continue,
                    };
                    if slot.is_none() {
                        *slot = Some(&d.value);
                    }
                }
                _ => {}
            }
        }
        export
    }

    /// The Profile ID of a Tab's Profile relationship.
    fn related(&self, tab: &MacTab) -> Option<&'r str> {
        tab.profile
            .as_deref()
            .and_then(|h| self.profiles.get(h))
            .map(|p| p.profile_id.as_str())
    }
}

/// What the legacy client showed of the store in `records`. Total: it never
/// panics and terminates on any decoded export.
pub fn from_export(records: &[Record]) -> Shown {
    let export = Export::new(records);
    let hidden = hidden_spaces(export.space_table, export.space_mappings);
    let mut strip: Vec<&MacSpace> = export
        .spaces
        .iter()
        .copied()
        .filter(|s| !s.space_id.starts_with(INCOGNITO_PREFIX))
        .collect();
    strip.sort_by(|a, b| {
        a.sort_order
            .cmp(&b.sort_order)
            .then_with(|| a.profile_id.as_bytes().cmp(b.profile_id.as_bytes()))
            .then_with(|| date(a.created_date).total_cmp(&date(b.created_date)))
    });
    strip.retain(|s| !hidden.contains(&s.space_id));
    // The ID is unique in the store; of two in a damaged export the first
    // stands for both.
    let mut seen = HashSet::new();
    strip.retain(|s| seen.insert(s.space_id.as_str()));
    let spaces: Vec<Space> = strip
        .iter()
        .map(|s| Space {
            id: s.space_id.clone(),
            profile: s.profile_id.clone(),
            name: s.name.clone(),
            color_hex: s.color_hex.clone(),
            icon_name: s.icon_name.clone(),
        })
        .collect();

    // Bookmark lists by (relationship Profile ID, Space ID).
    let mut lists: HashMap<(&str, &str), Vec<Row<'_>>> = HashMap::new();
    for &(handle, tab) in &export.tabs {
        if !matches!(tab.kind, BOOKMARK | FOLDER) {
            continue;
        }
        if let (Some(profile), Some(space)) = (export.related(tab), tab.space_id.as_deref()) {
            lists
                .entry((profile, space))
                .or_default()
                .push((handle, tab));
        }
    }
    let trees = spaces
        .iter()
        .map(|s| {
            let rows = lists
                .get(&(s.profile.as_str(), s.id.as_str()))
                .map_or(&[][..], Vec::as_slice);
            (s.id.clone(), tree(rows))
        })
        .collect();

    let pin_scope = match export.settings.map(|s| s.pinned_tab_scope.as_str()) {
        Some("app") => PinScope::App,
        Some("space") => PinScope::Space,
        _ => PinScope::Profile,
    };
    let index = pin_index(&export);
    let pins = pin_owners(pin_scope, &spaces)
        .into_iter()
        .map(|owner| {
            let collection = collection(&index, &owner);
            (owner, cells(collection))
        })
        .collect();

    let mut groups: BTreeMap<String, Vec<&MacUrlRule>> = BTreeMap::new();
    for rule in &export.rules {
        if rule.deleted_date.is_none() {
            groups.entry(rule.space_id.clone()).or_default().push(rule);
        }
    }
    let rules = groups
        .into_iter()
        .map(|(target, mut members)| {
            members.sort_by(|a, b| {
                a.sort_order.cmp(&b.sort_order).then_with(|| {
                    canonical(a.sync_id.as_deref().unwrap_or(&a.id))
                        .cmp(&canonical(b.sync_id.as_deref().unwrap_or(&b.id)))
                })
            });
            let group = RuleGroup {
                enabled: rule_target_live(&target, &spaces),
                rules: members
                    .into_iter()
                    .map(|r| Rule {
                        handle: r.id.clone(),
                        host: r.host.clone(),
                        path_prefix: r.path_prefix.clone(),
                        ask: r.ask_before_routing,
                    })
                    .collect(),
            };
            (target, group)
        })
        .collect();

    Shown {
        spaces,
        trees,
        pin_scope,
        pins,
        rules,
    }
}

/// The local IDs of the Spaces that the Space sync table holds hidden
/// (`SpaceSyncMappingManager.hiddenSpaceIds`). A table that the client would
/// not decode, or of an older format, is an empty table; an undecodable
/// mapping is an empty mapping.
fn hidden_spaces(table: Option<&[u8]>, mappings: Option<&[u8]>) -> HashSet<String> {
    let json = |bytes: Option<&[u8]>| -> Option<serde_json::Value> {
        match crate::legacy_import::plist::decode(bytes?) {
            Ok(crate::legacy_import::plist::Value::Data(data)) => {
                crate::legacy_sync::first_of_repeated(&data)
            }
            _ => None,
        }
    };
    let Some(table) = json(table).filter(space_table_decodes) else {
        return HashSet::new();
    };
    let mut mapping: Vec<(String, String)> = json(mappings)
        .and_then(|v| match v {
            serde_json::Value::Object(map) => map
                .into_iter()
                .map(|(local, sync)| Some((local, sync.as_str()?.to_owned())))
                .collect::<Option<Vec<_>>>(),
            _ => None,
        })
        .unwrap_or_default();
    // The smallest local ID of several (Swift's `sorted().first`).
    mapping.sort_by_key(|(local, _)| canonical(local));
    let mut hidden = HashSet::new();
    if let Some(serde_json::Value::Object(cursors)) = table.get("cursors") {
        for (sync, cursor) in cursors {
            if cursor.get("hidden") != Some(&serde_json::Value::Bool(true)) {
                continue;
            }
            if sync == DEFAULT_SPACE {
                hidden.insert(DEFAULT_SPACE.to_owned());
            } else if let Some((local, _)) = mapping
                .iter()
                .find(|(_, s)| canonical(s) == canonical(sync))
            {
                hidden.insert(local.clone());
            }
        }
    }
    hidden
}

/// Whether Swift's `PhiSpaceSyncTable` decoder accepts `table` with the
/// current format: the members that it requires are present with their
/// types, and every cursor has the members that its synthesized decoder
/// requires.
fn space_table_decodes(table: &serde_json::Value) -> bool {
    use serde_json::Value;
    let int = |v: Option<&Value>| v.is_some_and(|v| v.as_i64().is_some());
    let flag = |v: Option<&Value>| v.is_some_and(Value::is_boolean);
    let Some(object) = table.as_object() else {
        return false;
    };
    let format_ok = object
        .get("formatVersion")
        .and_then(Value::as_i64)
        .is_some_and(|f| f >= SPACE_TABLE_FORMAT);
    let flags_ok = [
        "drainInProgress",
        "hasDrainedFullReplay",
        "hadRecords",
        "spaceSectionEnabled",
        "markerMovedWhileGateShut",
        "didReplayForEmptyTable",
    ]
    .iter()
    .all(|key| flag(object.get(*key)));
    let hashes_ok = object
        .get("unreadableTagHashes")
        .and_then(Value::as_object)
        .is_some_and(|m| m.values().all(|v| v.as_i64().is_some()));
    let cursors_ok = object
        .get("cursors")
        .and_then(Value::as_object)
        .is_some_and(|cursors| {
            cursors.values().all(|c| {
                int(c.get("version"))
                    && int(c.get("deleteRejectRounds"))
                    && flag(c.get("pendingDelete"))
                    && flag(c.get("pendingTombstone"))
                    && flag(c.get("hidden"))
            })
        });
    format_ok && flags_ok && hashes_ok && cursors_ok
}

/// The tree that `mappedModels` builds from the list `rows` (in export
/// order).
fn tree(rows: &[(&[u8], &MacTab)]) -> Tree {
    // The fetch is ordered by creation date; equal dates keep export order.
    let mut fetched: Vec<usize> = (0..rows.len()).collect();
    fetched.sort_by(|&a, &b| date(rows[a].1.created_date).total_cmp(&date(rows[b].1.created_date)));
    let guid: Vec<String> = rows.iter().map(|(_, t)| canonical(&t.guid)).collect();
    // `BookmarkParentResolver`: the first row of a handle.
    let mut position: HashMap<&[u8], usize> = HashMap::new();
    for (index, (handle, _)) in rows.iter().enumerate() {
        position.entry(handle).or_insert(index);
    }
    let parent: Vec<Option<&str>> = rows
        .iter()
        .map(|(_, t)| {
            t.parent.as_deref().map(|p| {
                position
                    .get(p)
                    .map_or(UNRESOLVED_PARENT, |&i| guid[i].as_str())
            })
        })
        .collect();
    let mut sorted = fetched;
    sorted.sort_by(|&a, &b| {
        parent[a]
            .unwrap_or("")
            .cmp(parent[b].unwrap_or(""))
            .then(rows[a].1.index.cmp(&rows[b].1.index))
    });
    // `bookmarkMap`: the last row of a GUID in sorted order.
    let mut by_guid: HashMap<&str, usize> = HashMap::new();
    for &i in &sorted {
        by_guid.insert(&guid[i], i);
    }
    let root: Option<&str> = sorted
        .iter()
        .find(|&&i| rows[i].1.parent.is_none() && rows[i].1.kind == FOLDER)
        .map(|&i| guid[i].as_str());
    let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut top: Vec<&str> = Vec::new();
    for &i in &sorted {
        if let Some(p) = parent[i]
            && by_guid
                .get(p)
                .is_some_and(|&row| rows[row].1.kind == FOLDER)
        {
            children.entry(p).or_default().push(&guid[i]);
        }
    }
    for &i in &sorted {
        if Some(guid[i].as_str()) == root {
            continue;
        }
        match parent[i] {
            Some(p) if Some(p) == root || !by_guid.contains_key(p) => top.push(&guid[i]),
            Some(_) => {}
            None => top.push(&guid[i]),
        }
    }
    // Depth first, without recursion. A GUID that is already on the path is
    // not drawn again (only rows that share a GUID can lead back; the client
    // would draw such a folder inside itself without end), and the number of
    // drawn nodes is bounded.
    let budget = rows.len().saturating_mul(2).saturating_add(1024);
    let mut out = Tree::default();
    enum Step<'a> {
        Enter(&'a str, Option<usize>),
        Leave(&'a str),
    }
    let mut stack: Vec<Step> = top.iter().rev().map(|g| Step::Enter(g, None)).collect();
    let mut on_path: HashSet<&str> = HashSet::new();
    while let Some(step) = stack.pop() {
        match step {
            Step::Leave(g) => {
                on_path.remove(g);
            }
            Step::Enter(g, parent_node) => {
                if on_path.contains(g) || out.nodes.len() >= budget {
                    continue;
                }
                let row = rows[by_guid[g]].1;
                let index = out.nodes.len();
                out.nodes.push(Node {
                    handle: row.guid.clone(),
                    item: item(row),
                    children: Vec::new(),
                });
                match parent_node {
                    Some(p) => out.nodes[p].children.push(index),
                    None => out.top.push(index),
                }
                if row.kind == FOLDER
                    && let Some(kids) = children.get(g)
                {
                    on_path.insert(g);
                    stack.push(Step::Leave(g));
                    stack.extend(kids.iter().rev().map(|k| Step::Enter(k, Some(index))));
                }
            }
        }
    }
    out
}

fn item(tab: &MacTab) -> Item {
    let title = displayed_title(&tab.title, tab.override_title.as_deref());
    if tab.kind == FOLDER {
        return Item::Folder {
            title,
            icon: tab.icon.clone(),
        };
    }
    let split = tab
        .secondary_url
        .as_ref()
        .filter(|url| !url.is_empty())
        .map(|url| SplitPanes {
            second_url: url.clone(),
            second_title: tab.secondary_title.clone(),
            extra: extra_panes(tab.split_extra_panes.as_deref()),
            layout: Layout::shown(tab.layout.as_deref()),
        });
    Item::Bookmark {
        title,
        url: tab.url.clone(),
        favicon: image_digest(tab.favicon.as_deref()),
        split,
    }
}

/// `decodedSplitExtraPanes`: JSON text that does not decode is no pane. The
/// same pane is drawn for an empty title and for none, and the core holds only
/// the second.
fn extra_panes(text: Option<&str>) -> Vec<(String, Option<String>)> {
    #[derive(serde::Deserialize)]
    struct Pane {
        url: String,
        #[serde(default)]
        title: Option<String>,
    }
    text.and_then(|t| serde_json::from_str::<Vec<Pane>>(t).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|p| (p.url, p.title.filter(|t| !t.is_empty())))
        .collect()
}

/// `decodedSplitPaneGuids`: JSON text that does not decode is no list.
fn pane_guids(text: Option<&str>) -> Vec<String> {
    text.and_then(|t| serde_json::from_str::<Vec<String>>(t).ok())
        .unwrap_or_default()
        .into_iter()
        .take(MAX_LISTED_MEMBERS)
        .map(|g| canonical(&g))
        .collect()
}

/// The Pin rows of each collection, in export order: the App collection
/// under `None`, a Profile's or a Space's under its Profile and Space. A Pin
/// whose Profile ID and Profile relationship differ is in the collections of
/// both.
/// A Tab row of an export with its handle.
type Row<'r> = (&'r [u8], &'r MacTab);

type PinIndex<'r> = HashMap<Option<(&'r str, Option<&'r str>)>, Vec<&'r MacTab>>;

fn pin_index<'r>(export: &Export<'r>) -> PinIndex<'r> {
    let mut index: PinIndex<'r> = HashMap::new();
    for &(_, tab) in &export.tabs {
        if tab.kind != PIN {
            continue;
        }
        let space = tab.space_id.as_deref();
        if tab.profile_id.is_none() && space.is_none() {
            index.entry(None).or_default().push(tab);
        }
        let own = tab.profile_id.as_deref();
        let related = export.related(tab);
        for profile in [own, related.filter(|r| Some(*r) != own)]
            .into_iter()
            .flatten()
        {
            index.entry(Some((profile, space))).or_default().push(tab);
        }
    }
    index
}

/// The Pins of `owner`'s collection, ordered and without repeated GUIDs, as
/// the grid reads them.
fn collection(index: &PinIndex, owner: &PinOwner) -> Vec<GridPin> {
    let key = match owner {
        PinOwner::App => None,
        PinOwner::Profile(profile) => Some((profile.as_str(), None)),
        PinOwner::Space { profile, space } => Some((profile.as_str(), Some(space.as_str()))),
    };
    let mut rows: Vec<&MacTab> = index.get(&key).cloned().unwrap_or_default();
    rows.sort_by(|a, b| {
        a.index
            .cmp(&b.index)
            .then_with(|| a.guid.as_bytes().cmp(b.guid.as_bytes()))
    });
    let mut seen = HashSet::new();
    rows.into_iter()
        .filter(|t| t.guid.is_empty() || seen.insert(canonical(&t.guid)))
        .map(|t| GridPin {
            id: canonical(&t.guid),
            partner: t.split_partner_guid.as_deref().map(canonical),
            listed: pane_guids(t.split_pane_guids.as_deref()),
            layout: t.layout.clone(),
            pin: Pin {
                handle: t.guid.clone(),
                title: t.title.clone(),
                url: t.url.clone(),
                // `"default"` is no custom icon; an empty name draws none.
                icon: Some(t.icon.clone()).filter(|i| !i.is_empty() && i != "default"),
                favicon: image_digest(t.favicon.as_deref()),
            },
        })
        .collect()
}
