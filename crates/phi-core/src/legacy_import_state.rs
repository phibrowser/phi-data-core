//! The publication state of never-published imported items (M6-4a, the
//! coordinator's rulings of 2026-12-02).
//!
//! A store that never synced holds every item as a create that its legacy
//! client had not published yet. The core's own Store leaves such a create
//! with local state that its publication reads (stamps, a rank, a content
//! intent, a Space's local state). Without that state the Store skips the
//! item or blocks the round, so the import gives each never-published item
//! the state that the core's own create leaves, with values taken only from
//! the record:
//!
//! - the stamps are the record's dates as the legacy client's own first
//!   publication reads them (`BookmarkKind.stamp`, `PinKind.stamp`,
//!   `URLRuleKind.stamp` without a baseline), without that client's floor
//!   (`hlcMax + 1`), so that no stamp is higher than that client would have
//!   used; `SyncableSpaces` stamps a Space's fields with the time of its
//!   publication, which the record's `updatedDate` never exceeds;
//! - ranks are derived at stamp 0 from the order of the record (as both the
//!   legacy client and the core's create publish a rank without a baseline);
//! - no identity is minted: the core mints a bookmark's or a folder's at its
//!   publication, as for its own creates, and M4's first-replay adoption
//!   gives a content match the account's identity.
//!
//! A family whose legacy sync state the export carries (a `sync/` cursor
//! file, an item with a sync identity, the Space sync table in the account's
//! defaults) gets none of this: its items wait for M6-4.
use super::*;
use crate::{
    local_intent,
    metadata_intent::{self, Seed},
    wire::{EntityKind, Message, PhiEntity, Scalar, SettingValue, SpaceEntity},
};

/// What the import adds to its rows so that each never-published item can
/// be published by the Store's own code.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImportState {
    /// By `tab_rows.local_id`: bookmarks, folders, roots and Pins.
    pub tabs: BTreeMap<String, TabState>,
    /// By `spaces.local_id`.
    pub spaces: BTreeMap<String, SpaceState>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TabState {
    pub content_stamp: i64,
    pub location_stamp: i64,
    /// The rank value at stamp 0; `None` for a root.
    pub rank: Option<String>,
    /// A Pin's content intent (title, URL, split fields at the content stamp).
    pub intent: Option<local_intent::Intents>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpaceState {
    /// An untouched default Space: the first-rows seed at stamp 0 with the
    /// record's own values, so that an account's default Space wins (the
    /// owner's decision of 2026-11-13 on stamp-zero provenance).
    Seed(Box<Seed>),
    /// Any other Space, and a default Space that the user changed: the
    /// fields of a create at `ms(updatedDate)`.
    Intent(metadata_intent::Intents),
}

/// The legacy client's seed of a new default Space (Mac `52a6f6e2`,
/// `Sources/LocalStorage/LocalStore+Space.swift:16-20`), with the icons that
/// earlier versions seeded (`rectangle.stack` at `c6445a12`,
/// `phi:phi-icon-22` at `74070f6d`, the current one since `1fe356e5`).
pub const LEGACY_DEFAULT_SPACE_NAME: &str = "Default";
pub const LEGACY_DEFAULT_SPACE_COLOR: &str = "#3A6FF8";
pub const LEGACY_DEFAULT_SPACE_ICONS: [&str; 3] = [
    "phi:phi-icon-view-grid-add",
    "phi:phi-icon-22",
    "rectangle.stack",
];

/// A first-publication stamp of an edit at `date` (see
/// [`first_publication_stamp`]).
fn ms(date: LocalTimestamp) -> Option<i64> {
    first_publication_stamp(date)
}

/// The defaults keys of the legacy Space sync state (`sync.phiSpaces`, the
/// cursor table, and `sync.spaceGlobalUuids`, the mappings).
pub const SPACE_SYNC_KEYS: [&str; 2] = ["sync.phiSpaces", "sync.spaceGlobalUuids"];

impl<'a> Planner<'a> {
    /// The state of every never-published item; see the module.
    pub(super) fn import_state(
        &mut self,
        files: &[String],
        tabs: &[Option<TabRow>],
        roots: &BTreeMap<(String, i64, String), RootRow>,
        spaces: &[SpaceRow],
        preferences: &[PreferenceRow],
        sync: Option<&sync::SyncPlan>,
    ) -> ImportState {
        let mut state = ImportState::default();
        let has = |name: &str| files.iter().any(|f| f == name);
        let root_ids: BTreeSet<&str> = roots.values().map(|r| r.root_id.as_str()).collect();
        let records: Vec<(&'a Record, &'a MacTab)> = self.tabs.clone();
        // A store that never synced: per family, as built in M6-4a. A store
        // with sync state: per item (the coordinator's ruling R5 of
        // 2026-12-02): every item that no carried cursor claims.
        let bookmarks_unsynced = sync.is_some()
            || !has(MAC_SYNC_FILES[0])
                && !tabs
                    .iter()
                    .flatten()
                    .any(|t| matches!(t.row_kind, 1 | 2) && t.sync_uuid.is_some());
        let pins_unsynced = sync.is_some()
            || !has(MAC_SYNC_FILES[2])
                && !tabs
                    .iter()
                    .flatten()
                    .any(|t| t.row_kind == 3 && t.sync_uuid.is_some());
        let unpublished = |id: &str| sync.is_none_or(|s| !s.published.contains(id));
        let mut bookmark_order: BTreeMap<String, Vec<(i64, String)>> = BTreeMap::new();
        let mut pin_order: BTreeMap<(i64, String), Vec<(i64, String)>> = BTreeMap::new();
        for (index, row) in tabs.iter().enumerate() {
            let Some(row) = row else { continue };
            let pin = row.row_kind == 3;
            let bookmark = matches!(row.row_kind, 1 | 2);
            if !(pin && pins_unsynced || bookmark && bookmarks_unsynced)
                || !unpublished(&row.local_id)
            {
                continue;
            }
            if bookmark && root_ids.contains(row.local_id.as_str()) {
                state.tabs.insert(
                    row.local_id.clone(),
                    TabState {
                        content_stamp: 0,
                        location_stamp: 0,
                        rank: None,
                        intent: None,
                    },
                );
                continue;
            }
            let content = ms(row.content_edited_at.unwrap_or(row.created_at));
            let location = match (bookmark, row.location_edited_at) {
                (true, Some(date)) => ms(date),
                _ => Some(0),
            };
            let (Some(content_stamp), Some(location_stamp)) = (content, location) else {
                self.refuse(
                    RefusalReason::UnpublishedTabStampUnrepresentable,
                    records[index].0,
                );
                continue;
            };
            if bookmark {
                let Some(parent) = &row.parent_id else {
                    continue;
                };
                bookmark_order
                    .entry(parent.clone())
                    .or_default()
                    .push((row.local_index, row.local_id.clone()));
            } else if let Some(owner) = &row.pin_owner {
                pin_order
                    .entry(owner.clone())
                    .or_default()
                    .push((row.local_index, row.local_id.clone()));
            }
            let intent = if pin {
                match pin_intent(row, tabs, content_stamp) {
                    Some(intent) => Some(intent),
                    None => {
                        self.refuse(RefusalReason::UnpublishedPinIntentRefused, records[index].0);
                        continue;
                    }
                }
            } else {
                None
            };
            state.tabs.insert(
                row.local_id.clone(),
                TabState {
                    content_stamp,
                    location_stamp,
                    rank: None,
                    intent,
                },
            );
        }
        for members in bookmark_order.values_mut().chain(pin_order.values_mut()) {
            members.sort();
            let order: Vec<rank::RankedItem> = members
                .iter()
                .map(|(_, id)| rank::RankedItem {
                    uuid: id.clone(),
                    rank: None,
                })
                .collect();
            let Ok(ranks) = rank::assign(&order) else {
                continue;
            };
            for (id, value) in ranks {
                if let Some(tab) = state.tabs.get_mut(&id) {
                    tab.rank = Some(value);
                }
            }
        }
        let spaces_unsynced = sync.is_some()
            || !self
                .defaults
                .iter()
                .any(|(_, key, _)| SPACE_SYNC_KEYS.contains(key));
        if spaces_unsynced {
            for space in spaces {
                // A published Space takes its baseline's state; a Space that
                // the legacy client knew as deleted, hidden or purged takes
                // none and is never published as a create (ruling P4).
                if sync.is_some_and(|s| {
                    s.published.contains(&space.local_id) || s.withheld.contains(&space.local_id)
                }) {
                    continue;
                }
                let own: Vec<&PreferenceRow> = preferences
                    .iter()
                    .filter(|p| p.space_id == space.local_id)
                    .collect();
                match space_state(space, &own) {
                    Some(s) => {
                        state.spaces.insert(space.local_id.clone(), s);
                    }
                    None => {
                        if let Some((record, _)) = self
                            .spaces
                            .iter()
                            .find(|(_, s)| s.space_id == space.local_id)
                        {
                            self.refuse(RefusalReason::UnpublishedSpaceStateRefused, record);
                        }
                    }
                }
            }
        }
        state
    }
}

/// A Pin's content intent as the core's create writes it (`data_pins.rs`):
/// title, URL and the split partner's lineage key (`""` alone), the members
/// of a split of three or four panes and a split's own orientation, all at
/// the content stamp (the legacy client stamps the split fields with the time
/// of its publication, which is never lower).
fn pin_intent(row: &TabRow, tabs: &[Option<TabRow>], stamp: i64) -> Option<local_intent::Intents> {
    let lineage_of = |id: &str| {
        tabs.iter()
            .flatten()
            .find(|t| t.local_id == id)
            .and_then(|t| t.pin_lineage.as_deref())
            .map(pin_identity::local_lineage_key)
    };
    let partner = match &row.split_partner {
        Some(id) => lineage_of(id)?,
        None => String::new(),
    };
    let mut intent = local_intent::Intents::default();
    for (field, value) in [
        (local_intent::Field::Title, row.title.clone()),
        (local_intent::Field::Url, row.url.clone()),
        (local_intent::Field::SplitPartner, partner.clone()),
    ] {
        intent.edit(field, value, stamp, None).ok()?;
    }
    if let Some((anchor, _)) = &row.split {
        let mut members: Vec<(i64, String)> = tabs
            .iter()
            .flatten()
            .filter_map(|t| match &t.split {
                Some((a, slot)) if a == anchor => Some((
                    *slot,
                    pin_identity::local_lineage_key(t.pin_lineage.as_deref()?),
                )),
                _ => None,
            })
            .collect();
        members.sort();
        let lineages: Vec<String> = members.into_iter().map(|(_, l)| l).collect();
        intent
            .edit(
                local_intent::Field::SplitPanes,
                split_wire::encode_pane_lineages(&lineages),
                stamp,
                None,
            )
            .ok()?;
    }
    let in_split = !partner.is_empty() || row.split.is_some();
    let layout = split_wire::wire_layout(row.layout.as_deref());
    if in_split && !layout.is_empty() {
        intent
            .edit(
                local_intent::Field::SplitLayout,
                layout.to_owned(),
                stamp,
                None,
            )
            .ok()?;
    }
    Some(intent)
}

/// Whether a default Space is as the legacy client seeds a new one: its name,
/// colour and icon are the seed's, and it has no appearance entry at all (an
/// entry cannot be told apart from a user's choice of the same value, so any
/// entry counts as a change).
pub fn untouched_default_space(space: &SpaceRow, preferences: &[&PreferenceRow]) -> bool {
    space.local_id == "default-space"
        && space.name == LEGACY_DEFAULT_SPACE_NAME
        && space.color_hex == LEGACY_DEFAULT_SPACE_COLOR
        && LEGACY_DEFAULT_SPACE_ICONS.contains(&space.icon_name.as_str())
        && preferences.is_empty()
}

fn space_state(space: &SpaceRow, preferences: &[&PreferenceRow]) -> Option<SpaceState> {
    let default = space.local_id == "default-space";
    let number = |key: &str| {
        preferences
            .iter()
            .find(|p| p.key == key)
            .map(|p| match &p.value {
                PreferenceValue::Number(n) => Some(*n),
                PreferenceValue::Text(_) => None,
            })
    };
    let opacity = |key: &str| -> Option<i64> {
        let raw = match number(key) {
            Some(Some(n)) => Some(n),
            Some(None) => return None,
            None => None,
        };
        crate::legacy_metadata::raw_opacity_milli(raw).ok()
    };
    if untouched_default_space(space, preferences) {
        let unset = SettingValue {
            value: Some(Scalar::Int(-1)),
            updated_at_ms: 0,
            ..SettingValue::default()
        };
        let entity = PhiEntity {
            kind: Some(EntityKind::Space(SpaceEntity {
                space_uuid: space.local_id.clone(),
                name: Some(SettingValue::string(space.name.clone(), 0)),
                color_hex: Some(SettingValue::string(space.color_hex.clone(), 0)),
                icon_name: Some(SettingValue::string(space.icon_name.clone(), 0)),
                overlay_opacity_light: Some(unset.clone()),
                overlay_opacity_dark: Some(unset),
                ..SpaceEntity::default()
            })),
            ..PhiEntity::default()
        };
        return Seed::from_payload(&entity.encode())
            .ok()
            .map(|seed| SpaceState::Seed(Box::new(seed)));
    }
    let stamp = ms(space.updated_at)?;
    let theme = match preferences.iter().find(|p| p.key == "theme") {
        Some(p) => match &p.value {
            PreferenceValue::Text(t) => t.clone(),
            PreferenceValue::Number(_) => return None,
        },
        None => String::new(),
    };
    let mut fields = vec![
        (
            metadata_intent::Field::Name,
            Scalar::String(space.name.clone()),
        ),
        (
            metadata_intent::Field::Color,
            Scalar::String(space.color_hex.clone()),
        ),
        (
            metadata_intent::Field::Icon,
            Scalar::String(space.icon_name.clone()),
        ),
        (
            metadata_intent::Field::OpacityLight,
            Scalar::Int(opacity("opacity.light")?),
        ),
        (
            metadata_intent::Field::OpacityDark,
            Scalar::Int(opacity("opacity.dark")?),
        ),
    ];
    // The default Space's Profile binding and theme are its role's, never a
    // field of its own (`data_space_content.rs`, the validation).
    if !default {
        fields.push((
            metadata_intent::Field::LocalProfile,
            Scalar::String(space.profile_id.clone()),
        ));
        fields.push((metadata_intent::Field::Theme, Scalar::String(theme)));
    }
    let mut intent = metadata_intent::Intents::new(metadata_intent::Kind::Space);
    for (field, value) in fields {
        intent.edit(field, value, stamp, None).ok()?;
    }
    Some(SpaceState::Intent(intent))
}
