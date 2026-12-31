//! The independent verifier of an import (M6-5): the staged export against
//! the reopened target, field by field.
//!
//! It is written apart from the planner on purpose (`legacy_import::plan` is
//! never called, and none of its row construction is reused): it takes the
//! declared contract, [`MAC_IMPORT_MAP`] with [`MAC_IMPORT_EXTENSIONS`], and
//! reads every target column itself from a [`Dump`] of the target's tables,
//! so a fault shared by the planner and its inverse cannot pass. Every
//! property of every record is found again in its column, or in
//! `legacy_extensions` where the contract allows it; every row of an imported
//! table is accounted for; and the tables and columns that an import must
//! leave empty (stamps, ranks, cursors, journals, receipts, mappings,
//! settings) are empty. A mismatch is reported as the entity, the property
//! and a count, never with a value.
//!
//! The one exception (M6-4a): in an export without `urlrules-cursors.json`
//! and without any rule merge partner, each URL rule with a sync identity was
//! never published and must stand as the core's own unpublished rule. The
//! verifier recomputes that state from the record alone (its own date
//! conversion, not the planner's): the content and target stamps from the
//! edit dates or else the creation date, `pending_local_edit` 1, a live
//! rule's rank at stamp 0 rising with its bucket's order, a deleted rule's
//! decided stamp, and exactly one kind-5 cursor per such rule with every
//! other cursor column empty; `entity_cursors` holds nothing else.
#[path = "legacy_verify_state.rs"]
mod state;
#[path = "legacy_verify_sync.rs"]
mod sync;
#[cfg(test)]
#[path = "legacy_verify_tests.rs"]
mod tests;
use crate::{
    legacy_export::{Body, DefaultsDomain, Record},
    legacy_import::{
        MAC_IMPORT_EXTENSIONS, SOURCE_DEFAULTS, SOURCE_PREFERENCES, SOURCE_RECORD, plist,
        value_kind,
    },
};
use crate::{
    rank::StoredRank,
    timestamp::{LocalTimestamp, MillisecondRounding},
};
use std::collections::{BTreeMap, BTreeSet};

/// One SQLite value as stored.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cell {
    Null,
    Integer(i64),
    /// The bits of a REAL.
    Real(u64),
    Text(String),
    Blob(Vec<u8>),
}

pub type Row = BTreeMap<String, Cell>;
/// Every row of every table of the target, by table name.
pub type Dump = BTreeMap<String, Vec<Row>>;

/// A field that the target does not hold as the export has it: its entity
/// (an inventory entity, or a table for an unexpected row or value), its
/// property (or column) and how many records disagree.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Mismatch {
    pub entity: String,
    pub property: String,
    pub count: u64,
}

/// The tables that an import leaves empty: sync state, journals, receipts,
/// mappings, settings, staging and local intents.
pub const EMPTY_TABLES: [&str; 21] = [
    "allocator_state",
    "command_receipts",
    "host_effects",
    "import_chunks",
    "import_staging",
    "kind_sync_state",
    "lifecycle_journals",
    "live_rejections",
    "pin_identity_repairs",
    "pin_repair_candidates",
    "pin_repair_references",
    "prepared_batches",
    "prepared_commits",
    "prepared_dependencies",
    "profile_local_state",
    "profile_mappings",
    "setting_values",
    "space_mappings",
    "sync_state",
    "unmatched_tombstones",
    "unreadable_arrivals",
];

/// Columns of imported rows that an import never writes.
const UNWRITTEN: [(&str, &str); 3] = [
    ("tab_rows", "pin_projection_seed"),
    ("data_settings", "default_space_uuid"),
    ("data_settings", "pending_scope_operation"),
];

const DEFAULT_SPACE: &str = "default-space";

/// The stored form of a Mac date: `LocalTimestamp` version 1, tag 2 (Apple
/// reference seconds), the f64 bits big-endian.
fn date(bits: u64) -> Cell {
    let mut bytes = vec![1, 2];
    bytes.extend_from_slice(&bits.to_be_bytes());
    Cell::Blob(bytes)
}
fn text(value: &str) -> Cell {
    Cell::Text(value.to_owned())
}
fn text_or_null(value: &Option<String>) -> Cell {
    value.as_ref().map_or(Cell::Null, |v| text(v))
}
fn name_or_null(value: &Option<String>) -> Cell {
    value
        .as_ref()
        .map_or(Cell::Null, |v| Cell::Blob(v.as_bytes().to_vec()))
}
fn flag(value: bool) -> Cell {
    Cell::Integer(i64::from(value))
}
/// A Mac date in wire milliseconds, as the legacy client converts it for a
/// URL rule (Unix seconds times 1000, rounded half away from zero).
fn wire_ms(bits: u64) -> Option<i64> {
    LocalTimestamp::from_apple_reference_bits(bits)
        .ok()?
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .ok()
}
fn ms_or_null(bits: Option<u64>) -> Cell {
    bits.and_then(state::first_stamp)
        .map_or(Cell::Null, Cell::Integer)
}
/// The columns of a cursor that the core's own create of a rule (or its
/// deletion before publication) sets; every other column is empty.
const CURSOR_SET: [&str; 16] = [
    "kind",
    "identity",
    "server_version",
    "comparison_version",
    "local_claim",
    "pending_tombstone",
    "pending_delete",
    "delete_decided_at",
    "deleted_at_ms",
    "delete_rejections",
    "rekey_rejections",
    "hidden",
    "refused",
    "purged",
    "defer_count",
    "deleted_before_publish",
];
/// The stored form of a raw number: version 1, its tag, its bytes big-endian.
fn raw_number(value: &plist::Value) -> Option<Vec<u8>> {
    let (tag, payload) = match value {
        plist::Value::Integer(v) => (1u8, v.to_be_bytes().to_vec()),
        plist::Value::Real64(bits) => (2, bits.to_be_bytes().to_vec()),
        plist::Value::Real32(bits) => (3, bits.to_be_bytes().to_vec()),
        _ => return None,
    };
    let mut bytes = vec![1, tag];
    bytes.extend_from_slice(&payload);
    Some(bytes)
}

type RowIndex = BTreeMap<Vec<Cell>, Vec<usize>>;

struct Verifier<'a> {
    windows_dates: bool,
    dump: &'a Dump,
    indexes: BTreeMap<(&'static str, Vec<String>), RowIndex>,
    /// The rows that a check matched, by table and position.
    visited: BTreeSet<(&'static str, usize)>,
    mismatches: BTreeMap<(String, String), u64>,
}

impl<'a> Verifier<'a> {
    fn first_stamp(&self, bits: u64) -> Option<i64> {
        if self.windows_dates {
            Some((bits as i64).max(1))
        } else {
            state::first_stamp(bits)
        }
    }
    fn rows(&self, table: &str) -> &'a [Row] {
        self.dump.get(table).map_or(&[], Vec::as_slice)
    }
    fn miss(&mut self, entity: &str, property: &str) {
        *self
            .mismatches
            .entry((entity.to_owned(), property.to_owned()))
            .or_insert(0) += 1;
    }
    /// The rows of `table` whose columns equal `key`, marked as visited.
    fn find(&mut self, table: &'static str, key: &[(&str, Cell)]) -> Vec<&'a Row> {
        let rows = self.rows(table);
        let columns = key.iter().map(|(name, _)| name.to_string()).collect();
        let index = self.indexes.entry((table, columns)).or_insert_with(|| {
            let mut index = BTreeMap::<_, Vec<_>>::new();
            for (position, row) in rows.iter().enumerate() {
                let values = key
                    .iter()
                    .map(|(name, _)| row.get(*name).cloned().unwrap_or(Cell::Null))
                    .collect::<Vec<_>>();
                index.entry(values).or_default().push(position);
            }
            index
        });
        let values = key
            .iter()
            .map(|(_, value)| value.clone())
            .collect::<Vec<_>>();
        index
            .get(&values)
            .into_iter()
            .flatten()
            .map(|&position| {
                self.visited.insert((table, position));
                &rows[position]
            })
            .collect()
    }
    fn extension(&mut self, source: &str, record: &[u8], field: &str) -> Option<&'a Row> {
        let source = if self.windows_dates && source == SOURCE_RECORD {
            "windows"
        } else if self.windows_dates && source == "mac-device-defaults" {
            "windows-device-defaults"
        } else {
            source
        };
        self.find(
            "legacy_extensions",
            &[
                ("source", text(source)),
                ("record_id", Cell::Blob(record.to_vec())),
                ("field", text(field)),
            ],
        )
        .into_iter()
        .next()
    }
    /// `property` in `column`, or (with the column NULL) in an extension of
    /// the record whose raw value is `raw`, where the contract allows one.
    #[allow(clippy::too_many_arguments)]
    fn column(
        &mut self,
        entity: &str,
        property: &str,
        row: &Row,
        column: &str,
        expected: Cell,
        handle: &[u8],
        raw: Option<Vec<u8>>,
    ) {
        let actual = row.get(column).unwrap_or(&Cell::Null);
        if *actual == expected {
            return;
        }
        let allowed = MAC_IMPORT_EXTENSIONS
            .iter()
            .any(|(e, p, _)| *e == entity && *p == property);
        let kept = match raw {
            Some(raw) if allowed && *actual == Cell::Null => self
                .extension(SOURCE_RECORD, handle, property)
                .is_some_and(|kept| {
                    kept.get("raw_value") == Some(&Cell::Blob(raw))
                        && kept.get("presence") == Some(&Cell::Integer(1))
                }),
            _ => false,
        };
        if !kept {
            self.miss(entity, property);
        }
    }
}

/// The local IDs of the Spaces that the legacy client knew as deleted,
/// hidden or purged (M6-4, ruling P4): the import never publishes them, so
/// the publishability gate does not count them.
pub fn withheld_spaces(records: &[Record]) -> BTreeSet<String> {
    sync::expect(records).map_or_else(BTreeSet::new, |s| s.withheld)
}

/// Compare the export's `records` with the target's `dump`, for the attempt
/// `migration` sealed with `export_digest`. The properties checked are those
/// of `MAC_IMPORT_MAP` (a witness in the tests names each of them).
pub fn verify(
    records: &[Record],
    dump: &Dump,
    migration: [u8; 16],
    export_digest: [u8; 32],
) -> Vec<Mismatch> {
    verify_dates(records, dump, migration, export_digest, false)
}

/// Independent column verification of the Windows adapter's normalized rows.
/// Windows date payloads are signed Unix milliseconds, never Apple seconds.
/// This does not grant migration authority or validate an external sync capture.
pub fn verify_windows(
    records: &[Record],
    dump: &Dump,
    migration: [u8; 16],
    export_digest: [u8; 32],
) -> Vec<Mismatch> {
    verify_dates(records, dump, migration, export_digest, true)
}

fn verify_dates(
    records: &[Record],
    dump: &Dump,
    migration: [u8; 16],
    export_digest: [u8; 32],
    windows_dates: bool,
) -> Vec<Mismatch> {
    let date = |bits: u64| {
        if windows_dates {
            let mut bytes = vec![1, 1];
            bytes.extend_from_slice(&bits.to_be_bytes());
            Cell::Blob(bytes)
        } else {
            date(bits)
        }
    };
    let date_or_null = |bits: Option<u64>| bits.map_or(Cell::Null, date);
    let ms_or_null = |bits: Option<u64>| {
        if windows_dates {
            bits.map_or(Cell::Null, |n| Cell::Integer((n as i64).max(1)))
        } else {
            ms_or_null(bits)
        }
    };
    let mut v = Verifier {
        windows_dates,
        dump,
        visited: BTreeSet::new(),
        indexes: BTreeMap::new(),
        mismatches: BTreeMap::new(),
    };
    let by_handle: BTreeMap<&[u8], &Record> =
        records.iter().map(|r| (r.handle.as_slice(), r)).collect();
    let guid_of = |handle: &[u8]| -> Option<String> {
        match by_handle.get(handle).map(|r| &r.body) {
            Some(Body::MacTab(tab)) => Some(tab.guid.clone()),
            _ => None,
        }
    };
    let profile_of = |handle: &[u8]| -> Option<String> {
        match by_handle.get(handle).map(|r| &r.body) {
            Some(Body::MacProfile(profile)) => Some(profile.profile_id.clone()),
            _ => None,
        }
    };
    let roots: BTreeSet<Cell> = v
        .rows("bookmark_roots")
        .iter()
        .filter_map(|row| row.get("root_id").cloned())
        .collect();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let space_ids: BTreeSet<&str> = records
        .iter()
        .filter_map(|r| match &r.body {
            Body::MacSpace(s) => Some(s.space_id.as_str()),
            _ => None,
        })
        .collect();
    // M6-4a: the export's rules were never published.
    let rules_unsynced = !records.iter().any(|r| {
        matches!(&r.body, Body::FilePart(p) if p.name == "urlrules-cursors.json")
            || matches!(&r.body, Body::MacUrlRule(rule) if rule.merge_partner_sync_id.is_some())
    });
    // M6-4: the legacy sync state, per item.
    let synced = sync::expect(records);
    let published = |id: &str| synced.as_ref().is_some_and(|s| s.published.contains(id));
    let form_a = synced.as_ref().is_some_and(|s| !s.active);
    let mut cursors: Vec<Row> = synced.as_ref().map_or(Vec::new(), |s| s.cursors.clone());
    let scope = state::Scope::of(records, synced.as_ref());
    let mut tab_states: Vec<(&Row, &crate::legacy_export::MacTab)> = Vec::new();
    let mut space_states: Vec<(String, u64)> = Vec::new();
    type Members = Vec<(i64, String, Cell)>;
    let mut ranked: BTreeMap<(i64, Cell), Members> = BTreeMap::new();
    let mut favicons = 0;
    let mut settings = 0;
    for record in records {
        let handle = record.handle.as_slice();
        match &record.body {
            Body::MacProfile(p) => {
                *counts.entry("profiles").or_default() += 1;
                let e = "ProfileModel";
                let found = v.find("profiles", &[("local_id", text(&p.profile_id))]);
                let Some(row) = found.first().copied() else {
                    v.miss(e, "profileId");
                    continue;
                };
                v.column(e, "guid", row, "guid", text(&p.guid), handle, None);
                v.column(
                    e,
                    "displayName",
                    row,
                    "display_name",
                    text_or_null(&p.display_name),
                    handle,
                    None,
                );
                // A carried removal from the account clears the mirror, as
                // the core's command does.
                let removed = synced
                    .as_ref()
                    .is_some_and(|x| x.removals.iter().any(|(l, _)| *l == p.profile_id));
                v.column(
                    e,
                    "syncId",
                    row,
                    "sync_uuid",
                    if removed {
                        Cell::Null
                    } else {
                        name_or_null(&p.sync_id)
                    },
                    handle,
                    None,
                );
                v.column(
                    e,
                    "createdDate",
                    row,
                    "created_at",
                    date_or_null(p.created_date),
                    handle,
                    None,
                );
                for tab in &p.tabs {
                    let owned = guid_of(tab).is_some_and(|guid| {
                        v.rows("tab_rows").iter().any(|r| {
                            r.get("local_id") == Some(&text(&guid))
                                && r.get("profile_id") == Some(&text(&p.profile_id))
                        })
                    });
                    if !owned {
                        v.miss(e, "tabs");
                    }
                }
                if let Some(root) = &p.bookmark_root {
                    let guid = guid_of(root).unwrap_or_default();
                    let aliased = !v
                        .find(
                            "bookmark_roots",
                            &[
                                ("profile_id", text(&p.profile_id)),
                                ("space_ref_kind", Cell::Integer(0)),
                                ("space_ref_id", text("")),
                                ("root_id", text(&guid)),
                            ],
                        )
                        .is_empty();
                    let kept = v
                        .extension(SOURCE_RECORD, handle, "bookmarkRoot")
                        .is_some_and(|k| k.get("raw_value") == Some(&Cell::Blob(root.clone())));
                    if !aliased && !kept {
                        v.miss(e, "bookmarkRoot");
                    }
                }
            }
            Body::MacSpace(s) => {
                *counts.entry("spaces").or_default() += 1;
                let e = "SpaceModel";
                let found = v.find("spaces", &[("local_id", text(&s.space_id))]);
                let Some(row) = found.first().copied() else {
                    v.miss(e, "spaceId");
                    continue;
                };
                v.column(
                    e,
                    "profileId",
                    row,
                    "profile_id",
                    text(&s.profile_id),
                    handle,
                    None,
                );
                v.column(e, "name", row, "name", text(&s.name), handle, None);
                v.column(
                    e,
                    "colorHex",
                    row,
                    "color_hex",
                    text(&s.color_hex),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "iconName",
                    row,
                    "icon_name",
                    text(&s.icon_name),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "sortOrder",
                    row,
                    "sort_order",
                    Cell::Integer(s.sort_order),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "createdDate",
                    row,
                    "created_at",
                    date(s.created_date),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "updatedDate",
                    row,
                    "updated_at",
                    date(s.updated_date),
                    handle,
                    None,
                );
                if let Some(root) = &s.bookmark_root {
                    let guid = guid_of(root).unwrap_or_default();
                    let (kind, id) = if s.space_id == DEFAULT_SPACE {
                        (0, String::new())
                    } else {
                        (1, s.space_id.clone())
                    };
                    let aliased = !v
                        .find(
                            "bookmark_roots",
                            &[
                                ("profile_id", text(&s.profile_id)),
                                ("space_ref_kind", Cell::Integer(kind)),
                                ("space_ref_id", text(&id)),
                                ("root_id", text(&guid)),
                            ],
                        )
                        .is_empty();
                    if !aliased {
                        v.miss(e, "bookmarkRoot");
                    }
                }
                space_states.push((s.space_id.clone(), s.updated_date));
            }
            Body::MacTab(t) => {
                *counts.entry("tab_rows").or_default() += 1;
                let e = "TabDataModel";
                let found = v.find("tab_rows", &[("local_id", text(&t.guid))]);
                let Some(row) = found.first().copied() else {
                    v.miss(e, "guid");
                    continue;
                };
                let s = |value: &Option<String>| value.as_ref().map(|v| v.as_bytes().to_vec());
                v.column(e, "title", row, "title", text(&t.title), handle, None);
                v.column(e, "url", row, "url", text(&t.url), handle, None);
                v.column(
                    e,
                    "overrideTitle",
                    row,
                    "override_title",
                    text_or_null(&t.override_title),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "index",
                    row,
                    "local_index",
                    Cell::Integer(t.index),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "createdDate",
                    row,
                    "created_at",
                    date(t.created_date),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "updatedDate",
                    row,
                    "updated_at",
                    date(t.updated_date),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "source",
                    row,
                    "source",
                    Cell::Integer(t.source),
                    handle,
                    None,
                );
                v.column(e, "icon", row, "icon", text(&t.icon), handle, None);
                v.column(
                    e,
                    "isOpenned",
                    row,
                    "is_opened",
                    flag(t.is_openned),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "isCreatedByChromium",
                    row,
                    "created_by_chromium",
                    flag(t.is_created_by_chromium),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "needUpdateMetaData",
                    row,
                    "needs_metadata",
                    flag(t.need_update_meta_data),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "isPinnedTabDormant",
                    row,
                    "pin_dormant",
                    flag(t.is_pinned_tab_dormant),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "secondaryUrl",
                    row,
                    "secondary_url",
                    text_or_null(&t.secondary_url),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "secondaryTitle",
                    row,
                    "secondary_title",
                    text_or_null(&t.secondary_title),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "lastSeen",
                    row,
                    "last_seen",
                    date_or_null(t.last_seen),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "contentUpdatedDate",
                    row,
                    "content_edited_at",
                    date_or_null(t.content_updated_date),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "locationUpdatedDate",
                    row,
                    "location_edited_at",
                    date_or_null(t.location_updated_date),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "pinLineageId",
                    row,
                    "pin_lineage",
                    name_or_null(&t.pin_lineage_id),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "profileId",
                    row,
                    "profile_id",
                    text_or_null(&t.profile_id),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "type",
                    row,
                    "source_type",
                    Cell::Integer(t.kind),
                    handle,
                    None,
                );
                let kind = match t.kind {
                    2 => 1,
                    3 => 2,
                    1 => 3,
                    0 => 4,
                    _ => 5,
                };
                v.column(
                    e,
                    "type",
                    row,
                    "row_kind",
                    Cell::Integer(kind),
                    handle,
                    None,
                );
                // Form A keeps no bookmark identity (M5's cleanup form).
                let identity = if form_a && matches!(t.kind, 2 | 3) {
                    Cell::Null
                } else {
                    name_or_null(&t.sync_id)
                };
                v.column(
                    e,
                    "syncId",
                    row,
                    "sync_uuid",
                    identity,
                    handle,
                    s(&t.sync_id),
                );
                v.column(
                    e,
                    "layout",
                    row,
                    "layout",
                    text_or_null(&t.layout),
                    handle,
                    s(&t.layout),
                );
                v.column(
                    e,
                    "splitPartnerGuid",
                    row,
                    "split_partner",
                    text_or_null(&t.split_partner_guid),
                    handle,
                    s(&t.split_partner_guid),
                );
                let parent = match &t.parent {
                    None => Cell::Null,
                    Some(h) => guid_of(h).map_or(Cell::Null, |g| text(&g)),
                };
                v.column(e, "parent", row, "parent_id", parent, handle, None);
                if let Some(owner) = &t.profile {
                    let expected = profile_of(owner).map_or(Cell::Null, |p| text(&p));
                    if row.get("profile_id").unwrap_or(&Cell::Null) != &expected {
                        v.miss(e, "profile");
                    }
                }
                for child in &t.children {
                    let held = guid_of(child).is_some_and(|guid| {
                        v.rows("tab_rows").iter().any(|r| {
                            r.get("local_id") == Some(&text(&guid))
                                && r.get("parent_id") == Some(&text(&t.guid))
                        })
                    });
                    if !held {
                        v.miss(e, "children");
                    }
                }
                let (ref_kind, space) = match t.space_id.as_deref() {
                    None => (Cell::Null, Cell::Null),
                    Some(DEFAULT_SPACE) => (Cell::Integer(0), Cell::Null),
                    Some(id) => (Cell::Integer(1), text(id)),
                };
                if row.get("space_ref_kind").unwrap_or(&Cell::Null) != &ref_kind
                    || row.get("space_id").unwrap_or(&Cell::Null) != &space
                {
                    v.miss(e, "spaceId");
                }
                match &t.favicon {
                    None => {}
                    Some(bytes) => {
                        favicons += 1;
                        let found = v.find(
                            "tab_assets",
                            &[
                                ("tab_id", text(&t.guid)),
                                ("pane", Cell::Integer(0)),
                                ("format", Cell::Integer(0)),
                                ("bytes", Cell::Blob(bytes.clone())),
                                ("width", Cell::Null),
                                ("height", Cell::Null),
                            ],
                        );
                        if found.is_empty() {
                            v.miss(e, "favicon");
                        }
                    }
                }
                let adoption =
                    if synced.is_none() && matches!(kind, 1 | 2) && !roots.contains(&text(&t.guid))
                    {
                        Cell::Blob(export_digest.to_vec())
                    } else {
                        Cell::Null
                    };
                if row.get("bookmark_adoption_manifest").unwrap_or(&Cell::Null) != &adoption {
                    v.miss(e, "bookmark_adoption_manifest");
                }
                extra_panes(&mut v, row, handle, &t.split_extra_panes);
                pane_guids(&mut v, handle, &t.split_pane_guids);
                tab_states.push((row, t));
            }
            Body::MacUrlRule(r) => {
                let e = "SpaceURLRule";
                // A deleted rule whose Space the export does not hold is not
                // imported (an export where the account still awaits its
                // deletion is refused before verification).
                let reserved = matches!(
                    r.space_id.as_str(),
                    DEFAULT_SPACE | "__phi_kiosk__" | "space.incognito"
                );
                if r.deleted_date.is_some() && !reserved && !space_ids.contains(r.space_id.as_str())
                {
                    if !v.find("url_rules", &[("local_id", text(&r.id))]).is_empty() {
                        v.miss(e, "row");
                    }
                    continue;
                }
                *counts.entry("url_rules").or_default() += 1;
                let found = v.find("url_rules", &[("local_id", text(&r.id))]);
                let Some(row) = found.first().copied() else {
                    v.miss(e, "id");
                    continue;
                };
                v.column(e, "host", row, "host", text(&r.host), handle, None);
                v.column(
                    e,
                    "pathPrefix",
                    row,
                    "path_prefix",
                    text_or_null(&r.path_prefix),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "askBeforeRouting",
                    row,
                    "ask",
                    flag(r.ask_before_routing),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "sortOrder",
                    row,
                    "sort_order",
                    Cell::Integer(r.sort_order),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "createdDate",
                    row,
                    "created_at",
                    date(r.created_date),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "syncId",
                    row,
                    "sync_uuid",
                    name_or_null(&r.sync_id),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "contentUpdatedDate",
                    row,
                    "content_edited_at",
                    date_or_null(r.content_updated_date),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "targetUpdatedDate",
                    row,
                    "target_edited_at",
                    date_or_null(r.target_updated_date),
                    handle,
                    None,
                );
                v.column(
                    e,
                    "deletedDate",
                    row,
                    "deleted_at",
                    date_or_null(r.deleted_date),
                    handle,
                    None,
                );
                let unpublished = if synced.is_some() {
                    r.sync_id.is_some() && !published(&r.id)
                } else {
                    rules_unsynced && r.sync_id.is_some()
                };
                let published_rule = published(&r.id);
                if published_rule {
                    // A published rule (ruling R6): its stamps come from its
                    // baseline or the legacy snapshot rule, checked by
                    // bounds; a local change sets `pending_local_edit`.
                    let integer = |c: Option<&Cell>| matches!(c, Some(Cell::Integer(n)) if *n >= 0);
                    if !integer(row.get("content_stamp")) || !integer(row.get("target_stamp")) {
                        v.miss("url_rules", "content_stamp");
                    }
                    if !matches!(row.get("rank"), Some(Cell::Blob(_))) {
                        v.miss("url_rules", "rank");
                    }
                    if r.pending_local_edit && row.get("pending_local_edit") != Some(&flag(true)) {
                        v.miss(e, "pendingLocalEdit");
                    }
                }
                if !published_rule {
                    v.column(
                        e,
                        "pendingLocalEdit",
                        row,
                        "pending_local_edit",
                        flag(r.pending_local_edit || unpublished),
                        handle,
                        None,
                    );
                    let stamp = |bits: Option<u64>| {
                        if unpublished {
                            ms_or_null(bits.or(Some(r.created_date)))
                        } else {
                            Cell::Null
                        }
                    };
                    for (column, expected) in [
                        ("content_stamp", stamp(r.content_updated_date)),
                        ("target_stamp", stamp(r.target_updated_date)),
                        (
                            "delete_decided_at",
                            if unpublished {
                                ms_or_null(r.deleted_date)
                            } else {
                                Cell::Null
                            },
                        ),
                    ] {
                        if row.get(column).unwrap_or(&Cell::Null) != &expected {
                            v.miss("url_rules", column);
                        }
                    }
                    let rank = row.get("rank").unwrap_or(&Cell::Null).clone();
                    if unpublished && r.deleted_date.is_none() {
                        ranked
                            .entry((
                                row.get("target_kind")
                                    .and_then(|c| match c {
                                        Cell::Integer(k) => Some(*k),
                                        _ => None,
                                    })
                                    .unwrap_or(-1),
                                row.get("space_id").cloned().unwrap_or(Cell::Null),
                            ))
                            .or_default()
                            .push((r.sort_order, r.id.clone(), rank));
                    } else if rank != Cell::Null {
                        v.miss("url_rules", "rank");
                    }
                }
                if unpublished && let Some(id) = &r.sync_id {
                    let deleted = r.deleted_date.is_some();
                    let mut cursor = Row::new();
                    for (column, value) in [
                        ("kind", Cell::Integer(5)),
                        ("identity", Cell::Blob(id.as_bytes().to_vec())),
                        ("server_version", Cell::Integer(0)),
                        ("comparison_version", Cell::Integer(1)),
                        (
                            "local_claim",
                            if deleted { Cell::Null } else { text(&r.id) },
                        ),
                        ("delete_decided_at", ms_or_null(r.deleted_date)),
                        ("deleted_at_ms", ms_or_null(r.deleted_date)),
                        ("deleted_before_publish", flag(deleted)),
                    ] {
                        cursor.insert(column.to_owned(), value);
                    }
                    cursors.push(cursor);
                }
                v.column(
                    e,
                    "mergePartnerSyncId",
                    row,
                    "merge_partner_uuid",
                    name_or_null(&r.merge_partner_sync_id),
                    handle,
                    None,
                );
                let (kind, space) = match r.space_id.as_str() {
                    DEFAULT_SPACE => (0, Cell::Null),
                    "__phi_kiosk__" => (2, Cell::Null),
                    "space.incognito" => (3, Cell::Null),
                    id => (1, text(id)),
                };
                if row.get("target_kind") != Some(&Cell::Integer(kind))
                    || row.get("space_id").unwrap_or(&Cell::Null) != &space
                {
                    v.miss(e, "spaceId");
                }
            }
            Body::MacDataSettings(d) => {
                settings += 1;
                let e = "BrowserDataSettingsModel";
                let code = match d.pinned_tab_scope.as_str() {
                    "app" => 0,
                    "profile" => 1,
                    "space" => 2,
                    _ => -1,
                };
                if v.find(
                    "data_settings",
                    &[
                        ("actual_pin_scope", Cell::Integer(code)),
                        ("desired_pin_scope", Cell::Integer(code)),
                        ("scope_generation", Cell::Integer(0)),
                    ],
                )
                .is_empty()
                {
                    v.miss(e, "pinnedTabScopeRawValue");
                }
                if d.id != "browser-data-settings"
                    && v.extension(SOURCE_RECORD, handle, "id")
                        .and_then(|k| k.get("raw_value"))
                        != Some(&Cell::Blob(d.id.as_bytes().to_vec()))
                {
                    v.miss(e, "id");
                }
            }
            Body::Default(value) if value.domain == DefaultsDomain::Account => {
                preferences(&mut v, &value.key, &value.value);
            }
            Body::FilePart(_) | Body::Default(_) => {}
        }
        // The export's own extensions of the record.
        for extension in &record.extensions {
            let kind = match extension.class {
                crate::legacy_export::ExtensionClass::LocalOnly => value_kind::LOCAL_ONLY,
                crate::legacy_export::ExtensionClass::Unclassified => value_kind::UNCLASSIFIED,
            };
            let kept = v.extension(SOURCE_RECORD, handle, &extension.field);
            if kept.and_then(|k| k.get("raw_value")) != Some(&Cell::Blob(extension.value.clone()))
                || kept.and_then(|k| k.get("value_kind")) != Some(&Cell::Integer(kind))
            {
                v.miss("extension", &extension.field);
            }
        }
    }
    if settings == 0
        && v.find(
            "data_settings",
            &[
                ("actual_pin_scope", Cell::Integer(1)),
                ("desired_pin_scope", Cell::Integer(1)),
                ("scope_generation", Cell::Integer(0)),
            ],
        )
        .is_empty()
    {
        v.miss("BrowserDataSettingsModel", "pinnedTabScopeRawValue");
    }
    // Every row is accounted for: as many rows as records, every other row
    // matched by a check above.
    for (table, entity) in [
        ("profiles", "ProfileModel"),
        ("spaces", "SpaceModel"),
        ("tab_rows", "TabDataModel"),
        ("url_rules", "SpaceURLRule"),
    ] {
        let expected = counts.get(table).copied().unwrap_or(0);
        let actual = v.rows(table).len();
        if actual > expected {
            for _ in expected..actual {
                v.miss(entity, "row");
            }
        }
    }
    if v.rows("tab_assets").len() != favicons {
        v.miss("TabDataModel", "favicon");
    }
    // M6-4: the sync tables (and form A's evidence row, visited here).
    if let Some(expect) = &synced {
        sync::check(&mut v, expect, 0);
    }
    // M6-4: the device's legacy settings (registers or typed evidence).
    if let Some(row) = sync::settings(&mut v, records, synced.as_ref().is_some_and(|s| s.active)) {
        cursors.push(row);
    }
    for table in [
        "bookmark_roots",
        "space_preferences",
        "legacy_extensions",
        "data_settings",
    ] {
        let rows = v.rows(table).len();
        for position in 0..rows {
            let key = match table {
                "bookmark_roots" => "bookmark_roots",
                "space_preferences" => "space_preferences",
                "legacy_extensions" => "legacy_extensions",
                _ => "data_settings",
            };
            if !v.visited.contains(&(key, position)) {
                v.miss(table, "row");
            }
        }
    }
    // The ranks of never-published live rules: stamp 0, legal, rising with
    // each bucket's order.
    for members in ranked.values_mut() {
        members.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        let mut previous: Option<String> = None;
        for (_, _, cell) in members.iter() {
            let value = match cell {
                Cell::Blob(bytes) => StoredRank::decode(bytes).ok().and_then(|rank| {
                    (rank.stamp() == 0)
                        .then(|| rank.legal_value().map(str::to_owned))
                        .flatten()
                }),
                _ => None,
            };
            match value {
                Some(value) if previous.as_ref().is_none_or(|p| *p < value) => {
                    previous = Some(value);
                }
                _ => v.miss("url_rules", "rank"),
            }
        }
    }
    // The cursors: exactly one per never-published rule, as the core's own
    // create leaves it, and nothing else.
    let stored = v.rows("entity_cursors");
    let mut matched = vec![false; stored.len()];
    let cursor_index: BTreeMap<_, _> = stored
        .iter()
        .enumerate()
        .map(|(i, row)| ((row.get("kind"), row.get("identity")), i))
        .collect();
    for expected in &cursors {
        let found = cursor_index
            .get(&(expected.get("kind"), expected.get("identity")))
            .copied();
        let Some(position) = found else {
            v.miss("entity_cursors", "row");
            continue;
        };
        matched[position] = true;
        let row = &stored[position];
        for (column, actual) in row {
            let wanted =
                expected
                    .get(column)
                    .cloned()
                    .unwrap_or(if CURSOR_SET.contains(&column.as_str()) {
                        Cell::Integer(0)
                    } else {
                        Cell::Null
                    });
            let wildcard = wanted == Cell::Text(sync::ANY_OUTBOUND.to_owned());
            if wanted == Cell::Text(sync::AWAITING_OUTBOUND.to_owned()) {
                // The row's projection: an entity of the cursor's kind.
                if *actual == Cell::Null
                    || !sync::outbound_ok(expected.get("kind").unwrap_or(&Cell::Null), actual)
                {
                    v.miss("entity_cursors", column);
                }
            } else if wildcard {
                if !sync::outbound_ok(expected.get("kind").unwrap_or(&Cell::Null), actual) {
                    v.miss("entity_cursors", column);
                }
            } else if *actual != wanted {
                v.miss("entity_cursors", column);
            }
        }
    }
    for _ in matched.iter().filter(|m| !**m) {
        v.miss("entity_cursors", "row");
    }
    // M6-4a: the publication state of never-published tabs and Spaces.
    state::tabs(&mut v, &scope, &tab_states, &roots);
    state::spaces(&mut v, &scope, &space_states);
    // Nothing that an import must not create (the sync tables of a store
    // with legacy sync state are checked against their expectation).
    for table in EMPTY_TABLES {
        if table == "setting_values" {
            continue; // Checked by `sync::settings`.
        }
        if synced.is_some()
            && matches!(
                table,
                "profile_mappings"
                    | "space_mappings"
                    | "sync_state"
                    | "kind_sync_state"
                    | "lifecycle_journals"
            )
        {
            continue;
        }
        for _ in v.rows(table) {
            v.miss(table, "row");
        }
    }
    for (table, column) in UNWRITTEN {
        let written = v
            .rows(table)
            .iter()
            .filter(|row| row.get(column).is_some_and(|c| *c != Cell::Null))
            .count();
        for _ in 0..written {
            v.miss(table, column);
        }
    }
    let meta = v.rows("store_meta").first();
    if meta.and_then(|m| m.get("migration_uuid")) != Some(&Cell::Blob(migration.to_vec())) {
        v.miss("store_meta", "migration_uuid");
    }
    if meta.and_then(|m| m.get("imported_manifest_digest"))
        != Some(&Cell::Blob(export_digest.to_vec()))
    {
        v.miss("store_meta", "imported_manifest_digest");
    }
    v.mismatches
        .into_iter()
        .map(|((entity, property), count)| Mismatch {
            entity,
            property,
            count,
        })
        .collect()
}

/// `splitExtraPanes`: the pane columns hold the decoded panes, or an
/// extension holds the text.
fn extra_panes(v: &mut Verifier<'_>, row: &Row, handle: &[u8], value: &Option<String>) {
    let columns = ["pane3_url", "pane3_title", "pane4_url", "pane4_title"];
    let Some(value) = value else {
        if columns
            .iter()
            .any(|c| row.get(*c).unwrap_or(&Cell::Null) != &Cell::Null)
        {
            v.miss("TabDataModel", "splitExtraPanes");
        }
        return;
    };
    let kept = v
        .extension(SOURCE_RECORD, handle, "splitExtraPanes")
        .and_then(|k| k.get("raw_value"))
        == Some(&Cell::Blob(value.as_bytes().to_vec()));
    if kept {
        return;
    }
    let decoded: Option<Vec<(String, Option<String>)>> =
        serde_json::from_str::<serde_json::Value>(value)
            .ok()
            .and_then(|json| {
                json.as_array()?
                    .iter()
                    .map(|pane| {
                        Some((
                            pane.get("url")?.as_str()?.to_owned(),
                            pane.get("title")
                                .and_then(|t| t.as_str())
                                .map(str::to_owned),
                        ))
                    })
                    .collect()
            });
    let matches = decoded.is_some_and(|panes| {
        let cell = |i: usize, title: bool| -> Cell {
            panes.get(i).map_or(
                Cell::Null,
                |(url, t)| {
                    if title { text_or_null(t) } else { text(url) }
                },
            )
        };
        panes.len() <= 2
            && row.get("pane3_url").unwrap_or(&Cell::Null) == &cell(0, false)
            && row.get("pane3_title").unwrap_or(&Cell::Null) == &cell(0, true)
            && row.get("pane4_url").unwrap_or(&Cell::Null) == &cell(1, false)
            && row.get("pane4_title").unwrap_or(&Cell::Null) == &cell(1, true)
    });
    if !matches {
        v.miss("TabDataModel", "splitExtraPanes");
    }
}

/// `splitPaneGuids`: the listed rows form one unit in list order (anchor and
/// slots), or an extension holds the text.
fn pane_guids(v: &mut Verifier<'_>, handle: &[u8], value: &Option<String>) {
    let Some(value) = value else { return };
    let kept = v
        .extension(SOURCE_RECORD, handle, "splitPaneGuids")
        .and_then(|k| k.get("raw_value"))
        == Some(&Cell::Blob(value.as_bytes().to_vec()));
    if kept {
        return;
    }
    let list: Option<Vec<String>> = serde_json::from_str::<serde_json::Value>(value)
        .ok()
        .and_then(|json| {
            json.as_array()?
                .iter()
                .map(|g| g.as_str().map(str::to_owned))
                .collect()
        });
    let unit = list.is_some_and(|list| {
        let anchor = list.first().cloned().unwrap_or_default();
        !list.is_empty()
            && list.iter().enumerate().all(|(slot, guid)| {
                v.rows("tab_rows").iter().any(|r| {
                    r.get("local_id") == Some(&text(guid))
                        && r.get("split_anchor") == Some(&text(&anchor))
                        && r.get("split_slot") == Some(&Cell::Integer(slot as i64))
                })
            })
    });
    if !unit {
        v.miss("TabDataModel", "splitPaneGuids");
    }
}

/// The account's defaults that the import reads: each value is in
/// `space_preferences`, in an extension of the Space's preferences, or the
/// whole value is kept as an extension.
fn preferences(v: &mut Verifier<'_>, key: &str, bytes: &[u8]) {
    let whole = |v: &mut Verifier<'_>| {
        v.find(
            "legacy_extensions",
            &[
                ("source", text(SOURCE_DEFAULTS)),
                ("record_id", Cell::Blob(key.as_bytes().to_vec())),
                ("field", text("")),
                ("value_kind", Cell::Integer(value_kind::PLIST)),
                ("raw_value", Cell::Blob(bytes.to_vec())),
            ],
        )
        .len()
            == 1
    };
    let place = |v: &mut Verifier<'_>, space: &str, name: &str, value: Cell| -> bool {
        if value == Cell::Null {
            // Any value: the harmony that the native decoder derives.
            return !v
                .find(
                    "space_preferences",
                    &[("space_id", text(space)), ("key", text(name))],
                )
                .is_empty();
        }
        let column = if matches!(value, Cell::Text(_)) {
            "text_value"
        } else {
            "raw_number"
        };
        if !v
            .find(
                "space_preferences",
                &[
                    ("space_id", text(space)),
                    ("key", text(name)),
                    (column, value.clone()),
                ],
            )
            .is_empty()
        {
            return true;
        }
        let raw = match &value {
            Cell::Text(t) => t.as_bytes().to_vec(),
            Cell::Blob(b) => b.clone(),
            _ => return false,
        };
        v.extension(SOURCE_PREFERENCES, space.as_bytes(), name)
            .and_then(|k| k.get("raw_value"))
            == Some(&Cell::Blob(raw))
    };
    let value = plist::decode(bytes);
    let entries: Option<Vec<(String, String, Cell)>> = match (key, &value) {
        ("spaceThemeIds", Ok(plist::Value::Dict(map))) => map
            .iter()
            .map(|(space, theme)| match theme {
                plist::Value::String(t) => Some((space.clone(), "theme".to_owned(), text(t))),
                _ => None,
            })
            .collect(),
        ("spacePureThemeSliderValues", Ok(plist::Value::Dict(map))) => map
            .iter()
            .map(|(space, n)| {
                Some((
                    space.clone(),
                    "pureTheme.slider".to_owned(),
                    Cell::Blob(raw_number(n)?),
                ))
            })
            .collect(),
        ("spaceThemeSaturations" | "spaceOverlayOpacities", Ok(plist::Value::Dict(map))) => {
            let prefix = if key == "spaceThemeSaturations" {
                "saturation."
            } else {
                "opacity."
            };
            let mut out = Vec::new();
            let mut ok = true;
            for (space, members) in map {
                match members {
                    plist::Value::Dict(members) => {
                        for (member, n) in members {
                            match raw_number(n) {
                                Some(raw) => out.push((
                                    space.clone(),
                                    format!("{prefix}{member}"),
                                    Cell::Blob(raw),
                                )),
                                None => ok = false,
                            }
                        }
                    }
                    _ => ok = false,
                }
            }
            ok.then_some(out)
        }
        ("spaceThemePalettes", Ok(plist::Value::Data(json))) => palettes(json),
        (
            "spaceThemeIds"
            | "spacePureThemeSliderValues"
            | "spaceThemeSaturations"
            | "spaceOverlayOpacities"
            | "spaceThemePalettes",
            _,
        ) => None,
        // `defaultSpaceId` and the sync state's keys are not imported here.
        _ => return,
    };
    let held = entries.clone().is_some_and(|entries| {
        let mut all = true;
        for (space, name, value) in entries {
            all &= place(v, &space, &name, value);
        }
        all
    });
    // A value kept whole is allowed beside the rows (input that the rows do
    // not reproduce); the rows of its Spaces are then accounted for by key.
    let kept = whole(v);
    if kept {
        for (space, name, _) in entries.into_iter().flatten() {
            place(v, &space, &name, Cell::Null);
        }
    }
    if !held && !kept {
        v.miss("defaults", key);
    }
}

/// The palette rows that `spaceThemePalettes` gives, from the JSON as the
/// Mac writes it: hue, saturation and brightness (1 before version 2) as
/// binary64, and the named harmony when there is one.
fn palettes(json: &[u8]) -> Option<Vec<(String, String, Cell)>> {
    let serde_json::Value::Object(map) = serde_json::from_slice(json).ok()? else {
        return None;
    };
    let number = |n: f64| -> Cell {
        let mut bytes = vec![1, 2];
        bytes.extend_from_slice(&n.to_bits().to_be_bytes());
        Cell::Blob(bytes)
    };
    let mut out = Vec::new();
    for (space, entry) in &map {
        let version = entry.get("version").map_or(Some(1), |v| v.as_i64())?;
        out.push((
            space.clone(),
            "palette.hue".to_owned(),
            number(entry.get("hue")?.as_f64()?),
        ));
        out.push((
            space.clone(),
            "palette.saturation".to_owned(),
            number(entry.get("saturation")?.as_f64()?),
        ));
        let brightness = if version < 2 {
            1.0
        } else {
            entry.get("brightness")?.as_f64()?
        };
        out.push((
            space.clone(),
            "palette.brightness".to_owned(),
            number(brightness),
        ));
        let harmony = entry
            .get("harmony")
            .and_then(|h| h.as_str())
            .map_or(Cell::Null, text);
        out.push((space.clone(), "palette.harmony".to_owned(), harmony));
    }
    Some(out)
}
