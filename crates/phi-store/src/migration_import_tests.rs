use super::*;
use crate::{
    control::ControlStore,
    migration::{
        self, AuthorityKind, BlockedReason, BuildProgress, RefusalClass,
        tests::{Account, FIRST, SECOND, identity, mac},
    },
    migration_export::{submit_chunk, submit_manifest},
};
use base64::Engine;
use phi_core::legacy_export::{
    Body, Chunk, ChunkEntry, DefaultEntry, DefaultValue, DefaultsDomain, Extension, ExtensionClass,
    FORMAT, Invalid, MacDataSettings, MacProfile, MacSpace, MacTab, MacUrlRule, Manifest, Record,
    RecordKind, SourceKind, default_handle, sha256,
};
use phi_core::legacy_import::{MAC_IMPORT_MAP, encode_extra_panes, encode_pane_guids};
use rusqlite::types::Value;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap},
    path::PathBuf,
};

pub(crate) const TARGET: [u8; 16] = [0x51; 16];

/// A stand-in for the host boundary's codec, as in the export's tests: the
/// bytes of a value are its `Debug` text.
#[derive(Default)]
pub(crate) struct Codec {
    manifests: RefCell<HashMap<Vec<u8>, Manifest>>,
    chunks: RefCell<HashMap<Vec<u8>, Chunk>>,
}
impl Decoder for Codec {
    fn manifest(&self, bytes: &[u8]) -> Result<Manifest, Invalid> {
        self.manifests
            .borrow()
            .get(bytes)
            .cloned()
            .ok_or(Invalid::Encoding)
    }
    fn chunk(&self, bytes: &[u8]) -> Result<Chunk, Invalid> {
        self.chunks
            .borrow()
            .get(bytes)
            .cloned()
            .ok_or(Invalid::Encoding)
    }
}

pub(crate) struct Export {
    pub(crate) manifest: Vec<u8>,
    pub(crate) digest: [u8; 32],
    pub(crate) chunks: Vec<Vec<u8>>,
}

/// An export of `records` (any order), three records to a chunk.
fn export(codec: &Codec, migration: [u8; 16], records: Vec<Record>) -> Export {
    export_of(codec, migration, mac(1).digest, records)
}
/// The export of `records` for attempt `migration` of the source `source`.
pub(crate) fn export_of(
    codec: &Codec,
    migration: [u8; 16],
    source: [u8; 32],
    mut records: Vec<Record>,
) -> Export {
    records.sort_by(|a, b| (a.body.kind(), &a.handle).cmp(&(b.body.kind(), &b.handle)));
    let chunks: Vec<Chunk> = records
        .chunks(3)
        .enumerate()
        .map(|(index, records)| Chunk {
            migration,
            index: index as u32,
            records: records.to_vec(),
        })
        .collect();
    let bytes: Vec<Vec<u8>> = chunks
        .iter()
        .map(|chunk| {
            let bytes = format!("{chunk:?}").into_bytes();
            codec
                .chunks
                .borrow_mut()
                .insert(bytes.clone(), chunk.clone());
            bytes
        })
        .collect();
    let mut counts: BTreeMap<RecordKind, u64> = BTreeMap::new();
    let mut defaults = Vec::new();
    // The `sync/` files of the export (M6-4): each file's parts in offset
    // order, its size and digest.
    type Parts = Vec<(u64, Vec<u8>)>;
    let mut parts: BTreeMap<(phi_core::legacy_export::FileKind, String), Parts> = BTreeMap::new();
    for record in &records {
        if let Body::FilePart(p) = &record.body {
            parts
                .entry((p.kind, p.name.clone()))
                .or_default()
                .push((p.offset, p.content.clone()));
        }
    }
    let files: Vec<phi_core::legacy_export::FileEntry> = parts
        .into_iter()
        .map(|((kind, name), mut parts)| {
            parts.sort();
            let whole: Vec<u8> = parts.into_iter().flat_map(|(_, c)| c).collect();
            phi_core::legacy_export::FileEntry {
                kind,
                name,
                size: whole.len() as u64,
                digest: sha256(&whole),
            }
        })
        .collect();
    for record in &records {
        *counts.entry(record.body.kind()).or_default() += 1;
        if let Body::Default(value) = &record.body {
            defaults.push(DefaultEntry {
                domain: value.domain,
                key: value.key.clone(),
                digest: sha256(&value.value),
            });
        }
    }
    let manifest = Manifest {
        format: FORMAT,
        migration,
        source_kind: SourceKind::Mac,
        source_schema: 14,
        source_digest: source,
        chunks: chunks
            .iter()
            .zip(&bytes)
            .map(|(chunk, bytes)| ChunkEntry {
                digest: sha256(bytes),
                records: chunk.records.len() as u32,
                size: bytes.len() as u64,
            })
            .collect(),
        counts: counts.into_iter().collect(),
        files,
        defaults,
    };
    let encoded = format!("{manifest:?}").into_bytes();
    codec
        .manifests
        .borrow_mut()
        .insert(encoded.clone(), manifest);
    Export {
        digest: sha256(&encoded),
        manifest: encoded,
        chunks: bytes,
    }
}

impl Account {
    pub(crate) fn building(&self) -> PathBuf {
        self.control_directory().join("data.sqlite.building")
    }
    /// Begins attempt `FIRST`, seals it with the export of `records` and
    /// stages every chunk.
    pub(crate) fn sealed_export(&self, codec: &Codec, records: Vec<Record>) -> Export {
        self.begin(FIRST, mac(1)).unwrap();
        let export = export(codec, FIRST, records);
        submit_manifest(
            &mut self.lock(),
            &identity(),
            FIRST,
            &export.manifest,
            codec,
        )
        .unwrap();
        for (index, bytes) in export.chunks.iter().enumerate() {
            submit_chunk(
                &mut self.lock(),
                &identity(),
                FIRST,
                export.digest,
                index as u32,
                bytes,
                codec,
            )
            .unwrap();
        }
        export
    }
    pub(crate) fn build(
        &self,
        digest: [u8; 32],
        target: [u8; 16],
        codec: &Codec,
    ) -> Result<Status, Error> {
        build(
            &mut self.lock(),
            &identity(),
            &self.data(),
            FIRST,
            digest,
            target,
            codec,
        )
    }
    pub(crate) fn halted_build(&self, digest: [u8; 32], codec: &Codec, step: Step) {
        let result = run_build(
            &mut self.lock(),
            &identity(),
            &self.data(),
            FIRST,
            digest,
            TARGET,
            codec,
            Some(step),
        );
        assert_eq!(result, Err(Error::Halted), "{step:?}");
    }
    fn target(&self) -> Connection {
        Connection::open_with_flags(self.building(), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
    }
    /// Every row of every data table, ordered, as SQL values.
    pub(crate) fn dump(&self) -> Vec<(String, Vec<Vec<Value>>)> {
        let db = self.target();
        schema::data_tables()
            .into_iter()
            .map(|table| {
                let mut statement = db
                    .prepare(&format!("SELECT * FROM {}", table.name))
                    .unwrap();
                let width = statement.column_count();
                let mut rows: Vec<Vec<Value>> = statement
                    .query_map([], |r| (0..width).map(|i| r.get::<_, Value>(i)).collect())
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                rows.sort_by_key(|row| format!("{row:?}"));
                (table.name, rows)
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Synthetic exports from the reference stores.

type Row = serde_json::Map<String, serde_json::Value>;

fn root() -> String {
    format!("{}/../..", env!("CARGO_MANIFEST_DIR"))
}

/// The records of `mac-v14.json`, as the exporter writes them: the handle is
/// the row's fixture ID, a reference the fixture ID it names.
fn fixture_records() -> Vec<Record> {
    let text = fs::read_to_string(format!("{}/compatibility/store/mac-v14.json", root())).unwrap();
    let fixture: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut records = Vec::new();
    for (entity, rows) in fixture["entities"].as_object().unwrap() {
        for row in rows.as_array().unwrap() {
            records.push(record(entity, row.as_object().unwrap()));
        }
    }
    records
}
fn record(entity: &str, row: &Row) -> Record {
    let s = |k: &str| row[k].as_str().unwrap().to_owned();
    let o = |k: &str| row.get(k).and_then(|v| v.as_str()).map(str::to_owned);
    let i = |k: &str| row[k].as_i64().unwrap();
    let b = |k: &str| row[k].as_bool().unwrap();
    let d = |k: &str| {
        row[k]
            .get("reference_seconds_f64_bits")
            .map(|bits| u64::from_str_radix(bits.as_str().unwrap(), 16).unwrap())
    };
    let r = |k: &str| o(k).map(String::into_bytes);
    let l = |k: &str| {
        row[k]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().as_bytes().to_vec())
            .collect()
    };
    let (handle, body) = match entity {
        "ProfileModel" => (
            s("guid"),
            Body::MacProfile(MacProfile {
                guid: s("guid"),
                profile_id: s("profileId"),
                display_name: o("displayName"),
                sync_id: o("syncId"),
                created_date: d("createdDate"),
                tabs: l("tabs"),
                bookmark_root: r("bookmarkRoot"),
            }),
        ),
        "SpaceModel" => (
            s("spaceId"),
            Body::MacSpace(MacSpace {
                space_id: s("spaceId"),
                profile_id: s("profileId"),
                name: s("name"),
                color_hex: s("colorHex"),
                icon_name: s("iconName"),
                sort_order: i("sortOrder"),
                created_date: d("createdDate").unwrap(),
                updated_date: d("updatedDate").unwrap(),
                bookmark_root: r("bookmarkRoot"),
            }),
        ),
        "TabDataModel" => (
            s("guid"),
            Body::MacTab(Box::new(MacTab {
                guid: s("guid"),
                title: s("title"),
                index: i("index"),
                url: s("url"),
                favicon: o("favicon").map(|text| {
                    base64::engine::general_purpose::STANDARD
                        .decode(text)
                        .unwrap()
                }),
                created_date: d("createdDate").unwrap(),
                updated_date: d("updatedDate").unwrap(),
                kind: i("type"),
                override_title: o("overrideTitle"),
                is_openned: b("isOpenned"),
                is_created_by_chromium: b("isCreatedByChromium"),
                need_update_meta_data: b("needUpdateMetaData"),
                space_id: o("spaceId"),
                profile_id: o("profileId"),
                source: i("source"),
                secondary_url: o("secondaryUrl"),
                secondary_title: o("secondaryTitle"),
                split_extra_panes: o("splitExtraPanes"),
                split_partner_guid: o("splitPartnerGuid"),
                split_pane_guids: o("splitPaneGuids"),
                layout: o("layout"),
                last_seen: d("lastSeen"),
                icon: s("icon"),
                pin_lineage_id: o("pinLineageId"),
                is_pinned_tab_dormant: b("isPinnedTabDormant"),
                sync_id: o("syncId"),
                content_updated_date: d("contentUpdatedDate"),
                location_updated_date: d("locationUpdatedDate"),
                parent: r("parent"),
                children: l("children"),
                profile: r("profile"),
            })),
        ),
        "SpaceURLRule" => (
            s("id"),
            Body::MacUrlRule(MacUrlRule {
                id: s("id"),
                space_id: s("spaceId"),
                host: s("host"),
                path_prefix: o("pathPrefix"),
                ask_before_routing: b("askBeforeRouting"),
                sort_order: i("sortOrder"),
                created_date: d("createdDate").unwrap(),
                sync_id: o("syncId"),
                content_updated_date: d("contentUpdatedDate"),
                target_updated_date: d("targetUpdatedDate"),
                deleted_date: d("deletedDate"),
                pending_local_edit: b("pendingLocalEdit"),
                merge_partner_sync_id: o("mergePartnerSyncId"),
            }),
        ),
        "BrowserDataSettingsModel" => (
            s("id"),
            Body::MacDataSettings(MacDataSettings {
                id: s("id"),
                pinned_tab_scope: s("pinnedTabScopeRawValue"),
            }),
        ),
        other => panic!("{other}"),
    };
    Record {
        handle: handle.into_bytes(),
        body,
        extensions: Vec::new(),
    }
}

/// A value of `mac-defaults-plist.json`: `plutil`'s bytes.
fn plist(name: &str) -> Vec<u8> {
    let text = fs::read_to_string(format!(
        "{}/compatibility/store/mac-defaults-plist.json",
        root()
    ))
    .unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let hex = value["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()["bplist"]
        .as_str()
        .unwrap()
        .to_owned();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
fn default_record(key: &str, value: Vec<u8>) -> Record {
    Record {
        handle: default_handle(DefaultsDomain::Account, key),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Account,
            key: key.into(),
            value,
        }),
        extensions: Vec::new(),
    }
}

pub(crate) fn tab<'r>(records: &'r mut [Record], handle: &str) -> &'r mut MacTab {
    records
        .iter_mut()
        .find_map(|r| match &mut r.body {
            Body::MacTab(t) if r.handle == handle.as_bytes() => Some(&mut **t),
            _ => None,
        })
        .unwrap()
}

/// Recomputes `ProfileModel.tabs` and `TabDataModel.children` from each
/// Tab's `profile` and `parent`, as the legacy store keeps them.
pub(crate) fn relink(records: &mut [Record]) {
    type Links = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
    let tabs: Vec<Links> = records
        .iter()
        .filter_map(|r| match &r.body {
            Body::MacTab(t) => Some((r.handle.clone(), t.profile.clone(), t.parent.clone())),
            _ => None,
        })
        .collect();
    for record in records.iter_mut() {
        let handle = record.handle.clone();
        match &mut record.body {
            Body::MacProfile(p) => {
                p.tabs = tabs
                    .iter()
                    .filter(|(_, profile, _)| profile.as_deref() == Some(&handle[..]))
                    .map(|(h, _, _)| h.clone())
                    .collect();
            }
            Body::MacTab(t) => {
                t.children = tabs
                    .iter()
                    .filter(|(_, _, parent)| parent.as_deref() == Some(&handle[..]))
                    .map(|(h, _, _)| h.clone())
                    .collect();
            }
            _ => {}
        }
    }
}

pub(crate) fn copy_tab<'r>(records: &'r mut Vec<Record>, like: &str, guid: &str) -> &'r mut MacTab {
    let mut copy = records
        .iter()
        .find(|r| r.handle == like.as_bytes())
        .unwrap()
        .clone();
    copy.handle = guid.as_bytes().to_vec();
    if let Body::MacTab(t) = &mut copy.body {
        t.guid = guid.into();
        t.sync_id = None;
    }
    records.push(copy);
    let at = records.len() - 1;
    match &mut records[at].body {
        Body::MacTab(t) => t,
        _ => unreachable!(),
    }
}

/// `mac-v14.json` widened so that every V14 column and the defaults are
/// exercised: a unit of three App Pins, a split bookmark with two extra
/// panes, the full NUL-bearing strings of `mac-v13-nul-loss.json`, an export
/// extension, and the account's appearance defaults.
pub(crate) fn wide_records() -> Vec<Record> {
    let mut records = fixture_records();
    let list = encode_pane_guids(&["u1".into(), "u2".into(), "u3".into()]);
    for (index, guid) in ["u1", "u2", "u3"].iter().enumerate() {
        let pin = copy_tab(&mut records, "pin-a", guid);
        pin.split_partner_guid = None;
        pin.pin_lineage_id = Some(format!("lineage-{guid}"));
        pin.index = index as i64 + 2;
        pin.split_pane_guids = Some(list.clone());
        pin.last_seen = Some(0x41c4_dc93_8000_0001 + index as u64);
    }
    tab(&mut records, "bookmark").split_extra_panes = Some(encode_extra_panes(&[
        ("https://c.test/".into(), Some("C".into())),
        ("https://d.test/".into(), None),
    ]));
    let loss = fs::read_to_string(format!(
        "{}/compatibility/store/mac-v13-nul-loss.json",
        root()
    ))
    .unwrap();
    let loss: serde_json::Value = serde_json::from_str(&loss).unwrap();
    let before = |field: &str| {
        loss["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["field"] == field)
            .unwrap()["before"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    tab(&mut records, "bookmark").title = before("title");
    for record in records.iter_mut() {
        if let Body::MacProfile(p) = &mut record.body
            && p.profile_id == "Default"
        {
            p.display_name = Some(before("displayName"));
        }
    }
    records
        .iter_mut()
        .find(|r| r.handle == b"ordinary-tab")
        .unwrap()
        .extensions = vec![Extension {
        field: "windowFrame".into(),
        class: ExtensionClass::LocalOnly,
        value: vec![1, 2, 3],
    }];
    relink(&mut records);
    for (key, case) in [
        ("defaultSpaceId", "default_space"),
        ("spaceOverlayOpacities", "opacities"),
        ("spacePureThemeSliderValues", "slider_values"),
        ("spaceThemeIds", "theme_ids"),
        ("spaceThemePalettes", "palettes"),
        ("spaceThemeSaturations", "saturations"),
    ] {
        records.push(default_record(key, plist(case)));
    }
    records
}

// ---------------------------------------------------------------------------
// The field-level witness.

fn tag2(bits: Option<u64>) -> Option<Vec<u8>> {
    bits.map(|bits| {
        let mut bytes = vec![1, 2];
        bytes.extend_from_slice(&bits.to_be_bytes());
        bytes
    })
}
fn bytes(text: &Option<String>) -> Option<Vec<u8>> {
    text.as_ref().map(|t| t.as_bytes().to_vec())
}
fn extension(db: &Connection, record: &[u8], field: &str) -> Option<Vec<u8>> {
    db.query_row(
        "SELECT raw_value FROM legacy_extensions WHERE source='mac' AND record_id=? AND field=?",
        params![record, field],
        |r| r.get(0),
    )
    .optional()
    .unwrap()
}
fn one<T: rusqlite::types::FromSql>(db: &Connection, sql: &str, key: &str) -> T {
    db.query_row(sql, [key], |r| r.get(0))
        .unwrap_or_else(|e| panic!("{sql} [{key}]: {e}"))
}
fn ids(db: &Connection, sql: &str, key: &str) -> BTreeSet<String> {
    db.prepare(sql)
        .unwrap()
        .query_map([key], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Walks `MAC_IMPORT_MAP` over every record of the export and finds each
/// value again in its column, its derivation or its extension, reading the
/// target with SQL and the export's typed records only. A property without a
/// check fails by name. Returns the number of checks.
fn witness(db: &Connection, records: &[Record], digest: &[u8; 32]) -> usize {
    let guid_of: BTreeMap<&[u8], String> = records
        .iter()
        .filter_map(|r| match &r.body {
            Body::MacTab(t) => Some((r.handle.as_slice(), t.guid.clone())),
            _ => None,
        })
        .collect();
    let profile_of: BTreeMap<&[u8], String> = records
        .iter()
        .filter_map(|r| match &r.body {
            Body::MacProfile(p) => Some((r.handle.as_slice(), p.profile_id.clone())),
            _ => None,
        })
        .collect();
    let mut checked = 0;
    for record in records {
        let entity = match &record.body {
            Body::MacProfile(_) => "ProfileModel",
            Body::MacSpace(_) => "SpaceModel",
            Body::MacTab(_) => "TabDataModel",
            Body::MacUrlRule(_) => "SpaceURLRule",
            Body::MacDataSettings(_) => "BrowserDataSettingsModel",
            _ => continue,
        };
        for (_, property, _) in MAC_IMPORT_MAP.iter().filter(|(e, _, _)| *e == entity) {
            let at = format!(
                "{entity}.{property} of {:?}",
                String::from_utf8_lossy(&record.handle)
            );
            let ok = match &record.body {
                Body::MacProfile(p) => {
                    let id = p.profile_id.as_str();
                    let q =
                        |column: &str| format!("SELECT {column} FROM profiles WHERE local_id=?");
                    match *property {
                        "profileId" => one::<String>(db, &q("local_id"), id) == id,
                        "guid" => one::<String>(db, &q("guid"), id) == p.guid,
                        "displayName" => {
                            one::<Option<String>>(db, &q("display_name"), id) == p.display_name
                        }
                        "syncId" => {
                            one::<Option<Vec<u8>>>(db, &q("sync_uuid"), id) == bytes(&p.sync_id)
                        }
                        "createdDate" => {
                            one::<Option<Vec<u8>>>(db, &q("created_at"), id) == tag2(p.created_date)
                        }
                        "tabs" => {
                            ids(db, "SELECT local_id FROM tab_rows WHERE profile_id=?", id)
                                == p.tabs.iter().map(|h| guid_of[&h[..]].clone()).collect()
                        }
                        "bookmarkRoot" => match &p.bookmark_root {
                            None => extension(db, &record.handle, "bookmarkRoot").is_none(),
                            Some(handle) => {
                                let alias = ids(
                                    db,
                                    "SELECT root_id FROM bookmark_roots WHERE profile_id=? AND space_ref_kind=0",
                                    id,
                                );
                                alias.contains(&guid_of[&handle[..]])
                                    || extension(db, &record.handle, "bookmarkRoot").as_ref()
                                        == Some(handle)
                            }
                        },
                        _ => panic!("no check for {at}"),
                    }
                }
                Body::MacSpace(s) => {
                    let id = s.space_id.as_str();
                    let q = |column: &str| format!("SELECT {column} FROM spaces WHERE local_id=?");
                    match *property {
                        "spaceId" => one::<String>(db, &q("local_id"), id) == id,
                        "profileId" => one::<String>(db, &q("profile_id"), id) == s.profile_id,
                        "name" => one::<String>(db, &q("name"), id) == s.name,
                        "colorHex" => one::<String>(db, &q("color_hex"), id) == s.color_hex,
                        "iconName" => one::<String>(db, &q("icon_name"), id) == s.icon_name,
                        "sortOrder" => one::<i64>(db, &q("sort_order"), id) == s.sort_order,
                        "createdDate" => {
                            Some(one::<Vec<u8>>(db, &q("created_at"), id))
                                == tag2(Some(s.created_date))
                        }
                        "updatedDate" => {
                            Some(one::<Vec<u8>>(db, &q("updated_at"), id))
                                == tag2(Some(s.updated_date))
                        }
                        "bookmarkRoot" => {
                            let (kind, space) = if id == "default-space" {
                                (0, "")
                            } else {
                                (1, id)
                            };
                            let alias: Option<String> = db
                                .query_row(
                                    "SELECT root_id FROM bookmark_roots WHERE profile_id=? AND space_ref_kind=? AND space_ref_id=?",
                                    params![s.profile_id, kind, space],
                                    |r| r.get(0),
                                )
                                .optional()
                                .unwrap();
                            alias == s.bookmark_root.as_ref().map(|h| guid_of[&h[..]].clone())
                        }
                        _ => panic!("no check for {at}"),
                    }
                }
                Body::MacTab(t) => {
                    let id = t.guid.as_str();
                    let q =
                        |column: &str| format!("SELECT {column} FROM tab_rows WHERE local_id=?");
                    let text = |column: &str| one::<Option<String>>(db, &q(column), id);
                    let blob = |column: &str| one::<Option<Vec<u8>>>(db, &q(column), id);
                    let flag = |column: &str| one::<bool>(db, &q(column), id);
                    let kind: i64 = one(db, &q("row_kind"), id);
                    match *property {
                        "guid" => text("local_id").as_deref() == Some(id),
                        "type" => {
                            one::<i64>(db, &q("source_type"), id) == t.kind
                                && kind
                                    == match t.kind {
                                        2 => 1,
                                        3 => 2,
                                        1 => 3,
                                        0 => 4,
                                        _ => 5,
                                    }
                        }
                        "title" => text("title").as_deref() == Some(t.title.as_str()),
                        "url" => text("url").as_deref() == Some(t.url.as_str()),
                        "overrideTitle" => text("override_title") == t.override_title,
                        "index" => one::<i64>(db, &q("local_index"), id) == t.index,
                        "createdDate" => blob("created_at") == tag2(Some(t.created_date)),
                        "updatedDate" => blob("updated_at") == tag2(Some(t.updated_date)),
                        "lastSeen" => blob("last_seen") == tag2(t.last_seen),
                        "contentUpdatedDate" => {
                            blob("content_edited_at") == tag2(t.content_updated_date)
                        }
                        "locationUpdatedDate" => {
                            blob("location_edited_at") == tag2(t.location_updated_date)
                        }
                        "source" => one::<i64>(db, &q("source"), id) == t.source,
                        "icon" => text("icon").as_deref() == Some(t.icon.as_str()),
                        "isOpenned" => flag("is_opened") == t.is_openned,
                        "isCreatedByChromium" => {
                            flag("created_by_chromium") == t.is_created_by_chromium
                        }
                        "needUpdateMetaData" => flag("needs_metadata") == t.need_update_meta_data,
                        "isPinnedTabDormant" => flag("pin_dormant") == t.is_pinned_tab_dormant,
                        "profileId" => text("profile_id") == t.profile_id,
                        "secondaryUrl" => text("secondary_url") == t.secondary_url,
                        "secondaryTitle" => text("secondary_title") == t.secondary_title,
                        "pinLineageId" => blob("pin_lineage") == bytes(&t.pin_lineage_id),
                        "splitPartnerGuid" => text("split_partner") == t.split_partner_guid,
                        "layout" => {
                            text("layout") == t.layout
                                || (text("layout").is_none()
                                    && extension(db, &record.handle, "layout") == bytes(&t.layout))
                        }
                        "spaceId" => {
                            let stored: (Option<i64>, Option<String>) = db
                                .query_row(&q("space_ref_kind,space_id"), [id], |r| {
                                    Ok((r.get(0)?, r.get(1)?))
                                })
                                .unwrap();
                            stored
                                == match t.space_id.as_deref() {
                                    None => (None, None),
                                    Some("default-space") => (Some(0), None),
                                    Some(other) => (Some(1), Some(other.to_owned())),
                                }
                        }
                        "syncId" => {
                            if matches!(kind, 1 | 2) {
                                blob("sync_uuid") == bytes(&t.sync_id)
                            } else {
                                blob("sync_uuid").is_none()
                                    && extension(db, &record.handle, "syncId") == bytes(&t.sync_id)
                            }
                        }
                        "parent" => {
                            text("parent_id") == t.parent.as_ref().map(|h| guid_of[&h[..]].clone())
                        }
                        "children" => {
                            ids(db, "SELECT local_id FROM tab_rows WHERE parent_id=?", id)
                                == t.children.iter().map(|h| guid_of[&h[..]].clone()).collect()
                        }
                        "profile" => {
                            text("profile_id")
                                == t.profile.as_ref().map(|h| profile_of[&h[..]].clone())
                        }
                        "favicon" => {
                            let stored: Option<(i64, i64, Vec<u8>)> = db
                                .query_row(
                                    "SELECT pane,format,bytes FROM tab_assets WHERE tab_id=?",
                                    [id],
                                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                                )
                                .optional()
                                .unwrap();
                            stored == t.favicon.clone().map(|bytes| (0, 0, bytes))
                        }
                        "splitExtraPanes" => {
                            let kept = extension(db, &record.handle, "splitExtraPanes");
                            match &t.split_extra_panes {
                                None => kept.is_none() && text("pane3_url").is_none(),
                                Some(raw) => {
                                    let mut panes = Vec::new();
                                    if let Some(url) = text("pane3_url") {
                                        panes.push((url, text("pane3_title")));
                                    }
                                    if let Some(url) = text("pane4_url") {
                                        panes.push((url, text("pane4_title")));
                                    }
                                    kept.as_deref() == Some(raw.as_bytes())
                                        || (kept.is_none() && encode_extra_panes(&panes) == *raw)
                                }
                            }
                        }
                        "splitPaneGuids" => {
                            let kept = extension(db, &record.handle, "splitPaneGuids");
                            match &t.split_pane_guids {
                                None => kept.is_none(),
                                Some(raw) => {
                                    let anchor = text("split_anchor");
                                    let members: Vec<String> = db
                                        .prepare("SELECT local_id FROM tab_rows WHERE split_anchor=? ORDER BY split_slot")
                                        .unwrap()
                                        .query_map([&anchor], |r| r.get(0))
                                        .unwrap()
                                        .collect::<Result<_, _>>()
                                        .unwrap();
                                    kept.as_deref() == Some(raw.as_bytes())
                                        || (kept.is_none()
                                            && anchor.is_some()
                                            && encode_pane_guids(&members) == *raw)
                                }
                            }
                        }
                        _ => panic!("no check for {at}"),
                    }
                }
                Body::MacUrlRule(rule) => {
                    let id = rule.id.as_str();
                    let q =
                        |column: &str| format!("SELECT {column} FROM url_rules WHERE local_id=?");
                    let blob = |column: &str| one::<Option<Vec<u8>>>(db, &q(column), id);
                    match *property {
                        "id" => one::<String>(db, &q("local_id"), id) == id,
                        "host" => one::<String>(db, &q("host"), id) == rule.host,
                        "pathPrefix" => {
                            one::<Option<String>>(db, &q("path_prefix"), id) == rule.path_prefix
                        }
                        "askBeforeRouting" => {
                            one::<bool>(db, &q("ask"), id) == rule.ask_before_routing
                        }
                        "sortOrder" => one::<i64>(db, &q("sort_order"), id) == rule.sort_order,
                        "createdDate" => blob("created_at") == tag2(Some(rule.created_date)),
                        "contentUpdatedDate" => {
                            blob("content_edited_at") == tag2(rule.content_updated_date)
                        }
                        "targetUpdatedDate" => {
                            blob("target_edited_at") == tag2(rule.target_updated_date)
                        }
                        "deletedDate" => blob("deleted_at") == tag2(rule.deleted_date),
                        "syncId" => blob("sync_uuid") == bytes(&rule.sync_id),
                        "mergePartnerSyncId" => {
                            blob("merge_partner_uuid") == bytes(&rule.merge_partner_sync_id)
                        }
                        "pendingLocalEdit" => {
                            one::<bool>(db, &q("pending_local_edit"), id) == rule.pending_local_edit
                        }
                        "spaceId" => {
                            let stored: (i64, Option<String>) = db
                                .query_row(&q("target_kind,space_id"), [id], |r| {
                                    Ok((r.get(0)?, r.get(1)?))
                                })
                                .unwrap();
                            stored
                                == match rule.space_id.as_str() {
                                    "default-space" => (0, None),
                                    "__phi_kiosk__" => (2, None),
                                    "space.incognito" => (3, None),
                                    other => (1, Some(other.to_owned())),
                                }
                        }
                        _ => panic!("no check for {at}"),
                    }
                }
                Body::MacDataSettings(settings) => match *property {
                    "pinnedTabScopeRawValue" => {
                        let (actual, desired): (i64, i64) = db
                            .query_row(
                                "SELECT actual_pin_scope,desired_pin_scope FROM data_settings",
                                [],
                                |r| Ok((r.get(0)?, r.get(1)?)),
                            )
                            .unwrap();
                        let code = ["app", "profile", "space"]
                            .iter()
                            .position(|s| *s == settings.pinned_tab_scope)
                            .unwrap() as i64;
                        actual == code && desired == code
                    }
                    "id" => {
                        let kept = extension(db, &record.handle, "id");
                        (settings.id == "browser-data-settings" && kept.is_none())
                            || kept == Some(settings.id.as_bytes().to_vec())
                    }
                    _ => panic!("no check for {at}"),
                },
                _ => unreachable!(),
            };
            assert!(ok, "{at}");
            checked += 1;
        }
        // Export extensions are kept as they came.
        for e in &record.extensions {
            assert_eq!(
                extension(db, &record.handle, &e.field),
                Some(e.value.clone()),
                "{}",
                e.field
            );
        }
    }
    // Every non-root bookmark and folder carries the export digest as its
    // adoption mark; nothing else does.
    let marks: Vec<(String, Option<Vec<u8>>, bool)> = db
        .prepare("SELECT t.local_id,t.bookmark_adoption_manifest,EXISTS(SELECT 1 FROM bookmark_roots r WHERE r.root_id=t.local_id) FROM tab_rows t WHERE row_kind IN (1,2)")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for (id, mark, root) in marks {
        assert_eq!(mark, (!root).then(|| digest.to_vec()), "{id}");
    }
    let unmarked: i64 = db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE row_kind NOT IN (1,2) AND bookmark_adoption_manifest IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(unmarked, 0);
    checked
}

// ---------------------------------------------------------------------------

/// What the build imports of a store whose identities have no sync state.
fn without_lost_identities(mut records: Vec<Record>) -> Vec<Record> {
    for record in records.iter_mut() {
        match &mut record.body {
            Body::MacTab(t) if t.kind != 1 => t.sync_id = None,
            Body::MacUrlRule(rule) => rule.merge_partner_sync_id = None,
            _ => {}
        }
    }
    records
}

#[test]
fn a_build_imports_every_field_of_the_reference_store() {
    let account = Account::new();
    let codec = Codec::default();
    let legacy = account.legacy_digests();
    let records = wide_records();
    let export = account.sealed_export(&codec, records.clone());
    let control_before = account.state();
    let status = account.build(export.digest, TARGET, &codec).unwrap();
    let attempt = status.attempt.clone().unwrap();
    assert_eq!(
        (attempt.stage, attempt.target_uuid, attempt.export_digest),
        (Stage::Building, Some(TARGET), Some(export.digest))
    );
    assert_eq!(
        status.build,
        Some(BuildProgress {
            target: TARGET,
            complete: true
        })
    );
    // The store's identities have no sync state: they are dropped, and only
    // the answer of the build names them.
    assert_eq!(attempt.dispositions.iter().map(|d| d.count).sum::<u64>(), 3);
    let mut kept = status.clone();
    kept.attempt.as_mut().unwrap().dispositions.clear();
    assert_eq!(account.status(), kept);
    let db = account.target();
    // Every property of every record: 2 Profiles and 2 Spaces of 7 and 9,
    // 11 Tabs of 31, 2 rules of 13 and the settings' 2.
    let records = without_lost_identities(records);
    assert_eq!(
        witness(&db, &records, &export.digest),
        2 * 7 + 2 * 9 + 11 * 31 + 2 * 13 + 2
    );
    // The NUL suffixes are kept whole.
    let title: String = one(
        &db,
        "SELECT title FROM tab_rows WHERE local_id=?",
        "bookmark",
    );
    let name: String = one(
        &db,
        "SELECT display_name FROM profiles WHERE local_id=?",
        "Default",
    );
    assert!(title.ends_with("\0tail") && name.ends_with("\0end"));
    // The header: prepared, this account, the target, the attempt, the
    // export digest, the build revision after the header's commit.
    type Header = (
        Vec<u8>,
        String,
        String,
        Vec<u8>,
        Vec<u8>,
        i64,
        i64,
        i64,
        i64,
    );
    let header: Header = db
        .query_row(
            "SELECT store_uuid,backend_identity,account_storage_id,migration_uuid,imported_manifest_digest,view_revision,storage_commit_sequence,activation_sequence,state FROM store_meta",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        header,
        (
            TARGET.to_vec(),
            "backend".into(),
            "account".into(),
            FIRST.to_vec(),
            export.digest.to_vec(),
            1,
            2,
            1,
            0
        )
    );
    // The appearance defaults: rows of the Spaces that exist, the others
    // kept; numbers in their property-list type.
    let preferences: i64 = db
        .query_row("SELECT count(*) FROM space_preferences", [], |r| r.get(0))
        .unwrap();
    assert_eq!(preferences, 18);
    let slider: Vec<u8> = db
        .query_row(
            "SELECT raw_number FROM space_preferences WHERE space_id='default-space' AND key='pureTheme.slider'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(slider, [1, 1, 0, 0, 0, 0, 0, 0, 0, 7]);
    let kept: Vec<(String, Vec<u8>, String)> = db
        .prepare("SELECT source,record_id,field FROM legacy_extensions WHERE source<>'mac' ORDER BY 1,2,3")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        kept,
        [
            (
                "mac-space-preferences".into(),
                b"ghost".to_vec(),
                "opacity.light".into()
            ),
            (
                "mac-space-preferences".into(),
                b"ghost".to_vec(),
                "theme".into()
            ),
        ]
    );
    // The build reads the export and nothing else: the legacy source, the
    // staged files and control (but the journal) are as they were.
    assert_eq!(account.legacy_digests(), legacy);
    let after = account.state();
    assert_eq!(after.1, control_before.1);
    assert_eq!(after.0.authority, control_before.0.authority);
    assert_eq!(after.0.high_water, control_before.0.high_water);
    assert_eq!(
        after.0.control_sequence,
        control_before.0.control_sequence + 1
    );
    assert!(!account.data().exists());
    // The target passes the scan of every stored scalar.
    crate::verification::scan(
        &account.building(),
        &crate::snapshot::Control::default(),
        |_| {},
    )
    .unwrap();
}

/// No tombstone, outbound work or identity of the import's own: the sync and
/// lifecycle tables are empty but for the cursor of the one rule deleted
/// before its publication, and every bookmark, folder, Pin and rule has the
/// state of a create (M6-4a), since the identities that the reference store
/// holds have no sync state and are dropped.
#[test]
fn a_build_writes_no_stamp_tombstone_outbound_work_or_identity() {
    let account = Account::new();
    let codec = Codec::default();
    let export = account.sealed_export(&codec, wide_records());
    account.build(export.digest, TARGET, &codec).unwrap();
    let db = account.target();
    let count = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    for table in [
        "allocator_state",
        "profile_mappings",
        "space_mappings",
        "live_rejections",
        "pin_identity_repairs",
        "pin_repair_candidates",
        "pin_repair_references",
        "sync_state",
        "kind_sync_state",
        "unreadable_arrivals",
        "unmatched_tombstones",
        "lifecycle_journals",
        "prepared_batches",
        "prepared_commits",
        "prepared_dependencies",
        "host_effects",
        "import_staging",
        "import_chunks",
        "command_receipts",
        "profile_local_state",
    ] {
        assert_eq!(
            count(&format!("SELECT count(*) FROM {table}")),
            0,
            "{table}"
        );
    }
    for (table, condition) in [
        (
            "tab_rows",
            "(row_kind IN (1,2) AND (sync_uuid IS NOT NULL OR content_stamp IS NULL OR location_stamp IS NULL OR content_intent IS NOT NULL OR (rank IS NULL) <> (local_id IN (SELECT root_id FROM bookmark_roots)))) OR (row_kind=3 AND (content_stamp IS NULL OR location_stamp<>0 OR rank IS NULL OR content_intent IS NULL)) OR pin_projection_seed IS NOT NULL OR revision<>1",
        ),
        (
            "url_rules",
            "(content_stamp IS NULL) <> (sync_uuid IS NULL) OR (target_stamp IS NULL) <> (sync_uuid IS NULL) OR (delete_decided_at IS NULL) <> (deleted_at IS NULL) OR (rank IS NULL) <> (sync_uuid IS NULL OR deleted_at IS NOT NULL) OR revision<>1",
        ),
        ("profiles", "availability<>0 OR revision<>1"),
        ("spaces", "visibility<>0 OR revision<>1"),
        // The device's settings as first values without a stamp (the
        // owner's decision of 2026-12-03 on question 2): derived seeds.
        (
            "setting_values",
            "stamp<>0 OR adoption_state<>0 OR pending_intent IS NOT NULL OR applicability<>0 OR revision<>1",
        ),
        (
            "data_settings",
            "scope_generation<>0 OR default_space_uuid IS NOT NULL OR pending_scope_operation IS NOT NULL OR actual_pin_scope<>desired_pin_scope OR desired_revision<>1",
        ),
    ] {
        assert_eq!(
            count(&format!("SELECT count(*) FROM {table} WHERE {condition}")),
            0,
            "{table}"
        );
    }
    assert_eq!(
        count("SELECT count(*) FROM entity_cursors WHERE kind=5 AND deleted_before_publish=1"),
        1
    );
    assert_eq!(count("SELECT count(*) FROM entity_cursors"), 1);
    // Every date is a source date (tag 2).
    assert_eq!(
        count(
            "SELECT count(*) FROM tab_rows WHERE substr(created_at,2,1)<>x'02' OR substr(updated_at,2,1)<>x'02'"
        ),
        0
    );
    assert_eq!(count("SELECT count(*) FROM data_settings"), 1);
    assert_eq!(count("SELECT count(*) FROM setting_values"), 11);
    assert_eq!(
        count("SELECT count(*) FROM space_local_state"),
        count("SELECT count(*) FROM spaces")
    );
}

/// The Store's own admission over the target: a store without sync state
/// passes the mount's domain validation (Pins, units, the Pin scope state,
/// roots, the forest, rules, preferences and temporary rows), without sync
/// identities and with leftover ones, which the import drops.
#[test]
fn the_target_passes_the_mounts_own_domain_validation_without_sync_state() {
    let without = || {
        let mut records = wide_records();
        for record in records.iter_mut() {
            match &mut record.body {
                Body::MacTab(t) => t.sync_id = None,
                Body::MacUrlRule(rule) => {
                    rule.sync_id = None;
                    rule.merge_partner_sync_id = None;
                    rule.deleted_date = None;
                }
                _ => {}
            }
        }
        records
    };
    for records in [without(), wide_records()] {
        let account = Account::new();
        let codec = Codec::default();
        let export = account.sealed_export(&codec, records);
        account.build(export.digest, TARGET, &codec).unwrap();
        let db = account.target();
        let units: i64 = db
            .query_row(
                "SELECT count(*) FROM tab_rows WHERE split_anchor IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(units, 3);
        let result = crate::data::validate_local_subset(&db);
        assert!(result.is_ok(), "{result:?}");
    }
}

fn hex(bytes: [u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One witness per class at the store: the refused build blocks the attempt
/// with its counts, writes only the journal and leaves no target.
#[test]
fn a_refused_build_blocks_the_attempt_and_leaves_no_target() {
    use phi_core::legacy_import::{RefusalReason as R, RefusedRecordKind as K};
    type Change = fn(&mut Vec<Record>);
    type Detail = &'static [(R, K, u64)];
    let cases: [(RefusalClass, u64, Detail, Change); 7] = [
        (
            RefusalClass::DanglingReference,
            1,
            &[(R::TabParentDangling, K::Bookmark, 1)],
            |r| {
                tab(r, "bookmark").parent = Some(b"nothing".to_vec());
                relink(r);
            },
        ),
        (
            RefusalClass::WrongKind,
            1,
            &[(R::TabParentNotTab, K::Bookmark, 1)],
            |r| {
                tab(r, "bookmark").parent = Some(b"profile-guid".to_vec());
                relink(r);
            },
        ),
        (
            RefusalClass::FolderCycle,
            2,
            &[(R::ParentCycle, K::Folder, 2)],
            |r| {
                copy_tab(r, "folder", "cycle-a").parent = Some(b"cycle-b".to_vec());
                copy_tab(r, "folder", "cycle-b").parent = Some(b"cycle-a".to_vec());
                relink(r);
            },
        ),
        (
            RefusalClass::DuplicateIdentity,
            2,
            &[
                (R::BookmarkSyncIdDuplicate, K::Bookmark, 1),
                (R::BookmarkSyncIdDuplicate, K::Folder, 1),
            ],
            |r| tab(r, "bookmark").sync_id = Some("folder-sync-id".into()),
        ),
        (
            RefusalClass::DefaultSpace,
            1,
            &[(R::DefaultSpaceIdMissing, K::Default, 1)],
            |r| {
                r.push(default_record(
                    "defaultSpaceId",
                    plist("default_space_missing"),
                ))
            },
        ),
        (
            RefusalClass::UnsupportedValue,
            1,
            &[(R::DateUnrepresentable, K::PinnedTab, 1)],
            |r| tab(r, "pin-a").created_date = f64::INFINITY.to_bits(),
        ),
        (
            RefusalClass::Unplaced,
            1,
            &[(R::BookmarkUnrooted, K::Bookmark, 1)],
            |r| {
                tab(r, "empty-bookmark").parent = None;
                relink(r);
            },
        ),
    ];
    for (class, count, detail, change) in cases {
        // Import as shown: the normalization repairs each of these exports,
        // which builds, verifies and reports what it did ...
        {
            let account = Account::new();
            let codec = Codec::default();
            let mut records = fixture_records();
            change(&mut records);
            // The reference store's identities without sync state build a
            // target that the mount refuses (a known limit, see
            // `the_target_passes_the_mounts_own_domain_validation_without_sync_state`).
            let stripped = class != RefusalClass::DuplicateIdentity;
            for record in records.iter_mut().filter(|_| stripped) {
                match &mut record.body {
                    Body::MacTab(t) => t.sync_id = None,
                    Body::MacUrlRule(rule) => {
                        rule.sync_id = None;
                        rule.merge_partner_sync_id = None;
                        rule.deleted_date = None;
                    }
                    _ => {}
                }
            }
            let export = account.sealed_export(&codec, records);
            let attempt = account
                .build(export.digest, TARGET, &codec)
                .unwrap()
                .attempt
                .unwrap();
            assert_eq!(attempt.stage, Stage::Building, "{class:?}");
            for (reason, _, _) in detail {
                assert!(
                    attempt.dispositions.iter().any(|d| d.reason == *reason),
                    "{class:?} {:?}",
                    attempt.dispositions
                );
            }
            if stripped {
                let verified = account
                    .verify(&export, &codec)
                    .unwrap_or_else(|e| panic!("{class:?} {e:?} {:?}", attempt.dispositions))
                    .attempt
                    .unwrap();
                assert_eq!(verified.stage, Stage::Verified, "{class:?}");
            }
        }
        // ... and the planner behind it still refuses the sealed export (the
        // backstop), which this build plans as it is.
        crate::migration_import::RAW_BUILD.with(|raw| raw.set(true));
        let account = Account::new();
        let codec = Codec::default();
        let legacy = account.legacy_digests();
        let mut records = fixture_records();
        change(&mut records);
        let export = account.sealed_export(&codec, records);
        let staged = account.control_directory().join("migrations");
        let before = account.state();
        let status = account.build(export.digest, TARGET, &codec).unwrap();
        let attempt = status.attempt.clone().unwrap();
        assert_eq!(
            (
                attempt.stage,
                attempt.prior_stage,
                attempt.blocked,
                attempt.abandoned,
                attempt.target_uuid,
                attempt.refusals.clone()
            ),
            (
                Stage::Blocked,
                Some(Stage::Sealed),
                Some(BlockedReason::Refused),
                false,
                None,
                vec![(class, count)]
            ),
            "{class:?}"
        );
        assert_eq!(status.build, None);
        // The detail (ABI 1.69) comes with the build's own answer and is not
        // stored: a later status has the same attempt without it.
        let answered: Vec<(R, K, u64)> = attempt
            .refusal_detail
            .iter()
            .map(|d| (d.reason, d.record, d.count))
            .collect();
        assert_eq!(answered, detail, "{class:?}");
        let mut stored = status.clone();
        if let Some(attempt) = stored.attempt.as_mut() {
            attempt.refusal_detail.clear();
        }
        assert_eq!(account.status(), stored);
        assert!(account.no_target(), "{class:?}");
        assert_eq!(account.legacy_digests(), legacy);
        assert!(staged.join(hex(FIRST)).exists());
        let after = account.state();
        assert_eq!(
            (after.0.authority.clone(), after.0.high_water, after.1),
            (before.0.authority.clone(), before.0.high_water, before.1)
        );
        assert_eq!(after.0.control_sequence, before.0.control_sequence + 1);
        // A refused attempt builds nothing more; an abort abandons it and
        // keeps its reason.
        assert_eq!(
            account.build(export.digest, TARGET, &codec),
            Err(Error::Refused(Refusal::WrongStage))
        );
        let aborted = account.abort(FIRST).unwrap().attempt.unwrap();
        assert_eq!(
            (aborted.blocked, aborted.abandoned, aborted.refusals),
            (Some(BlockedReason::Refused), true, vec![(class, count)])
        );
        assert!(!staged.join(hex(FIRST)).exists());
        crate::migration_import::RAW_BUILD.with(|raw| raw.set(false));
    }
}

#[test]
fn a_build_needs_its_sealed_complete_export() {
    let account = Account::new();
    let codec = Codec::default();
    account.begin(FIRST, mac(1)).unwrap();
    let export = export(&codec, FIRST, fixture_records());
    // At `Quiescing`: no build.
    assert_eq!(
        account.build(export.digest, TARGET, &codec),
        Err(Error::Refused(Refusal::WrongStage))
    );
    submit_manifest(
        &mut account.lock(),
        &identity(),
        FIRST,
        &export.manifest,
        &codec,
    )
    .unwrap();
    submit_chunk(
        &mut account.lock(),
        &identity(),
        FIRST,
        export.digest,
        0,
        &export.chunks[0],
        &codec,
    )
    .unwrap();
    let before = account.state();
    for (digest, target, expected) in [
        (
            export.digest,
            TARGET,
            Error::Refused(Refusal::ExportIncomplete),
        ),
        ([9; 32], TARGET, Error::Refused(Refusal::ExportMismatch)),
        (export.digest, [0; 16], Error::InvalidRequest),
    ] {
        assert_eq!(account.build(digest, target, &codec), Err(expected));
    }
    assert_eq!(account.state(), before);
    assert!(account.no_target());
    for (index, bytes) in export.chunks.iter().enumerate().skip(1) {
        submit_chunk(
            &mut account.lock(),
            &identity(),
            FIRST,
            export.digest,
            index as u32,
            bytes,
            &codec,
        )
        .unwrap();
    }
    // An unknown attempt; a file at the data file's final name.
    assert_eq!(
        build(
            &mut account.lock(),
            &identity(),
            &account.data(),
            SECOND,
            export.digest,
            TARGET,
            &codec
        ),
        Err(Error::Refused(Refusal::Stale))
    );
    fs::write(account.data(), b"evidence").unwrap();
    assert_eq!(
        account.build(export.digest, TARGET, &codec),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(fs::read(account.data()).unwrap(), b"evidence");
    fs::remove_file(account.data()).unwrap();
    // Built; then another digest at `Building`; then an abandoned attempt.
    account.build(export.digest, TARGET, &codec).unwrap();
    assert_eq!(
        account.build([9; 32], TARGET, &codec),
        Err(Error::Refused(Refusal::ExportMismatch))
    );
    account.abort(FIRST).unwrap();
    assert_eq!(
        account.build(export.digest, TARGET, &codec),
        Err(Error::Refused(Refusal::Stale))
    );
    assert!(account.no_target());
}

/// Every interruption resumes or rebuilds to one target, equal to an
/// uninterrupted build's; the recorded target UUID wins over the caller's.
#[test]
fn every_interruption_of_a_build_resumes_or_rebuilds_to_one_target() {
    let codec = Codec::default();
    let reference = Account::new();
    let export = reference.sealed_export(&codec, wide_records());
    reference.build(export.digest, TARGET, &codec).unwrap();
    let expected = reference.dump();
    for step in [
        Step::BuildJournal,
        Step::TargetFile,
        Step::TargetRows,
        Step::TargetBuilt,
    ] {
        let account = Account::new();
        let export = account.sealed_export(&codec, wide_records());
        account.halted_build(export.digest, &codec, step);
        let status = account.status();
        assert_eq!(status.attempt.unwrap().stage, Stage::Building, "{step:?}");
        let complete = step == Step::TargetBuilt;
        assert_eq!(
            status.build,
            Some(BuildProgress {
                target: TARGET,
                complete
            }),
            "{step:?}"
        );
        // Another caller UUID: the recorded one is kept.
        let status = account.build(export.digest, [0x77; 16], &codec).unwrap();
        assert_eq!(
            status.build,
            Some(BuildProgress {
                target: TARGET,
                complete: true
            })
        );
        assert_eq!(account.dump(), expected, "{step:?}");
    }
    // A damaged or foreign build file is not complete: removed and built
    // again, with its sidecars.
    type Damage = fn(&Path);
    let damages: [Damage; 3] = [
        |path| fs::write(path, b"not a store").unwrap(),
        |path| {
            let db = Connection::open(path).unwrap();
            db.execute("UPDATE store_meta SET migration_uuid=?", [&SECOND[..]])
                .unwrap();
        },
        |path| {
            let db = Connection::open(path).unwrap();
            db.execute("UPDATE store_meta SET imported_manifest_digest=NULL", [])
                .unwrap();
        },
    ];
    for damage in damages {
        let account = Account::new();
        let export = account.sealed_export(&codec, wide_records());
        account.build(export.digest, TARGET, &codec).unwrap();
        damage(&account.building());
        fs::write(
            activation::sidecar(&account.building(), "-journal"),
            b"stale",
        )
        .unwrap();
        assert!(!account.status().build.unwrap().complete);
        account.build(export.digest, TARGET, &codec).unwrap();
        assert_eq!(account.dump(), expected);
        assert!(!activation::sidecar(&account.building(), "-journal").exists());
    }
}

/// Two builds of one export, in two accounts, give equal targets.
#[test]
fn two_builds_of_one_export_are_equal() {
    let codec = Codec::default();
    let dumps: Vec<_> = (0..2)
        .map(|_| {
            let account = Account::new();
            let export = account.sealed_export(&codec, wide_records());
            account.build(export.digest, TARGET, &codec).unwrap();
            account.dump()
        })
        .collect();
    assert_eq!(dumps[0], dumps[1]);
    assert!(dumps[0].iter().filter(|(_, rows)| !rows.is_empty()).count() >= 10);
}

#[test]
fn an_abort_at_building_removes_the_target_and_nothing_else() {
    for interrupted in [false, true] {
        let account = Account::new();
        let codec = Codec::default();
        let legacy = account.legacy_digests();
        let export = account.sealed_export(&codec, wide_records());
        account.build(export.digest, TARGET, &codec).unwrap();
        fs::write(
            activation::sidecar(&account.building(), "-journal"),
            b"stale",
        )
        .unwrap();
        let before = account.state();
        if interrupted {
            assert_eq!(
                migration::run_abort(
                    &mut account.lock(),
                    &identity(),
                    &account.data(),
                    FIRST,
                    Some(Step::AbandonedTarget)
                ),
                Err(Error::Halted)
            );
            assert!(account.building().exists());
        }
        let status = account.abort(FIRST).unwrap();
        let attempt = status.attempt.clone().unwrap();
        assert_eq!(
            (
                attempt.stage,
                attempt.prior_stage,
                attempt.blocked,
                attempt.abandoned,
                attempt.target_uuid
            ),
            (
                Stage::Blocked,
                Some(Stage::Building),
                Some(BlockedReason::Cancelled),
                true,
                Some(TARGET)
            )
        );
        assert_eq!(status.build, None);
        assert_eq!(status.authority, Some(AuthorityKind::Legacy));
        assert!(account.no_target());
        assert_eq!(account.legacy_digests(), legacy);
        let after = account.state();
        assert_eq!((after.0.authority, after.1), (before.0.authority, before.1));
        // The journal's own write: an abandoned build never starts again.
        let mut lock = account.lock();
        let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
        assert!(control.start_build(FIRST, &export.digest, TARGET).is_err());
    }
}

/// The journal's own rules for a build: a target exactly from `Building`
/// on, refusal counts exactly with a refused block.
#[test]
fn the_journal_refuses_a_target_or_refusals_out_of_place() {
    let codec = Codec::default();
    let tamper = |refused: bool, sql: &str| {
        let account = Account::new();
        let mut records = fixture_records();
        if refused {
            tab(&mut records, "pin-a").created_date = f64::NAN.to_bits();
        }
        let export = account.sealed_export(&codec, records);
        // A refused block needs the planner's refusal of the sealed export.
        crate::migration_import::RAW_BUILD.with(|raw| raw.set(refused));
        account.build(export.digest, TARGET, &codec).unwrap();
        crate::migration_import::RAW_BUILD.with(|raw| raw.set(false));
        let db = Connection::open(account.control_directory().join("control.sqlite")).unwrap();
        db.execute_batch(sql).unwrap();
        drop(db);
        let mut lock = account.lock();
        ControlStore::open(&mut lock, &identity()).err()
    };
    let invalid = Some(crate::control::Error::InvalidControl);
    assert_eq!(tamper(false, "SELECT 1"), None);
    assert_eq!(
        tamper(false, "UPDATE migration_journal SET target_uuid=NULL"),
        invalid
    );
    assert_eq!(
        tamper(
            false,
            "INSERT INTO migration_refusals SELECT migration_uuid,1,1 FROM migration_journal"
        ),
        invalid
    );
    assert_eq!(tamper(true, "SELECT 1"), None);
    assert_eq!(tamper(true, "DELETE FROM migration_refusals"), invalid);
    assert_eq!(
        tamper(true, "UPDATE migration_refusals SET class=99"),
        invalid
    );
    assert_eq!(
        tamper(
            true,
            "UPDATE migration_journal SET target_uuid=zeroblob(16)"
        ),
        invalid
    );
}
