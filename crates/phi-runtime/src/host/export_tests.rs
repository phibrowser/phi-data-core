//! The export codec, and a test helper that builds a synthetic export from
//! the reflected Mac inventory (`compatibility/store/mac-v14.json`). The
//! encoding direction is test code: the shipped core only decodes.
use super::*;
use base64::Engine;
use phi_core::legacy_export::{
    FILE_PART, MAC_FIELDS, MAX_CHUNK_RECORDS, default_handle, file_part_handle, sha256,
};
use std::collections::{BTreeMap, BTreeSet};

fn pb_record_kind(kind: RecordKind) -> pb::LegacyExportRecordKind {
    use pb::LegacyExportRecordKind as K;
    match kind {
        RecordKind::MacProfile => K::MacProfile,
        RecordKind::MacSpace => K::MacSpace,
        RecordKind::MacTab => K::MacTab,
        RecordKind::MacUrlRule => K::MacUrlRule,
        RecordKind::MacDataSettings => K::MacDataSettings,
        RecordKind::FilePart => K::FilePart,
        RecordKind::Default => K::Default,
    }
}
fn pb_file_kind(_: FileKind) -> pb::LegacyExportFileKind {
    pb::LegacyExportFileKind::MacSync
}
fn pb_domain(domain: DefaultsDomain) -> pb::LegacyExportDefaultsDomain {
    match domain {
        DefaultsDomain::Account => pb::LegacyExportDefaultsDomain::Account,
        DefaultsDomain::Device => pb::LegacyExportDefaultsDomain::Device,
    }
}

pub(crate) fn encode_manifest(manifest: &Manifest) -> Vec<u8> {
    pb::LegacyExportManifest {
        format: manifest.format,
        migration: manifest.migration.to_vec(),
        source: Some(pb::MigrationSource {
            digest: manifest.source_digest.to_vec(),
            kind: match manifest.source_kind {
                SourceKind::Mac => pb::MigrationSourceKind::Mac,
                SourceKind::Windows => pb::MigrationSourceKind::Windows,
            },
            schema_version: manifest.source_schema,
        }),
        chunks: manifest
            .chunks
            .iter()
            .map(|c| pb::LegacyExportChunkEntry {
                digest: c.digest.to_vec(),
                records: c.records,
                size: c.size,
            })
            .collect(),
        counts: manifest
            .counts
            .iter()
            .map(|(kind, count)| pb::LegacyExportCount {
                kind: pb_record_kind(*kind),
                count: *count,
            })
            .collect(),
        files: manifest
            .files
            .iter()
            .map(|f| pb::LegacyExportFile {
                kind: pb_file_kind(f.kind),
                name: f.name.clone(),
                size: f.size,
                digest: f.digest.to_vec(),
            })
            .collect(),
        defaults: manifest
            .defaults
            .iter()
            .map(|d| pb::LegacyExportDefault {
                domain: pb_domain(d.domain),
                key: d.key.clone(),
                digest: d.digest.to_vec(),
            })
            .collect(),
    }
    .encode()
}

fn pb_record(record: &Record) -> pb::LegacyExportRecord {
    use pb::LegacyExportRecordBody as B;
    let body = match record.body.clone() {
        Body::MacProfile(p) => B::MacProfile(Box::new(pb::LegacyMacProfile {
            guid: p.guid,
            profile_id: p.profile_id,
            display_name: p.display_name,
            sync_id: p.sync_id,
            created_date: p.created_date,
            tabs: p.tabs,
            bookmark_root: p.bookmark_root,
        })),
        Body::MacSpace(s) => B::MacSpace(Box::new(pb::LegacyMacSpace {
            space_id: s.space_id,
            profile_id: s.profile_id,
            name: s.name,
            color_hex: s.color_hex,
            icon_name: s.icon_name,
            sort_order: s.sort_order,
            created_date: s.created_date,
            updated_date: s.updated_date,
            bookmark_root: s.bookmark_root,
        })),
        Body::MacTab(t) => {
            let t = *t;
            B::MacTab(Box::new(pb::LegacyMacTab {
                guid: t.guid,
                title: t.title,
                index: t.index,
                url: t.url,
                favicon: t.favicon,
                created_date: t.created_date,
                updated_date: t.updated_date,
                kind: t.kind,
                override_title: t.override_title,
                is_openned: t.is_openned,
                is_created_by_chromium: t.is_created_by_chromium,
                need_update_meta_data: t.need_update_meta_data,
                space_id: t.space_id,
                profile_id: t.profile_id,
                source: t.source,
                secondary_url: t.secondary_url,
                secondary_title: t.secondary_title,
                split_extra_panes: t.split_extra_panes,
                split_partner_guid: t.split_partner_guid,
                split_pane_guids: t.split_pane_guids,
                layout: t.layout,
                last_seen: t.last_seen,
                icon: t.icon,
                pin_lineage_id: t.pin_lineage_id,
                is_pinned_tab_dormant: t.is_pinned_tab_dormant,
                sync_id: t.sync_id,
                content_updated_date: t.content_updated_date,
                location_updated_date: t.location_updated_date,
                parent: t.parent,
                children: t.children,
                profile: t.profile,
            }))
        }
        Body::MacUrlRule(r) => B::MacUrlRule(Box::new(pb::LegacyMacUrlRule {
            id: r.id,
            space_id: r.space_id,
            host: r.host,
            path_prefix: r.path_prefix,
            ask_before_routing: r.ask_before_routing,
            sort_order: r.sort_order,
            created_date: r.created_date,
            sync_id: r.sync_id,
            content_updated_date: r.content_updated_date,
            target_updated_date: r.target_updated_date,
            deleted_date: r.deleted_date,
            pending_local_edit: r.pending_local_edit,
            merge_partner_sync_id: r.merge_partner_sync_id,
        })),
        Body::MacDataSettings(d) => B::MacDataSettings(Box::new(pb::LegacyMacDataSettings {
            id: d.id,
            pinned_tab_scope: d.pinned_tab_scope,
        })),
        Body::FilePart(f) => B::FilePart(Box::new(pb::LegacyFilePart {
            kind: pb_file_kind(f.kind),
            name: f.name,
            offset: f.offset,
            content: f.content,
        })),
        Body::Default(d) => B::DefaultValue(Box::new(pb::LegacyDefaultValue {
            domain: pb_domain(d.domain),
            key: d.key,
            value: d.value,
        })),
    };
    pb::LegacyExportRecord {
        handle: record.handle.clone(),
        body: Some(body),
        extensions: record
            .extensions
            .iter()
            .map(|e| pb::LegacyExportExtension {
                field: e.field.clone(),
                class: match e.class {
                    ExtensionClass::LocalOnly => pb::LegacyExtensionClass::LocalOnly,
                    ExtensionClass::Unclassified => pb::LegacyExtensionClass::Unclassified,
                },
                value: e.value.clone(),
            })
            .collect(),
    }
}

pub(crate) fn encode_chunk(chunk: &Chunk) -> Vec<u8> {
    pb::LegacyExportChunk {
        migration: chunk.migration.to_vec(),
        index: chunk.index,
        records: chunk.records.iter().map(pb_record).collect(),
    }
    .encode()
}

/// A synthetic export: the manifest's bytes and digest, the chunks' bytes,
/// and the records in export order.
pub(crate) struct FixtureExport {
    pub manifest: Vec<u8>,
    pub digest: [u8; 32],
    pub chunks: Vec<Vec<u8>>,
    pub records: Vec<Record>,
}

type Row = serde_json::Map<String, serde_json::Value>;

/// Reads the properties of a fixture row, and records which were read.
struct Reader<'a> {
    row: &'a Row,
    read: BTreeSet<String>,
}
impl<'a> Reader<'a> {
    fn value(&mut self, key: &str) -> &'a serde_json::Value {
        self.read.insert(key.to_owned());
        &self.row[key]
    }
    fn string(&mut self, key: &str) -> String {
        self.value(key).as_str().unwrap().to_owned()
    }
    fn optional(&mut self, key: &str) -> Option<String> {
        self.value(key).as_str().map(str::to_owned)
    }
    fn reference(&mut self, key: &str) -> Option<Vec<u8>> {
        self.optional(key).map(String::into_bytes)
    }
    fn references(&mut self, key: &str) -> Vec<Vec<u8>> {
        self.value(key)
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().as_bytes().to_vec())
            .collect()
    }
    fn integer(&mut self, key: &str) -> i64 {
        self.value(key).as_i64().unwrap()
    }
    fn boolean(&mut self, key: &str) -> bool {
        self.value(key).as_bool().unwrap()
    }
    fn date(&mut self, key: &str) -> Option<u64> {
        self.value(key)
            .get("reference_seconds_f64_bits")
            .map(|bits| u64::from_str_radix(bits.as_str().unwrap(), 16).unwrap())
    }
    fn blob(&mut self, key: &str) -> Option<Vec<u8>> {
        self.value(key).as_str().map(|text| {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .unwrap()
        })
    }
}

pub(crate) fn mac_record(entity: &str, row: &Row) -> Record {
    let mut r = Reader {
        row,
        read: BTreeSet::new(),
    };
    let (handle, body) = match entity {
        "ProfileModel" => (
            r.string("guid"),
            Body::MacProfile(MacProfile {
                guid: r.string("guid"),
                profile_id: r.string("profileId"),
                display_name: r.optional("displayName"),
                sync_id: r.optional("syncId"),
                created_date: r.date("createdDate"),
                tabs: r.references("tabs"),
                bookmark_root: r.reference("bookmarkRoot"),
            }),
        ),
        "SpaceModel" => (
            r.string("spaceId"),
            Body::MacSpace(MacSpace {
                space_id: r.string("spaceId"),
                profile_id: r.string("profileId"),
                name: r.string("name"),
                color_hex: r.string("colorHex"),
                icon_name: r.string("iconName"),
                sort_order: r.integer("sortOrder"),
                created_date: r.date("createdDate").unwrap(),
                updated_date: r.date("updatedDate").unwrap(),
                bookmark_root: r.reference("bookmarkRoot"),
            }),
        ),
        "TabDataModel" => (
            r.string("guid"),
            Body::MacTab(Box::new(MacTab {
                guid: r.string("guid"),
                title: r.string("title"),
                index: r.integer("index"),
                url: r.string("url"),
                favicon: r.blob("favicon"),
                created_date: r.date("createdDate").unwrap(),
                updated_date: r.date("updatedDate").unwrap(),
                kind: r.integer("type"),
                override_title: r.optional("overrideTitle"),
                is_openned: r.boolean("isOpenned"),
                is_created_by_chromium: r.boolean("isCreatedByChromium"),
                need_update_meta_data: r.boolean("needUpdateMetaData"),
                space_id: r.optional("spaceId"),
                profile_id: r.optional("profileId"),
                source: r.integer("source"),
                secondary_url: r.optional("secondaryUrl"),
                secondary_title: r.optional("secondaryTitle"),
                split_extra_panes: r.optional("splitExtraPanes"),
                split_partner_guid: r.optional("splitPartnerGuid"),
                split_pane_guids: r.optional("splitPaneGuids"),
                layout: r.optional("layout"),
                last_seen: r.date("lastSeen"),
                icon: r.string("icon"),
                pin_lineage_id: r.optional("pinLineageId"),
                is_pinned_tab_dormant: r.boolean("isPinnedTabDormant"),
                sync_id: r.optional("syncId"),
                content_updated_date: r.date("contentUpdatedDate"),
                location_updated_date: r.date("locationUpdatedDate"),
                parent: r.reference("parent"),
                children: r.references("children"),
                profile: r.reference("profile"),
            })),
        ),
        "SpaceURLRule" => (
            r.string("id"),
            Body::MacUrlRule(MacUrlRule {
                id: r.string("id"),
                space_id: r.string("spaceId"),
                host: r.string("host"),
                path_prefix: r.optional("pathPrefix"),
                ask_before_routing: r.boolean("askBeforeRouting"),
                sort_order: r.integer("sortOrder"),
                created_date: r.date("createdDate").unwrap(),
                sync_id: r.optional("syncId"),
                content_updated_date: r.date("contentUpdatedDate"),
                target_updated_date: r.date("targetUpdatedDate"),
                deleted_date: r.date("deletedDate"),
                pending_local_edit: r.boolean("pendingLocalEdit"),
                merge_partner_sync_id: r.optional("mergePartnerSyncId"),
            }),
        ),
        "BrowserDataSettingsModel" => (
            r.string("id"),
            Body::MacDataSettings(MacDataSettings {
                id: r.string("id"),
                pinned_tab_scope: r.string("pinnedTabScopeRawValue"),
            }),
        ),
        other => panic!("{other}"),
    };
    // Every property of the row was carried.
    let keys: BTreeSet<String> = row.keys().cloned().collect();
    assert_eq!(r.read, keys, "{entity}");
    Record {
        handle: handle.into_bytes(),
        body,
        extensions: Vec::new(),
    }
}

/// Every row of the V14 fixture, one `sync/` file of two parts and two
/// defaults entries, in export order and cut into chunks of `per_chunk`
/// records.
pub(crate) fn fixture_export(
    migration: [u8; 16],
    source_digest: [u8; 32],
    per_chunk: usize,
) -> FixtureExport {
    fixture_export_with(migration, source_digest, per_chunk, |_| {})
}

/// The same export with `change` applied to its records before they are
/// ordered and cut into chunks.
pub(crate) fn fixture_export_with(
    migration: [u8; 16],
    source_digest: [u8; 32],
    per_chunk: usize,
    change: impl FnOnce(&mut Vec<Record>),
) -> FixtureExport {
    fixture_export_of(migration, source_digest, per_chunk, change, true)
}

/// The same export without the `sync/` file (a store that never synced,
/// whose Pins the import gives the state of a create, M6-4a).
pub(crate) fn fixture_export_unsynced(
    migration: [u8; 16],
    source_digest: [u8; 32],
    per_chunk: usize,
    change: impl FnOnce(&mut Vec<Record>),
) -> FixtureExport {
    fixture_export_of(migration, source_digest, per_chunk, change, false)
}

fn fixture_export_of(
    migration: [u8; 16],
    source_digest: [u8; 32],
    per_chunk: usize,
    change: impl FnOnce(&mut Vec<Record>),
    with_file: bool,
) -> FixtureExport {
    let path = format!(
        "{}/../../compatibility/store/mac-v14.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let fixture: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut records = Vec::new();
    for (entity, rows) in fixture["entities"].as_object().unwrap() {
        for row in rows.as_array().unwrap() {
            records.push(mac_record(entity, row.as_object().unwrap()));
        }
    }
    let file: Vec<u8> = (0..FILE_PART + 5).map(|i| (i % 251) as u8).collect();
    for offset in [0, FILE_PART].into_iter().filter(|_| with_file) {
        let end = (offset + FILE_PART).min(file.len() as u64);
        records.push(Record {
            handle: file_part_handle(FileKind::MacSync, "pins-cursors.json", offset),
            body: Body::FilePart(FilePart {
                kind: FileKind::MacSync,
                name: "pins-cursors.json".into(),
                offset,
                content: file[offset as usize..end as usize].to_vec(),
            }),
            extensions: Vec::new(),
        });
    }
    // The Space sync table is the legacy Space sync state: a store that
    // never synced has none.
    let defaults: Vec<(DefaultsDomain, &str, Vec<u8>)> = [
        (
            DefaultsDomain::Account,
            "sync.phiSpaces",
            b"bplist00 spaces".to_vec(),
        ),
        (DefaultsDomain::Device, "layoutMode.phiSyncTs", Vec::new()),
    ]
    .into_iter()
    .filter(|(_, key, _)| with_file || !key.starts_with("sync."))
    .collect();
    for (domain, key, value) in &defaults {
        records.push(Record {
            handle: default_handle(*domain, key),
            body: Body::Default(DefaultValue {
                domain: *domain,
                key: (*key).into(),
                value: value.clone(),
            }),
            extensions: Vec::new(),
        });
    }
    change(&mut records);
    records.sort_by(|a, b| (a.body.kind(), &a.handle).cmp(&(b.body.kind(), &b.handle)));
    let mut counts: BTreeMap<RecordKind, u64> = BTreeMap::new();
    for record in &records {
        *counts.entry(record.body.kind()).or_default() += 1;
    }
    assert!(per_chunk as u32 <= MAX_CHUNK_RECORDS);
    let chunks: Vec<Chunk> = records
        .chunks(per_chunk)
        .enumerate()
        .map(|(index, records)| Chunk {
            migration,
            index: index as u32,
            records: records.to_vec(),
        })
        .collect();
    let bytes: Vec<Vec<u8>> = chunks.iter().map(encode_chunk).collect();
    let manifest = Manifest {
        format: phi_core::legacy_export::FORMAT,
        migration,
        source_kind: SourceKind::Mac,
        source_schema: 14,
        source_digest,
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
        files: if with_file {
            vec![FileEntry {
                kind: FileKind::MacSync,
                name: "pins-cursors.json".into(),
                size: file.len() as u64,
                digest: sha256(&file),
            }]
        } else {
            Vec::new()
        },
        defaults: defaults
            .iter()
            .map(|(domain, key, value)| DefaultEntry {
                domain: *domain,
                key: (*key).into(),
                digest: sha256(value),
            })
            .collect(),
    };
    manifest.check().unwrap();
    let manifest = encode_manifest(&manifest);
    FixtureExport {
        digest: sha256(&manifest),
        manifest,
        chunks: bytes,
        records,
    }
}

/// A Tab with every member set to a value that is not its default.
fn full_tab() -> MacTab {
    MacTab {
        guid: "g".into(),
        title: "t".into(),
        index: -3,
        url: "https://a.example/".into(),
        favicon: Some(Vec::new()),
        created_date: f64::to_bits(-1.5),
        updated_date: u64::MAX,
        kind: 3,
        override_title: Some(String::new()),
        is_openned: true,
        is_created_by_chromium: true,
        need_update_meta_data: true,
        space_id: Some("s".into()),
        profile_id: Some("p".into()),
        source: 2,
        secondary_url: Some("https://b.example/".into()),
        secondary_title: Some("b".into()),
        split_extra_panes: Some("[]".into()),
        split_partner_guid: Some("q".into()),
        split_pane_guids: Some("g,q".into()),
        layout: Some("horizontal".into()),
        last_seen: Some(1),
        icon: "default".into(),
        pin_lineage_id: Some("l".into()),
        is_pinned_tab_dormant: true,
        sync_id: Some("y".into()),
        content_updated_date: Some(2),
        location_updated_date: Some(0),
        parent: Some(b"root".to_vec()),
        children: vec![b"c1".to_vec(), b"c2".to_vec()],
        profile: Some(b"profile".to_vec()),
    }
}

#[test]
fn every_member_of_a_chunk_round_trips_and_an_absent_one_stays_absent() {
    let tab = Record {
        handle: b"g".to_vec(),
        body: Body::MacTab(Box::new(full_tab())),
        extensions: vec![Extension {
            field: "themeId".into(),
            class: ExtensionClass::LocalOnly,
            value: vec![0],
        }],
    };
    let mut empty = full_tab();
    empty.favicon = None;
    empty.override_title = None;
    empty.children.clear();
    let chunk = Chunk {
        migration: [3; 16],
        index: 7,
        records: vec![
            tab,
            Record {
                handle: b"h".to_vec(),
                body: Body::MacTab(Box::new(empty)),
                extensions: Vec::new(),
            },
        ],
    };
    assert_eq!(Codec.chunk(&encode_chunk(&chunk)), Ok(chunk));
    let export = fixture_export([3; 16], [1; 32], 5);
    let manifest = Codec.manifest(&export.manifest).unwrap();
    assert_eq!(encode_manifest(&manifest), export.manifest);
}

#[test]
fn only_the_canonical_byte_form_decodes() {
    let export = fixture_export([3; 16], [1; 32], 5);
    let bytes = &export.chunks[0];
    Codec.chunk(bytes).unwrap();
    // An implicit default written out (index 0, field 2): it decodes with
    // the strict codec, and it is not the canonical form.
    let mut explicit = bytes.clone();
    explicit.extend_from_slice(&[0x10, 0x00]);
    assert_eq!(Codec.chunk(&explicit), Err(Invalid::Encoding));
    // Fields out of number order: the migration UUID last.
    let message = pb::LegacyExportChunk::decode(bytes).unwrap();
    let mut reordered = pb::LegacyExportChunk {
        migration: Vec::new(),
        ..message.clone()
    }
    .encode();
    reordered.extend_from_slice(
        &pb::LegacyExportChunk {
            migration: message.migration.clone(),
            ..Default::default()
        }
        .encode(),
    );
    assert_eq!(Codec.chunk(&reordered), Err(Invalid::Encoding));
    // A record without a body, a short UUID, a truncated message.
    let mut bodiless = message.clone();
    bodiless.records[0].body = None;
    assert_eq!(Codec.chunk(&bodiless.encode()), Err(Invalid::Format));
    let mut short = message;
    short.migration.pop();
    assert_eq!(Codec.chunk(&short.encode()), Err(Invalid::Format));
    assert_eq!(Codec.manifest(b"\x08"), Err(Invalid::Encoding));
}

/// The reference bytes that protoc wrote are the canonical form, and they
/// decode to every member.
#[test]
fn the_reference_cases_of_the_export_decode_as_written() {
    let directory = format!("{}/../../compatibility/host/v1", env!("CARGO_MANIFEST_DIR"));
    let read = |name: &str| std::fs::read(format!("{directory}/{name}.bin")).unwrap();
    let bytes = read("legacy_export_chunk");
    let chunk = Codec.chunk(&bytes).unwrap();
    assert_eq!(encode_chunk(&chunk), bytes);
    assert_eq!(chunk.records.len(), 7);
    let Body::MacTab(tab) = &chunk.records[2].body else {
        panic!("{:?}", chunk.records[2]);
    };
    assert_eq!(tab.created_date, f64::to_bits(-1.5));
    assert_eq!(tab.favicon, Some(vec![0, 255, 0, 255]));
    let bytes = read("legacy_export_manifest");
    let manifest = Codec.manifest(&bytes).unwrap();
    assert_eq!(encode_manifest(&manifest), bytes);
    manifest.check().unwrap();
}

/// The second half of the field witness: the schema's Mac members are the
/// format's field list (the first half compares that list with the reflected
/// inventories, in `phi-core`).
#[test]
fn the_schema_members_of_the_mac_records_are_the_format_field_list() {
    let schema = std::fs::read_to_string(format!(
        "{}/../../include/phi_host.proto",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    for (kind, message) in [
        (RecordKind::MacProfile, "LegacyMacProfile"),
        (RecordKind::MacSpace, "LegacyMacSpace"),
        (RecordKind::MacTab, "LegacyMacTab"),
        (RecordKind::MacUrlRule, "LegacyMacUrlRule"),
        (RecordKind::MacDataSettings, "LegacyMacDataSettings"),
    ] {
        let start = schema.find(&format!("message {message} {{")).unwrap();
        let body = &schema[start..][..schema[start..].find("\n}").unwrap()];
        let members: BTreeSet<&str> = body
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .map(|line| {
                line.split(" = ")
                    .next()
                    .unwrap()
                    .rsplit(' ')
                    .next()
                    .unwrap()
            })
            .collect();
        let expected: BTreeSet<&str> = MAC_FIELDS
            .iter()
            .filter(|(k, ..)| *k == kind)
            .map(|(_, _, _, member, _)| *member)
            .collect();
        assert_eq!(members, expected, "{message}");
    }
}
