use super::*;
use std::collections::BTreeSet;

const MIGRATION: [u8; 16] = [7; 16];

fn inventory(schema: u32) -> BTreeSet<(String, String)> {
    let path = format!(
        "{}/../../compatibility/store/mac-v{schema}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut fields = BTreeSet::new();
    for (entity, properties) in value["inventory"].as_object().unwrap() {
        for property in properties.as_array().unwrap() {
            fields.insert((entity.clone(), property.as_str().unwrap().to_owned()));
        }
    }
    fields
}

fn out_of_scope(schema: u32) -> BTreeSet<(String, String)> {
    MAC_OUT_OF_SCOPE
        .iter()
        .filter(|(_, _, since)| *since <= schema)
        .flat_map(|(entity, properties, _)| {
            properties
                .iter()
                .map(|property| ((*entity).to_owned(), (*property).to_owned()))
        })
        .collect()
}

/// The witness: the format's typed members and the entities classified out
/// of scope are exactly the reflected inventory of each supported schema,
/// and never overlap, so a property that a re-pin adds to the inventory fails
/// here, not in a user's import.
#[test]
fn the_mac_records_carry_exactly_the_reflected_inventory() {
    for schema in MAC_SCHEMAS {
        let format: BTreeSet<_> = MAC_FIELDS
            .iter()
            .filter(|(_, _, _, _, since)| *since <= schema)
            .map(|(_, entity, property, _, _)| ((*entity).to_owned(), (*property).to_owned()))
            .collect();
        let excluded = out_of_scope(schema);
        assert!(format.is_disjoint(&excluded), "schema {schema}");
        let all: BTreeSet<_> = format.union(&excluded).cloned().collect();
        assert_eq!(all, inventory(schema), "schema {schema}");
    }
    assert_eq!(inventory(13).len(), 60);
    // Schema 15 adds only the out-of-scope entities: the carried part is
    // schema 14's, property for property.
    let carried: BTreeSet<_> = inventory(15)
        .difference(&out_of_scope(15))
        .cloned()
        .collect();
    assert_eq!(carried, inventory(14));
    assert_eq!(out_of_scope(15).len(), 13);
    assert!(out_of_scope(14).is_empty());
    let members: BTreeSet<_> = MAC_FIELDS.iter().map(|(k, _, _, m, _)| (*k, *m)).collect();
    assert_eq!(members.len(), MAC_FIELDS.len(), "a member named twice");
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn space(handle: &[u8]) -> Record {
    Record {
        handle: handle.to_vec(),
        body: Body::MacSpace(MacSpace {
            space_id: "S".into(),
            profile_id: "P".into(),
            name: "Home".into(),
            color_hex: "#fff".into(),
            icon_name: "house".into(),
            sort_order: 0,
            created_date: 1,
            updated_date: 2,
            bookmark_root: None,
        }),
        extensions: Vec::new(),
    }
}

fn part(name: &str, offset: u64, content: &[u8]) -> Record {
    Record {
        handle: file_part_handle(FileKind::MacSync, name, offset),
        body: Body::FilePart(FilePart {
            kind: FileKind::MacSync,
            name: name.into(),
            offset,
            content: content.to_vec(),
        }),
        extensions: Vec::new(),
    }
}

fn default(domain: DefaultsDomain, key: &str, value: &[u8]) -> Record {
    Record {
        handle: default_handle(domain, key),
        body: Body::Default(DefaultValue {
            domain,
            key: key.into(),
            value: value.to_vec(),
        }),
        extensions: Vec::new(),
    }
}

/// A two-chunk export: two Spaces, then a file and two defaults entries.
fn export() -> (Manifest, Vec<Chunk>) {
    let chunks = vec![
        Chunk {
            migration: MIGRATION,
            index: 0,
            records: vec![space(b"a"), space(b"b")],
        },
        Chunk {
            migration: MIGRATION,
            index: 1,
            records: vec![
                part("marker.json", 0, b"{}"),
                default(DefaultsDomain::Account, "sync.phiSpaces", b"plist"),
                default(DefaultsDomain::Device, "layoutMode", b"1"),
            ],
        },
    ];
    let manifest = Manifest {
        format: FORMAT,
        migration: MIGRATION,
        source_kind: SourceKind::Mac,
        source_schema: 14,
        source_digest: [9; 32],
        chunks: chunks
            .iter()
            .map(|c| ChunkEntry {
                digest: [1; 32],
                records: c.records.len() as u32,
                size: 100,
            })
            .collect(),
        counts: vec![
            (RecordKind::MacSpace, 2),
            (RecordKind::FilePart, 1),
            (RecordKind::Default, 2),
        ],
        files: vec![FileEntry {
            kind: FileKind::MacSync,
            name: "marker.json".into(),
            size: 2,
            digest: digest(b"{}"),
        }],
        defaults: vec![
            DefaultEntry {
                domain: DefaultsDomain::Account,
                key: "sync.phiSpaces".into(),
                digest: digest(b"plist"),
            },
            DefaultEntry {
                domain: DefaultsDomain::Device,
                key: "layoutMode".into(),
                digest: digest(b"1"),
            },
        ],
    };
    (manifest, chunks)
}

fn total(manifest: &Manifest, chunks: &[Chunk]) -> Result<(), Invalid> {
    let mut totals = Totals::new(manifest);
    for (index, chunk) in chunks.iter().enumerate() {
        chunk.check(manifest, index as u32)?;
        totals.add(chunk)?;
    }
    totals.finish()
}

#[test]
fn a_valid_export_passes_every_check() {
    let (manifest, chunks) = export();
    manifest.check().unwrap();
    total(&manifest, &chunks).unwrap();
}

/// The negative witness for secrets: an entry of the parked registration
/// family is refused in the manifest and in a chunk, whatever its domain.
#[test]
fn a_secret_defaults_entry_is_refused_in_the_manifest_and_in_a_chunk() {
    let key = "phi.sync.pendingDeviceRegistration.DEVICE";
    assert!(secret_key(key));
    let (mut manifest, _) = export();
    manifest.defaults[1].key = key.into();
    assert_eq!(manifest.check(), Err(Invalid::Secret));

    let (manifest, mut chunks) = export();
    chunks[1].records[2] = default(DefaultsDomain::Device, key, b"sealed");
    assert_eq!(chunks[1].check(&manifest, 1), Err(Invalid::Secret));
}

#[test]
fn a_file_outside_the_sync_list_is_refused() {
    let (mut manifest, _) = export();
    manifest.files[0].name = "device-key".into();
    assert_eq!(manifest.check(), Err(Invalid::Files));
    let (manifest, mut chunks) = export();
    chunks[1].records[0] = part("../marker.json", 0, b"{}");
    assert_eq!(chunks[1].check(&manifest, 1), Err(Invalid::FilePart));
}

#[test]
fn the_manifest_refuses_what_format_one_does_not_carry() {
    let cases: [fn(&mut Manifest); 7] = [
        |m| m.format = 2,
        |m| m.source_kind = SourceKind::Windows,
        |m| m.source_schema = 12,
        |m| m.chunks[0].size = MAX_CHUNK_BYTES + 1,
        |m| m.counts[0].1 = 3,
        |m| m.counts.swap(0, 1),
        |m| m.defaults.swap(0, 1),
    ];
    for (i, change) in cases.iter().enumerate() {
        let (mut manifest, _) = export();
        change(&mut manifest);
        assert!(manifest.check().is_err(), "case {i}");
    }
}

#[test]
fn a_chunk_refuses_disorder_another_entry_and_unknown_members() {
    let (manifest, chunks) = export();
    let mut swapped = chunks[0].clone();
    swapped.records.swap(0, 1);
    assert_eq!(swapped.check(&manifest, 0), Err(Invalid::Order));
    let mut twice = chunks[0].clone();
    twice.records[1].handle = b"a".to_vec();
    assert_eq!(twice.check(&manifest, 0), Err(Invalid::Order));
    assert_eq!(chunks[0].check(&manifest, 1), Err(Invalid::Entry));
    let mut other = chunks[0].clone();
    other.migration = [8; 16];
    assert_eq!(other.check(&manifest, 0), Err(Invalid::Entry));

    let mut typed = chunks[0].clone();
    typed.records[0].extensions.push(Extension {
        field: "colorHex".into(),
        class: ExtensionClass::Unclassified,
        value: Vec::new(),
    });
    assert_eq!(typed.check(&manifest, 0), Err(Invalid::Extension));
    let mut unknown = chunks[0].clone();
    unknown.records[0].extensions.push(Extension {
        field: "themeId".into(),
        class: ExtensionClass::Unclassified,
        value: b"x".to_vec(),
    });
    unknown.check(&manifest, 0).unwrap();
}

/// Format 1 accepts exactly the supported schemas; schema 15 carries the
/// wider split members as schema 14 does.
#[test]
fn the_manifest_accepts_exactly_the_supported_schemas() {
    let (mut manifest, chunks) = export();
    for schema in [0, 12, 16, u32::MAX] {
        manifest.source_schema = schema;
        assert_eq!(
            manifest.check(),
            Err(Invalid::UnsupportedSource),
            "{schema}"
        );
    }
    for schema in MAC_SCHEMAS {
        manifest.source_schema = schema;
        manifest.check().unwrap();
    }
    assert_eq!(MAC_SCHEMAS, [13, 14, 15]);
    manifest.source_schema = 15;
    for (index, chunk) in chunks.iter().enumerate() {
        chunk.check(&manifest, index as u32).unwrap();
    }
}

#[test]
fn a_schema_thirteen_tab_has_no_wider_split_members() {
    let (mut manifest, _) = export();
    manifest.source_schema = 13;
    manifest.counts = vec![(RecordKind::MacTab, 1)];
    manifest.chunks.truncate(1);
    manifest.chunks[0].records = 1;
    manifest.files.clear();
    manifest.defaults.clear();
    manifest.check().unwrap();
    let mut tab = MacTab {
        guid: "T".into(),
        title: String::new(),
        index: 0,
        url: "https://a.example/".into(),
        favicon: Some(Vec::new()),
        created_date: 0,
        updated_date: 0,
        kind: 3,
        override_title: None,
        is_openned: false,
        is_created_by_chromium: false,
        need_update_meta_data: false,
        space_id: None,
        profile_id: None,
        source: 0,
        secondary_url: None,
        secondary_title: None,
        split_extra_panes: None,
        split_partner_guid: None,
        split_pane_guids: None,
        layout: None,
        last_seen: None,
        icon: "default".into(),
        pin_lineage_id: None,
        is_pinned_tab_dormant: false,
        sync_id: None,
        content_updated_date: None,
        location_updated_date: None,
        parent: None,
        children: Vec::new(),
        profile: None,
    };
    let chunk = |tab: &MacTab| Chunk {
        migration: MIGRATION,
        index: 0,
        records: vec![Record {
            handle: b"t".to_vec(),
            body: Body::MacTab(Box::new(tab.clone())),
            extensions: Vec::new(),
        }],
    };
    chunk(&tab).check(&manifest, 0).unwrap();
    tab.split_pane_guids = Some("A,B".into());
    assert_eq!(
        chunk(&tab).check(&manifest, 0),
        Err(Invalid::UnsupportedSource)
    );
}

#[test]
fn the_totals_check_counts_files_and_defaults_against_the_manifest() {
    let (manifest, chunks) = export();
    let mut changed = chunks.clone();
    changed[1].records[0] = part("marker.json", 0, b"{]");
    assert_eq!(total(&manifest, &changed), Err(Invalid::Files));
    let mut changed = chunks.clone();
    changed[1].records[1] = default(DefaultsDomain::Account, "sync.phiSpaces", b"other");
    assert_eq!(total(&manifest, &changed), Err(Invalid::Defaults));
    // The order holds across chunks too.
    let (mut manifest, mut chunks) = export();
    chunks[1].records = vec![space(b"0")];
    manifest.chunks[1].records = 1;
    manifest.counts = vec![(RecordKind::MacSpace, 3)];
    manifest.files.clear();
    manifest.defaults.clear();
    manifest.check().unwrap();
    assert_eq!(total(&manifest, &chunks), Err(Invalid::Order));
}

#[test]
fn a_file_travels_in_fixed_parts() {
    let size = FILE_PART + 3;
    let content = vec![5u8; size as usize];
    let first = part("pins-cursors.json", 0, &content[..FILE_PART as usize]);
    let second = part(
        "pins-cursors.json",
        FILE_PART,
        &content[FILE_PART as usize..],
    );
    let manifest = |parts: u64| Manifest {
        format: FORMAT,
        migration: MIGRATION,
        source_kind: SourceKind::Mac,
        source_schema: 14,
        source_digest: [9; 32],
        chunks: vec![ChunkEntry {
            digest: [1; 32],
            records: parts as u32,
            size: 100,
        }],
        counts: vec![(RecordKind::FilePart, parts)],
        files: vec![FileEntry {
            kind: FileKind::MacSync,
            name: "pins-cursors.json".into(),
            size,
            digest: digest(&content),
        }],
        defaults: Vec::new(),
    };
    let chunk = |records: Vec<Record>| Chunk {
        migration: MIGRATION,
        index: 0,
        records,
    };
    let whole = manifest(2);
    whole.check().unwrap();
    total(&whole, &[chunk(vec![first.clone(), second])]).unwrap();
    // One part short is refused by the manifest; a short part by the totals.
    assert_eq!(manifest(1).check(), Err(Invalid::Files));
    let short = part(
        "pins-cursors.json",
        FILE_PART,
        &content[FILE_PART as usize..][..2],
    );
    assert_eq!(
        total(&whole, &[chunk(vec![first, short])]),
        Err(Invalid::Files)
    );
}

/// The defaults entries are a closed list per domain: a key is carried only
/// when the list names it in that domain, and a key that names secret
/// material is refused as a secret before the list is consulted.
#[test]
fn the_defaults_list_is_closed_and_refuses_what_it_does_not_name() {
    use DefaultsDomain::{Account, Device};
    for (domain, key) in [
        (Account, "sync.phiSpaces"),
        (Account, "spaceThemePalettes"),
        (Account, "sync.pairingLocalReset"),
        (Device, "phi.sync.cursorAccount"),
        (Device, "layoutMode"),
        (Device, "PhiPinnedTabScope.phiSyncVal"),
        (Device, "newTabsAtTop.phiSyncTs"),
    ] {
        assert!(default_listed(domain, key), "{key}");
    }
    let unlisted = [
        (Device, "sync.phiSpaces"),
        (Account, "layoutMode"),
        (Account, "cachedProfile"),
        (Device, "layoutMode.phiSyncOther"),
        (Device, "navigationAtTop"),
        (Device, "phi.sync.marker"),
        (Device, "phi.sync.pendingDeviceRegistration.DEVICE"),
        (Account, "phi.sync.pendingDeviceRegistration.DEVICE"),
    ];
    for (domain, key) in unlisted {
        assert!(!default_listed(domain, key), "{key}");
    }
    // Every entry names its source, and none is secret.
    let device: Vec<_> = MAC_DEVICE_DEFAULTS.iter().collect();
    for (key, source) in MAC_ACCOUNT_DEFAULTS.iter().chain(device) {
        assert!(
            source.starts_with("Sources/") && source.ends_with(".swift"),
            "{key}"
        );
        assert!(!secret_key(key), "{key}");
    }
    // In the manifest and in a chunk: an unlisted key, and the same key in
    // the other domain, are refused; a secret stays a secret.
    for (domain, key) in [(Account, "cachedProfile"), (Account, "layoutMode")] {
        let (mut manifest, _) = export();
        manifest.defaults[0].domain = domain;
        manifest.defaults[0].key = key.into();
        assert_eq!(manifest.check(), Err(Invalid::UnlistedDefault), "{key}");
        let (manifest, mut chunks) = export();
        chunks[1].records[1] = default(domain, key, b"x");
        assert_eq!(
            chunks[1].check(&manifest, 1),
            Err(Invalid::UnlistedDefault),
            "{key}"
        );
    }
    let (manifest, mut chunks) = export();
    let secret = unlisted[6].1;
    chunks[1].records[2] = default(Device, secret, b"sealed");
    assert_eq!(chunks[1].check(&manifest, 1), Err(Invalid::Secret));
}

/// The defaults keys that the fixtures of the export use: every one is on
/// the closed list of its domain, so no fixture carries a key the list does
/// not know. It reads the Rust fixtures of the three crates and the host
/// reference cases.
#[test]
fn every_defaults_key_of_the_fixtures_is_on_the_list() {
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    let mut scan = |text: &str, marker: &str, words: [(&str, DefaultsDomain); 2]| {
        let mut rest = text;
        while let Some(at) = rest.find(marker) {
            rest = &rest[at + marker.len()..];
            let Some((word, domain)) = words.iter().find(|(w, _)| rest.starts_with(w)) else {
                continue;
            };
            let after = rest[word.len()..].trim_start();
            let after = after.strip_prefix(',').unwrap_or(after).trim_start();
            let after = after.strip_prefix("key:").unwrap_or(after).trim_start();
            if let Some(quoted) = after.strip_prefix('"') {
                found.push((*domain, quoted[..quoted.find('"').unwrap()].to_owned()));
            }
        }
    };
    for path in [
        "crates/phi-core/src/legacy_export_tests.rs",
        "crates/phi-store/src/migration_export_tests.rs",
        "crates/phi-runtime/src/host/export_tests.rs",
    ] {
        let text = std::fs::read_to_string(format!("{root}/{path}")).unwrap();
        scan(
            &text,
            "DefaultsDomain::",
            [
                ("Account", DefaultsDomain::Account),
                ("Device", DefaultsDomain::Device),
            ],
        );
    }
    for name in ["legacy_export_chunk", "legacy_export_manifest"] {
        let text =
            std::fs::read_to_string(format!("{root}/compatibility/host/v1/{name}.txt")).unwrap();
        scan(
            &text,
            "LEGACY_EXPORT_DEFAULTS_DOMAIN_",
            [
                ("ACCOUNT", DefaultsDomain::Account),
                ("DEVICE", DefaultsDomain::Device),
            ],
        );
    }
    assert!(found.len() >= 8, "{found:?}");
    for (domain, key) in &found {
        assert!(default_listed(*domain, key), "{domain:?} {key}");
    }
}
