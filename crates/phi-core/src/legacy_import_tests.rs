use super::*;
use crate::legacy_export::{
    ChunkEntry, DefaultValue, Extension, MAC_ACCOUNT_DEFAULTS, MAC_DEVICE_DEFAULTS, MAC_FIELDS,
    MAC_OUT_OF_SCOPE, RecordKind, SourceKind, default_handle,
};
use base64::Engine;

fn root() -> String {
    format!("{}/../..", env!("CARGO_MANIFEST_DIR"))
}

fn inventory(schema: u32) -> BTreeSet<(String, String)> {
    let text =
        std::fs::read_to_string(format!("{}/compatibility/store/mac-v{schema}.json", root()))
            .unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut fields = BTreeSet::new();
    for (entity, properties) in value["inventory"].as_object().unwrap() {
        for property in properties.as_array().unwrap() {
            fields.insert((entity.clone(), property.as_str().unwrap().to_owned()));
        }
    }
    fields
}

/// The witness of the mapping: every property of the reflected inventories
/// has exactly one target, the map names nothing else, and it agrees with the
/// export's typed members.
#[test]
fn the_import_map_covers_exactly_the_reflected_inventory() {
    let map: Vec<(String, String)> = MAC_IMPORT_MAP
        .iter()
        .map(|(e, p, _)| ((*e).to_owned(), (*p).to_owned()))
        .collect();
    let set: BTreeSet<_> = map.iter().cloned().collect();
    assert_eq!(set.len(), map.len(), "a property mapped twice");
    assert_eq!(set, inventory(14));
    assert!(inventory(13).is_subset(&set));
    // Schema 15: the map and the entities out of the import's scope cover
    // the inventory, and the map names none of them.
    let excluded: BTreeSet<_> = MAC_OUT_OF_SCOPE
        .iter()
        .flat_map(|(entity, properties, _)| {
            properties
                .iter()
                .map(|property| ((*entity).to_owned(), (*property).to_owned()))
        })
        .collect();
    assert!(set.is_disjoint(&excluded));
    assert_eq!(
        set.union(&excluded).cloned().collect::<BTreeSet<_>>(),
        inventory(15)
    );
    let format: BTreeSet<_> = MAC_FIELDS
        .iter()
        .map(|(_, e, p, _, _)| ((*e).to_owned(), (*p).to_owned()))
        .collect();
    assert_eq!(set, format);
    for (entity, property, _) in MAC_IMPORT_EXTENSIONS {
        assert!(set.contains(&((*entity).to_owned(), (*property).to_owned())));
    }
    // Every column target names a column of the data schema's text.
    let schema =
        std::fs::read_to_string(format!("{}/crates/phi-store/src/schema.rs", root())).unwrap();
    for (entity, property, target) in MAC_IMPORT_MAP {
        if let Target::Column(column) = target {
            let (table, rest) = column.split_once('.').unwrap();
            let name = rest.split(' ').next().unwrap();
            assert!(
                schema.contains(&format!(",{table},")) && schema.contains(&format!(" {name} ")),
                "{entity}.{property} -> {column}"
            );
        }
    }
    // Every account defaults key of format 1 has a target, and nothing else.
    let keys: BTreeSet<&str> = MAC_DEFAULTS_IMPORT_MAP.iter().map(|(k, _)| *k).collect();
    let listed: BTreeSet<&str> = MAC_ACCOUNT_DEFAULTS.iter().map(|(k, _)| *k).collect();
    assert_eq!(keys, listed);
    assert!(MAC_DEVICE_DEFAULTS.iter().all(|(k, _)| !keys.contains(k)));
}

/// The reasons' codes are stable and never reused, and each reason belongs to
/// exactly one class; the record kinds' codes are stable as well (ABI 1.69).
#[test]
fn refusal_reason_and_record_kind_codes_are_stable() {
    let codes: Vec<i64> = RefusalReason::ALL.iter().map(|r| r.code()).collect();
    assert_eq!(codes, (1..=109).collect::<Vec<i64>>());
    for reason in RefusalReason::ALL.iter().copied() {
        assert_eq!(RefusalReason::from_code(reason.code()), Some(reason));
        // Exactly one class, and one of the known classes.
        assert_eq!(
            RefusalClass::ALL
                .iter()
                .filter(|class| **class == reason.class())
                .count(),
            1,
            "{reason:?}"
        );
    }
    assert_eq!(RefusalReason::from_code(0), None);
    assert_eq!(RefusalReason::from_code(110), None);
    // The classes that this build never raises have no reason.
    let without: Vec<RefusalClass> = RefusalClass::ALL
        .into_iter()
        .filter(|class| !RefusalReason::ALL.iter().any(|r| r.class() == *class))
        .collect();
    assert_eq!(
        without,
        [
            RefusalClass::ProfileDeletionInProgress,
            RefusalClass::PinScopeMigrationPending
        ]
    );
    // A few codes pinned by name, so that a reordering of the table fails.
    for (reason, code, class) in [
        (
            RefusalReason::ProfileTabsEntryDangling,
            1,
            RefusalClass::DanglingReference,
        ),
        (RefusalReason::ParentCycle, 33, RefusalClass::FolderCycle),
        (
            RefusalReason::DefaultSpaceRootDuplicate,
            53,
            RefusalClass::DefaultSpace,
        ),
        (
            RefusalReason::DateUnrepresentable,
            55,
            RefusalClass::UnsupportedValue,
        ),
        (RefusalReason::BookmarkUnrooted, 80, RefusalClass::Unplaced),
        (
            RefusalReason::PinCursorOwnerUnmapped,
            89,
            RefusalClass::PinIdentityDivergent,
        ),
        (
            RefusalReason::SpaceEditStampUnrepresentable,
            104,
            RefusalClass::SyncStateUnsupported,
        ),
    ] {
        assert_eq!((reason.code(), reason.class()), (code, class));
    }
    let kinds: Vec<i64> = RefusedRecordKind::ALL.iter().map(|k| k.code()).collect();
    assert_eq!(kinds, (1..=11).collect::<Vec<i64>>());
    for kind in RefusedRecordKind::ALL {
        assert_eq!(RefusedRecordKind::from_code(kind.code()), Some(kind));
    }
    assert_eq!(RefusedRecordKind::from_code(0), None);
    assert_eq!(RefusedRecordKind::from_code(12), None);
}

#[test]
fn refusal_codes_are_stable() {
    let codes: Vec<i64> = RefusalClass::ALL.iter().map(|c| c.code()).collect();
    assert_eq!(codes, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    for class in RefusalClass::ALL {
        assert_eq!(RefusalClass::from_code(class.code()), Some(class));
    }
    assert_eq!(RefusalClass::from_code(0), None);
    assert_eq!(RefusalClass::from_code(12), None);
}

// ---------------------------------------------------------------------------
// The binary property list decoder against `plutil`'s bytes.

fn plist_cases() -> BTreeMap<String, (String, Vec<u8>)> {
    let text = std::fs::read_to_string(format!(
        "{}/compatibility/store/mac-defaults-plist.json",
        root()
    ))
    .unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["tool"], "plutil -convert binary1");
    value["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| {
            let hex = case["bplist"].as_str().unwrap();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            (
                case["name"].as_str().unwrap().to_owned(),
                (case["xml"].as_str().unwrap().to_owned(), bytes),
            )
        })
        .collect()
}
fn plist_bytes(name: &str) -> Vec<u8> {
    plist_cases().remove(name).unwrap().1
}

/// Dictionaries in key order, so a comparison does not depend on the order
/// that the writer chose.
fn sorted(value: plist::Value) -> plist::Value {
    match value {
        plist::Value::Dict(mut entries) => {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            plist::Value::Dict(entries.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        plist::Value::Array(items) => plist::Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

#[test]
fn the_plist_decoder_reads_plutil_bytes_exactly() {
    use plist::Value::*;
    let real = |v: f64| Real64(v.to_bits());
    let text = |s: &str| String(s.into());
    let dict = |entries: Vec<(&str, plist::Value)>| {
        Dict(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
        )
    };
    let cases = plist_cases();
    let xml_data = |name: &str| {
        let xml = &cases[name].0;
        let inner = &xml[xml.find("<data>").unwrap() + 6..xml.find("</data>").unwrap()];
        base64::engine::general_purpose::STANDARD
            .decode(inner)
            .unwrap()
    };
    let expected = [
        (
            "theme_ids",
            dict(vec![
                ("default-space", text("aurora")),
                ("ghost", text("orphan")),
                ("work", text("ember")),
            ]),
        ),
        (
            "slider_values",
            dict(vec![("default-space", Integer(7)), ("work", real(42.5))]),
        ),
        (
            "saturations",
            dict(vec![(
                "work",
                dict(vec![
                    ("future", Integer(1)),
                    ("overlayDark", real(0.75)),
                    ("overlayLight", real(0.25)),
                    ("windowBackgroundDark", real(0.5)),
                ]),
            )]),
        ),
        (
            "opacities",
            dict(vec![
                ("ghost", dict(vec![("light", real(1.0))])),
                (
                    "work",
                    dict(vec![("dark", real(0.8)), ("light", real(0.5))]),
                ),
            ]),
        ),
        ("palettes", Data(xml_data("palettes"))),
        ("legacy_palettes", Data(xml_data("legacy_palettes"))),
        ("invalid_palettes", Data(xml_data("invalid_palettes"))),
        ("default_space", text("work")),
        ("default_space_missing", text("gone")),
        ("mistyped_theme_ids", dict(vec![("work", Integer(3))])),
        (
            "unicode",
            dict(vec![(
                "\u{4e2d}\u{6587} key",
                text("\u{e9} \u{1F600} value"),
            )]),
        ),
        (
            "scalars",
            Array(vec![
                Bool(true),
                Bool(false),
                Integer(-2),
                Integer(4_294_967_296),
                Integer(i64::MAX),
                real(-0.0),
                Data(Vec::new()),
                text("a string longer than fifteen"),
            ]),
        ),
    ];
    assert_eq!(expected.len() + 1, cases.len());
    for (name, value) in expected {
        assert_eq!(
            plist::decode(&cases[name].1).map(sorted),
            Ok(sorted(value)),
            "{name}"
        );
    }
    assert_eq!(
        plist::decode(&cases["date"].1),
        Err(plist::Error::Unsupported)
    );
}

/// A synthetic plist assembled from raw objects (offset and reference size
/// one), to reach the structural faults that no writer produces.
fn assemble(objects: &[&[u8]], top: u8) -> Vec<u8> {
    let mut bytes = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for object in objects {
        offsets.push(bytes.len() as u8);
        bytes.extend_from_slice(object);
    }
    let table = bytes.len() as u64;
    bytes.extend_from_slice(&offsets);
    bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 1]);
    bytes.extend_from_slice(&(objects.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&u64::from(top).to_be_bytes());
    bytes.extend_from_slice(&table.to_be_bytes());
    bytes
}

#[test]
fn the_plist_decoder_refuses_every_structural_fault() {
    use plist::Error::*;
    let good = plist_bytes("theme_ids");
    let mut header = good.clone();
    header[7] = b'1';
    assert_eq!(plist::decode(&header), Err(Malformed));
    assert_eq!(plist::decode(&good[..good.len() - 1]), Err(Malformed));
    assert_eq!(plist::decode(b"bplist00"), Err(Malformed));
    // The assembler itself is sound.
    assert_eq!(
        plist::decode(&assemble(&[&[0x10, 5]], 0)),
        Ok(plist::Value::Integer(5))
    );
    assert_eq!(
        plist::decode(&assemble(&[&[0x4f, 0x10, 2, 7, 8]], 0)),
        Ok(plist::Value::Data(vec![7, 8]))
    );
    let sixteen: &[u8] = &[0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for (objects, top, error) in [
        // The top object out of range.
        (vec![&[0x10u8, 5][..]], 1, Malformed),
        // An array that contains itself: bounded, never a recursion.
        (vec![&[0xa1, 0][..]], 0, Bounds),
        // A reference past the objects.
        (vec![&[0xa1, 7][..]], 0, Malformed),
        // A dictionary key that is not a string, and a repeated key.
        (vec![&[0xd1, 1, 1][..], &[0x10, 1]], 0, Malformed),
        (
            vec![&[0xd2, 1, 1, 2, 2][..], &[0x51, b'k'], &[0x10, 1]],
            0,
            Malformed,
        ),
        // Non-ASCII bytes in an ASCII string; an unpaired surrogate.
        (vec![&[0x51, 0xe9][..]], 0, Malformed),
        (vec![&[0x61, 0xd8, 0x3d][..]], 0, Malformed),
        // A length past the end.
        (vec![&[0x45, 1, 2][..]], 0, Malformed),
        // Kinds the import never reads.
        (vec![&[0x00][..]], 0, Unsupported),
        (vec![sixteen], 0, Unsupported),
        (vec![&[0x80, 1][..]], 0, Unsupported),
        (vec![&[0xc0][..]], 0, Unsupported),
        (vec![&[0x21, 0, 0][..]], 0, Malformed),
    ] {
        let bytes = assemble(&objects, top);
        assert_eq!(plist::decode(&bytes), Err(error), "{objects:?}");
    }
    // Nesting past the bound.
    let mut objects: Vec<Vec<u8>> = (1..=10).map(|next| vec![0xa1, next]).collect();
    objects.push(vec![0x10, 0]);
    let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
    assert_eq!(plist::decode(&assemble(&refs, 0)), Err(Bounds));
}

// ---------------------------------------------------------------------------
// The planner.

type Row = serde_json::Map<String, serde_json::Value>;

/// The records of a reference fixture, as the exporter writes them: the
/// handle is the row's fixture ID, a reference is the fixture ID it names.
fn fixture_records(schema: u32) -> Vec<Record> {
    let text =
        std::fs::read_to_string(format!("{}/compatibility/store/mac-v{schema}.json", root()))
            .unwrap();
    let fixture: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut records = Vec::new();
    for (entity, rows) in fixture["entities"].as_object().unwrap() {
        // The exporter never reads an entity out of the import's scope.
        if MAC_OUT_OF_SCOPE.iter().any(|(e, _, _)| e == entity) {
            continue;
        }
        for row in rows.as_array().unwrap() {
            records.push(record(entity, row.as_object().unwrap()));
        }
    }
    records.sort_by(|a, b| (a.body.kind(), &a.handle).cmp(&(b.body.kind(), &b.handle)));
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

fn manifest(schema: u32) -> Manifest {
    Manifest {
        format: crate::legacy_export::FORMAT,
        migration: [1; 16],
        source_kind: SourceKind::Mac,
        source_schema: schema,
        source_digest: [2; 32],
        chunks: vec![ChunkEntry {
            digest: [3; 32],
            records: 1,
            size: 1,
        }],
        counts: vec![(RecordKind::MacProfile, 1)],
        files: Vec::new(),
        defaults: Vec::new(),
    }
}

/// The declared stamp `t` (ruling R6) is counted in the plan: a proven
/// account's setting without its sidecar takes `editStamp(t, 0)` and counts
/// once; a store without legacy sync state draws no `t` and counts none.
#[test]
fn the_plan_counts_its_declared_stamps() {
    let device = |key: &str, value: Vec<u8>| Record {
        handle: crate::legacy_export::default_handle(DefaultsDomain::Device, key),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Device,
            key: key.into(),
            value,
        }),
        extensions: Vec::new(),
    };
    let string = |s: &str| {
        let mut o = vec![0x50 | s.len() as u8];
        o.extend_from_slice(s.as_bytes());
        assemble(&[&o], 0)
    };
    let mut records = fixture_records(14);
    assert_eq!(planned(&records).declared, 0);
    // A synced store whose bookmarks were never published: no identity
    // without its cursor.
    for record in records.iter_mut() {
        if let Body::MacTab(t) = &mut record.body {
            t.sync_id = None;
        }
    }
    let json = br#"{"version":1,"deviceKeyID":"AAAAAAAAAAAAAAAAAAAAAA","paired":true}"#;
    let mut data = vec![0x4F, 0x10, json.len() as u8];
    data.extend_from_slice(json);
    records.push(default_record(
        "sync.pairingEnrollment",
        assemble(&[&data], 0),
    ));
    records.push(device("phi.sync.cursorAccount", string("account")));
    records.push(device("phi.sync.hasAdopted", assemble(&[&[0x09]], 0)));
    records.push(device("alwaysShowBookmarkBar", assemble(&[&[0x09]], 0)));
    let now = 1_900_000_000_000;
    let plan = plan_at(
        &manifest(14),
        &records,
        Context {
            now,
            account: Some("account"),
        },
    )
    .unwrap();
    assert_eq!(plan.declared, 1);
    // Every ordinary key has a register (the coordinator's ruling of
    // 2026-12-03): the value without its sidecar at the declared stamp,
    // every key without a persistent value its default as a derived seed.
    assert_eq!(plan.settings.rows.len(), 11);
    for row in &plan.settings.rows {
        let key = crate::settings::Key::from_wire(&row.key).unwrap();
        if key == crate::settings::Key::AlwaysShowBookmarkBar {
            assert_eq!((row.value.updated_at_ms, row.adoption), (now, 3));
        } else {
            assert_eq!(
                (
                    row.value.value.clone(),
                    row.value.updated_at_ms,
                    row.adoption
                ),
                (key.default_value(), 0, 0)
            );
        }
    }
}

/// The owner's decision of 2026-12-03 on question 2 (the coordinator's
/// reading): settings that cannot be attributed to the account (no
/// `phi.sync.cursorAccount`, or another account's) become the store's first
/// values without a stamp: one derived seed per ordinary key, the device's
/// value where the key accepts it, else the default; nothing refused, no
/// stamp declared, no cursor; every device entry stays evidence.
#[test]
fn unattributed_settings_become_first_values_without_a_stamp() {
    use crate::settings::{ALL, Key, Ownership};
    let device = |key: &str, value: Vec<u8>| Record {
        handle: crate::legacy_export::default_handle(DefaultsDomain::Device, key),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Device,
            key: key.into(),
            value,
        }),
        extensions: Vec::new(),
    };
    let string = |s: &str| {
        let mut o = vec![0x50 | s.len() as u8];
        o.extend_from_slice(s.as_bytes());
        assemble(&[&o], 0)
    };
    for owner in [None, Some("someone")] {
        let mut records = fixture_records(14);
        if let Some(owner) = owner {
            records.push(device("phi.sync.cursorAccount", string(owner)));
        }
        records.push(device("phi.sync.hasAdopted", assemble(&[&[0x09]], 0)));
        // A value the key accepts, one it does not, a value with a sidecar,
        // an owner register's mirror.
        records.push(device("alwaysShowBookmarkBar", assemble(&[&[0x09]], 0)));
        records.push(device("layoutMode", string("nonsense")));
        records.push(device("PhiCurrentThemeId", string("ocean")));
        records.push(device(
            "PhiCurrentThemeId.phiSyncTs",
            assemble(&[&[0x10, 7]], 0),
        ));
        records.push(device("PhiPinnedTabScope", string("app")));
        let entries = records
            .iter()
            .filter(|r| matches!(&r.body, Body::Default(d) if d.domain == DefaultsDomain::Device))
            .count();
        let plan = plan_at(
            &manifest(14),
            &records,
            Context {
                now: 1_900_000_000_000,
                account: Some("account"),
            },
        )
        .unwrap();
        assert_eq!(plan.declared, 0);
        assert_eq!(plan.settings.cursor, None);
        assert_eq!(plan.settings.high_water, None);
        let keys: Vec<_> = ALL
            .into_iter()
            .filter(|k| k.ownership() == Ownership::Preference)
            .collect();
        assert_eq!(plan.settings.rows.len(), keys.len());
        for key in keys {
            let row = plan
                .settings
                .rows
                .iter()
                .find(|r| r.key == key.as_str())
                .unwrap();
            let expected = match key {
                Key::AlwaysShowBookmarkBar => Some(crate::wire::Scalar::Bool(true)),
                Key::Theme => Some(crate::wire::Scalar::String("ocean".into())),
                _ => key.default_value(),
            };
            assert_eq!(
                (row.value.clone(), row.adoption),
                (
                    crate::wire::SettingValue {
                        value: expected,
                        ..Default::default()
                    },
                    0
                ),
                "{key:?}"
            );
        }
        let evidence = plan
            .extensions
            .iter()
            .filter(|e| e.source == settings_import::SOURCE_DEVICE_DEFAULTS)
            .count();
        assert_eq!(evidence, entries);
    }
}

fn planned(records: &[Record]) -> Plan {
    plan(&manifest(14), records).unwrap()
}
fn refused(records: &[Record]) -> BTreeMap<RefusalClass, u64> {
    plan(&manifest(14), records).unwrap_err().classes
}
/// The detail of a refused export as `(reason, record kind, count)`.
fn reasons(records: &[Record]) -> Vec<(RefusalReason, RefusedRecordKind, u64)> {
    plan(&manifest(14), records)
        .unwrap_err()
        .detail
        .iter()
        .map(|d| (d.reason, d.record, d.count))
        .collect()
}

fn tab<'r>(records: &'r mut [Record], handle: &str) -> &'r mut MacTab {
    records
        .iter_mut()
        .find_map(|r| match &mut r.body {
            Body::MacTab(t) if r.handle == handle.as_bytes() => Some(&mut **t),
            _ => None,
        })
        .unwrap()
}
fn profile<'r>(records: &'r mut [Record], handle: &str) -> &'r mut MacProfile {
    records
        .iter_mut()
        .find_map(|r| match &mut r.body {
            Body::MacProfile(p) if r.handle == handle.as_bytes() => Some(p),
            _ => None,
        })
        .unwrap()
}

/// Recomputes the derived relationships (`ProfileModel.tabs` and
/// `TabDataModel.children`) from each Tab's `profile` and `parent`, as the
/// legacy store keeps them, and the record order.
fn relink(records: &mut [Record]) {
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
    records.sort_by(|a, b| (a.body.kind(), &a.handle).cmp(&(b.body.kind(), &b.handle)));
}

/// A new Tab like `like`, with its own handle and GUID and no sync ID.
fn copy_tab<'r>(records: &'r mut Vec<Record>, like: &str, guid: &str) -> &'r mut MacTab {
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

#[test]
fn the_reference_stores_plan_without_refusal() {
    for schema in [13, 14, 15] {
        let records = fixture_records(schema);
        let planned = plan(&manifest(schema), &records).unwrap();
        assert_eq!(planned.source_schema, i64::from(schema));
        assert_eq!(planned.pin_scope, 2);
        assert_eq!(
            planned
                .profiles
                .iter()
                .map(|p| p.local_id.as_str())
                .collect::<Vec<_>>(),
            ["Default", "No Space"]
        );
        // The strip order: sort order -1 before 2.
        assert_eq!(
            planned
                .spaces
                .iter()
                .map(|s| (s.local_id.as_str(), s.display_order))
                .collect::<Vec<_>>(),
            [("without-root", 1), ("work", 0)]
        );
        // The root of `work`, which the Profile also points to: one alias of
        // the Space, the Profile's pointer kept as evidence.
        assert_eq!(
            planned.roots,
            [RootRow {
                profile_id: "Default".into(),
                space_ref_kind: 1,
                space_ref_id: "work".into(),
                root_id: "root".into(),
            }]
        );
        assert_eq!(
            planned.extensions,
            [ExtensionRow {
                source: SOURCE_RECORD,
                record_id: b"profile-guid".to_vec(),
                field: "bookmarkRoot".into(),
                value_kind: value_kind::HANDLE,
                raw_value: Some(b"root".to_vec()),
            }]
        );
        let row = |id: &str| planned.tabs.iter().find(|t| t.local_id == id).unwrap();
        assert_eq!(row("pin-a").pin_owner, Some((0, String::new())));
        assert_eq!(row("dormant-pin").pin_owner, Some((1, "No Space".into())));
        assert_eq!(row("pin-a").split_partner.as_deref(), Some("pin-b"));
        assert_eq!(row("ordinary-tab").row_kind, 4);
        assert_eq!(
            row("ordinary-tab").space,
            Some(SpaceRef::Space("work".into()))
        );
        assert!(!row("root").adoption_mark);
        for id in ["folder", "bookmark", "empty-bookmark"] {
            assert!(row(id).adoption_mark, "{id}");
        }
        assert_eq!(
            row("bookmark").sync_uuid.as_deref(),
            Some("bookmark-sync-id")
        );
        assert_eq!(
            planned.assets,
            [
                AssetRow {
                    pane: 0,
                    format: 0,
                    width: None,
                    height: None,
                    tab_id: "bookmark".into(),
                    bytes: vec![0, 0xff, 0, 0xff],
                },
                AssetRow {
                    pane: 0,
                    format: 0,
                    width: None,
                    height: None,
                    tab_id: "empty-bookmark".into(),
                    bytes: Vec::new(),
                },
            ]
        );
        let rule = planned
            .rules
            .iter()
            .find(|r| r.local_id == "deleted-rule")
            .unwrap();
        assert_eq!(
            (rule.target_kind, rule.space_id.as_deref()),
            (1, Some("work"))
        );
        assert!(rule.deleted_at.is_some() && rule.pending_local_edit);
        // Determinism: the same records give the same plan.
        assert_eq!(plan(&manifest(schema), &records), Ok(planned));
    }
    // The V15 reference's five models are the V14 reference's rows, so its
    // plan is V14's apart from the recorded schema.
    let records = fixture_records(15);
    assert_eq!(records, fixture_records(14));
    let mut fifteen = plan(&manifest(15), &records).unwrap();
    fifteen.source_schema = 14;
    assert_eq!(Ok(fifteen), plan(&manifest(14), &records));
}

/// One witness per refusal class: each mutation of the reference store gives
/// exactly that class.
#[test]
fn each_refusal_class_has_its_witness() {
    use RefusedRecordKind as K;
    let only = |records: &[Record],
                class: RefusalClass,
                count: u64,
                detail: (RefusalReason, RefusedRecordKind)| {
        assert_eq!(
            refused(records),
            BTreeMap::from([(class, count)]),
            "{class:?}"
        );
        assert_eq!(reasons(records), [(detail.0, detail.1, count)], "{class:?}");
        consistent(records);
    };
    // A parent that names no record; one that names a Profile.
    let mut records = fixture_records(14);
    tab(&mut records, "bookmark").parent = Some(b"nothing".to_vec());
    relink(&mut records);
    only(
        &records,
        RefusalClass::DanglingReference,
        1,
        (RefusalReason::TabParentDangling, K::Bookmark),
    );
    let mut records = fixture_records(14);
    tab(&mut records, "bookmark").parent = Some(b"profile-guid".to_vec());
    relink(&mut records);
    only(
        &records,
        RefusalClass::WrongKind,
        1,
        (RefusalReason::TabParentNotTab, K::Bookmark),
    );
    // Two folders that contain each other.
    let mut records = fixture_records(14);
    copy_tab(&mut records, "folder", "cycle-a").parent = Some(b"cycle-b".to_vec());
    copy_tab(&mut records, "folder", "cycle-b").parent = Some(b"cycle-a".to_vec());
    relink(&mut records);
    only(
        &records,
        RefusalClass::FolderCycle,
        2,
        (RefusalReason::ParentCycle, K::Folder),
    );
    // Two Spaces with one ID.
    let mut records = fixture_records(14);
    let mut twin = records
        .iter()
        .find(|r| r.handle == b"work")
        .unwrap()
        .clone();
    twin.handle = b"work-twin".to_vec();
    if let Body::MacSpace(s) = &mut twin.body {
        s.bookmark_root = None;
    }
    records.push(twin);
    relink(&mut records);
    only(
        &records,
        RefusalClass::DuplicateIdentity,
        2,
        (RefusalReason::SpaceIdDuplicate, K::Space),
    );
    // A `defaultSpaceId` that names no Space; two roots of one Profile's
    // default Space.
    let mut records = fixture_records(14);
    records.push(default_record(
        "defaultSpaceId",
        plist_bytes("default_space_missing"),
    ));
    only(
        &records,
        RefusalClass::DefaultSpace,
        1,
        (RefusalReason::DefaultSpaceIdMissing, K::Default),
    );
    let mut records = fixture_records(14);
    for guid in ["default-root-1", "default-root-2"] {
        copy_tab(&mut records, "root", guid).space_id = Some("default-space".into());
    }
    profile(&mut records, "profile-guid").bookmark_root = Some(b"default-root-1".to_vec());
    let mut space = records
        .iter()
        .find(|r| r.handle == b"without-root")
        .unwrap()
        .clone();
    space.handle = b"default-space".to_vec();
    if let Body::MacSpace(s) = &mut space.body {
        s.space_id = "default-space".into();
        s.bookmark_root = Some(b"default-root-2".to_vec());
    }
    records.push(space);
    relink(&mut records);
    // The Spaces' pointers are read first: the Profile's pointer is the
    // second root.
    only(
        &records,
        RefusalClass::DefaultSpace,
        1,
        (RefusalReason::DefaultSpaceRootDuplicate, K::Profile),
    );
    // A date that is not finite.
    let mut records = fixture_records(14);
    tab(&mut records, "pin-a").created_date = f64::NAN.to_bits();
    only(
        &records,
        RefusalClass::UnsupportedValue,
        1,
        (RefusalReason::DateUnrepresentable, K::PinnedTab),
    );
    // A bookmark that no root reaches.
    let mut records = fixture_records(14);
    tab(&mut records, "empty-bookmark").parent = None;
    relink(&mut records);
    only(
        &records,
        RefusalClass::Unplaced,
        1,
        (RefusalReason::BookmarkUnrooted, K::Bookmark),
    );
}

/// The detail agrees with the class counts: it names exactly the classes
/// that are counted, each with at least as many records under its reasons as
/// the class counts (a record counts once per class and once per reason), in
/// the order of the class's, the reason's and the kind's codes.
fn consistent(records: &[Record]) {
    let refusals = plan(&manifest(14), records).unwrap_err();
    let mut sums: BTreeMap<RefusalClass, u64> = BTreeMap::new();
    for detail in &refusals.detail {
        assert_eq!(detail.class(), detail.reason.class());
        assert!(detail.count > 0);
        *sums.entry(detail.class()).or_default() += detail.count;
    }
    assert_eq!(
        sums.keys().collect::<Vec<_>>(),
        refusals.classes.keys().collect::<Vec<_>>()
    );
    for (class, count) in &refusals.classes {
        assert!(sums[class] >= *count, "{class:?}");
    }
    let order: Vec<(i64, i64, i64)> = refusals
        .detail
        .iter()
        .map(|d| (d.class().code(), d.reason.code(), d.record.code()))
        .collect();
    let mut sorted = order.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(order, sorted);
}

/// The cases of each class beyond its first witness.
#[test]
fn the_refusal_rules_cover_identity_owner_and_value_faults() {
    type Change = fn(&mut Vec<Record>);
    let rules = |records: &mut Vec<Record>, change: fn(&mut MacUrlRule)| {
        for record in records.iter_mut() {
            if let Body::MacUrlRule(rule) = &mut record.body
                && rule.id == "active-rule"
            {
                change(rule);
            }
        }
    };
    use RefusalReason as R;
    use RefusedRecordKind as K;
    let cases: Vec<(RefusalClass, R, K, Change)> = vec![
        // A relationship and its denormalized field disagree.
        (
            RefusalClass::WrongKind,
            R::TabProfileIdDisagrees,
            K::Bookmark,
            |r| tab(r, "bookmark").profile_id = Some("No Space".into()),
        ),
        // `tabs` that leaves out a Tab whose `profile` is the Profile.
        (
            RefusalClass::WrongKind,
            R::ProfileTabsMismatch,
            K::Profile,
            |r| {
                profile(r, "profile-guid").tabs.pop();
            },
        ),
        // A Pin's partner that is a bookmark.
        (
            RefusalClass::WrongKind,
            R::SplitPartnerKindMismatch,
            K::PinnedTab,
            |r| tab(r, "pin-a").split_partner_guid = Some("bookmark".into()),
        ),
        (
            RefusalClass::DanglingReference,
            R::SplitPartnerMissing,
            K::PinnedTab,
            |r| tab(r, "pin-a").split_partner_guid = Some("gone".into()),
        ),
        (
            RefusalClass::DanglingReference,
            R::TabSpaceIdMissing,
            K::OpenTab,
            |r| tab(r, "ordinary-tab").space_id = Some("gone".into()),
        ),
        // A pair whose halves are of different owners and dormancy.
        (
            RefusalClass::Unplaced,
            R::SplitPairMismatch,
            K::PinnedTab,
            |r| {
                tab(r, "pin-b").split_partner_guid = Some("dormant-pin".into());
                tab(r, "dormant-pin").split_partner_guid = Some("pin-b".into());
            },
        ),
        // A dormant Pin of the App.
        (
            RefusalClass::Unplaced,
            R::DormantPinMisplaced,
            K::PinnedTab,
            |r| tab(r, "pin-a").is_pinned_tab_dormant = true,
        ),
        // A bookmark whose Space belongs to another Profile.
        (
            RefusalClass::Unplaced,
            R::BookmarkSpaceOtherProfile,
            K::Bookmark,
            |r| {
                let t = tab(r, "empty-bookmark");
                t.profile_id = Some("No Space".into());
                t.profile = Some(b"other-profile-guid".to_vec());
            },
        ),
        // Two live Pins of one owner whose lineages differ only in case.
        (
            RefusalClass::DuplicateIdentity,
            R::PinLineageDuplicate,
            K::PinnedTab,
            |r| {
                tab(r, "pin-b").pin_lineage_id = Some("LINEAGE-A".into());
            },
        ),
        (
            RefusalClass::DuplicateIdentity,
            R::BookmarkSyncIdDuplicate,
            K::Folder,
            |r| tab(r, "bookmark").sync_id = Some("folder-sync-id".into()),
        ),
        // Values the core cannot hold as they are.
        (
            RefusalClass::UnsupportedValue,
            R::PinLineageMissing,
            K::PinnedTab,
            |r| tab(r, "pin-a").pin_lineage_id = None,
        ),
        (
            RefusalClass::UnsupportedValue,
            R::PinLineageInvalid,
            K::PinnedTab,
            |r| tab(r, "pin-a").pin_lineage_id = Some("lineage:a".into()),
        ),
        (
            RefusalClass::UnsupportedValue,
            R::SyncIdEmpty,
            K::Profile,
            |r| profile(r, "profile-guid").sync_id = Some(String::new()),
        ),
        // The root's pointer (a Space's) is refused for the root's sync ID.
        (
            RefusalClass::UnsupportedValue,
            R::RootHasSyncId,
            K::Space,
            |r| tab(r, "root").sync_id = Some("root-sync".into()),
        ),
        (
            RefusalClass::UnsupportedValue,
            R::PinScopeUnknown,
            K::Settings,
            |r| {
                for record in r.iter_mut() {
                    if let Body::MacDataSettings(s) = &mut record.body {
                        s.pinned_tab_scope = "window".into();
                    }
                }
            },
        ),
    ];
    for (index, (class, reason, kind, change)) in cases.into_iter().enumerate() {
        assert_eq!(reason.class(), class);
        let mut records = fixture_records(14);
        change(&mut records);
        let refusals = refused(&records);
        assert!(
            refusals.contains_key(&class),
            "case {index}: {class:?} {refusals:?}"
        );
        let detail = reasons(&records);
        assert!(
            detail.iter().any(|(r, k, _)| (*r, *k) == (reason, kind)),
            "case {index}: {reason:?} {kind:?} {detail:?}"
        );
        consistent(&records);
    }
    for (class, reason, change) in [
        (
            RefusalClass::UnsupportedValue,
            R::RuleTargetIncognitoVariant,
            (|rule| rule.space_id = "space.incognito.7".into()) as fn(&mut MacUrlRule),
        ),
        (
            RefusalClass::UnsupportedValue,
            R::RuleMergePartnerInvalid,
            |rule| rule.merge_partner_sync_id = Some("partner".into()),
        ),
        (
            RefusalClass::UnsupportedValue,
            R::RuleSyncIdInvalid,
            |rule| rule.sync_id = Some("Upper".into()),
        ),
        (
            RefusalClass::DuplicateIdentity,
            R::RuleSyncIdDuplicate,
            |rule| rule.sync_id = Some("rule-sync-id".into()),
        ),
        (
            RefusalClass::DanglingReference,
            R::RuleSpaceMissing,
            |rule| rule.space_id = "gone".into(),
        ),
    ] {
        let mut records = fixture_records(14);
        rules(&mut records, change);
        let count = 1 + u64::from(class == RefusalClass::DuplicateIdentity);
        assert_eq!(refused(&records), BTreeMap::from([(class, count)]));
        assert_eq!(reasons(&records), [(reason, K::UrlRule, count)]);
    }
}

/// A deleted URL rule whose Space the export does not hold is not planned
/// when nothing is owed to an account (here: no legacy sync state, with a
/// merge partner and without, so also as a never-published rule); the same
/// rule live is refused as `RuleSpaceMissing`.
#[test]
fn a_deleted_rule_of_a_missing_space_is_not_planned_without_sync_state() {
    let moved = |records: &mut Vec<Record>, partner: bool, deleted: bool| {
        for record in records.iter_mut() {
            if let Body::MacUrlRule(rule) = &mut record.body
                && rule.id == "deleted-rule"
            {
                assert!(rule.deleted_date.is_some());
                rule.space_id = "deleted-space".into();
                if !partner {
                    rule.merge_partner_sync_id = None;
                }
                if !deleted {
                    rule.deleted_date = None;
                }
            }
        }
    };
    for partner in [true, false] {
        let mut records = fixture_records(14);
        moved(&mut records, partner, true);
        let planned = planned(&records);
        let ids: Vec<&str> = planned.rules.iter().map(|r| r.local_id.as_str()).collect();
        assert_eq!(ids, ["active-rule"], "{partner}");
    }
    let mut records = fixture_records(14);
    moved(&mut records, true, false);
    assert_eq!(
        reasons(&records),
        [(
            RefusalReason::RuleSpaceMissing,
            RefusedRecordKind::UrlRule,
            1
        )]
    );
}

/// A deleted URL rule without a sync identity whose target the export holds
/// (a Space, the default Space or a reserved target) is refused: its row
/// would have no stamp of the deletion's decision, and no target with it
/// mounts. With an identity it is planned, as a live rule without one is;
/// of a missing Space it is not planned and not refused.
#[test]
fn a_deleted_rule_without_an_identity_is_refused_where_its_row_would_be_written() {
    let edited = |edit: fn(&mut MacUrlRule)| {
        let mut records = fixture_records(14);
        for record in records.iter_mut() {
            if let Body::MacUrlRule(rule) = &mut record.body
                && rule.id == "deleted-rule"
            {
                assert!(rule.deleted_date.is_some() && rule.sync_id.is_some());
                rule.merge_partner_sync_id = None;
                edit(rule);
            }
        }
        records
    };
    let targets: [fn(&mut MacUrlRule); 4] = [
        |rule| rule.sync_id = None,
        |rule| {
            rule.sync_id = None;
            rule.space_id = "default-space".into();
        },
        |rule| {
            rule.sync_id = None;
            rule.space_id = "__phi_kiosk__".into();
        },
        |rule| {
            rule.sync_id = None;
            rule.space_id = "space.incognito".into();
        },
    ];
    for (index, edit) in targets.into_iter().enumerate() {
        let records = edited(edit);
        assert_eq!(
            reasons(&records),
            [(
                RefusalReason::RuleDeletedWithoutIdentity,
                RefusedRecordKind::UrlRule,
                1
            )],
            "{index}"
        );
        assert_eq!(
            refused(&records),
            BTreeMap::from([(RefusalClass::UnsupportedValue, 1)]),
            "{index}"
        );
    }
    let ids = |records: &[Record]| -> Vec<String> {
        planned(records)
            .rules
            .iter()
            .map(|r| r.local_id.clone())
            .collect()
    };
    // With its identity; live without one; deleted, without one, of a
    // missing Space.
    assert_eq!(ids(&edited(|_| {})), ["active-rule", "deleted-rule"]);
    assert_eq!(
        ids(&edited(|rule| {
            rule.sync_id = None;
            rule.deleted_date = None;
        })),
        ["active-rule", "deleted-rule"]
    );
    assert_eq!(
        ids(&edited(|rule| {
            rule.sync_id = None;
            rule.space_id = "deleted-space".into();
        })),
        ["active-rule"]
    );
}

/// Reasons beyond the witnesses of the class tests, each with the kind of
/// the record it refuses; several records of one kind are counted together.
#[test]
fn each_reason_names_its_rule_and_the_refused_record_kind() {
    use RefusalReason as R;
    use RefusedRecordKind as K;
    type Change = fn(&mut Vec<Record>);
    let cases: Vec<(R, K, Change)> = vec![
        // A Tab's `profile` that names no record, and one that names a
        // Space.
        (R::TabProfileDangling, K::OpenTab, |r| {
            tab(r, "ordinary-tab").profile = Some(b"nothing".to_vec())
        }),
        (R::TabProfileNotProfile, K::OpenTab, |r| {
            tab(r, "ordinary-tab").profile = Some(b"work".to_vec())
        }),
        // A Tab's `profileId` that names no Profile.
        (R::TabProfileIdMissing, K::PinnedTab, |r| {
            tab(r, "dormant-pin").profile_id = Some("Nobody".into())
        }),
        // A child that names nothing; a child named twice.
        (R::TabChildDangling, K::Folder, |r| {
            tab(r, "folder").children.push(b"nothing".to_vec())
        }),
        (R::TabChildrenEntryRepeated, K::Folder, |r| {
            let child = tab(r, "folder").children[0].clone();
            tab(r, "folder").children.push(child);
        }),
        // `children` that leaves out a child.
        (R::TabChildrenMismatch, K::Folder, |r| {
            tab(r, "folder").children.clear()
        }),
        // A Space of a Profile that is not exported.
        (R::SpaceProfileMissing, K::Space, |r| {
            for record in r.iter_mut() {
                if let Body::MacSpace(s) = &mut record.body
                    && record.handle == b"without-root"
                {
                    s.profile_id = "Nobody".into();
                }
            }
        }),
        // Empty identities.
        (R::TabGuidEmpty, K::OpenTab, |r| {
            tab(r, "ordinary-tab").guid = String::new()
        }),
        (R::ProfileIdEmpty, K::Profile, |r| {
            profile(r, "other-profile-guid").profile_id = String::new()
        }),
        (R::PinLineageEmpty, K::PinnedTab, |r| {
            tab(r, "pin-a").pin_lineage_id = Some(String::new())
        }),
        // Two Profiles with one GUID.
        (R::ProfileGuidDuplicate, K::Profile, |r| {
            profile(r, "other-profile-guid").guid = "profile-guid".into()
        }),
        // A bookmark whose parent is a Pin.
        (R::BookmarkParentNotFolder, K::Bookmark, |r| {
            tab(r, "bookmark").parent = Some(b"dormant-pin".to_vec());
            relink(r);
        }),
        // A Pin with a parent.
        (R::PinHasParent, K::PinnedTab, |r| {
            tab(r, "dormant-pin").parent = Some(b"folder".to_vec());
            relink(r);
        }),
        // An open tab whose parent is a folder.
        (R::TabParentWrongKind, K::OpenTab, |r| {
            tab(r, "ordinary-tab").parent = Some(b"folder".to_vec());
            relink(r);
        }),
        // A bookmark without a Space.
        (R::BookmarkWithoutPlace, K::Bookmark, |r| {
            tab(r, "empty-bookmark").space_id = None
        }),
        // A Pin with a Space but no Profile.
        (R::PinSpaceWithoutProfile, K::PinnedTab, |r| {
            tab(r, "pin-a").space_id = Some("work".into())
        }),
        // An open tab with a Space but no Profile.
        (R::TabSpaceWithoutProfile, K::OpenTab, |r| {
            let t = tab(r, "ordinary-tab");
            t.profile_id = None;
            t.profile = None;
            relink(r);
        }),
        // Two settings records.
        (R::SettingsRecordDuplicate, K::Settings, |r| {
            let mut twin = r
                .iter()
                .find(|r| matches!(r.body, Body::MacDataSettings(_)))
                .unwrap()
                .clone();
            twin.handle = b"settings-twin".to_vec();
            r.push(twin);
        }),
        // A `defaultSpaceId` that is not text.
        (R::DefaultSpaceIdNotText, K::Default, |r| {
            r.push(default_record("defaultSpaceId", plist_bytes("scalars")))
        }),
    ];
    for (index, (reason, kind, change)) in cases.into_iter().enumerate() {
        let mut records = fixture_records(14);
        change(&mut records);
        let detail = reasons(&records);
        assert!(
            detail.iter().any(|(r, k, _)| (*r, *k) == (reason, kind)),
            "case {index}: {reason:?} {kind:?} {detail:?}"
        );
        consistent(&records);
    }
}

/// The V14 normalization of member lists, and its record in extensions.
#[test]
fn member_lists_normalize_into_units_or_solos() {
    // Four App Pins `u1`..`u4` beside the pair `pin-a`/`pin-b`.
    let base = || {
        let mut records = fixture_records(14);
        for (index, guid) in ["u1", "u2", "u3", "u4"].iter().enumerate() {
            let pin = copy_tab(&mut records, "pin-a", guid);
            pin.split_partner_guid = None;
            pin.pin_lineage_id = Some(format!("lineage-{guid}"));
            pin.index = index as i64 + 2;
        }
        relink(&mut records);
        records
    };
    let list = |guids: &[&str]| {
        encode_pane_guids(&guids.iter().map(|g| (*g).to_owned()).collect::<Vec<_>>())
    };
    let unit_of = |plan: &Plan, id: &str| {
        plan.tabs
            .iter()
            .find(|t| t.local_id == id)
            .unwrap()
            .split
            .clone()
    };
    let kept = |plan: &Plan, id: &str, field: &str| {
        plan.extensions
            .iter()
            .any(|e| e.record_id == id.as_bytes() && e.field == field)
    };
    // Three rows with the identical list: a unit in list order, nothing kept.
    let mut records = base();
    for guid in ["u2", "u3", "u1"] {
        tab(&mut records, guid).split_pane_guids = Some(list(&["u2", "u3", "u1"]));
    }
    let result = planned(&records);
    assert_eq!(unit_of(&result, "u2"), Some(("u2".into(), 0)));
    assert_eq!(unit_of(&result, "u3"), Some(("u2".into(), 1)));
    assert_eq!(unit_of(&result, "u1"), Some(("u2".into(), 2)));
    assert_eq!(unit_of(&result, "u4"), None);
    assert!(
        !result
            .extensions
            .iter()
            .any(|e| e.field == "splitPaneGuids")
    );
    // A missing member and a partner-linked one leave the list: the rest is
    // still a unit, and every changed list is kept as it was.
    let mut records = base();
    let raw = list(&["u1", "gone", "pin-a", "u2", "u3"]);
    for guid in ["u1", "u2", "u3"] {
        tab(&mut records, guid).split_pane_guids = Some(raw.clone());
    }
    let result = planned(&records);
    assert_eq!(unit_of(&result, "u3"), Some(("u1".into(), 2)));
    for guid in ["u1", "u2", "u3"] {
        assert!(kept(&result, guid, "splitPaneGuids"), "{guid}");
        assert!(!kept(&result, guid, "layout"), "{guid}");
    }
    // A list that names a row which does not carry it: every holder
    // dissolves into a solo, its layout cleared and kept.
    let mut records = base();
    for guid in ["u1", "u2"] {
        tab(&mut records, guid).split_pane_guids = Some(list(&["u1", "u2", "u3"]));
    }
    let result = planned(&records);
    for guid in ["u1", "u2"] {
        assert_eq!(unit_of(&result, guid), None);
        assert!(kept(&result, guid, "layout"), "{guid}");
        assert_eq!(
            result
                .tabs
                .iter()
                .find(|t| t.local_id == guid)
                .unwrap()
                .layout,
            None
        );
    }
    assert!(!kept(&result, "u3", "layout"));
    // A member of another owner leaves the list; two left is no unit.
    let mut records = base();
    let raw = list(&["u1", "u2", "dormant-pin"]);
    for guid in ["u1", "u2", "dormant-pin"] {
        tab(&mut records, guid).split_pane_guids = Some(raw.clone());
    }
    let result = planned(&records);
    assert!(result.tabs.iter().all(|t| t.split.is_none()));
    // A partner-linked row keeps its link and leaves its own list.
    let mut records = base();
    tab(&mut records, "pin-a").split_pane_guids = Some(list(&["pin-a", "u1", "u2"]));
    let result = planned(&records);
    let pin = result.tabs.iter().find(|t| t.local_id == "pin-a").unwrap();
    assert_eq!(
        (pin.split_partner.as_deref(), &pin.split),
        (Some("pin-b"), &None)
    );
    assert!(kept(&result, "pin-a", "splitPaneGuids"));
    // Text that does not decode is no list: kept, nothing else changes.
    let mut records = base();
    tab(&mut records, "u1").split_pane_guids = Some("[".into());
    let result = planned(&records);
    assert!(kept(&result, "u1", "splitPaneGuids") && !kept(&result, "u1", "layout"));
}

#[test]
fn extra_panes_land_in_their_columns_when_they_fit() {
    let with = |panes: &str, secondary: bool| {
        let mut records = fixture_records(14);
        let t = tab(&mut records, "bookmark");
        t.split_extra_panes = Some(panes.into());
        if !secondary {
            t.secondary_url = None;
        }
        let result = planned(&records);
        let row = result
            .tabs
            .iter()
            .find(|t| t.local_id == "bookmark")
            .unwrap()
            .clone();
        let kept = result
            .extensions
            .iter()
            .any(|e| e.record_id == b"bookmark" && e.field == "splitExtraPanes");
        (row, kept)
    };
    let mac = r#"[{"url":"https:\/\/c.test\/","title":"C"},{"url":"https:\/\/d.test\/"}]"#;
    let (row, kept) = with(mac, true);
    assert_eq!(
        (
            row.pane3_url,
            row.pane3_title,
            row.pane4_url,
            row.pane4_title
        ),
        (
            Some("https://c.test/".into()),
            Some("C".into()),
            Some("https://d.test/".into()),
            None
        )
    );
    assert!(!kept);
    // Decodable, but not the Mac's spelling: in the columns and kept.
    let (row, kept) = with(r#"[{"title":"C","url":"https://c.test/"}]"#, true);
    assert_eq!(row.pane3_url.as_deref(), Some("https://c.test/"));
    assert!(kept);
    // What the columns cannot hold: kept, the columns empty.
    for (panes, secondary) in [
        (r#"[{"url":"a"},{"url":"b"},{"url":"c"}]"#, true),
        (r#"[{"url":"a","title":""}]"#, true),
        (r#"[{"url":""}]"#, true),
        (r#"[{"url":"a"}]"#, false),
        ("", true),
        ("not json", true),
    ] {
        let (row, kept) = with(panes, secondary);
        assert_eq!(row.pane3_url, None, "{panes}");
        assert!(kept, "{panes}");
    }
}

#[test]
fn account_defaults_become_space_preferences_or_evidence() {
    let mut records = fixture_records(14);
    for (key, case) in [
        ("defaultSpaceId", "default_space"),
        ("spaceOverlayOpacities", "opacities"),
        ("spacePureThemeSliderValues", "slider_values"),
        ("spaceThemeIds", "theme_ids"),
        ("spaceThemePalettes", "palettes"),
        ("spaceThemeSaturations", "saturations"),
    ] {
        records.push(default_record(key, plist_bytes(case)));
    }
    let result = planned(&records);
    let rows: BTreeMap<(String, String), PreferenceValue> = result
        .preferences
        .iter()
        .map(|p| ((p.space_id.clone(), p.key.clone()), p.value.clone()))
        .collect();
    let number = |v: f64| PreferenceValue::Number(RawNumber::Binary64(v.to_bits()));
    let text = |v: &str| PreferenceValue::Text(v.into());
    let key = |s: &str, k: &str| (s.to_owned(), k.to_owned());
    let expected = BTreeMap::from([
        (key("default-space", "theme"), text("aurora")),
        (key("work", "theme"), text("ember")),
        (
            key("default-space", "pureTheme.slider"),
            PreferenceValue::Number(RawNumber::Integer(7)),
        ),
        (key("work", "pureTheme.slider"), number(42.5)),
        (
            key("work", "saturation.future"),
            PreferenceValue::Number(RawNumber::Integer(1)),
        ),
        (key("work", "saturation.overlayDark"), number(0.75)),
        (key("work", "saturation.overlayLight"), number(0.25)),
        (key("work", "saturation.windowBackgroundDark"), number(0.5)),
        (key("work", "opacity.dark"), number(0.8)),
        (key("work", "opacity.light"), number(0.5)),
        (key("work", "palette.hue"), number(0.25)),
        (key("work", "palette.saturation"), number(0.5)),
        (key("work", "palette.brightness"), number(0.75)),
        (key("work", "palette.harmony"), text("analogous")),
        (key("default-space", "palette.hue"), number(0.5)),
        (key("default-space", "palette.saturation"), number(1.0)),
        (key("default-space", "palette.brightness"), number(0.0)),
        (key("default-space", "palette.harmony"), text("single")),
    ]);
    assert_eq!(rows, expected);
    // Entries of a Space that does not exist are kept; the palette map is
    // what the native encoder writes, so its value is not.
    let extensions: Vec<_> = result
        .extensions
        .iter()
        .filter(|e| e.source != SOURCE_RECORD)
        .map(|e| (e.source, e.record_id.clone(), e.field.clone()))
        .collect();
    assert_eq!(
        extensions,
        [
            (
                SOURCE_PREFERENCES,
                b"ghost".to_vec(),
                "opacity.light".into()
            ),
            (SOURCE_PREFERENCES, b"ghost".to_vec(), "theme".into()),
        ]
    );
    // An older palette and a map that the native decoder reads as empty:
    // the whole value is kept; a mistyped map too, with no rows.
    for (key, case, rows) in [
        ("spaceThemePalettes", "legacy_palettes", 4),
        ("spaceThemePalettes", "invalid_palettes", 0),
        ("spaceThemeIds", "mistyped_theme_ids", 0),
    ] {
        let mut records = fixture_records(14);
        records.push(default_record(key, plist_bytes(case)));
        let result = planned(&records);
        assert_eq!(result.preferences.len(), rows, "{case}");
        assert!(
            result.extensions.iter().any(|e| e.source == SOURCE_DEFAULTS
                && e.record_id == key.as_bytes()
                && e.raw_value.as_deref() == Some(&plist_bytes(case)[..])),
            "{case}"
        );
    }
    // The older palette is the native decoder's reading: brightness 1 below
    // version 2, the hue wrapped, the harmony from the colour count.
    let palettes =
        decode_palettes(br#"{"a":{"version":1,"hue":1.25,"saturation":0.5,"colorCount":3}}"#)
            .unwrap();
    assert_eq!(
        palettes,
        [(
            "a".to_owned(),
            Palette {
                hue: 0.25,
                saturation: 0.5,
                brightness: 1.0,
                harmony: PaletteHarmony::SplitComplementary,
                canonical: false,
            }
        )]
    );
    // A `defaultSpaceId` that is not text.
    let mut records = fixture_records(14);
    records.push(default_record("defaultSpaceId", plist_bytes("theme_ids")));
    assert_eq!(
        refused(&records),
        BTreeMap::from([(RefusalClass::UnsupportedValue, 1)])
    );
}

#[test]
fn record_extensions_and_settings_ids_are_kept() {
    let mut records = fixture_records(14);
    records
        .iter_mut()
        .find(|r| r.handle == b"pin-a")
        .unwrap()
        .extensions = vec![
        Extension {
            field: "future".into(),
            class: ExtensionClass::Unclassified,
            value: vec![1, 2],
        },
        Extension {
            field: "window".into(),
            class: ExtensionClass::LocalOnly,
            value: Vec::new(),
        },
    ];
    tab(&mut records, "pin-a").sync_id = Some("pin-sync".into());
    tab(&mut records, "ordinary-tab").sync_id = Some("tab-sync".into());
    for record in records.iter_mut() {
        if let Body::MacDataSettings(s) = &mut record.body {
            s.id = "other-id".into();
        }
    }
    let result = planned(&records);
    let found: Vec<_> = result
        .extensions
        .iter()
        .map(|e| {
            (
                String::from_utf8(e.record_id.clone()).unwrap(),
                e.field.as_str(),
                e.value_kind,
                e.raw_value.clone().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                "browser-data-settings".into(),
                "id",
                value_kind::TEXT,
                b"other-id".to_vec()
            ),
            (
                "ordinary-tab".into(),
                "syncId",
                value_kind::TEXT,
                b"tab-sync".to_vec()
            ),
            (
                "pin-a".into(),
                "future",
                value_kind::UNCLASSIFIED,
                vec![1, 2]
            ),
            (
                "pin-a".into(),
                "syncId",
                value_kind::TEXT,
                b"pin-sync".to_vec()
            ),
            ("pin-a".into(), "window", value_kind::LOCAL_ONLY, Vec::new()),
            (
                "profile-guid".into(),
                "bookmarkRoot",
                value_kind::HANDLE,
                b"root".to_vec()
            ),
        ]
    );
    // No settings record: the legacy client's own default, Profile scope,
    // under which a dormant Pin has no place.
    records.retain(|r| !matches!(r.body, Body::MacDataSettings(_)));
    assert_eq!(
        refused(&records),
        BTreeMap::from([(RefusalClass::Unplaced, 1)])
    );
    tab(&mut records, "dormant-pin").is_pinned_tab_dormant = false;
    assert_eq!(planned(&records).pin_scope, 1);
}

fn rule_mut<'r>(records: &'r mut [Record], handle: &str) -> &'r mut MacUrlRule {
    records
        .iter_mut()
        .find_map(|r| match &mut r.body {
            Body::MacUrlRule(rule) if r.handle == handle.as_bytes() => Some(rule),
            _ => None,
        })
        .unwrap()
}

fn ms(bits: u64) -> i64 {
    first_publication_stamp(LocalTimestamp::from_apple_reference_bits(bits).unwrap()).unwrap()
}

/// The reference store's rules as a store that never synced holds them: the
/// live rule with a minted identity, the deleted one without a merge
/// partner (only the legacy engine writes one), a second live rule in the
/// same bucket.
fn never_published_rules() -> Vec<Record> {
    let mut records = fixture_records(14);
    rule_mut(&mut records, "active-rule").sync_id =
        Some("1e3b2c1d-0000-4000-8000-000000000001".into());
    rule_mut(&mut records, "deleted-rule").merge_partner_sync_id = None;
    let mut second = records
        .iter()
        .find(|r| r.handle == b"active-rule")
        .unwrap()
        .clone();
    second.handle = b"second-rule".to_vec();
    let Body::MacUrlRule(rule) = &mut second.body else {
        panic!()
    };
    rule.id = "second-rule".into();
    rule.host = "second.test".into();
    rule.sort_order = 1;
    rule.sync_id = Some("1e3b2c1d-0000-4000-8000-000000000002".into());
    rule.content_updated_date = Some(0x41c4_dc93_8000_0001);
    rule.target_updated_date = Some(0x41c4_dc93_8000_0002);
    records.push(second);
    records.sort_by(|a, b| (a.body.kind(), &a.handle).cmp(&(b.body.kind(), &b.handle)));
    records
}

/// M6-4a: in an export without `urlrules-cursors.json` and without a merge
/// partner, each rule with a sync identity is the core's own unpublished
/// rule: the legacy first-publication stamps of its dates (no floor), a rank
/// at stamp 0 rising with the bucket's order, `pending_local_edit`, and a
/// deleted rule's deletion date as its decided stamp.
#[test]
fn never_published_rules_take_the_state_of_a_pending_create() {
    let records = never_published_rules();
    let planned = plan(&manifest(14), &records).unwrap();
    let row = |id: &str| planned.rules.iter().find(|r| r.local_id == id).unwrap();
    let created = 0x41c4_dc93_800f_cd6e_u64;
    let edited = 0x41c4_dc93_80e1_f9ae_u64;
    assert_eq!(
        (ms(created), ms(edited)),
        (1_678_307_200_123, 1_678_307_201_765)
    );
    let active = row("active-rule");
    assert!(
        active.pending_local_edit,
        "derived: an unpublished rule is pending"
    );
    let state = active.unpublished.as_ref().unwrap();
    assert_eq!(
        (state.content_stamp, state.target_stamp),
        (ms(created), ms(created))
    );
    assert_eq!(state.deleted_ms, None);
    let second = row("second-rule").unpublished.as_ref().unwrap();
    assert_eq!(
        (second.content_stamp, second.target_stamp),
        (ms(0x41c4_dc93_8000_0001), ms(0x41c4_dc93_8000_0002))
    );
    let (first_rank, second_rank) = (state.rank.clone().unwrap(), second.rank.clone().unwrap());
    assert!(crate::rank::is_legal(&first_rank) && first_rank < second_rank);
    let deleted = row("deleted-rule").unpublished.as_ref().unwrap();
    assert_eq!(
        (
            deleted.content_stamp,
            deleted.target_stamp,
            deleted.deleted_ms,
            &deleted.rank
        ),
        (ms(edited), ms(created), Some(ms(edited)), &None)
    );
    assert_eq!(plan(&manifest(14), &records).unwrap(), planned);

    // With the legacy engine's cursor file, or with any merge partner, the
    // rules stay as they were planned (M6-4); another family's file changes
    // nothing for them.
    let with_file = |name: &str| {
        let mut m = manifest(14);
        m.files.push(crate::legacy_export::FileEntry {
            kind: FileKind::MacSync,
            name: name.into(),
            size: 2,
            digest: [0; 32],
        });
        plan(&m, &records).unwrap()
    };
    let synced = with_file("urlrules-cursors.json");
    assert!(synced.rules.iter().all(|r| r.unpublished.is_none()));
    assert!(
        !synced
            .rules
            .iter()
            .find(|r| r.local_id == "active-rule")
            .unwrap()
            .pending_local_edit
    );
    assert_eq!(with_file("pins-cursors.json").rules, planned.rules);
    let mut partnered = records.clone();
    rule_mut(&mut partnered, "deleted-rule").merge_partner_sync_id =
        Some("1e3b2c1d-0000-4000-8000-000000000009".into());
    assert!(
        plan(&manifest(14), &partnered)
            .unwrap()
            .rules
            .iter()
            .all(|r| r.unpublished.is_none())
    );
}

/// M6-4a: a never-synced store's bookmarks, folders, roots, Pins and Spaces
/// take the state of a create; a family whose legacy sync state the export
/// carries takes none.
#[test]
fn never_published_items_take_the_state_of_a_create() {
    let mut records = fixture_records(14);
    for record in records.iter_mut() {
        if let Body::MacTab(t) = &mut record.body {
            t.sync_id = None;
        }
    }
    let planned = plan(&manifest(14), &records).unwrap();
    let state = &planned.state;
    let tab = |id: &str| state.tabs.get(id).unwrap();
    // The root: stamps 0, no rank.
    assert_eq!(
        (
            tab("root").content_stamp,
            tab("root").location_stamp,
            &tab("root").rank
        ),
        (0, 0, &None)
    );
    // The bookmark: its content edit date; its location edit date.
    let created = 0x41c4_dc93_800f_cd6e_u64;
    let edited = 0x41c4_dc93_80e1_f9ae_u64;
    let bookmark = tab("bookmark");
    assert_eq!(
        (bookmark.content_stamp, bookmark.location_stamp),
        (ms(edited), ms(created))
    );
    assert!(bookmark.rank.is_some() && bookmark.intent.is_none());
    // A folder without edit dates: its creation date, location 0.
    assert_eq!(
        (tab("folder").content_stamp, tab("folder").location_stamp),
        (ms(created), 0)
    );
    // Siblings under the root rise with their order.
    let (folder, empty) = (
        tab("folder").rank.clone().unwrap(),
        tab("empty-bookmark").rank.clone().unwrap(),
    );
    let order = |id: &str| {
        planned
            .tabs
            .iter()
            .find(|t| t.local_id == id)
            .unwrap()
            .local_index
    };
    assert_eq!(
        folder < empty,
        (order("folder"), "folder") < (order("empty-bookmark"), "empty-bookmark")
    );
    // A Pin of a pair: title, URL and the partner's lineage key at its stamp.
    let pin = tab("pin-a");
    let intent = pin.intent.as_ref().unwrap();
    assert_eq!(
        intent
            .get(crate::local_intent::Field::SplitPartner)
            .map(|v| (v.value.clone(), v.updated_at_ms)),
        Some((
            Some(crate::wire::Scalar::String("lineage-b".into())),
            pin.content_stamp
        ))
    );
    assert_eq!(pin.location_stamp, 0);
    // The ordinary tab has no state.
    assert!(!state.tabs.contains_key("ordinary-tab"));
    // Spaces: no default Space here; each other Space has a create's intent
    // at its updatedDate.
    let work = match state.spaces.get("work").unwrap() {
        SpaceState::Intent(intent) => intent.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        work.get(crate::metadata_intent::Field::Name)
            .map(|v| v.updated_at_ms),
        Some(ms(edited))
    );
    assert_eq!(plan(&manifest(14), &records).unwrap(), planned);

    // A family's legacy sync state excludes it.
    let mut synced = manifest(14);
    for name in ["bookmarks-cursors.json", "pins-cursors.json"] {
        synced.files.push(crate::legacy_export::FileEntry {
            kind: FileKind::MacSync,
            name: name.into(),
            size: 2,
            digest: [0; 32],
        });
    }
    assert!(plan(&synced, &records).unwrap().state.tabs.is_empty());
    let mut spaces = records.clone();
    spaces.push(default_record("sync.phiSpaces", b"x".to_vec()));
    spaces.sort_by(|a, b| (a.body.kind(), &a.handle).cmp(&(b.body.kind(), &b.handle)));
    let mut m = manifest(14);
    m.defaults = Vec::new();
    if let Ok(p) = plan(&m, &spaces) {
        assert!(p.state.spaces.is_empty());
    }
}

/// The default Space: untouched as the legacy client seeds it (any of its
/// three seeded icons, no appearance entry) takes the seed at stamp 0 with
/// its own values; changed, it takes a create's intent at its updatedDate.
#[test]
fn an_untouched_default_space_keeps_stamp_zero_and_a_changed_one_its_edit() {
    let space = |name: &str, color: &str, icon: &str| SpaceRow {
        local_id: "default-space".into(),
        profile_id: "Default".into(),
        name: name.into(),
        color_hex: color.into(),
        icon_name: icon.into(),
        sort_order: 0,
        display_order: 0,
        created_at: LocalTimestamp::from_apple_reference_bits(0x41c4_dc93_800f_cd6e).unwrap(),
        updated_at: LocalTimestamp::from_apple_reference_bits(0x41c4_dc93_80e1_f9ae).unwrap(),
    };
    for icon in LEGACY_DEFAULT_SPACE_ICONS {
        assert!(untouched_default_space(
            &space("Default", "#3A6FF8", icon),
            &[]
        ));
    }
    let theme = PreferenceRow {
        space_id: "default-space".into(),
        key: "theme".into(),
        value: PreferenceValue::Text("".into()),
    };
    for (row, prefs) in [
        (
            space("Home", "#3A6FF8", LEGACY_DEFAULT_SPACE_ICONS[0]),
            vec![],
        ),
        (
            space("Default", "#000000", LEGACY_DEFAULT_SPACE_ICONS[0]),
            vec![],
        ),
        (space("Default", "#3A6FF8", "phi:other"), vec![]),
        (
            space("Default", "#3A6FF8", LEGACY_DEFAULT_SPACE_ICONS[0]),
            vec![&theme],
        ),
    ] {
        assert!(!untouched_default_space(&row, &prefs), "{row:?}");
    }
    let mut other = space("Default", "#3A6FF8", "rectangle.stack");
    other.local_id = "work".into();
    assert!(!untouched_default_space(&other, &[]));
}

/// The stamps of the import equal the legacy client's first publication
/// with nothing overwritten, as recorded from the Mac source
/// (`first_publication.json`): content, location (0 without a date) and
/// target stamps, rank stamp 0, and a Pin's split fields never higher than
/// that client's (it stamps them with its publication time).
#[test]
fn the_stamps_are_the_legacy_first_publication_stamps() {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/first_publication.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let fixture: serde_json::Value = serde_json::from_str(&text).unwrap();
    let date = |input: &serde_json::Value, key: &str| {
        input[key].as_str().map(|hex| {
            LocalTimestamp::from_apple_reference_bits(u64::from_str_radix(hex, 16).unwrap())
                .unwrap()
        })
    };
    let mut checked = 0;
    for case in fixture["cases"].as_array().unwrap() {
        let (input, output) = (&case["input"], &case["output"]);
        let created = date(input, "created").unwrap();
        let content = first_publication_stamp(date(input, "content").unwrap_or(created)).unwrap();
        let stamp = |key: &str| output[key].as_i64().unwrap();
        assert_eq!(stamp("rank"), 0, "{case}");
        match input["kind"].as_str().unwrap() {
            "bookmark" => {
                assert_eq!(stamp("title"), content, "{case}");
                let location =
                    date(input, "location").map_or(0, |d| first_publication_stamp(d).unwrap());
                assert_eq!(stamp("spaceUuid"), location, "{case}");
                assert_eq!(stamp("parentUuid"), location, "{case}");
            }
            "pin" => {
                assert_eq!(stamp("title"), content, "{case}");
                assert!(content <= stamp("splitPartnerUuid"), "{case}");
            }
            "rule" => {
                assert_eq!(stamp("host"), content, "{case}");
                let target =
                    first_publication_stamp(date(input, "target").unwrap_or(created)).unwrap();
                assert_eq!(stamp("targetSpaceUuid"), target, "{case}");
            }
            other => panic!("{other}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 158);
}

/// The agents' Profiles of a legacy store (`crate::legacy_agent_profiles`,
/// the rule recorded from Mac `3d5863f2`) are planned device-only: by the
/// reserved name, by the device's `PhiAgentOnlyProfileIds` and by its
/// `PhiAgentFallbackProfileId`, read as the Mac reads them (an array that is
/// not all strings marks nothing). `Default` is never device-only, and a
/// Profile without a mark is ordinary.
#[test]
fn the_agents_profiles_of_a_legacy_store_are_planned_device_only() {
    use crate::legacy_agent_profiles::{AGENT_ONLY_IDS_KEY, FALLBACK_ID_KEY, RESERVED_NAME};
    // The export carries both marks in the device's domain only.
    for key in [AGENT_ONLY_IDS_KEY, FALLBACK_ID_KEY] {
        assert!(crate::legacy_export::default_listed(
            DefaultsDomain::Device,
            key
        ));
        assert!(!crate::legacy_export::default_listed(
            DefaultsDomain::Account,
            key
        ));
    }
    let string = |s: &str| -> Vec<u8> {
        let mut o = vec![0x50 | s.len() as u8];
        o.extend_from_slice(s.as_bytes());
        o
    };
    let ids = |items: &[&[u8]]| -> Vec<u8> {
        let mut array = vec![0xA0 | items.len() as u8];
        array.extend((1..=items.len()).map(|n| n as u8));
        let mut objects: Vec<&[u8]> = vec![&array];
        objects.extend_from_slice(items);
        assemble(&objects, 0)
    };
    let device = |key: &str, value: Vec<u8>| Record {
        handle: default_handle(DefaultsDomain::Device, key),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Device,
            key: key.into(),
            value,
        }),
        extensions: Vec::new(),
    };
    let base = fixture_records(14);
    let default_handle_bytes = base
        .iter()
        .find_map(|r| match &r.body {
            Body::MacProfile(p) if p.profile_id == "Default" => Some(r.handle.clone()),
            _ => None,
        })
        .unwrap();
    let with_agent = |name: &str, defaults: Vec<Record>| -> Vec<Record> {
        let mut records = base.clone();
        let mut copy = records
            .iter()
            .find(|r| r.handle == default_handle_bytes)
            .unwrap()
            .clone();
        copy.handle = b"agent-profile".to_vec();
        if let Body::MacProfile(p) = &mut copy.body {
            p.profile_id = "Profile 7".into();
            p.guid = "agent-guid".into();
            p.display_name = Some(name.into());
            p.sync_id = None;
            p.tabs = Vec::new();
            p.bookmark_root = None;
        }
        records.push(copy);
        records.extend(defaults);
        relink(&mut records);
        records
    };
    let marked = |records: &[Record]| -> Vec<(String, bool)> {
        planned(records)
            .profiles
            .iter()
            .map(|p| (p.local_id.clone(), p.device_only))
            .collect()
    };
    let agent = |device_only: bool| {
        vec![
            ("Default".to_owned(), false),
            ("No Space".to_owned(), false),
            ("Profile 7".to_owned(), device_only),
        ]
    };
    let id = string("Profile 7");
    let default = string("Default");
    for (label, records, expected) in [
        (
            "reserved name",
            with_agent(RESERVED_NAME, vec![]),
            agent(true),
        ),
        ("another name", with_agent("Agents", vec![]), agent(false)),
        (
            "reserved name in another case",
            with_agent(&RESERVED_NAME.to_uppercase(), vec![]),
            agent(false),
        ),
        (
            "marked ID",
            with_agent("Agents", vec![device(AGENT_ONLY_IDS_KEY, ids(&[&id]))]),
            agent(true),
        ),
        (
            "fallback ID",
            with_agent("Agents", vec![device(FALLBACK_ID_KEY, assemble(&[&id], 0))]),
            agent(true),
        ),
        (
            "an array that is not all strings",
            with_agent(
                "Agents",
                vec![device(AGENT_ONLY_IDS_KEY, ids(&[&id, &[0x09]]))],
            ),
            agent(false),
        ),
        (
            "Default marked",
            with_agent("Agents", vec![device(AGENT_ONLY_IDS_KEY, ids(&[&default]))]),
            agent(false),
        ),
    ] {
        assert_eq!(marked(&records), expected, "{label}");
    }
}
