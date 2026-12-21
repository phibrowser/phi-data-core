use super::*;
use crate::legacy_export::{DefaultValue, FilePart};

fn part(name: &str, offset: u64, content: &[u8]) -> Record {
    Record {
        handle: Vec::new(),
        extensions: Vec::new(),
        body: Body::FilePart(FilePart {
            kind: FileKind::MacSync,
            name: name.into(),
            offset,
            content: content.to_vec(),
        }),
    }
}

/// A binary property list whose one object is `data` (at most 14 bytes).
fn plist_data(data: &[u8]) -> Vec<u8> {
    assert!(data.len() < 15);
    let mut bytes = b"bplist00".to_vec();
    bytes.push(0x40 | data.len() as u8);
    bytes.extend_from_slice(data);
    let offset_table = bytes.len() as u64;
    bytes.push(8);
    let mut trailer = vec![0u8; 6];
    trailer.extend_from_slice(&[1, 1]);
    trailer.extend_from_slice(&1u64.to_be_bytes());
    trailer.extend_from_slice(&0u64.to_be_bytes());
    trailer.extend_from_slice(&offset_table.to_be_bytes());
    bytes.extend_from_slice(&trailer);
    bytes
}

fn account_default(key: &str, value: Vec<u8>) -> Record {
    Record {
        handle: Vec::new(),
        extensions: Vec::new(),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Account,
            key: key.into(),
            value,
        }),
    }
}

/// [`prune`] knows exactly the keys that each reviewed shape reads: serde names
/// them when it refuses an unknown one.
#[test]
fn the_pruned_keys_are_those_of_the_strict_shapes() {
    fn keys<T: serde::de::DeserializeOwned>(listed: &[&str]) {
        let error = serde_json::from_str::<T>(r#"{"unknown key":1}"#)
            .err()
            .expect("refused")
            .to_string();
        let expected = error.split_once("expected").expect("the keys").1;
        let named: Vec<&str> = expected.split('`').skip(1).step_by(2).collect();
        assert_eq!(named, listed);
    }
    keys::<OwnedTableShape>(&["formatVersion", "cursors"]);
    keys::<OwnedCursor>(OWNED_CURSOR_KEYS);
    keys::<MarkerFile>(MARKER_KEYS);
    keys::<SpaceTable>(SPACE_TABLE_KEYS);
    keys::<SpaceCursor>(SPACE_CURSOR_KEYS);
    keys::<ProfileCursor>(PROFILE_CURSOR_KEYS);
    keys::<UnmatchedTombstone>(TOMBSTONE_KEYS);
    keys::<Enrollment>(ENROLLMENT_KEYS);
    keys::<LocalReset>(LOCAL_RESET_KEYS);
}

#[test]
fn file_parts_join_in_offset_order_and_refuse_gaps_and_overlaps() {
    let text = br#"{"formatVersion":1,"cursors":{}}"#;
    let records = vec![
        part("pins-cursors.json", 10, &text[10..]),
        part("pins-cursors.json", 0, &text[..10]),
    ];
    assert_eq!(file(&records, "pins-cursors.json").unwrap().unwrap(), text);
    assert_eq!(file(&records, "marker.json").unwrap(), None);
    let state = read(&records).unwrap();
    assert_eq!(state.owned[OwnedKind::Pins as usize], Some(BTreeMap::new()));
    let gap = vec![
        part("pins-cursors.json", 0, &text[..10]),
        part("pins-cursors.json", 11, &text[11..]),
    ];
    assert_eq!(read(&gap), Err(Error::Parts("pins-cursors.json")));
    let overlap = vec![
        part("pins-cursors.json", 0, &text[..10]),
        part("pins-cursors.json", 9, &text[9..]),
    ];
    assert_eq!(read(&overlap), Err(Error::Parts("pins-cursors.json")));
}

#[test]
fn a_format_other_than_the_reviewed_one_is_refused() {
    for (name, text) in [
        (
            "urlrules-cursors.json",
            &br#"{"formatVersion":2,"cursors":{}}"#[..],
        ),
        ("marker.json", br#"{"formatVersion":0,"storeBirthday":""}"#),
    ] {
        assert!(
            matches!(read(&[part(name, 0, text)]), Err(Error::Format(_))),
            "{name}"
        );
    }
}

#[test]
fn account_entries_are_data_property_lists_and_one_entry_per_key() {
    let records = vec![account_default(
        SPACE_MAPPINGS_KEY,
        plist_data(br#"{"s":"G"}"#),
    )];
    let state = read(&records).unwrap();
    assert_eq!(state.space_mappings.unwrap()["s"], "G");
    let twice = vec![records[0].clone(), records[0].clone()];
    assert_eq!(read(&twice), Err(Error::Parts(SPACE_MAPPINGS_KEY)));
    // A property list whose object is not data.
    let mut string = plist_data(b"{}");
    string[8] = 0x50 | 2;
    let wrong = vec![account_default(SPACE_MAPPINGS_KEY, string)];
    assert_eq!(read(&wrong), Err(Error::Malformed(SPACE_MAPPINGS_KEY)));
}

#[test]
fn uuid_text_follows_foundation() {
    let upper = "E621E1F8-C36C-495A-93FC-0C247A3E6E5F";
    let parsed = parse_uuid(upper).unwrap();
    assert_eq!(parsed[0], 0xE6);
    assert_eq!(parsed[15], 0x5F);
    assert_eq!(parse_uuid(&upper.to_lowercase()), Some(parsed));
    assert_eq!(parse_uuid("E621E1F8C36C495A93FC0C247A3E6E5F"), None);
    assert_eq!(parse_uuid("E621E1F8-C36C-495A-93FC-0C247A3E6E5G"), None);
}

mod reference {
    //! The decoders against `tests/fixtures/legacy_sync_state.json`, the
    //! reviewed Mac client's own encoding and decoding of these shapes
    //! (`scripts/check_legacy_sync_state_reference.py`).
    use super::super::*;
    use serde_json::{Map, Value, json};

    fn hex(bytes: &Option<Vec<u8>>) -> Value {
        bytes.as_ref().map_or(Value::Null, |b| {
            Value::String(b.iter().map(|x| format!("{x:02x}")).collect())
        })
    }
    fn num(value: i64) -> Value {
        Value::String(value.to_string())
    }
    fn opt_num(value: Option<i64>) -> Value {
        value.map_or(Value::Null, num)
    }
    fn uuid(value: &Option<[u8; 16]>) -> Value {
        value.map_or(Value::Null, |u| {
            let h: String = u.iter().map(|x| format!("{x:02X}")).collect();
            Value::String(format!(
                "{}-{}-{}-{}-{}",
                &h[..8],
                &h[8..12],
                &h[12..16],
                &h[16..20],
                &h[20..]
            ))
        })
    }
    fn owned(c: &OwnedCursor) -> Value {
        json!({"entityId": c.entity_id, "version": num(c.version), "reconciled": hex(&c.reconciled),
            "server": hex(&c.server), "ownerUuid": c.owner_uuid, "pendingApply": hex(&c.pending_apply),
            "pendingServer": hex(&c.pending_server), "pendingOwnerUuid": c.pending_owner_uuid, "parkedForScope": c.parked_for_scope,
            "parkReason": c.park_reason, "pendingTombstone": c.pending_tombstone,
            "pendingPartnerLineage": c.pending_partner_lineage, "pendingDelete": c.pending_delete,
            "deleteDecidedAtMs": num(c.delete_decided_at_ms), "deleteRejectRounds": num(c.delete_reject_rounds),
            "rekeyRejectRounds": opt_num(c.rekey_reject_rounds), "deletedAtMs": opt_num(c.deleted_at_ms)})
    }
    fn space(c: &SpaceCursor) -> Value {
        json!({"entityId": c.entity_id, "version": num(c.version), "reconciled": hex(&c.reconciled),
            "server": hex(&c.server), "pendingApply": hex(&c.pending_apply),
            "pendingProjection": hex(&c.pending_projection), "heldProfileUuid": c.held_profile_uuid,
            "heldForLocalProfileId": c.held_for_local_profile_id, "pendingDelete": c.pending_delete,
            "deleteRejectRounds": num(c.delete_reject_rounds), "pendingTombstone": c.pending_tombstone,
            "deletedAtMs": opt_num(c.deleted_at_ms), "hidden": c.hidden,
            "refusedAtMs": opt_num(c.refused_at_ms), "purgedAtMs": opt_num(c.purged_at_ms)})
    }
    fn profile(c: &ProfileCursor) -> Value {
        json!({"entityId": c.entity_id, "version": num(c.version), "reconciled": hex(&c.reconciled),
            "server": hex(&c.server), "pendingApply": hex(&c.pending_apply),
            "pendingProjection": hex(&c.pending_projection), "localNameAtBaseline": c.local_name_at_baseline,
            "convergedLocalName": c.converged_local_name, "pendingDelete": c.pending_delete,
            "deleteRejectRounds": num(c.delete_reject_rounds), "pendingTombstone": c.pending_tombstone,
            "tombstoneDeferRounds": num(c.tombstone_defer_rounds),
            "firstDeferredAtMs": opt_num(c.first_deferred_at_ms), "deletedAtMs": opt_num(c.deleted_at_ms),
            "deletedBeforePublish": c.deleted_before_publish, "purgedAtMs": opt_num(c.purged_at_ms)})
    }
    fn map<T>(m: &BTreeMap<String, T>, f: impl Fn(&T) -> Value) -> Value {
        Value::Object(
            m.iter()
                .map(|(k, v)| (k.clone(), f(v)))
                .collect::<Map<_, _>>(),
        )
    }
    fn table(t: &SpaceTable) -> Value {
        json!({"formatVersion": num(t.format_version),
            "inboundAcceptanceVersion": num(t.inbound_acceptance_version),
            "cursors": map(&t.cursors, space), "profileCursors": map(&t.profile_cursors, profile),
            "drainInProgress": t.drain_in_progress, "hasDrainedFullReplay": t.has_drained_full_replay,
            "hadRecords": t.had_records, "spaceSectionEnabled": t.space_section_enabled,
            "markerMovedWhileGateShut": t.marker_moved_while_gate_shut,
            "lastEnrollmentReplayToken": uuid(&t.last_enrollment_replay_token),
            "didReplayForEmptyTable": t.did_replay_for_empty_table,
            "lastDrainedBirthday": t.last_drained_birthday,
            "unreadableTagHashes": map(&t.unreadable_tag_hashes, |v| num(*v)),
            "bookmarksHadRecords": t.bookmarks_had_records, "pinsHadRecords": t.pins_had_records,
            "urlRulesHadRecords": t.url_rules_had_records,
            "bookmarksReplayedForEmptyTable": t.bookmarks_replayed_for_empty_table,
            "pinsReplayedForEmptyTable": t.pins_replayed_for_empty_table,
            "urlRulesReplayedForEmptyTable": t.url_rules_replayed_for_empty_table,
            "profilesReplayedForEmptyTable": t.profiles_replayed_for_empty_table,
            "unmatchedTombstones": t.unmatched_tombstones.iter().map(|u| json!({
                "clientTagHash": u.client_tag_hash, "entityId": u.entity_id, "version": num(u.version)}))
                .collect::<Vec<_>>()})
    }

    /// Decodes `text` as `shape` with this module's decoders and describes
    /// the value as the recorder does; `None` when the decoder refuses it.
    fn decode(shape: &str, text: &str) -> Option<Value> {
        let bytes = text.as_bytes();
        match shape {
            "owned_table" => serde_json::from_slice::<OwnedTableShape>(bytes).ok().map(|t| {
                json!({"formatVersion": num(t.format_version), "cursors": map(&t.cursors, owned)})
            }),
            "marker" => serde_json::from_slice::<MarkerFile>(bytes).ok().map(|m| {
                json!({"formatVersion": num(m.format_version), "marker": hex(&m.marker),
                    "storeBirthday": m.store_birthday, "removalPending": m.removal_pending,
                    "requiresReconfiguration": m.requires_reconfiguration,
                    "resetOperationId": uuid(&m.reset_operation_id)})
            }),
            "space_table" => serde_json::from_slice::<SpaceTable>(bytes).ok().map(|t| table(&t)),
            "enrollment" => serde_json::from_slice::<Enrollment>(bytes).ok().map(|e| {
                json!({"version": num(e.version), "deviceKeyID": e.device_key_id, "paired": e.paired,
                    "recoveryConfirmationRequired": e.recovery_confirmation_required,
                    "spaceReplayToken": uuid(&e.space_replay_token)})
            }),
            "local_reset" => serde_json::from_slice::<LocalReset>(bytes).ok().map(|r| {
                json!({"v": num(r.v), "deviceKeyID": r.device_key_id,
                    "deleteProfileIds": r.delete_profile_ids, "startedAtMs": num(r.started_at_ms)})
            }),
            "string_map" => serde_json::from_slice::<BTreeMap<String, String>>(bytes)
                .ok()
                .map(|m| map(&m, |v| Value::String(v.clone()))),
            other => panic!("unknown shape {other}"),
        }
    }

    #[test]
    fn the_decoders_read_what_the_mac_client_writes_and_refuse_what_it_cannot_read() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/legacy_sync_state.json")).unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert!(cases.len() > 300);
        let (mut read, mut refused) = (0, 0);
        for case in cases {
            let label = case["label"].as_str().unwrap();
            let actual = decode(
                case["shape"].as_str().unwrap(),
                case["json"].as_str().unwrap(),
            );
            if case["unknown_key"].as_bool().unwrap() {
                // Swift ignores an unknown key; the import refuses it.
                assert_eq!(actual, None, "{label}");
                refused += 1;
            } else if case["decodes"].as_bool().unwrap() {
                assert_eq!(actual.as_ref(), Some(&case["value"]), "{label}");
                read += 1;
            } else {
                assert_eq!(actual, None, "{label}");
                refused += 1;
            }
        }
        assert!(read > 100 && refused > 100, "{read} {refused}");
    }
}

#[test]
fn envelope_frames_the_bare_legacy_entity_as_the_core_envelope_of_its_kind() {
    use crate::wire::{
        EntityKind, Message, PhiEntity, ProfileEntity, SettingEntity, SettingValue, SpaceEntity,
    };
    let value = |text: &str| Some(SettingValue::string(text, 7));
    let space = SpaceEntity {
        space_uuid: "space".into(),
        name: value("Work"),
        // Field 99 (varint), unknown to the core.
        unknown: vec![0x98, 0x06, 0x01],
        ..Default::default()
    };
    let profile = ProfileEntity {
        profile_uuid: "profile".into(),
        // A name long enough for a two-byte length varint.
        name: value(&"n".repeat(200)),
        ..Default::default()
    };
    let settings = SettingEntity {
        values: [("layoutMode".to_owned(), SettingValue::string("balanced", 5))].into(),
        unknown: vec![],
    };
    for (kind, inner, entity) in [
        (2, space.encode(), EntityKind::Space(space)),
        (6, profile.encode(), EntityKind::Profile(profile)),
        (1, settings.encode(), EntityKind::Setting(settings)),
    ] {
        let wrapped = envelope(kind, &inner);
        let core = PhiEntity {
            kind: Some(entity),
            unknown: vec![],
        };
        // The bytes that the core writes, with the inner bytes unchanged.
        assert_eq!(wrapped, core.encode(), "{kind}");
        assert!(wrapped.ends_with(&inner));
        assert_eq!(PhiEntity::decode(&wrapped).unwrap(), core);
    }
    assert!(envelope(6, &[0; 200]).starts_with(&[0x32, 0xc8, 0x01]));
    assert_eq!(envelope(2, &[]), vec![0x12, 0x00]);
}

/// Foundation's `JSONDecoder` reads the first of a repeated key, at every depth
/// and in either spelling; `serde_json` alone would take the last.
#[test]
fn a_repeated_key_is_refused_and_its_first_value_is_the_one_read() {
    for (text, first) in [
        (r#"{"a":1,"a":2}"#, r#"{"a":1}"#),
        (r#"{"a":1,"\u0061":2}"#, r#"{"a":1}"#),
        (r#"{"a":null,"a":2}"#, r#"{"a":null}"#),
        (r#"{"m":{"k":[{"a":1,"a":2}]}}"#, r#"{"m":{"k":[{"a":1}]}}"#),
        (r#"{"m":{"a":1},"m":{"a":2,"b":3}}"#, r#"{"m":{"a":1}}"#),
    ] {
        assert!(repeats_a_key(text.as_bytes()), "{text}");
        assert_eq!(
            first_of_repeated(text.as_bytes()).unwrap().to_string(),
            first
        );
    }
    // Without one the value is the one that `serde_json` reads.
    let plain = r#"{"a":[1,-2,1.5,18446744073709551615,"x\u00e9",true,null],"b":{"a":{}}}"#;
    assert!(!repeats_a_key(plain.as_bytes()));
    assert_eq!(
        first_of_repeated(plain.as_bytes()),
        serde_json::from_str(plain).ok()
    );
    for text in ["", "{", r#"{"a":1,"a":2"#, r#"{"a":1} x"#, r#"{"a":1,}"#] {
        assert_eq!(first_of_repeated(text.as_bytes()), None, "{text}");
        assert!(!repeats_a_key(text.as_bytes()), "{text}");
    }
    let two = r#"{"space":"one","space":"two"}"#;
    assert_eq!(
        super::json::<BTreeMap<String, String>>(two.as_bytes(), SPACE_MAPPINGS_KEY),
        Err(Error::Malformed(SPACE_MAPPINGS_KEY))
    );
}
