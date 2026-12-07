use phi_core::{
    legacy_metadata as metadata,
    timestamp::LocalTimestamp,
    wire::{Message, ProfileEntity, SpaceEntity},
};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};
fn hex(value: &Value) -> Vec<u8> {
    value
        .as_str()
        .unwrap()
        .as_bytes()
        .chunks_exact(2)
        .map(|s| u8::from_str_radix(std::str::from_utf8(s).unwrap(), 16).unwrap())
        .collect()
}
fn string(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}
fn integer(value: &Value) -> i64 {
    value.as_str().unwrap().parse().unwrap()
}
fn bits(value: &Value) -> Option<f64> {
    value
        .as_str()
        .map(|s| f64::from_bits(u64::from_str_radix(s, 16).unwrap()))
}
fn profile(value: &Value) -> Option<ProfileEntity> {
    (!value.is_null()).then(|| ProfileEntity::decode(&hex(value)).unwrap())
}
fn space(value: &Value) -> Option<SpaceEntity> {
    (!value.is_null()).then(|| SpaceEntity::decode(&hex(value)).unwrap())
}
#[test]
fn all_1024_actual_swift_profile_and_space_snapshots_match_exact_bytes() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/metadata_snapshot.json");
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut profiles = 0;
    let mut spaces = 0;
    for case in fixture["cases"].as_array().unwrap() {
        let now = integer(&case["now"]);
        let actual: BTreeMap<String, Vec<u8>> = if case["kind"] == "profile" {
            profiles += 1;
            let input = metadata::Profile {
                mapped_uuid: case["mapped"]
                    .as_bool()
                    .unwrap()
                    .then(|| "profile-wire".into()),
                display_name: string(&case["name"]).unwrap(),
                created_at_ms: integer(&case["created"]),
                cursor: case["cursor"]
                    .as_bool()
                    .unwrap()
                    .then(|| metadata::ProfileCursor {
                        blocked: case["gate"].as_u64().unwrap() <= 4,
                        baseline: profile(&case["baseline"]),
                        pending: profile(&case["pending"]),
                        local_name_at_baseline: string(&case["local_name"]),
                        converged_local_name: string(&case["converged"]),
                    }),
            };
            metadata::profile(&input, now)
                .map(|e| (e.profile_uuid.clone(), e.encode()))
                .into_iter()
                .collect()
        } else {
            spaces += 1;
            let mut input: Vec<_> = case["locals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|local| metadata::Space {
                    mapped_uuid: case["mapped"]
                        .as_bool()
                        .unwrap()
                        .then(|| string(&local["uuid"]).unwrap()),
                    local_profile: string(&local["profile"]).unwrap(),
                    mapped_profile: case["profile_mapped"]
                        .as_bool()
                        .unwrap()
                        .then(|| format!("global-{}", local["profile"].as_str().unwrap())),
                    name: string(&local["name"]).unwrap(),
                    color_hex: string(&local["color"]).unwrap(),
                    icon_name: string(&local["icon"]).unwrap(),
                    theme_id: string(&local["theme"]),
                    opacity_light: bits(&local["light"]),
                    opacity_dark: bits(&local["dark"]),
                    created: LocalTimestamp::from_apple_reference_bits(
                        bits(&local["date"]).unwrap().to_bits(),
                    )
                    .unwrap(),
                    cursor: local["cursor"]
                        .as_bool()
                        .unwrap()
                        .then(|| metadata::SpaceCursor {
                            blocked: local["gate"].as_u64().unwrap() <= 3,
                            baseline: space(&local["baseline"]),
                            pending: space(&local["pending"]),
                            held_for_local_profile: string(&local["held_local"]),
                            held_profile: string(&local["held_profile"]),
                        }),
                })
                .collect();
            if case["reversed"].as_bool().unwrap() {
                input.reverse();
            }
            metadata::spaces(&input, now)
                .unwrap()
                .into_iter()
                .map(|(id, e)| (id, e.encode()))
                .collect()
        };
        let expected: BTreeMap<_, _> = case["output"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(id, value)| (id.clone(), hex(value)))
            .collect();
        assert_eq!(
            actual,
            expected,
            "case {} {}",
            case["kind"],
            profiles + spaces
        );
    }
    assert_eq!((profiles, spaces), (512, 512));
}

#[test]
fn opacity_projection_refuses_unrepresentable_evidence_without_saturating_or_clamping() {
    assert_eq!(metadata::opacity_milli(None), Ok(-1));
    for (value, expected) in [
        (-0.0005, -1),
        (0.0005, 1),
        (-0.0, 0),
        (0.123456, 123),
        (1.5, 1500),
    ] {
        assert_eq!(metadata::opacity_milli(Some(value)), Ok(expected));
    }
    for value in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::MAX,
        9_223_372_036_854_776.0,
    ] {
        assert_eq!(
            metadata::opacity_milli(Some(value)),
            Err(metadata::Error::OpacityRange)
        );
    }
}

#[test]
fn profile_convergence_and_canonical_local_names_do_not_republish_the_display_suffix() {
    use phi_core::wire::SettingValue;
    let mut input = metadata::Profile {
        mapped_uuid: Some("profile".into()),
        display_name: "e\u{301} (2)".into(),
        created_at_ms: 3,
        cursor: Some(metadata::ProfileCursor {
            baseline: Some(ProfileEntity {
                name: Some(SettingValue::string("account", 4)),
                ..Default::default()
            }),
            pending: Some(ProfileEntity {
                name: Some(SettingValue::string("pending account", 9)),
                ..Default::default()
            }),
            local_name_at_baseline: Some("old".into()),
            converged_local_name: Some("é (2)".into()),
            blocked: false,
        }),
    };
    assert_eq!(
        metadata::profile(&input, 100).unwrap().name,
        Some(SettingValue::string("pending account", 9))
    );
    input.cursor.as_mut().unwrap().converged_local_name = None;
    input.cursor.as_mut().unwrap().local_name_at_baseline = Some("é (2)".into());
    assert_eq!(
        metadata::profile(&input, 100).unwrap().name,
        Some(SettingValue::string("account", 4))
    );
    input.cursor.as_mut().unwrap().baseline = None;
    assert_eq!(
        metadata::profile(&input, 100).unwrap().name,
        Some(SettingValue::string("e\u{301} (2)", 0))
    );
}

#[test]
fn space_reverts_pending_fields_and_held_binding_do_not_advance_on_later_snapshots() {
    use phi_core::{rank::RankError, wire::SettingValue};
    let input = metadata::Space {
        mapped_uuid: Some("space".into()),
        local_profile: "local".into(),
        mapped_profile: None,
        name: "original".into(),
        color_hex: "offline".into(),
        icon_name: "icon".into(),
        theme_id: None,
        opacity_light: None,
        opacity_dark: Some(0.5),
        created: LocalTimestamp::from_unix_milliseconds(3),
        cursor: Some(metadata::SpaceCursor {
            baseline: Some(SpaceEntity {
                name: Some(SettingValue::string("original", 2)),
                color_hex: Some(SettingValue::string("old", 4)),
                rank: Some(SettingValue::string("V", 5)),
                profile_uuid: Some(SettingValue::string("held", 7)),
                ..Default::default()
            }),
            pending: Some(SpaceEntity {
                name: Some(SettingValue::string("away", 80)),
                color_hex: Some(SettingValue::string("offline", 90)),
                ..Default::default()
            }),
            held_for_local_profile: Some("local".into()),
            held_profile: Some("held".into()),
            blocked: false,
        }),
    };
    for now in [100, 200] {
        let result = metadata::spaces(std::slice::from_ref(&input), now).unwrap();
        let entity = &result["space"];
        assert_eq!(entity.name, Some(SettingValue::string("original", 2)));
        assert_eq!(entity.color_hex, Some(SettingValue::string("offline", 90)));
        assert_eq!(entity.profile_uuid, Some(SettingValue::string("held", 7)));
        assert_eq!(entity.rank, Some(SettingValue::string("V", 5)));
    }
    let mut rebound = input.clone();
    rebound.local_profile = "other".into();
    assert!(metadata::spaces(&[rebound], 100).unwrap().is_empty());
    assert_eq!(
        metadata::spaces(&[input.clone(), input.clone()], 100),
        Err(metadata::Error::Rank(RankError::DuplicateIdentity))
    );
    let mut future = input;
    future.created = LocalTimestamp::from_apple_reference_bits(f64::MAX.to_bits()).unwrap();
    assert_eq!(
        metadata::spaces(&[future], 100),
        Err(metadata::Error::TimestampRange)
    );
}
