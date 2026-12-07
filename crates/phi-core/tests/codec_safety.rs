use phi_core::{merge, wire::*};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn current_mac() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../compatibility/current-mac.json")).unwrap()
}

#[test]
fn current_profile_merge_matches_512_production_swift_cases() {
    let reference = current_mac();
    let cases = reference["profile_merge"].as_array().unwrap();
    assert_eq!(cases.len(), 512);
    for (i, v) in cases.iter().enumerate() {
        let l = ProfileEntity::decode(&unhex(v["local"].as_str().unwrap())).unwrap();
        let r = ProfileEntity::decode(&unhex(v["remote"].as_str().unwrap())).unwrap();
        assert_eq!(
            merge::profile(&l, &r).encode(),
            unhex(v["merged"].as_str().unwrap()),
            "Profile case {i}"
        );
    }
}

#[test]
fn current_swift_codec_edge_cases() {
    let reference = current_mac();
    let cases = reference["codec"].as_array().unwrap();
    assert_eq!(cases.len(), 27);
    for (i, v) in cases.iter().enumerate() {
        let input = unhex(v["input"].as_str().unwrap());
        fn codec<T: Message>(input: &[u8]) -> Option<Vec<u8>> {
            T::decode(input).ok().map(|m| m.encode())
        }
        let actual = match v["kind"].as_str().unwrap() {
            "setting_value" => codec::<SettingValue>(&input),
            "settings" => codec::<SettingEntity>(&input),
            "profile" => codec::<ProfileEntity>(&input),
            "pin" => codec::<PinTabEntity>(&input),
            "envelope" => codec::<PhiEntity>(&input),
            other => panic!("unhandled reference kind {other}"),
        };
        assert_eq!(
            actual,
            v["output"].as_str().map(unhex),
            "codec case {i}: {v}"
        );
    }
}

#[test]
fn reject_bad_lengths_tags_varints_utf8_and_groups() {
    for bytes in [
        unhex("00"),
        unhex("0e"),
        unhex("8080808010"), // zero/invalid/out-of-range tags
        unhex("0affffffffffffffffff01"),
        unhex("0a0278"), // overflowing/truncated length
        unhex("1a01ff"),
        unhex("08ffffffffffffffffff02"), // invalid UTF-8 and u64 overflow
        unhex("08ffffffffffffffffffff00"), // eleven-byte varint
        unhex("7b080174"),
        unhex("7c"),
        unhex("7b"), // mismatch, orphan and missing group end
        unhex("7900000000000000"),
        unhex("7d000000"), // truncated fixed64/fixed32
    ] {
        assert!(
            SettingValue::decode(&bytes).is_err(),
            "accepted malformed input: {bytes:x?}"
        );
    }
}

#[test]
fn unknown_group_depth_is_bounded_and_raw_bytes_survive() {
    let mut valid = vec![0x7b; 64];
    valid.extend([0x80, 0x01, 0x81, 0x00]); // Noncanonical varint inside unknown group.
    valid.extend([0x7c; 64]);
    assert_eq!(PhiEntity::decode(&valid).unwrap().encode(), valid);
    let mut invalid = vec![0x7b; 65];
    invalid.extend([0x7c; 65]);
    assert_eq!(PhiEntity::decode(&invalid), Err(DecodeError::GroupDepth));
    assert_eq!(
        PhiEntity::decode(&vec![0; MAX_MESSAGE_BYTES + 1]),
        Err(DecodeError::TooLarge)
    );
}

#[test]
fn optional_presence_and_empty_owner_are_not_defaults() {
    assert_ne!(
        ProfileEntity::decode(&[]).unwrap(),
        ProfileEntity::decode(&[0x12, 0]).unwrap()
    );
    assert_eq!(
        PinTabEntity::decode(&[0x12, 0]).unwrap().owner,
        PinOwner::Space(String::new())
    );
    assert_eq!(PinTabEntity::decode(&[]).unwrap().owner, PinOwner::App);
}

#[test]
fn checked_merge_rejects_identity_kind_and_folder_changes() {
    let l = PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: "same".into(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let mut r = l.clone();
    if let Some(EntityKind::PinTab(pin)) = &mut r.kind {
        pin.owner = PinOwner::Space("space".into());
    }
    assert_eq!(
        merge::envelope(&l, &r),
        Err(merge::MergeError::DifferentIdentity)
    );
    assert_eq!(
        merge::envelope(&l, &PhiEntity::default()),
        Err(merge::MergeError::UnsupportedKind)
    );
    let l = PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity::default())),
        ..Default::default()
    };
    assert_eq!(
        merge::envelope(&l, &r),
        Err(merge::MergeError::DifferentKind)
    );
    let r = PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            is_folder: true,
            ..Default::default()
        })),
        ..Default::default()
    };
    assert_eq!(
        merge::envelope(&l, &r),
        Err(merge::MergeError::FolderTypeChanged)
    );
}

fn stable_or_rejected<T: Message>(bytes: &[u8]) {
    if let Ok(value) = T::decode(bytes) {
        let encoded = value.encode();
        assert_eq!(T::decode(&encoded).unwrap().encode(), encoded);
    }
}

#[test]
fn deterministic_malformed_input_smoke_test() {
    // A reproducible robustness check, not a substitute for sustained fuzzing.
    let mut state = 0x1994_12ee_faa0_5721u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..25_000 {
        let bytes: Vec<u8> = (0..next() % 256).map(|_| next() as u8).collect();
        stable_or_rejected::<PhiEntity>(&bytes);
        stable_or_rejected::<SettingValue>(&bytes);
        stable_or_rejected::<SettingEntity>(&bytes);
        stable_or_rejected::<SpaceEntity>(&bytes);
        stable_or_rejected::<BookmarkEntity>(&bytes);
        stable_or_rejected::<PinTabEntity>(&bytes);
        stable_or_rejected::<UrlRuleEntity>(&bytes);
        stable_or_rejected::<ProfileEntity>(&bytes);
    }
}
