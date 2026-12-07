use phi_core::metadata_intent::Seed;
use phi_core::{
    ids::StoreRevision,
    metadata_intent::{Error, Field, Intents, Kind},
    wire::{self, Message, Scalar, SettingValue},
};

#[test]
fn metadata_seed_retains_original_wire_framing_unknowns_and_distinct_identity_provenance() {
    // Literal wire Profile(id=p, name=x@11), with outer/inner unknowns and
    // deliberately noncanonical known-field ordering. Space uses outer tag 2.
    let profile = [
        0x78, 7, 0x32, 12, 0x12, 5, 8, 11, 0x1a, 1, b'x', 0x0a, 1, b'p', 0x78, 9,
    ];
    for (tag, kind) in [(0x32, Kind::Profile), (0x12, Kind::Space)] {
        let mut bytes = profile;
        bytes[2] = tag;
        let seed = Seed::from_payload(&bytes).unwrap();
        assert_eq!(seed.kind(), kind);
        assert_eq!(seed.payload(), bytes);
        assert_ne!(
            seed.entity().encode(),
            bytes,
            "wire evidence is not rewritten"
        );
        assert_eq!(seed.max_stamp(), 11);
        let mut expected = vec![1, kind as u8, 0, 0, 0, 16];
        expected.extend(bytes);
        assert_eq!(seed.encode(), expected);
        assert_eq!(Seed::decode(&expected).unwrap(), seed);
        for n in 0..expected.len() {
            assert!(Seed::decode(&expected[..n]).is_err());
        }
        expected.push(0);
        assert_eq!(Seed::decode(&expected), Err(Error::Malformed));
    }
}

#[test]
fn metadata_seed_refuses_wrong_family_kind_scalar_version_and_missing_identity() {
    for bytes in [
        &[0x32, 0][..],
        &[0x22, 3, 0x0a, 1, b'p'],
        &[0x32, 9, 0x0a, 1, b'p', 0x12, 4, 8, 1, 0x20, 2],
    ] {
        assert!(Seed::from_payload(bytes).is_err());
    }
    let mut bytes = vec![1, 1, 0, 0, 0, 5, 0x32, 3, 0x0a, 1, b'p'];
    assert!(Seed::decode(&bytes).is_ok());
    bytes[1] = 2;
    assert_eq!(Seed::decode(&bytes), Err(Error::Kind));
    bytes[0] = 2;
    assert_eq!(Seed::decode(&bytes), Err(Error::Version));
    assert_eq!(
        Seed::from_payload(&vec![0; wire::MAX_MESSAGE_BYTES + 1]),
        Err(Error::TooLarge)
    );
}

#[test]
fn metadata_seed_wrapper_does_not_shrink_the_maximum_valid_wire_payload() {
    // Profile id=p plus a length-delimited opaque field 15. The payload's
    // 16-MiB boundary leaves ten bytes for these literal protobuf headers.
    let mut payload = vec![0x32, 3, 0x0a, 1, b'p', 0x7a];
    let mut n = wire::MAX_MESSAGE_BYTES - 10;
    while n >= 128 {
        payload.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    payload.push(n as u8);
    assert_eq!(payload.len(), 10);
    payload.resize(wire::MAX_MESSAGE_BYTES, 0);
    let seed = Seed::from_payload(&payload).unwrap();
    let encoded = seed.encode();
    assert_eq!(encoded.len(), wire::MAX_MESSAGE_BYTES + 6);
    assert_eq!(Seed::decode(&encoded).unwrap().payload(), payload);
    payload.push(0);
    assert_eq!(Seed::from_payload(&payload), Err(Error::TooLarge));
}
fn raw(kind: u8, field: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![1, kind, 1, field];
    out.extend((value.len() as u32).to_be_bytes());
    out.extend(value);
    out
}
#[test]
fn independent_format_vectors_preserve_local_ids_integer_sentinels_and_unknowns() {
    // Literal protobuf/BE-length framing, independent of this codec. Both kind
    // tags use the same Name field. Integer -1 retains ten-byte int64 encoding.
    let name = &[1, 1, 1, 1, 0, 0, 0, 8, 8, 0xe3, 8, 0x1a, 1, b'x', 0x78, 9];
    let local = &[
        1, 2, 1, 2, 0, 0, 0, 9, 8, 1, 0x1a, 5, b'A', 0, b'e', 0xcc, 0x81,
    ];
    let opacity = &[
        1, 2, 1, 7, 0, 0, 0, 13, 8, 9, 0x20, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        1,
    ];
    for bytes in [name.as_slice(), local.as_slice(), opacity.as_slice()] {
        assert_eq!(Intents::decode(bytes).unwrap().encode().unwrap(), bytes);
    }
    assert_eq!(
        Intents::decode(name)
            .unwrap()
            .get(Field::Name)
            .unwrap()
            .unknown,
        vec![0x78, 9]
    );
    assert_eq!(
        Intents::decode(local)
            .unwrap()
            .get(Field::LocalProfile)
            .unwrap()
            .str(),
        "A\0e\u{301}"
    );
    assert_eq!(
        Intents::decode(opacity)
            .unwrap()
            .get(Field::OpacityLight)
            .unwrap()
            .value,
        Some(Scalar::Int(-1))
    );
    for kind in [Kind::Profile, Kind::Space] {
        assert_eq!(
            Intents::decode(&[1, kind as u8, 0]).unwrap(),
            Intents::new(kind)
        );
    }
}
#[test]
fn metadata_edits_remain_independent_and_exact_revision_ack_survives_saturated_aba() {
    let mut edits = Intents::new(Kind::Space);
    let carrier = SettingValue {
        unknown: vec![0x78, 9],
        ..SettingValue::string("old", 10)
    };
    edits
        .edit(
            Field::Name,
            Scalar::String("first".into()),
            11,
            Some(&carrier),
        )
        .unwrap();
    let sent = edits.get(Field::Name).unwrap().clone();
    edits
        .edit(
            Field::LocalProfile,
            Scalar::String("NoMappingYet".into()),
            20,
            None,
        )
        .unwrap();
    edits
        .edit(Field::OpacityDark, Scalar::Int(-17), 30, None)
        .unwrap();
    assert_eq!(edits.get(Field::Name), Some(&sent));
    assert_eq!(edits.max_stamp(), Some(30));
    let a = StoreRevision::new(1).unwrap();
    let b = StoreRevision::new(2).unwrap();
    assert!(!edits.acknowledge(Field::Name, &sent, a, b));
    let mut latest = carrier.clone();
    latest.unknown = vec![0x78, 8];
    latest.updated_at_ms = 35;
    let before = edits.clone();
    for stamp in [0, 10, 11, 34, 35] {
        assert!(
            edits
                .edit(
                    Field::Name,
                    Scalar::String("rejected".into()),
                    stamp,
                    Some(&latest)
                )
                .is_err()
        );
        assert_eq!(edits, before);
    }
    edits
        .edit(
            Field::Name,
            Scalar::String("same".into()),
            i64::MAX,
            Some(&latest),
        )
        .unwrap();
    let ceiling = edits.get(Field::Name).unwrap().clone();
    assert_eq!(ceiling.unknown, latest.unknown);
    edits
        .edit(Field::Name, Scalar::String("other".into()), i64::MAX, None)
        .unwrap();
    edits
        .edit(Field::Name, Scalar::String("same".into()), i64::MAX, None)
        .unwrap();
    assert!(!edits.acknowledge(Field::Name, &ceiling, a, b));
    assert!(edits.acknowledge(Field::Name, &ceiling, b, b));
    assert!(!edits.acknowledge(Field::Name, &ceiling, b, b));
    assert_eq!(edits.get(Field::LocalProfile).unwrap().updated_at_ms, 20);
    assert_eq!(edits.get(Field::OpacityDark).unwrap().updated_at_ms, 30);
}
#[test]
fn malformed_and_cross_kind_metadata_cannot_be_reinterpreted_as_accepted_edits() {
    let valid = raw(2, 1, &SettingValue::string("a", 1).encode());
    for n in 0..valid.len() {
        assert!(Intents::decode(&valid[..n]).is_err());
    }
    for (kind, field, value) in [
        (1, 2, SettingValue::string("local", 1)),
        (2, 2, SettingValue::string("", 1)),
        (2, 5, SettingValue::string("illegal!", 1)),
        (2, 1, SettingValue::string("name", 0)),
        (
            2,
            1,
            SettingValue {
                value: Some(Scalar::Int(2)),
                updated_at_ms: 1,
                ..Default::default()
            },
        ),
        (2, 7, SettingValue::string("-1", 1)),
        (3, 1, SettingValue::string("name", 1)),
        (2, 9, SettingValue::string("name", 1)),
    ] {
        assert!(Intents::decode(&raw(kind, field, &value.encode())).is_err());
    }
    let mut duplicate = valid.clone();
    duplicate[2] = 2;
    duplicate.extend_from_slice(&valid[3..]);
    assert_eq!(Intents::decode(&duplicate), Err(Error::Malformed));
    let mut trailing = valid.clone();
    trailing.push(0);
    assert_eq!(Intents::decode(&trailing), Err(Error::Malformed));
    let mut future = valid.clone();
    future[0] = 4;
    assert_eq!(Intents::decode(&future), Err(Error::Version));
    let mut noncanonical = vec![8, 0x81, 0, 0x1a, 1, b'a'];
    assert_eq!(
        Intents::decode(&raw(2, 1, &noncanonical)),
        Err(Error::Malformed)
    );
    noncanonical = vec![8, 1, 0x1a, 1, b'a', 0x1a, 1, b'b'];
    assert_eq!(
        Intents::decode(&raw(2, 1, &noncanonical)),
        Err(Error::Malformed)
    );
    let mut edits = Intents::new(Kind::Space);
    edits
        .edit(Field::Name, Scalar::String("kept".into()), 1, None)
        .unwrap();
    let before = edits.clone();
    let carrier = SettingValue {
        unknown: vec![0x1a, 1, b'z'],
        ..Default::default()
    };
    assert!(
        edits
            .edit(
                Field::Color,
                Scalar::String("color".into()),
                2,
                Some(&carrier)
            )
            .is_err()
    );
    assert_eq!(edits, before);
    assert_eq!(
        edits.edit(
            Field::Theme,
            Scalar::String("x".repeat(wire::MAX_MESSAGE_BYTES)),
            2,
            None
        ),
        Err(Error::TooLarge)
    );
    assert_eq!(edits, before);
}

#[test]
fn reviewed_fields_literal_envelope_retains_old_bytes_but_only_new_edits_compete() {
    use phi_core::ids::OperationId;
    let mut intents = Intents::new(Kind::Space);
    let old = SettingValue {
        value: Some(Scalar::String("x".into())),
        updated_at_ms: 1123,
        unknown: vec![0x78, 9],
    };
    intents
        .edit(
            Field::Name,
            Scalar::String("x".into()),
            1123,
            Some(&SettingValue {
                unknown: vec![0x78, 9],
                ..Default::default()
            }),
        )
        .unwrap();
    let original = intents.encode().unwrap();
    intents
        .await_reviewed_fields(
            OperationId::from_bytes([7; 16]),
            StoreRevision::new(9).unwrap(),
        )
        .unwrap();
    // Literal version/kind/count, operation, big-endian revision and six-field
    // mask, followed by the unchanged v1 field records.
    let mut expected = vec![2, 2, 1];
    expected.extend([7; 16]);
    expected.extend([0, 0, 0, 0, 0, 0, 0, 9, 0xed]);
    expected.extend(&original[3..]);
    assert_eq!(intents.encode().unwrap(), expected);
    assert_eq!(Intents::decode(&expected).unwrap(), intents);
    assert_eq!(intents.get(Field::Name), None);
    assert_eq!(intents.iter().count(), 0);
    assert_eq!(intents.retained_iter().next(), Some((Field::Name, &old)));
    assert!(!intents.is_empty());
    assert_eq!(intents.max_stamp(), Some(1123));
    let mut cancelled = intents.clone();
    cancelled.cancel_reviewed_fields();
    assert_eq!(cancelled.encode().unwrap(), original);
    assert!(!intents.acknowledge(
        Field::Name,
        &old,
        StoreRevision::new(9).unwrap(),
        StoreRevision::new(9).unwrap()
    ));
    let before = intents.clone();
    assert!(
        intents
            .edit(Field::Name, Scalar::String("new".into()), 1, None)
            .is_err()
    );
    assert_eq!(intents, before);
    intents
        .edit(Field::Name, Scalar::String("new".into()), 1124, None)
        .unwrap();
    assert!(!intents.awaiting_reviewed_field(Field::Name));
    assert!(intents.awaiting_reviewed_field(Field::Color));
    assert_eq!(intents.get(Field::Name).unwrap().unknown, [0x78, 9]);
    intents.land_reviewed_fields();
    assert_eq!(intents.pending_review(), None);
    assert_eq!(intents.get(Field::Name).unwrap().str(), "new");
    assert_eq!(intents.encode().unwrap()[0], 1);
}

#[test]
fn reviewed_fields_require_space_positive_revision_and_only_six_known_bits() {
    use phi_core::ids::OperationId;
    let mut empty = Intents::new(Kind::Space);
    empty
        .await_reviewed_fields(
            OperationId::from_bytes([8; 16]),
            StoreRevision::new(3).unwrap(),
        )
        .unwrap();
    let valid = empty.encode().unwrap();
    for index in 0..valid.len() {
        assert!(Intents::decode(&valid[..index]).is_err());
    }
    for mask in [0, 2, 16, 255] {
        let mut invalid = valid.clone();
        invalid[27] = mask;
        assert!(Intents::decode(&invalid).is_err());
    }
    for revision in [0_i64, -1] {
        let mut invalid = valid.clone();
        invalid[19..27].copy_from_slice(&revision.to_be_bytes());
        assert!(Intents::decode(&invalid).is_err());
    }
    let mut invalid = valid.clone();
    invalid[1] = 1;
    assert_eq!(Intents::decode(&invalid), Err(Error::Kind));
    assert!(
        Intents::new(Kind::Profile)
            .await_reviewed_fields(
                OperationId::from_bytes([8; 16]),
                StoreRevision::new(3).unwrap()
            )
            .is_err()
    );
    assert!(
        empty
            .await_reviewed_fields(
                OperationId::from_bytes([9; 16]),
                StoreRevision::new(4).unwrap()
            )
            .is_err()
    );
    empty.land_reviewed_fields();
    assert!(empty.is_empty());
    assert_eq!(empty.encode().unwrap(), [1, 2, 0]);
}

#[test]
fn reviewed_field_envelope_does_not_reduce_previously_accepted_payload_budget() {
    use phi_core::ids::OperationId;
    // A literal String value with a 4-byte protobuf length: 2-byte stamp,
    // 1-byte tag, 4-byte length and string, plus the v1 8-byte wrapper.
    let text = "x".repeat(wire::MAX_MESSAGE_BYTES - 15);
    let mut value = Intents::new(Kind::Space);
    value
        .edit(Field::Name, Scalar::String(text), 1, None)
        .unwrap();
    let before = value.encode().unwrap();
    assert_eq!(before.len(), wire::MAX_MESSAGE_BYTES);
    value
        .await_reviewed_fields(
            OperationId::from_bytes([8; 16]),
            StoreRevision::new(3).unwrap(),
        )
        .unwrap();
    let encoded = value.encode().unwrap();
    assert_eq!(encoded.len(), before.len() + 25);
    assert_eq!(Intents::decode(&encoded).unwrap(), value);
    value.cancel_reviewed_fields();
    assert_eq!(value.encode().unwrap(), before);
}

#[test]
fn profile_native_counterpart_has_independent_exact_v3_framing_and_ack_lifetime() {
    // Account x@1 with unknown field 15=9, native x (2). Literal v3 envelope.
    let bytes = [
        3, 1, 1, 0, 0, 0, 5, b'x', b' ', b'(', b'2', b')', 1, 0, 0, 0, 7, 8, 1, 0x1a, 1, b'x',
        0x78, 9,
    ];
    let mut intent = Intents::decode(&bytes).unwrap();
    assert_eq!(intent.native_name(), Some("x (2)"));
    assert_eq!(intent.get(Field::Name).unwrap().str(), "x");
    assert_eq!(intent.encode().unwrap(), bytes);
    let original = intent.get(Field::Name).unwrap().clone();
    let a = StoreRevision::new(5).unwrap();
    let b = StoreRevision::new(6).unwrap();
    assert!(!intent.acknowledge(Field::Name, &original, a, b));
    assert_eq!(intent.native_name(), Some("x (2)"));
    assert!(intent.acknowledge(Field::Name, &original, b, b));
    assert!(intent.is_empty());
    assert_eq!(intent.native_name(), None);
    assert_eq!(intent.encode().unwrap(), [1, 1, 0]);
}

#[test]
fn profile_native_counterpart_replacement_is_atomic_bounded_and_preserves_raw_unicode() {
    let mut intent = Intents::new(Kind::Profile);
    assert_eq!(intent.set_native_name("n"), Err(Error::InvalidValue));
    intent
        .edit(Field::Name, Scalar::String("e\u{301}".into()), 7, None)
        .unwrap();
    let v1 = intent.encode().unwrap();
    intent.set_native_name("é (2)").unwrap();
    assert_eq!(intent.native_name(), Some("é (2)"));
    assert_eq!(intent.get(Field::Name).unwrap().str(), "e\u{301}");
    assert_eq!(Intents::decode(&intent.encode().unwrap()).unwrap(), intent);
    let old = intent.clone();
    assert_eq!(intent.set_native_name(""), Err(Error::InvalidValue));
    assert_eq!(
        intent.set_native_name(&"x".repeat(wire::MAX_MESSAGE_BYTES / 4 + 1)),
        Err(Error::TooLarge)
    );
    assert_eq!(intent, old);
    intent
        .edit(Field::Name, Scalar::String("new".into()), 8, None)
        .unwrap();
    assert_eq!(
        intent.native_name(),
        None,
        "new edit needs its own completed native receipt"
    );
    assert_eq!(v1[0], 1);
    let mut space = Intents::new(Kind::Space);
    space
        .edit(Field::Name, Scalar::String("n".into()), 1, None)
        .unwrap();
    assert_eq!(space.set_native_name("n"), Err(Error::Kind));
}

#[test]
fn malformed_native_counterpart_cannot_turn_into_accepted_profile_intent() {
    let bytes = [
        3, 1, 1, 0, 0, 0, 1, b'x', 1, 0, 0, 0, 5, 8, 1, 0x1a, 1, b'x',
    ];
    assert!(Intents::decode(&bytes).is_ok());
    for end in 0..bytes.len() {
        assert!(
            Intents::decode(&bytes[..end]).is_err(),
            "truncated at {end}"
        );
    }
    for (offset, value) in [(1, 2), (2, 0), (6, 0), (6, 255), (7, 255), (8, 2)] {
        let mut bad = bytes;
        bad[offset] = value;
        assert!(Intents::decode(&bad).is_err(), "changed byte {offset}");
    }
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(Intents::decode(&trailing).is_err());
    assert_eq!(
        Intents::decode(&[3, 1, 0, 0, 0, 0, 1, b'x']),
        Err(Error::InvalidValue)
    );
}
