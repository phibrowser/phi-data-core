use phi_core::pin_identity::{KeyError, Seed};

#[test]
fn pin_seed_keeps_noncanonical_source_bytes_and_identity_without_a_server_claim() {
    // Manually encoded PhiEntity.pin: pin_uuid=a, profile_uuid=o, inner field
    // 15=9 and outer field 15=7. Known fields deliberately arrive out of order.
    let raw = vec![0x78, 7, 0x22, 8, 0x1a, 1, b'o', 0x0a, 1, b'a', 0x78, 9];
    let seed = Seed::new(raw.clone()).unwrap();
    assert_eq!(seed.key().lineage(), "a");
    assert_eq!(seed.key().owner_key(), "o");
    assert_eq!(seed.payload(), raw);
    let mut expected = vec![1];
    expected.extend(raw);
    assert_eq!(seed.encode(), expected);
    assert_eq!(Seed::decode(&expected).unwrap(), seed);
}

#[test]
fn malformed_future_or_non_pin_seeds_cannot_become_an_absent_seed() {
    for bytes in [
        vec![],
        vec![1],
        vec![1, 0x22, 3, 0x0a, 2, b'a'],
        vec![1, 0x12, 0],
        vec![1, 0x22, 0],
    ] {
        assert!(Seed::decode(&bytes).is_err());
    }
    assert_eq!(Seed::decode(&[2]), Err(KeyError::Malformed));
    assert_eq!(Seed::decode(&[3]), Err(KeyError::Version));
    assert_eq!(
        Seed::new(vec![0; phi_core::wire::MAX_MESSAGE_BYTES + 1]),
        Err(KeyError::TooLarge)
    );
    assert_eq!(
        Seed::decode(&vec![0; phi_core::wire::MAX_MESSAGE_BYTES + 2]),
        Err(KeyError::TooLarge)
    );
}

#[test]
fn explicit_local_wait_survives_seed_round_trip_without_changing_wire_bytes() {
    // Hand-encoded pin a, profile o, split SettingValue.string=b; unknown outer
    // and inner fields remain in their original noncanonical ordering.
    let raw = vec![
        0x78, 7, 0x22, 15, 0x1a, 1, b'o', 0x3a, 3, 0x1a, 1, b'b', 0x0a, 1, b'a', 0x78, 9, 0x50, 1,
    ];
    let seed = Seed::new(raw.clone()).unwrap();
    assert!(!seed.awaiting_partner());
    let waiting = seed.clone().with_awaiting_partner().unwrap();
    assert!(waiting.awaiting_partner());
    let mut expected = vec![2];
    expected.extend(&raw);
    assert_eq!(waiting.encode(), expected);
    assert_eq!(waiting.payload(), raw);
    assert_eq!(waiting.key(), seed.key());
    assert_eq!(waiting.entity(), seed.entity());
    let restored = Seed::decode(&expected).unwrap();
    assert_eq!(restored, waiting);
    assert_eq!(restored.without_awaiting_partner(), seed);
}

#[test]
fn a_wait_requires_a_real_distinct_supported_partner_field() {
    use phi_core::wire::*;
    for partner in [
        None,
        Some(SettingValue::string("", 10)),
        Some(SettingValue::string("a", 10)),
        Some(SettingValue::string("A", 10)),
        Some(SettingValue::string("bad:name", 10)),
        Some(SettingValue {
            value: Some(Scalar::Bool(true)),
            ..Default::default()
        }),
    ] {
        let seed = Seed::new(
            PhiEntity {
                kind: Some(EntityKind::PinTab(PinTabEntity {
                    pin_uuid: "a".into(),
                    split_partner_uuid: partner,
                    ..Default::default()
                })),
                ..Default::default()
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(
            seed.clone().with_awaiting_partner(),
            Err(KeyError::Malformed)
        );
        let mut encoded = seed.encode();
        encoded[0] = 2;
        assert_eq!(Seed::decode(&encoded), Err(KeyError::Malformed));
    }
}

#[test]
fn local_framing_keeps_the_complete_wire_size_boundary() {
    // Pin lineage=a (5 bytes), then an outer length-delimited unknown field
    // (one tag byte + four varint length bytes + padding).
    let limit = phi_core::wire::MAX_MESSAGE_BYTES;
    let padding = limit - 10;
    let mut raw = vec![0x22, 3, 0x0a, 1, b'a', 0x7a];
    let mut n = padding;
    while n >= 128 {
        raw.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    raw.push(n as u8);
    raw.resize(limit, 0);
    assert_eq!(raw.len() - padding, 10);
    let seed = Seed::new(raw.clone()).unwrap();
    assert_eq!(seed.payload(), raw);
    let encoded = seed.encode();
    assert_eq!(encoded.len(), limit + 1);
    assert_eq!(Seed::decode(&encoded).unwrap().payload(), raw);
    assert_eq!(
        seed.for_derived_lineage(&phi_core::ids::PinLineage::new("a".into()).unwrap(), 1),
        Err(KeyError::TooLarge)
    );
}

#[test]
fn finite_derived_projection_changes_only_known_identity_and_keeps_original_bytes() {
    use phi_core::{ids::PinLineage, wire::*};
    let base = PinLineage::new("00000000-0000-0000-0000-000000000000".into()).unwrap();
    let entity = PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: base.as_str().into(),
            owner: PinOwner::Profile("old-owner".into()),
            title: Some(SettingValue {
                unknown: vec![0x78, 9],
                ..SettingValue::string("title", 37)
            }),
            url: Some(SettingValue::string("https://seed.test/", 31)),
            split_partner_uuid: Some(SettingValue::string("partner", 29)),
            rank: Some(SettingValue::string("V", 23)),
            created_at_ms: -101,
            source: 3,
            split_pane_uuids: None,
            split_layout: None,
            unknown: vec![0x78, 8],
        })),
        unknown: vec![0x78, 7],
    };
    let raw = entity.encode();
    let source = Seed::new(raw.clone()).unwrap();
    let target = source.for_derived_lineage(&base, 1).unwrap();
    assert_eq!(
        target.key().lineage(),
        "31244946-3f53-b84e-cc83-2960d660e534"
    );
    let mut expected = entity.clone();
    let Some(EntityKind::PinTab(pin)) = &mut expected.kind else {
        panic!("pin")
    };
    pin.pin_uuid = "31244946-3f53-b84e-cc83-2960d660e534".into();
    assert_eq!(target.entity(), &expected);
    assert_eq!(source.entity(), &entity);
    assert_eq!(source.payload(), raw);
    assert_eq!(Seed::decode(&target.encode()).unwrap(), target);
    assert_eq!(
        source.for_derived_lineage(&base, 0),
        Err(KeyError::Malformed)
    );
    assert_eq!(
        source.for_derived_lineage(&PinLineage::new("wrong".into()).unwrap(), 1),
        Err(KeyError::Malformed)
    );
    // P4 dead-partner equality (review R-g2-1b, 2026-11-04): a death-matched
    // survivor's variant awaits the same partner reference (formerly refused,
    // which failed every multi-variant conversion of such a survivor).
    let awaiting = source
        .clone()
        .with_awaiting_partner()
        .unwrap()
        .for_derived_lineage(&base, 1)
        .unwrap();
    assert!(awaiting.awaiting_partner());
    assert_eq!(awaiting, target.clone().with_awaiting_partner().unwrap());
    assert_eq!(Seed::decode(&awaiting.encode()).unwrap(), awaiting);
}
