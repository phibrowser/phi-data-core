use phi_core::{projection::*, wire::*};

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn encoding(source: Source) -> Encoding {
    Encoding { source, version: 1 }
}

#[test]
fn independent_mixed_encoder_baselines_do_not_create_false_owed_merges() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/projection_reencoding.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let kind = Kind::from_number(case["kind"].as_u64().unwrap() as u8).unwrap();
        let original = hex(case["input"].as_str().unwrap());
        let kept = original.clone();
        let initial = comparison(&original, kind, encoding(Source::Core));
        if !case["comparable"].as_bool().unwrap() {
            assert_eq!(
                initial,
                Err(Error::AmbiguousSettingsKeys),
                "{}",
                case["name"]
            );
            continue;
        }
        let initial = initial.unwrap();
        for (source, column) in [(Source::Mac, "mac"), (Source::Windows, "windows")] {
            let bytes = hex(case[column]
                .as_str()
                .expect("oracle rejected a comparable input"));
            assert_eq!(
                comparison(&bytes, kind, encoding(source)).unwrap(),
                initial,
                "{} / {column}",
                case["name"]
            );
        }
        assert_eq!(original, kept);
    }
}

fn sample(kind: Kind) -> PhiEntity {
    let field = Some(SettingValue::string("local", 7));
    PhiEntity {
        kind: Some(match kind {
            Kind::Settings => EntityKind::Setting(SettingEntity {
                values: [("known".into(), field.clone().unwrap())].into(),
                ..Default::default()
            }),
            Kind::Space => EntityKind::Space(SpaceEntity {
                space_uuid: "identity".into(),
                name: field,
                ..Default::default()
            }),
            Kind::Bookmark => EntityKind::Bookmark(BookmarkEntity {
                bookmark_uuid: "identity".into(),
                title: field,
                ..Default::default()
            }),
            Kind::Pin => EntityKind::PinTab(PinTabEntity {
                pin_uuid: "identity".into(),
                title: field,
                ..Default::default()
            }),
            Kind::Rule => EntityKind::UrlRule(UrlRuleEntity {
                rule_uuid: "identity".into(),
                host: field,
                ..Default::default()
            }),
            Kind::Profile => EntityKind::Profile(ProfileEntity {
                profile_uuid: "identity".into(),
                name: field,
                ..Default::default()
            }),
        }),
        unknown: vec![],
    }
}
fn parts(entity: &mut PhiEntity) -> (&mut Vec<u8>, &mut SettingValue) {
    match entity.kind.as_mut().unwrap() {
        EntityKind::Setting(e) => (&mut e.unknown, e.values.get_mut("known").unwrap()),
        EntityKind::Space(e) => (&mut e.unknown, e.name.as_mut().unwrap()),
        EntityKind::Bookmark(e) => (&mut e.unknown, e.title.as_mut().unwrap()),
        EntityKind::PinTab(e) => (&mut e.unknown, e.title.as_mut().unwrap()),
        EntityKind::UrlRule(e) => (&mut e.unknown, e.host.as_mut().unwrap()),
        EntityKind::Profile(e) => (&mut e.unknown, e.name.as_mut().unwrap()),
    }
}

#[test]
fn latest_server_carrier_preserves_unknowns_without_replacing_known_local_intent() {
    for number in 1..=6 {
        let kind = Kind::from_number(number).unwrap();
        let mut local = sample(kind);
        let mut server = sample(kind);
        let mut reconciled = sample(kind);
        server.unknown = vec![0xa0, 6, 1];
        let (unknown, field) = parts(&mut server);
        *unknown = vec![0xa8, 6, 2];
        field.unknown = vec![0xb0, 6, 3];
        field.value = Some(Scalar::String("server".into()));
        field.updated_at_ms = 100;
        reconciled.unknown = vec![0xa0, 6, 99];
        parts(&mut reconciled).1.unknown = vec![0xb0, 6, 99];
        local.unknown = vec![0xa0, 6, 98];
        parts(&mut local).1.unknown = vec![0xb0, 6, 98];
        let mut projected = carry_unknown(&local, Some(&server), Some(&reconciled)).unwrap();
        assert_eq!(projected.unknown, server.unknown);
        let (unknown, field) = parts(&mut projected);
        assert_eq!(*unknown, vec![0xa8, 6, 2]);
        assert_eq!(field.unknown, vec![0xb0, 6, 3]);
        assert_eq!(field.str(), "local");
        assert_eq!(field.updated_at_ms, 7);
        assert_eq!(logical_max(&projected), Some(7));
        let fallback = carry_unknown(&local, None, Some(&reconciled)).unwrap();
        assert_eq!(fallback.unknown, reconciled.unknown);
        assert_eq!(carry_unknown(&local, None, None).unwrap(), local);
        assert_eq!(
            carry_unknown(&local, Some(&PhiEntity::default()), None),
            Err(Error::UnknownKind)
        );
    }
}

#[test]
fn settings_future_keys_and_absent_known_fields_have_explicit_preservation_rules() {
    let local = sample(Kind::Settings);
    let mut remote = sample(Kind::Settings);
    if let Some(EntityKind::Setting(e)) = &mut remote.kind {
        e.values.insert(
            "future".into(),
            SettingValue {
                value: None,
                unknown: vec![0xa0, 6, 1],
                updated_at_ms: 99,
            },
        );
    }
    let projected = carry_unknown(&local, Some(&remote), None).unwrap();
    assert_eq!(logical_max(&projected), Some(99));
    let Some(EntityKind::Setting(e)) = projected.kind else {
        panic!()
    };
    assert_eq!(e.values.len(), 2);
    assert_eq!(e.values["known"].str(), "local");
    assert_eq!(e.values["future"].unknown, vec![0xa0, 6, 1]);
    let mut local = sample(Kind::Profile);
    let mut remote = sample(Kind::Profile);
    if let Some(EntityKind::Profile(e)) = &mut local.kind {
        e.name = None;
        e.created_at_ms = i64::MAX;
    }
    assert!(logical_max(&local).is_none());
    let projected = carry_unknown(&local, Some(&remote), None).unwrap();
    let Some(EntityKind::Profile(e)) = projected.kind else {
        panic!()
    };
    assert!(e.name.is_none());
    parts(&mut remote).1.unknown = vec![0xa0, 6, 1];
    let projected = carry_unknown(&local, Some(&remote), None).unwrap();
    let Some(EntityKind::Profile(e)) = projected.kind else {
        panic!()
    };
    let name = e.name.unwrap();
    assert!(name.value.is_none());
    assert_eq!(name.updated_at_ms, 0);
    assert_eq!(name.unknown, vec![0xa0, 6, 1]);
}

#[test]
fn comparison_keeps_presence_stamps_unknown_order_and_rejects_future_encodings_or_identities() {
    let original = sample(Kind::Profile);
    let bytes = original.encode();
    let expected = comparison(&bytes, Kind::Profile, encoding(Source::Core)).unwrap();
    let mut changed = original.clone();
    parts(&mut changed).1.updated_at_ms += 1;
    assert_ne!(
        comparison(&changed.encode(), Kind::Profile, encoding(Source::Core)).unwrap(),
        expected
    );
    changed = original.clone();
    changed.unknown = vec![0xa0, 6, 1, 0xa8, 6, 2];
    let one = comparison(&changed.encode(), Kind::Profile, encoding(Source::Core)).unwrap();
    changed.unknown = vec![0xa8, 6, 2, 0xa0, 6, 1];
    assert_ne!(
        comparison(&changed.encode(), Kind::Profile, encoding(Source::Core)).unwrap(),
        one
    );
    assert_eq!(
        comparison(&bytes, Kind::Bookmark, encoding(Source::Mac)),
        Err(Error::KindMismatch)
    );
    assert_eq!(
        comparison(
            &bytes,
            Kind::Profile,
            Encoding {
                source: Source::Mac,
                version: 2
            }
        ),
        Err(Error::UnsupportedEncoding)
    );
    changed = original.clone();
    if let Some(EntityKind::Profile(e)) = &mut changed.kind {
        e.profile_uuid = "other".into();
    }
    assert_eq!(
        carry_unknown(&original, Some(&changed), None),
        Err(Error::IdentityMismatch)
    );
    let mut pin = sample(Kind::Pin);
    let other = pin.clone();
    if let Some(EntityKind::PinTab(e)) = &mut pin.kind {
        e.owner = PinOwner::Profile("owner".into());
    }
    assert_eq!(
        carry_unknown(&pin, Some(&other), None),
        Err(Error::IdentityMismatch)
    );
    let absent = PhiEntity {
        kind: Some(EntityKind::Profile(ProfileEntity::default())),
        ..Default::default()
    };
    let mut present = absent.clone();
    if let Some(EntityKind::Profile(e)) = &mut present.kind {
        e.name = Some(SettingValue::default());
    }
    assert_ne!(
        comparison(&absent.encode(), Kind::Profile, encoding(Source::Core)).unwrap(),
        comparison(&present.encode(), Kind::Profile, encoding(Source::Core)).unwrap()
    );
}

#[test]
fn every_declared_lww_field_is_observed_and_creation_fields_are_excluded() {
    // Independent field-number inventory from the pinned phi_entity.proto.
    for (kind, fields, created) in [
        (2, &[2, 3, 4, 5, 6, 7, 8, 9][..], 10),
        (3, &[2, 3, 4, 6, 7, 8, 9][..], 11),
        (4, &[4, 5, 6, 7][..], 9),
        (5, &[2, 3, 4, 5, 6][..], 7),
        (6, &[2][..], 3),
    ] {
        for field in fields {
            let bytes = [kind * 8 + 2, 5, field * 8 + 2, 3, 8, 0xd2, 9];
            let entity = PhiEntity::decode(&bytes).unwrap();
            assert_eq!(
                logical_max(&entity),
                Some(1234),
                "kind {kind}, field {field}"
            );
        }
        let bytes = [kind * 8 + 2, 2, created * 8, 99];
        assert_eq!(logical_max(&PhiEntity::decode(&bytes).unwrap()), None);
    }
    let setting = PhiEntity::decode(&hex("0a0c0a0a0a016b120508d2091001")).unwrap();
    assert_eq!(logical_max(&setting), Some(1234));
}
