use phi_core::{
    local_intent::{Field, Intents},
    pin_identity::{Key, Seed, projection::*},
    rank::StoredRank,
    wire::*,
};

fn seed(pin: PinTabEntity) -> Seed {
    Seed::new(
        PhiEntity {
            kind: Some(EntityKind::PinTab(pin)),
            unknown: vec![0x78, 4],
        }
        .encode(),
    )
    .unwrap()
}
fn baseline() -> Seed {
    seed(PinTabEntity {
        pin_uuid: "pin-ǅ".into(),
        owner: PinOwner::App,
        title: Some(SettingValue::string("old", 10)),
        url: Some(SettingValue::string("https://pin.test/", 20)),
        rank: Some(SettingValue::string("V", 30)),
        split_partner_uuid: Some(SettingValue::string("", 40)),
        source: 3,
        created_at_ms: 50,
        split_pane_uuids: None,
        split_layout: None,
        unknown: vec![0x78, 5],
    })
}
fn pin(seed: &Seed) -> &PinTabEntity {
    let Some(EntityKind::PinTab(p)) = &seed.entity().kind else {
        panic!()
    };
    p
}
fn local<'a>(intents: &'a Intents, rank: &'a StoredRank) -> Local<'a> {
    Local {
        title: "old",
        url: "https://pin.test/",
        partner: Partner::Resolved(None),
        rank,
        source: 1,
        created_at_ms: 60,
        intents,
        panes: &[],
        layout: None,
    }
}

#[test]
fn physical_partner_resolution_keeps_legacy_spelling_and_stamp_without_a_new_edit() {
    for (saved, current) in [
        ("PARTNER", "partner"),
        ("é", "e\u{301}"),
        ("e\u{301}", "é"),
        ("ǅ", "ǆ"),
    ] {
        for explicit in [false, true] {
            let mut entity = pin(&baseline()).clone();
            entity.split_partner_uuid = Some(SettingValue::string(saved, 70));
            entity.split_partner_uuid.as_mut().unwrap().unknown = vec![0x78, 42];
            let base = seed(entity);
            let rank = StoredRank::new("V".into(), 30).unwrap();
            let mut intent = Intents::default();
            if explicit {
                intent
                    .edit(
                        Field::SplitPartner,
                        saved.into(),
                        71,
                        pin(&base).split_partner_uuid.as_ref(),
                    )
                    .unwrap();
            }
            let partner = Key::new(current.into(), PinOwner::App).unwrap();
            let mut l = local(&intent, &rank);
            l.partner = Partner::Resolved(Some(&partner));
            let projected = project(base.key(), l, Some(&base), None).unwrap();
            assert_eq!(
                pin(&projected).split_partner_uuid,
                intent
                    .get(Field::SplitPartner)
                    .cloned()
                    .or_else(|| pin(&base).split_partner_uuid.clone())
            );
            assert_eq!(
                pin(&projected).split_partner_uuid.as_ref().unwrap().str(),
                saved
            );
        }
    }
}

#[test]
fn projection_keeps_independent_accepted_stamps_and_latest_unknowns_without_a_clock() {
    let base = baseline();
    let mut remote = pin(&base).clone();
    remote.title.as_mut().unwrap().unknown = vec![0x78, 99];
    remote.url.as_mut().unwrap().unknown = vec![0x78, 98];
    remote.unknown = vec![0x78, 97];
    let server = seed(remote);
    let rank = StoredRank::new("W".into(), 101).unwrap();
    let mut intents = Intents::default();
    intents
        .edit(Field::Title, "edited".into(), 100, None)
        .unwrap();
    let mut input = local(&intents, &rank);
    input.title = "edited";
    let projected = project(base.key(), input, Some(&base), Some(&server)).unwrap();
    let p = pin(&projected);
    assert_eq!(
        (
            p.title.as_ref().unwrap().str(),
            p.title.as_ref().unwrap().updated_at_ms
        ),
        ("edited", 100)
    );
    assert_eq!(p.title.as_ref().unwrap().unknown, vec![0x78, 99]);
    assert_eq!(p.url.as_ref().unwrap().updated_at_ms, 20);
    assert_eq!(p.url.as_ref().unwrap().unknown, vec![0x78, 98]);
    assert_eq!(p.rank.as_ref().unwrap().updated_at_ms, 101);
    assert_eq!(p.split_partner_uuid.as_ref().unwrap().updated_at_ms, 40);
    assert_eq!((p.source, p.created_at_ms), (3, 50));
    assert_eq!(p.unknown, vec![0x78, 97]);
    assert_eq!(projected.entity().unknown, server.entity().unknown);
    assert_eq!(base, baseline());
}

#[test]
fn creation_requires_attributed_intent_and_explicit_unlink_is_not_a_missing_partner() {
    let base = baseline();
    let rank = StoredRank::new("V".into(), 0).unwrap();
    let mut intents = Intents::default();
    assert_eq!(
        project(base.key(), local(&intents, &rank), None, None),
        Err(Error::MissingIntent)
    );
    for (field, value, stamp) in [
        (Field::Title, "old", 51),
        (Field::Url, "https://pin.test/", 52),
        (Field::SplitPartner, "", 53),
    ] {
        intents.edit(field, value.into(), stamp, None).unwrap();
    }
    let created = project(base.key(), local(&intents, &rank), None, None).unwrap();
    assert_eq!(pin(&created).rank.as_ref().unwrap().updated_at_ms, 0);
    assert_eq!(
        pin(&created)
            .split_partner_uuid
            .as_ref()
            .unwrap()
            .updated_at_ms,
        53
    );
    let mut paired = pin(&base).clone();
    paired.split_partner_uuid = Some(SettingValue::string("partner", 40));
    let paired = seed(paired);
    let empty = Intents::default();
    let mut input = local(&empty, &rank);
    input.partner = Partner::AwaitingLocal;
    assert_eq!(
        pin(&project(paired.key(), input, Some(&paired), None).unwrap()).split_partner_uuid,
        pin(&paired).split_partner_uuid
    );
    assert_eq!(
        project(paired.key(), local(&empty, &rank), Some(&paired), None),
        Err(Error::MissingIntent)
    );
    let unlinked = project(paired.key(), local(&intents, &rank), Some(&paired), None).unwrap();
    assert_eq!(
        pin(&unlinked).split_partner_uuid.as_ref().unwrap().str(),
        ""
    );
    let mut input = local(&intents, &rank);
    input.partner = Partner::AwaitingLocal;
    assert_eq!(
        project(paired.key(), input, Some(&paired), None),
        Err(Error::InvalidPartner)
    );
}

#[test]
fn exact_identity_scalar_and_local_intent_guards_do_not_infer_repairs() {
    let base = baseline();
    let rank = StoredRank::new("V".into(), 30).unwrap();
    let empty = Intents::default();
    for key in [
        Key::new("pin-ǆ".into(), PinOwner::App).unwrap(),
        Key::new("pin-ǅ".into(), PinOwner::Profile("app".into())).unwrap(),
    ] {
        assert_eq!(
            project(&key, local(&empty, &rank), Some(&base), None),
            Err(Error::Identity)
        );
    }
    let mut input = local(&empty, &rank);
    input.title = "unattributed edit";
    assert_eq!(
        project(base.key(), input, Some(&base), None),
        Err(Error::MissingIntent)
    );
    for (field, value) in [
        (Field::Title, "wrong"),
        (Field::SecondaryUrl, "foreign intent"),
    ] {
        let mut intent = Intents::default();
        intent.edit(field, value.into(), 100, None).unwrap();
        assert_eq!(
            project(base.key(), local(&intent, &rank), Some(&base), None),
            Err(Error::InconsistentIntent)
        );
    }
    for partner in [
        base.key().clone(),
        Key::new("pin-ǆ".into(), PinOwner::App).unwrap(),
        Key::new("other".into(), PinOwner::Space("app".into())).unwrap(),
    ] {
        let mut input = local(&empty, &rank);
        input.partner = Partner::Resolved(Some(&partner));
        assert_eq!(
            project(base.key(), input, Some(&base), None),
            Err(Error::InvalidPartner)
        );
    }
    let mut bad = pin(&base).clone();
    bad.title.as_mut().unwrap().value = Some(Scalar::Bool(true));
    assert_eq!(
        merge_arrival(&base, &seed(bad)),
        Err(Error::UnsupportedValue)
    );
    let mut smuggled = rank.as_wire().clone();
    smuggled.unknown = SettingValue::string("z", 999).encode();
    let bad_rank = StoredRank::from_wire(smuggled);
    // No carrier to discard the forged rank unknowns.
    let mut intent = Intents::default();
    for (field, value) in [
        (Field::Title, "old"),
        (Field::Url, "https://pin.test/"),
        (Field::SplitPartner, ""),
    ] {
        intent.edit(field, value.into(), 100, None).unwrap();
    }
    assert_eq!(
        project(base.key(), local(&intent, &bad_rank), None, None),
        Err(Error::Encoding)
    );
}

#[test]
fn merge_retains_exact_server_bytes_and_new_carriers_when_local_fields_win() {
    let base = baseline();
    let mut local = pin(&base).clone();
    local.title = Some(SettingValue::string("local", i64::MAX));
    local.title.as_mut().unwrap().unknown = vec![0x78, 1];
    let mut remote = pin(&base).clone();
    remote.title.as_mut().unwrap().unknown = vec![0x78, 9];
    remote.url = Some(SettingValue::string("https://remote.test/", 100));
    let remote = seed(remote);
    // A valid, nonminimal unknown varint is retained exactly in the server seed.
    let mut raw = remote.payload().to_vec();
    raw.extend([0x80, 0x06, 0x81, 0x00]);
    let remote = Seed::new(raw.clone()).unwrap();
    let merged = merge_arrival(&seed(local), &remote).unwrap();
    assert_eq!(merged.server.payload(), raw);
    assert_eq!(merged.high_water, i64::MAX);
    assert!(merged.owes_publication);
    assert_eq!(
        pin(&merged.reconciled).title.as_ref().unwrap().str(),
        "local"
    );
    assert_eq!(
        pin(&merged.reconciled).title.as_ref().unwrap().unknown,
        vec![0x78, 9]
    );
    assert_eq!(
        pin(&merged.reconciled).url.as_ref().unwrap().str(),
        "https://remote.test/"
    );
    assert_eq!(merged.reconciled.entity().unknown, remote.entity().unknown);
    assert_eq!(merge_arrival(&merged.reconciled, &remote).unwrap(), merged);
    // Serialization order alone does not create publication work.
    assert!(!merge_arrival(&remote, &remote).unwrap().owes_publication);
}

#[test]
fn admitted_native_merge_vectors_preserve_known_values_stamps_and_remote_extensions() {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/vectors/pins_merge.json"
    ))
    .unwrap();
    let hex = |s: &str| {
        s.as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect::<Vec<_>>()
    };
    let mut admitted = 0;
    for (index, case) in fixtures["cases"].as_array().unwrap().iter().enumerate() {
        let local = seed(PinTabEntity::decode(&hex(case["local"].as_str().unwrap())).unwrap());
        let remote = seed(PinTabEntity::decode(&hex(case["remote"].as_str().unwrap())).unwrap());
        // The native merge oracle deliberately includes refused ranks. They
        // remain covered by the legacy primitive, not admitted as live rows.
        if !phi_core::rank::is_legal(value(&pin(&local).rank).str())
            || !phi_core::rank::is_legal(value(&pin(&remote).rank).str())
        {
            continue;
        }
        let merged = merge_arrival(&local, &remote).unwrap();
        assert_eq!(
            pin(&merged.reconciled).encode(),
            hex(case["merged"].as_str().unwrap()),
            "native case {index}"
        );
        admitted += 1;
    }
    assert_eq!(admitted, 473);
}

#[test]
fn individually_valid_intent_and_carrier_cannot_produce_an_oversized_payload() {
    let mut base = pin(&baseline()).clone();
    // Independent valid length-delimited unknown field 100, half the wire cap.
    let size = MAX_MESSAGE_BYTES / 2;
    base.unknown = vec![0xa2, 0x06];
    let mut length = size;
    while length >= 128 {
        base.unknown.push((length as u8 & 127) | 128);
        length >>= 7;
    }
    base.unknown.push(length as u8);
    base.unknown.resize(base.unknown.len() + size, b'x');
    let baseline = seed(base);
    let title = "y".repeat(size);
    let rank = StoredRank::new("V".into(), 30).unwrap();
    let mut intents = Intents::default();
    intents
        .edit(Field::Title, title.clone(), 100, None)
        .unwrap();
    let mut input = local(&intents, &rank);
    input.title = &title;
    assert_eq!(
        project(baseline.key(), input, Some(&baseline), None),
        Err(Error::Encoding)
    );
    assert_eq!(pin(&baseline).title.as_ref().unwrap().str(), "old");
}
