use phi_core::{
    ids::StoreRevision,
    local_intent::{Error, Field, Intents},
    wire::{Message, Scalar, SettingValue},
};

fn raw(field: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![1, 1, field];
    bytes.extend((value.len() as u32).to_be_bytes());
    bytes.extend(value);
    bytes
}
#[test]
fn independent_format_vectors_preserve_values_stamps_presence_and_unknowns() {
    // Independent Python struct/protobuf framing: title="x", stamp=1123,
    // unknown field 15=9; empty split partner at i64::MAX remains explicit.
    let vectors: &[(&[u8], Field, &str, i64)] = &[
        (
            &[1, 1, 1, 0, 0, 0, 8, 8, 0xe3, 8, 0x1a, 1, b'x', 0x78, 9],
            Field::Title,
            "x",
            1123,
        ),
        (
            &[
                1, 1, 5, 0, 0, 0, 12, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
                0x1a, 0,
            ],
            Field::SplitPartner,
            "",
            i64::MAX,
        ),
    ];
    for &(bytes, field, text, stamp) in vectors {
        let values = Intents::decode(bytes).unwrap();
        assert_eq!(
            values.get(field).unwrap().value,
            Some(Scalar::String(text.into()))
        );
        assert_eq!(values.max_stamp(), Some(stamp));
        assert_eq!(values.encode().unwrap(), bytes);
    }
    assert!(Intents::decode(&[1, 0]).unwrap().is_empty());
}
#[test]
fn independent_edits_and_late_acknowledgements_cannot_restamp_or_erase_other_intent() {
    let carrier = SettingValue {
        unknown: vec![0x78, 9],
        ..SettingValue::string("old", 10)
    };
    let mut values = Intents::default();
    values
        .edit(Field::Url, "url-one".into(), 20, Some(&carrier))
        .unwrap();
    let sent = values.get(Field::Url).unwrap().clone();
    values
        .edit(Field::Title, "title-one".into(), 30, None)
        .unwrap();
    assert_eq!(values.get(Field::Url), Some(&sent));
    values.edit(Field::Url, "url-two".into(), 40, None).unwrap();
    assert_eq!(values.get(Field::Url).unwrap().unknown, carrier.unknown);
    assert!(!values.acknowledge(
        Field::Url,
        &sent,
        StoreRevision::new(1).unwrap(),
        StoreRevision::new(2).unwrap()
    ));
    values.edit(Field::Url, "url-one".into(), 50, None).unwrap();
    assert!(!values.acknowledge(
        Field::Url,
        &sent,
        StoreRevision::new(1).unwrap(),
        StoreRevision::new(2).unwrap()
    ));
    let title = values.get(Field::Title).unwrap().clone();
    assert!(values.acknowledge(
        Field::Title,
        &title,
        StoreRevision::new(4).unwrap(),
        StoreRevision::new(4).unwrap()
    ));
    assert_eq!(values.max_stamp(), Some(50));
    assert!(values.get(Field::Url).is_some());
    assert!(!values.acknowledge(
        Field::Title,
        &title,
        StoreRevision::new(4).unwrap(),
        StoreRevision::new(4).unwrap()
    ));
    let carrier = SettingValue {
        unknown: vec![0x78, 8],
        ..SettingValue::string("new-peer", 60)
    };
    values
        .edit(Field::Url, "again".into(), 61, Some(&carrier))
        .unwrap();
    assert_eq!(values.get(Field::Url).unwrap().unknown, carrier.unknown);
    let saved = values.clone();
    for stamp in [1, 60, 61] {
        assert!(
            values
                .edit(Field::Url, "old-clock".into(), stamp, None)
                .is_err()
        );
        assert_eq!(values, saved);
    }
    values
        .edit(Field::Url, "ceiling".into(), i64::MAX, None)
        .unwrap();
    let at_ceiling = values.get(Field::Url).unwrap().clone();
    values
        .edit(Field::Url, "saturated".into(), i64::MAX, None)
        .unwrap();
    values
        .edit(Field::Url, "ceiling".into(), i64::MAX, None)
        .unwrap();
    assert_eq!(values.get(Field::Url), Some(&at_ceiling));
    assert!(!values.acknowledge(
        Field::Url,
        &at_ceiling,
        StoreRevision::new(5).unwrap(),
        StoreRevision::new(7).unwrap()
    ));
}
#[test]
fn malformed_future_duplicate_ambiguous_and_unstamped_records_are_refused_atomically() {
    let valid = raw(1, &SettingValue::string("a", 1).encode());
    for end in 0..valid.len() {
        assert!(Intents::decode(&valid[..end]).is_err());
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    assert_eq!(Intents::decode(&trailing), Err(Error::Malformed));
    let mut duplicate = valid.clone();
    duplicate[1] = 2;
    duplicate.extend(&valid[2..]);
    assert_eq!(Intents::decode(&duplicate), Err(Error::Malformed));
    assert_eq!(Intents::decode(&[2, 0]), Err(Error::Version));
    assert_eq!(Intents::decode(&[1, 8]), Err(Error::Field));
    for field in [0, 8, 255] {
        assert_eq!(
            Intents::decode(&raw(field, &[8, 1, 0x1a, 0])),
            Err(Error::Field)
        );
    }
    for value in [
        SettingValue::string("a", 0),
        SettingValue::string("a", -1),
        SettingValue {
            updated_at_ms: 1,
            value: Some(Scalar::Int(3)),
            unknown: vec![],
        },
        SettingValue {
            updated_at_ms: 1,
            value: None,
            unknown: vec![0x78, 1],
        },
    ] {
        assert!(Intents::decode(&raw(1, &value.encode())).is_err());
    }
    assert!(
        Intents::decode(&raw(1, &[0x1a, 1, b'a', 8, 1])).is_err(),
        "noncanonical known order"
    );
    let mut values = Intents::default();
    values.edit(Field::Title, "old".into(), 1, None).unwrap();
    let before = values.clone();
    assert_eq!(
        values.edit(Field::Title, "new".into(), 0, None),
        Err(Error::InvalidValue)
    );
    assert_eq!(values, before);
    let carrier = SettingValue {
        unknown: vec![0x1a, 1, b'x'],
        ..Default::default()
    };
    assert_eq!(
        values.edit(Field::Url, "new".into(), 2, Some(&carrier)),
        Err(Error::InvalidValue)
    );
    assert_eq!(values, before);
    let large = vec![0; phi_core::wire::MAX_MESSAGE_BYTES + 1];
    assert_eq!(Intents::decode(&large), Err(Error::TooLarge));
}
