use phi_core::{
    pin_identity::{Key, KeyError},
    wire::PinOwner,
};

#[test]
fn pin_tuple_encoding_preserves_components_that_alias_in_native_tags() {
    // Independently serialized with Python struct.pack('>I', len(UTF8)).
    let cases = [
        ("a", PinOwner::App, "01000000016100"),
        (
            "ǅ",
            PinOwner::Profile("a\0b".into()),
            "0100000002c7850100000003610062",
        ),
        (
            "e\u{301}",
            PinOwner::Space("é".into()),
            "010000000365cc810200000002c3a9",
        ),
    ];
    for (lineage, owner, expected) in cases {
        let key = Key::new(lineage.into(), owner).unwrap();
        let bytes = key.encode();
        assert_eq!(
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            expected
        );
        assert_eq!(Key::decode(&bytes).unwrap(), key);
    }
    for (left, right) in [
        (
            Key::new("x".into(), PinOwner::Profile("same".into())).unwrap(),
            Key::new("x".into(), PinOwner::Space("same".into())).unwrap(),
        ),
        (
            Key::new("x".into(), PinOwner::App).unwrap(),
            Key::new("x".into(), PinOwner::Profile("app".into())).unwrap(),
        ),
        (
            Key::new("x:\u{301}".into(), PinOwner::Profile("y".into())).unwrap(),
            Key::new("x".into(), PinOwner::Profile("\u{301}:y".into())).unwrap(),
        ),
    ] {
        assert_eq!(left.client_tag(), right.client_tag());
        assert_ne!(left, right);
        assert_ne!(left.encode(), right.encode());
    }
    assert_ne!(
        Key::new("é".into(), PinOwner::App).unwrap(),
        Key::new("e\u{301}".into(), PinOwner::App).unwrap()
    );
}

#[test]
fn invalid_pin_tuple_encodings_are_never_reinterpreted_as_legacy_keys() {
    let valid = Key::new("abc".into(), PinOwner::Space("owner".into()))
        .unwrap()
        .encode();
    for end in 0..valid.len() {
        assert!(Key::decode(&valid[..end]).is_err());
    }
    for bytes in [
        b"abc:owner".to_vec(),
        vec![1, 0, 0, 0, 0, 0],
        vec![1, 0, 0, 0, 1, 255, 0],
        vec![1, 0, 0, 0, 1, b'a', 3],
        vec![1, 0, 0, 0, 1, b'a', 1, 0, 0, 0, 0],
    ] {
        assert!(Key::decode(&bytes).is_err());
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    assert_eq!(Key::decode(&trailing), Err(KeyError::Malformed));
    let mut future = valid;
    future[0] = 2;
    assert_eq!(Key::decode(&future), Err(KeyError::Version));
    assert_eq!(
        Key::decode(&vec![0; phi_core::wire::MAX_MESSAGE_BYTES + 1]),
        Err(KeyError::TooLarge)
    );
    assert_eq!(Key::new(String::new(), PinOwner::App), Err(KeyError::Empty));
}
