use phi_core::ids::*;

#[test]
fn bookmark_proposals_match_independent_sha256_vectors_and_separate_allocation_domains() {
    // Python hashlib over domain + store[16] + operation[16] + u64 big-endian,
    // followed by explicit UUID v8/variant bits. No Rust-derived expectations.
    for (store, op, ordinal, expected) in [
        (2, 3, 0, "c443c977-ddb0-8809-8658-347644d90f50"),
        (2, 3, 1, "672b334b-28a4-86ed-833c-d1ff8c5d7325"),
        (4, 3, 0, "aa7f34c8-9295-8318-90ee-26f94ffeffa6"),
        (2, 5, 0, "a3dff83a-81c2-84ad-8b31-6d68db984a8e"),
        (2, 3, u64::MAX, "a63165f5-2a7f-8652-bd29-9375b5f3b10c"),
    ] {
        let s = StoreId::from_bytes([store; 16]);
        let o = OperationId::from_bytes([op; 16]);
        let id = generate_bookmark_uuid(s, o, ordinal);
        assert_eq!(id.as_str(), expected);
        assert_ne!(id.as_str(), generate_space_uuid(s, o, ordinal).as_str());
        assert_ne!(
            id.as_str(),
            generate_local_tab_id(s, o, ordinal).as_str().to_lowercase()
        );
        assert_ne!(id.as_str(), generate_pin_lineage(s, o, ordinal).as_str());
    }
}

#[test]
fn local_id_preserves_utf8_nul_and_uuid_like_strings_without_reinterpretation() {
    for raw in [
        "Default",
        "profile\0tail",
        "é",
        "e\u{301}",
        "00000000-0000-0000-0000-000000000000",
    ] {
        assert_eq!(LocalProfileId::new(raw.into()).unwrap().as_str(), raw);
        assert_eq!(LocalTabId::new(raw.into()).unwrap().as_str(), raw);
    }
    assert!(LocalProfileId::new(String::new()).is_err());
    assert_ne!(
        LocalProfileId::new("é".into()).unwrap(),
        LocalProfileId::new("e\u{301}".into()).unwrap()
    );
}

#[test]
fn uuid_ids_accept_exact_hex_shape_and_render_wire_case_explicitly() {
    let expected = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    for input in [
        "00112233-4455-6677-8899-aabbccddeeff",
        "00112233-4455-6677-8899-AABBCCDDEEFF",
    ] {
        let id = StoreId::parse(input).unwrap();
        assert_eq!(id.as_bytes(), &expected);
        assert_eq!(id.to_lowercase(), "00112233-4455-6677-8899-aabbccddeeff");
        assert_eq!(id.to_uppercase(), "00112233-4455-6677-8899-AABBCCDDEEFF");
    }
    for input in [
        "",
        "00112233445566778899aabbccddeeff",
        "{00112233-4455-6677-8899-aabbccddeeff}",
        "00112233-4455-6677-8899-aabbccddeefg",
        "00112233_4455-6677-8899-aabbccddeeff",
        "00112233-4455-6677-8899-aabbccddeeff\0",
    ] {
        assert!(StoreId::parse(input).is_err(), "{input:?}");
    }
}

#[test]
fn account_identity_names_preserve_exact_utf8_without_uuid_or_case_reinterpretation() {
    for raw in [
        "old-guid",
        "1234567890abcdef",
        "a\0b",
        "é",
        "e\u{301}",
        "ǅ",
        "ABC",
        "x:\u{301}",
    ] {
        let id = BookmarkUuid::new(raw.into()).unwrap();
        assert_eq!(id.as_str(), raw);
        assert_eq!(id.as_bytes(), raw.as_bytes());
        assert_eq!(BookmarkUuid::from_utf8(id.as_bytes()).unwrap(), id);
        assert_eq!(PinLineage::new(raw.into()).unwrap().as_str(), raw);
    }
    assert!(BookmarkUuid::new(String::new()).is_err());
    assert!(BookmarkUuid::from_utf8(&[0xff]).is_err());
    assert_ne!(
        BookmarkUuid::new("é".into()).unwrap(),
        BookmarkUuid::new("e\u{301}".into()).unwrap()
    );
    assert_ne!(
        PinLineage::new("ABC".into()).unwrap(),
        PinLineage::new("abc".into()).unwrap()
    );
    let generated = BookmarkUuid::from_uuid_bytes([0xab; 16]);
    assert_eq!(generated.as_str(), "abababab-abab-abab-abab-abababababab");
    assert_eq!(generated.as_bytes().len(), 36);
}

#[test]
fn revision_and_generation_cannot_wrap_or_accept_negative_values() {
    assert!(StoreRevision::new(-1).is_err());
    assert!(Generation::new(-1).is_err());
    assert_eq!(StoreRevision::new(0).unwrap().next().unwrap().get(), 1);
    assert!(StoreRevision::new(i64::MAX).unwrap().next().is_err());
    assert!(Generation::new(i64::MAX).unwrap().next().is_err());
    assert_eq!(EditStamp::new(i64::MIN).get(), i64::MIN);
}
