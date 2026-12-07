use phi_core::{
    pin_identity as pin,
    wire::{PinOwner, PinTabEntity},
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/pin_identity.json")).unwrap()
}

#[test]
fn identity_predicates_and_lowering_match_all_native_scalars_and_grapheme_cases() {
    let f = fixture();
    let rejected: BTreeSet<_> = f["invalid_pin_scalars"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();
    let account: BTreeSet<_> = f["invalid_account_scalars"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();
    let lower: BTreeMap<_, _> = f["lower_mappings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["scalar"].as_u64().unwrap() as u32,
                v["lower"].as_str().unwrap(),
            )
        })
        .collect();
    for cp in 0..=0x10ffff {
        if let Some(c) = char::from_u32(cp) {
            let input = c.to_string();
            assert_eq!(
                pin::accepts_lineage(&input),
                !rejected.contains(&cp),
                "U+{cp:x}"
            );
            assert_eq!(
                pin::accepts_owned_id(&input),
                !account.contains(&cp),
                "U+{cp:x}"
            );
            assert_eq!(
                pin::local_lineage_key(&input),
                lower.get(&cp).copied().unwrap_or(&input),
                "U+{cp:x}"
            );
        }
    }
    for case in f["strings"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        assert_eq!(
            pin::accepts_lineage(input),
            case["pin"].as_bool().unwrap(),
            "{input:?}"
        );
        assert_eq!(
            pin::accepts_owned_id(input),
            case["bookmark"].as_bool().unwrap(),
            "{input:?}"
        );
        assert_eq!(case["bookmark"], case["rule"]);
        assert_eq!(pin::local_lineage_key(input), case["lower"], "{input:?}");
    }
    assert!(pin::accepts_lineage("old-guid"));
    assert!(pin::accepts_lineage("ǅ")); // Native Character predicate admits titlecase.
    assert_ne!(pin::local_lineage_key("ǅ"), "ǅ"); // Never normalize incoming keys.
    assert!(pin::accepts_lineage("x:\u{301}")); // Native colon-Character limitation.
    assert!(!pin::accepts_lineage("x:"));
}

#[test]
fn identity_and_tag_hash_preserve_raw_wire_owner_and_lineage_bytes() {
    let f = fixture();
    for case in f["identities"].as_array().unwrap() {
        let owner = case["owner"].as_str().unwrap().to_owned();
        let owner = match case["owner_kind"].as_str().unwrap() {
            "app" => PinOwner::App,
            "space" => PinOwner::Space(owner),
            "profile" => PinOwner::Profile(owner),
            _ => panic!(),
        };
        let entity = PinTabEntity {
            pin_uuid: case["lineage"].as_str().unwrap().into(),
            owner,
            ..Default::default()
        };
        assert_eq!(pin::wire_identity(&entity), case["identity"]);
        let tag = pin::client_tag(&entity);
        assert_eq!(tag, case["tag"]);
        assert_eq!(phi_core::merge::client_tag_hash(&tag), case["hash"]);
    }
    let mut entity = PinTabEntity {
        pin_uuid: "lineage".into(),
        owner: PinOwner::Space("same".into()),
        ..Default::default()
    };
    let key = pin::wire_identity(&entity);
    entity.owner = PinOwner::Profile("same".into());
    assert_eq!(pin::wire_identity(&entity), key); // Owner kind is absent from the tag.
    entity.pin_uuid = "é".into();
    let nfc = pin::client_tag(&entity);
    entity.pin_uuid = "e\u{301}".into();
    assert_ne!(pin::client_tag(&entity), nfc);
    entity.pin_uuid = "x:\u{301}".into();
    entity.owner = PinOwner::Space("y".into());
    let tag = pin::client_tag(&entity);
    assert!(pin::accepts_lineage(&entity.pin_uuid));
    entity.pin_uuid = "x".into();
    entity.owner = PinOwner::Space("\u{301}:y".into());
    assert!(pin::accepts_lineage(&entity.pin_uuid));
    assert_eq!(pin::client_tag(&entity), tag); // Construction alone is not association proof.
}

#[test]
fn variant_derivation_preserves_frozen_sha1_bytes_without_uuid_bit_rewriting() {
    let f = fixture();
    for case in f["derived"].as_array().unwrap() {
        let ordinal = case["ordinal"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            pin::derived_lineage(case["lineage"].as_str().unwrap(), ordinal)
                .as_str()
                .to_owned(),
            case["derived"]
        );
    }
    assert_ne!(
        pin::derived_lineage("old-guid", 0),
        pin::derived_lineage("old-guid", 1)
    );
    assert_ne!(
        pin::derived_lineage("é", 0),
        pin::derived_lineage("e\u{301}", 0)
    );
}

#[test]
fn conflict_comparison_preserves_exact_keys_and_opaque_owner_case() {
    let key = |lineage: &str, owner: PinOwner| pin::Key::new(lineage.into(), owner).unwrap();
    let left = key("ǅ", PinOwner::Profile("é".into()));
    let right = key("ǆ", PinOwner::Space("e\u{301}".into()));
    let retained = (left.encode(), right.encode());
    assert_ne!(left, right);
    assert!(pin::conflicts(&left, &right));
    assert!(pin::conflicts(&right, &left));
    assert_eq!((left.encode(), right.encode()), retained);
    for (a, b) in [
        (
            key("x", PinOwner::Profile("Owner".into())),
            key("x", PinOwner::Profile("owner".into())),
        ),
        (
            key("x", PinOwner::Profile("first".into())),
            key("x", PinOwner::Space("second".into())),
        ),
        (key("①", PinOwner::App), key("1", PinOwner::App)),
        (key("x\u{fe0f}", PinOwner::App), key("x", PinOwner::App)),
    ] {
        assert!(!pin::conflicts(&a, &b));
        assert!(!pin::conflicts(&b, &a));
    }
    // The native colon-Character guard accepts this lineage. Preserve the
    // different tuple boundaries even though the concatenated tags collide.
    let a = key("a:\u{301}b", PinOwner::Profile("x".into()));
    let b = key("a", PinOwner::Space("\u{301}b:x".into()));
    assert!(pin::accepts_lineage(a.lineage()));
    assert_ne!(a, b);
    assert_eq!(a.client_tag(), b.client_tag());
    assert!(pin::conflicts(&a, &b));
}
