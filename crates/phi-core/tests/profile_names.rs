use phi_core::{
    sync::profile_names::{self, Error},
    wire::{Message, ProfileEntity, SettingValue},
};
use std::collections::BTreeMap;
use unicode_normalization::UnicodeNormalization;

fn profile(id: &str, name: &str, stamp: i64) -> ProfileEntity {
    ProfileEntity {
        profile_uuid: id.into(),
        name: Some(SettingValue::string(name, stamp)),
        ..Default::default()
    }
}
#[test]
fn every_frozen_native_account_name_case_matches_and_input_order_is_irrelevant() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-profile-names.json"
    ))
    .unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1025);
    for case in cases {
        let mut profiles: Vec<_> = case["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|hex| {
                let hex = hex.as_str().unwrap();
                let bytes: Vec<_> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                ProfileEntity::decode(&bytes).unwrap()
            })
            .collect();
        let result = profile_names::converge(&profiles).unwrap();
        let normalized: BTreeMap<_, _> = result
            .iter()
            .map(|(id, name)| (id.as_str().to_owned(), name.nfc().collect::<String>()))
            .collect();
        let expected: BTreeMap<String, String> =
            serde_json::from_value(case["renames"].clone()).unwrap();
        assert_eq!(normalized, expected);
        profiles.reverse();
        assert_eq!(profile_names::converge(&profiles).unwrap(), result);
        // Applying just these proposals removes all collisions on the next pass.
        for p in &mut profiles {
            if let Some(name) = result
                .iter()
                .find(|(id, _)| id.as_str() == p.profile_uuid)
                .map(|(_, name)| name)
            {
                p.name = Some(SettingValue::string(name, i64::MAX));
            }
        }
        assert!(profile_names::converge(&profiles).unwrap().is_empty());
    }
}

#[test]
fn canonical_names_share_a_group_but_prefix_and_physical_id_bytes_survive() {
    let input = [
        profile("b", "é", 10),
        profile("a", "e\u{301}", 0),
        profile("c", "é (2)", 0),
        profile("d", "É", 0),
    ];
    let names = profile_names::converge(&input).unwrap();
    assert_eq!(names.len(), 1);
    assert_eq!(names.iter().next().unwrap().0.as_str(), "b");
    assert_eq!(names.iter().next().unwrap().1, "e\u{301} (3)");
    assert_eq!(input[0].name.as_ref().unwrap().str(), "é");
    assert_eq!(input[1].name.as_ref().unwrap().str(), "e\u{301}");
}

#[test]
fn ambiguous_identity_and_resource_bounds_refuse_without_partial_proposals() {
    for (input, error) in [
        (vec![profile("", "n", 0)], Error::InvalidIdentity),
        (
            vec![profile("a", "n", 0), profile("a", "n", 1)],
            Error::DuplicateIdentity,
        ),
        (
            vec![profile("é", "n", 0), profile("e\u{301}", "n", 1)],
            Error::CanonicalIdentityAlias,
        ),
        (
            vec![profile(
                "a",
                &"a".repeat(profile_names::MAX_NAME_BYTES + 1),
                0,
            )],
            Error::Limit,
        ),
        (
            vec![
                profile("a", &"a".repeat(profile_names::MAX_NAME_BYTES), 0),
                profile("b", &"a".repeat(profile_names::MAX_NAME_BYTES), 1),
            ],
            Error::Limit,
        ),
    ] {
        assert_eq!(profile_names::converge(&input), Err(error));
    }
}
