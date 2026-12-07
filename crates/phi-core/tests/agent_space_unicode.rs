use phi_core::{
    merge,
    wire::{SettingValue, SpaceEntity},
};

fn space(name: &str, color: &str) -> SpaceEntity {
    SpaceEntity {
        name: Some(SettingValue::string(name, 1)),
        icon_name: Some(SettingValue::string("emoji:1F916", 1)),
        color_hex: Some(SettingValue::string(color, 1)),
        ..Default::default()
    }
}

#[test]
fn mac_number_graphemes_preserve_agent_space_classification() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/agent_space_unicode.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        assert_eq!(
            merge::space_refuses(&space(name, "#8E8E93")),
            case["ephemeral"].as_bool().unwrap(),
            "{name:?}"
        );
        assert_eq!(
            merge::space_refuses(&space(name, "#5856D6")),
            case["persistent"].as_bool().unwrap(),
            "{name:?}"
        );
    }
}

#[test]
fn all_unicode_scalars_match_the_frozen_mac_predicate_without_os_unicode_drift() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/agent_space_unicode.json")).unwrap();
    let expected: std::collections::BTreeSet<_> = fixture["number_scalars"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_u64().unwrap() as u32)
        .collect();
    let mut entity = space("", "#8E8E93");
    for value in 0..=0x10ffff {
        let Some(character) = char::from_u32(value) else {
            continue;
        };
        entity.name = Some(SettingValue::string(format!("R{character}"), 1));
        assert_eq!(
            merge::space_refuses(&entity),
            expected.contains(&value),
            "U+{value:04X}"
        );
    }
    let mut ordinary = space("R١٢", "#8E8E93");
    ordinary.icon_name = Some(SettingValue::string("ordinary", 1));
    assert!(!merge::space_refuses(&ordinary));
    assert!(!merge::space_refuses(&space("R١٢", "#other")));
}
