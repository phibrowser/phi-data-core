use phi_core::{
    settings::{EditError, Key, legacy::HeldValue, plan_edit, presentation},
    wire::{Message, Scalar, SettingValue},
};
use presentation::{Applicability, Error};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn fixture() -> Value {
    let bytes = include_bytes!("fixtures/windows_settings.json");
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "e24a5624efe9974fb5e159655375a5b19acf6d7c986ddd12d54defa4c11f29b4"
    );
    serde_json::from_slice(bytes).unwrap()
}
fn decode(value: &Value) -> SettingValue {
    let bytes: Vec<_> = value
        .as_str()
        .unwrap()
        .as_bytes()
        .chunks_exact(2)
        .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect();
    SettingValue::decode(&bytes).unwrap()
}
fn themes() -> BTreeSet<String> {
    BTreeSet::from(["pure".into(), "known".into()])
}
fn text(value: &str) -> Scalar {
    Scalar::String(value.into())
}

#[test]
fn all_150_windows_layout_and_theme_projections_match_frozen_bodies() {
    let reference = fixture();
    assert_eq!(reference["cases"].as_array().unwrap().len(), 150);
    for case in reference["cases"].as_array().unwrap() {
        let key = Key::from_wire(case["key"].as_str().unwrap()).unwrap();
        let account = decode(&case["incoming"]);
        let saved = account.encode();
        let output = presentation::windows(
            key,
            &account,
            &text(case["initial"].as_str().unwrap()),
            &themes(),
        )
        .unwrap();
        assert_eq!(
            output.value,
            text(case["result"]["local"].as_str().unwrap()),
            "{case}"
        );
        let expected = if account
            .value
            .as_ref()
            .is_none_or(|value| !key.accepts(value))
        {
            Applicability::Unavailable
        } else if case["result"]["held"].is_null() {
            Applicability::Direct
        } else {
            Applicability::StandIn
        };
        assert_eq!(output.applicability, expected, "{case}");
        assert_eq!(account.encode(), saved);
        if expected != Applicability::Unavailable {
            assert_eq!(account.str(), case["result"]["published"].as_str().unwrap());
        }
    }
}

#[test]
fn legacy_held_reads_follow_actual_windows_local_change_cases() {
    for case in fixture()["cases"].as_array().unwrap() {
        let result = &case["result"];
        let mut hold = HeldValue {
            value: result["held"].as_str().map(str::to_owned),
            stand_in: result["stand_in"].as_str().map(str::to_owned),
        };
        assert_eq!(
            hold.read(result["after_local"].as_str().unwrap()),
            result["after_published"]
        );
        assert_eq!(hold.value.as_deref(), result["after_held"].as_str());
        assert_eq!(hold.stand_in.as_deref(), result["after_stand_in"].as_str());
    }
}

#[test]
fn an_explicit_choice_of_the_stand_in_is_an_edit_but_rendering_is_not() {
    for (key, remote, local) in [
        (Key::LayoutMode, "performance", "balanced"),
        (Key::Theme, "default", "pure"),
        (Key::Theme, "future", "known"),
    ] {
        let mut account = SettingValue::string(remote, 999);
        account.unknown = vec![0xa0, 0x06, 7];
        let bytes = account.encode();
        let presentation = presentation::windows(key, &account, &text(local), &themes()).unwrap();
        assert_eq!(presentation.value, text(local));
        assert_eq!(account.encode(), bytes);
        assert_eq!(
            plan_edit(key, &account, presentation.value),
            Ok(Some(text(local)))
        );
        assert_eq!(plan_edit(key, &account, text(remote)), Ok(None));
        assert_eq!(account.encode(), bytes);
    }
    // String signatures, unlike local title comparisons, use exact wire bytes.
    assert_eq!(
        plan_edit(Key::Theme, &SettingValue::string("é", 1), text("e\u{301}")),
        Ok(Some(text("e\u{301}")))
    );
}

#[test]
fn future_account_values_survive_and_invalid_display_inputs_are_refused() {
    let future = SettingValue {
        updated_at_ms: i64::MAX,
        unknown: vec![0xa0, 0x06, 7],
        value: None,
    };
    let bytes = future.encode();
    let display =
        presentation::windows(Key::LayoutMode, &future, &text("comfortable"), &themes()).unwrap();
    assert_eq!(display.value, text("comfortable"));
    assert_eq!(display.applicability, Applicability::Unavailable);
    assert_eq!(future.encode(), bytes);
    for key in [Key::PinScope, Key::DefaultSpaceRole] {
        assert_eq!(
            presentation::windows(key, &future, &text("profile"), &themes()),
            Err(Error::OwnerRegister)
        );
        assert_eq!(
            plan_edit(key, &future, text("profile")),
            Err(EditError::OwnerRegister)
        );
    }
    for (key, fallback) in [
        (Key::LayoutMode, "performance"),
        (Key::LayoutMode, "future"),
        (Key::Theme, "missing"),
    ] {
        assert_eq!(
            presentation::windows(key, &future, &text(fallback), &themes()),
            Err(Error::InvalidFallback)
        );
    }
    assert_eq!(
        presentation::windows(
            Key::Theme,
            &SettingValue::string("default", 1),
            &text("known"),
            &BTreeSet::from(["known".into()])
        ),
        Err(Error::MissingPureTheme)
    );
    assert_eq!(
        plan_edit(Key::LayoutMode, &future, Scalar::Bool(true)),
        Err(EditError::InvalidValue)
    );
    assert_eq!(
        plan_edit(Key::LayoutMode, &future, text("future")),
        Err(EditError::InvalidValue)
    );
}
