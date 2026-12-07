use phi_core::{legacy_stamp::*, timestamp::LocalTimestamp, wire::*};
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect()
}
fn date(value: &serde_json::Value) -> Option<LocalTimestamp> {
    value.as_str().map(|s| {
        LocalTimestamp::from_apple_reference_bits(u64::from_str_radix(s, 16).unwrap()).unwrap()
    })
}
#[test]
fn pinned_swift_owned_builders_preserve_presence_fields_stamps_and_non_lww_values() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/owned_stamp.json")).unwrap();
    for (index, case) in fixture["cases"].as_array().unwrap().iter().enumerate() {
        let projected = hex(case["projected"].as_str().unwrap());
        let baseline = case["baseline"].as_str().map(hex);
        let dates = OwnedDates {
            created: date(&case["created"]).unwrap(),
            content: date(&case["content"]),
        };
        let context = Clock {
            now: case["now"].as_str().unwrap().parse().unwrap(),
            high_water: case["high"].as_str().unwrap().parse().unwrap(),
            wall_offset: case["offset"].as_str().unwrap().parse().unwrap(),
        };
        let rank = case["rank"].as_str().unwrap();
        let location = date(&case["location"]);
        let actual = match case["kind"].as_str().unwrap() {
            "bookmark" => bookmark(
                &BookmarkEntity::decode(&projected).unwrap(),
                baseline
                    .as_deref()
                    .map(BookmarkEntity::decode)
                    .transpose()
                    .unwrap()
                    .as_ref(),
                dates,
                location,
                rank,
                context,
            )
            .unwrap()
            .encode(),
            "pin" => pin(
                &PinTabEntity::decode(&projected).unwrap(),
                baseline
                    .as_deref()
                    .map(PinTabEntity::decode)
                    .transpose()
                    .unwrap()
                    .as_ref(),
                dates,
                rank,
                context,
            )
            .unwrap()
            .encode(),
            "rule" => rule(
                &UrlRuleEntity::decode(&projected).unwrap(),
                baseline
                    .as_deref()
                    .map(UrlRuleEntity::decode)
                    .transpose()
                    .unwrap()
                    .as_ref(),
                dates,
                location,
                rank,
                context,
            )
            .unwrap()
            .encode(),
            _ => panic!(),
        };
        assert_eq!(
            actual,
            hex(case["output"].as_str().unwrap()),
            "case {index} {}",
            case["kind"]
        );
    }
}

#[test]
fn grouped_rule_carrier_and_descendant_bookmark_location_do_not_follow_unrelated_stamps() {
    let dates = OwnedDates {
        created: LocalTimestamp::from_unix_milliseconds(100),
        content: None,
    };
    let context = Clock {
        now: 200,
        high_water: 0,
        wall_offset: 0,
    };
    let base = UrlRuleEntity {
        host: Some(SettingValue::string("a", 1)),
        path_prefix: Some(SettingValue::string("/", 1000)),
        ask: Some(SettingValue {
            updated_at_ms: i64::MAX,
            value: Some(Scalar::Bool(false)),
            unknown: vec![],
        }),
        ..Default::default()
    };
    let mut projected = base.clone();
    projected.host.as_mut().unwrap().value = Some(Scalar::String("b".into()));
    let output = rule(&projected, Some(&base), dates, None, "a", context).unwrap();
    for field in [output.host, output.path_prefix, output.ask] {
        assert_eq!(field.unwrap().updated_at_ms, 100);
    }
    let base = BookmarkEntity {
        parent_uuid: Some(SettingValue::string("e\u{301}", 7)),
        space_uuid: Some(SettingValue::string("old-space", 5)),
        rank: Some(SettingValue::string("a", 3)),
        ..Default::default()
    };
    let mut projected = base.clone();
    projected.parent_uuid = Some(SettingValue::string("é", 0));
    projected.space_uuid = Some(SettingValue::string("new-space", 0));
    let output = bookmark(
        &projected,
        Some(&base),
        dates,
        Some(dates.created),
        "a",
        context,
    )
    .unwrap();
    assert_eq!(value(&output.parent_uuid).updated_at_ms, 7);
    assert_eq!(value(&output.space_uuid).str(), "old-space");
    assert_eq!(value(&output.space_uuid).updated_at_ms, 7);
    assert_eq!(value(&output.rank).updated_at_ms, 3);
}

#[test]
fn out_of_range_legacy_dates_fail_without_mutating_input_or_clock() {
    let dates = OwnedDates {
        created: LocalTimestamp::from_unix_seconds_and_nanoseconds(i64::MAX, 0).unwrap(),
        content: None,
    };
    let context = Clock {
        now: 200,
        high_water: 0,
        wall_offset: 0,
    };
    assert!(bookmark(&BookmarkEntity::default(), None, dates, None, "a", context).is_err());
    assert!(pin(&PinTabEntity::default(), None, dates, "a", context).is_err());
    assert!(rule(&UrlRuleEntity::default(), None, dates, None, "a", context).is_err());
}
