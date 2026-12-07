use phi_core::{
    rules::stamps::{self, Landed, Origin},
    timestamp::{LocalTimestamp, Parts},
    wire::{EntityKind, Message, PhiEntity, SettingValue, UrlRuleEntity},
};
use serde_json::Value;

fn unhex(value: &Value) -> Option<Vec<u8>> {
    value.as_str().map(|raw| {
        (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect()
    })
}
fn date(value: &Value) -> LocalTimestamp {
    if let Some(ms) = value["ms"].as_i64() {
        LocalTimestamp::from_unix_milliseconds(ms)
    } else {
        LocalTimestamp::from_apple_reference_bits(
            u64::from_str_radix(value["bits"].as_str().unwrap(), 16).unwrap(),
        )
        .unwrap()
    }
}
fn encoded(content: i64, target: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::UrlRule(UrlRuleEntity {
            rule_uuid: "rule".into(),
            host: Some(SettingValue::string("host", content)),
            target_space_uuid: Some(SettingValue::string("target", target)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}

#[test]
fn independently_encoded_native_layers_dates_and_malformed_fallbacks_match() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/rule_stamps.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 514);
    for (index, case) in cases.iter().enumerate() {
        let input = &case["input"];
        let expected = &case["output"];
        let landed = (!input["landed"].is_null()).then(|| Landed {
            content: date(&input["landed"]["content"]),
            target: date(&input["landed"]["target"]),
        });
        let rebased = unhex(&expected["rebaselined"]);
        let cursor = unhex(&expected["cursor"]);
        let result = stamps::effective(landed.as_ref(), rebased.as_deref(), cursor.as_deref());
        for (actual, key) in [(result.content, "content"), (result.target, "target")] {
            let bits = actual.map(|stamp| {
                let Parts::AppleReferenceSecondsBits(bits) = stamp.date.parts() else {
                    panic!("native date mirror")
                };
                format!("{bits:016x}")
            });
            assert_eq!(
                bits.as_deref(),
                expected[key].as_str(),
                "case {index}, {key}"
            );
        }
    }
}

#[test]
fn a_present_bad_new_baseline_never_falls_back_to_old_cursor() {
    let cursor = encoded(11, 22);
    for bad in [vec![0xff], vec![]] {
        let result = stamps::effective(None, Some(&bad), Some(&cursor));
        assert_eq!(result, stamps::Effective::default());
    }
    let empty = encoded(0, 0);
    assert_eq!(
        stamps::effective(None, Some(&empty), Some(&cursor)),
        stamps::Effective::default()
    );
    let result = stamps::effective(None, None, Some(&cursor));
    assert_eq!(
        result.content.unwrap().origin,
        Origin::Reconciled { wire_stamp: 11 }
    );
    assert_eq!(
        result.target.unwrap().origin,
        Origin::Reconciled { wire_stamp: 22 }
    );
}

#[test]
fn units_choose_their_own_origin_and_wire_stamp_is_not_rounded_through_date() {
    let landed = Landed {
        content: LocalTimestamp::from_unix_milliseconds(3),
        target: LocalTimestamp::from_unix_milliseconds(0),
    };
    let rebased = encoded(7, i64::MAX);
    let cursor = encoded(9, 10);
    let result = stamps::effective(Some(&landed), Some(&rebased), Some(&cursor));
    assert_eq!(result.content.unwrap().origin, Origin::Landed);
    let target = result.target.unwrap();
    assert_eq!(
        target.origin,
        Origin::Rebaselined {
            wire_stamp: i64::MAX
        }
    );
    assert!(
        target
            .date
            .to_wire_milliseconds(phi_core::timestamp::MillisecondRounding::NearestTiesAwayFromZero)
            .is_err()
    );
}
