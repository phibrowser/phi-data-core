use phi_core::{
    rules::transfer::{self, Error, Unit},
    timestamp::LocalTimestamp,
};
use serde_json::Value;

fn date(value: &Value) -> Option<LocalTimestamp> {
    value.as_i64().map(LocalTimestamp::from_unix_milliseconds)
}
fn unit(source: Option<i64>, row: Option<i64>, account: Option<i64>) -> Unit {
    Unit {
        source: source.map(LocalTimestamp::from_unix_milliseconds),
        row: row.map(LocalTimestamp::from_unix_milliseconds),
        account: account.map(LocalTimestamp::from_unix_milliseconds),
    }
}

#[test]
fn native_decisions_match_except_missing_winning_stamps_refuse_the_entire_transfer() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/rule_transfer.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6000);
    let mut refused = 0;
    for (index, case) in cases.iter().enumerate() {
        let input = &case["input"];
        let expected = &case["output"];
        let content = Unit {
            source: date(&input["source_content"]),
            row: date(&input["row_content"]),
            account: date(&input["account_content"]),
        };
        let target = input["target_present"].as_bool().unwrap().then(|| Unit {
            source: date(&input["source_target"]),
            row: date(&input["row_target"]),
            account: date(&input["account_target"]),
        });
        let result = transfer::decide(content, target);
        let missing = (expected["content"].as_bool().unwrap() && input["source_content"].is_null())
            || (expected["target"].as_bool().unwrap() && input["source_target"].is_null());
        if missing {
            assert_eq!(
                result,
                Err(Error::MissingWinningStamp),
                "native anomaly {index}"
            );
            refused += 1;
        } else {
            let result = result.unwrap();
            assert_eq!(
                result.content,
                expected["content"].as_bool().unwrap(),
                "content {index}"
            );
            assert_eq!(
                result.target,
                expected["target"].as_bool().unwrap(),
                "target {index}"
            );
            assert_eq!(
                result.written(),
                expected["written"].as_u64().unwrap() as u8
            );
            assert_eq!(
                result.content_superseded(),
                expected["superseded"].as_bool().unwrap()
            );
        }
    }
    assert_eq!(refused, 23);
}

#[test]
fn account_rebaseline_and_prior_same_page_transfer_both_protect_newer_units() {
    let plan = transfer::decide(
        unit(Some(20), Some(10), Some(30)),
        Some(unit(Some(20), Some(30), Some(10))),
    )
    .unwrap();
    assert_eq!(plan.written(), 0);
    assert!(plan.content_superseded());
    let plan = transfer::decide(
        unit(Some(40), Some(10), Some(30)),
        Some(unit(Some(20), Some(30), Some(10))),
    )
    .unwrap();
    assert_eq!(plan.written(), 1);
    assert!(plan.content);
    assert!(!plan.target);
    let plan = transfer::decide(unit(Some(20), Some(20), Some(20)), None).unwrap();
    assert_eq!(plan.written(), 0);
}

#[test]
fn missing_source_cannot_win_against_pre_distant_past_dates_or_allow_partial_work() {
    let anomalous = unit(None, Some(-62135769600001), Some(-62135769600001));
    assert_eq!(
        transfer::decide(anomalous, Some(unit(Some(40), Some(10), Some(30)))),
        Err(Error::MissingWinningStamp)
    );
    assert_eq!(
        transfer::decide(unit(Some(40), Some(10), Some(30)), Some(anomalous)),
        Err(Error::MissingWinningStamp)
    );
    // An unresolved local target is skipped, with no invented mapping or stamp.
    let plan = transfer::decide(unit(None, None, None), None).unwrap();
    assert_eq!(plan.written(), 0);
}
