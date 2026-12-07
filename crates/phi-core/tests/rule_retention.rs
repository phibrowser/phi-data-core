use phi_core::{rules::retention, timestamp::LocalTimestamp};
use serde_json::Value;

fn date(value: &Value) -> Option<LocalTimestamp> {
    if value.is_null() {
        None
    } else if let Some(ms) = value["ms"].as_i64() {
        Some(LocalTimestamp::from_unix_milliseconds(ms))
    } else {
        Some(
            LocalTimestamp::from_apple_reference_bits(
                u64::from_str_radix(value["bits"].as_str().unwrap(), 16).unwrap(),
            )
            .unwrap(),
        )
    }
}

#[test]
fn rule_retention_matches_original_native_dates_and_failure_candidate_order() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/rule_retention.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 94);
    for (index, case) in cases.iter().enumerate() {
        let input = &case["input"];
        let expected = &case["output"];
        // The native initial-read error has no snapshot and attempts no writes.
        // Database fault/retry execution belongs to the Store acceptance suite.
        if input["read_failure"].as_bool().unwrap() {
            assert!(expected["read_failed"].as_bool().unwrap());
            assert_eq!(expected["attempted"], serde_json::json!([]));
            continue;
        }
        let selected: Vec<_> = input["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| {
                retention::expired(
                    row["id"].is_string(),
                    date(&row["date"]),
                    input["now_ms"].as_i64().unwrap(),
                )
                .unwrap()
            })
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            serde_json::json!(selected),
            expected["attempted"],
            "case {index}"
        );
        let completed: Vec<_> = selected
            .into_iter()
            .filter(|id| {
                !input["failures"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == id)
            })
            .collect();
        assert_eq!(
            serde_json::json!(completed),
            expected["removed"],
            "case {index}"
        );
        assert_eq!(completed.len() as u64, expected["count"].as_u64().unwrap());
    }
}

#[test]
fn rule_retention_keeps_strict_boundary_and_rejects_invalid_wall_time() {
    let at = LocalTimestamp::from_unix_seconds_and_nanoseconds(0, 0).unwrap();
    let before = LocalTimestamp::from_unix_seconds_and_nanoseconds(-1, 999_999_000).unwrap();
    let after = LocalTimestamp::from_unix_seconds_and_nanoseconds(0, 1_000).unwrap();
    assert_eq!(
        retention::expired(true, Some(at), retention::RETENTION_MS),
        Ok(false)
    );
    assert_eq!(
        retention::expired(true, Some(before), retention::RETENTION_MS),
        Ok(true)
    );
    assert_eq!(
        retention::expired(true, Some(after), retention::RETENTION_MS),
        Ok(false)
    );
    assert_eq!(
        retention::expired(true, Some(before), -1),
        Err(retention::Error::InvalidWallTime)
    );
}
