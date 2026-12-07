use phi_core::sync::{
    owned_retention::{self, TimeError},
    space_deletion::RETENTION_MS,
};
use serde_json::Value;

#[test]
fn owned_cursor_expiry_matches_native_completion_clock_independently_of_other_flags() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/owned-cursor-expiry.json"
    ))
    .unwrap();
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 352);
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(
            owned_retention::tombstone_expired(
                case["input"]["deleted_ms"].as_i64(),
                case["input"]["now_ms"].as_i64().unwrap()
            )
            .unwrap(),
            !case["output"]["kept"].as_bool().unwrap(),
            "case {index}"
        );
    }
}

#[test]
fn owned_cursor_expiry_is_strict_and_rejects_invalid_completion_or_wall_times() {
    assert_eq!(
        owned_retention::tombstone_expired(Some(0), RETENTION_MS),
        Ok(false)
    );
    assert_eq!(
        owned_retention::tombstone_expired(Some(0), RETENTION_MS + 1),
        Ok(true)
    );
    assert_eq!(
        owned_retention::tombstone_expired(Some(i64::MAX), 0),
        Ok(false)
    );
    assert_eq!(
        owned_retention::tombstone_expired(None, i64::MAX),
        Ok(false)
    );
    assert_eq!(
        owned_retention::tombstone_expired(Some(-1), 0),
        Err(TimeError::InvalidTime)
    );
    assert_eq!(
        owned_retention::tombstone_expired(None, -1),
        Err(TimeError::InvalidTime)
    );
}
