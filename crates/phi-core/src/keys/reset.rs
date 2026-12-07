//! Last-device account reset, `PUT /keys/v1/reset-operations/{operation_uuid}`.
//!
//! Reviewed against sync-service `f82283c` (`internal/data/keys_reset.go`,
//! `internal/keysvc/reset_operations.go`, `internal/transport/keys_reset_operations.go`)
//! and the Mac client `8d76a688` (`KeyEnvelopeAPIClient.resetAccount`). The service
//! keeps no receipt: a retry is answered from the account state. A refusal is only
//! ever read from the error body's `code`, never from the HTTP status alone, so a
//! legacy `409 last_device` or an unknown 404 is not a reset refusal.
//! This module classifies bytes. It grants no cleanup, enrollment or key authority.
use crate::ids::OperationId;

/// Path of the reset request for one exact operation, in the canonical
/// lowercase form the service requires (`uuid.Parse(op).String() == op`).
pub fn path(operation: OperationId) -> String {
    format!("/keys/v1/reset-operations/{}", operation.to_lowercase())
}

/// The service accepts `^[A-Za-z0-9_-]{8,64}$` device key IDs (keysvc
/// `deviceKeyIDPattern`); anything else is a 400 that cannot prove anything.
pub fn valid_device_id(device: &str) -> bool {
    (8..=64).contains(&device.len())
        && device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The exact JSON body `{"device_key_id":"…"}`. `None` for an ID the service
/// would refuse as malformed, so a host never dispatches an unprovable request.
pub fn body(device: &str) -> Option<Vec<u8>> {
    valid_device_id(device).then(|| format!("{{\"device_key_id\":\"{device}\"}}").into_bytes())
}

/// A classified service answer. `Reset` carries the echoed identities; callers
/// compare them with the exact request before trusting the outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    /// 200 `{"operation_id","device_key_id","outcome":"reset"}`. Every sync row of
    /// the account is gone, including on a retry after a lost success.
    Reset {
        operation: OperationId,
        device: String,
    },
    /// 409 `not_last_device`: another device is active. Nothing was deleted.
    NotLastDevice,
    /// 404 `device_not_found`: this device is not active and the account is live
    /// (for example re-enrolled by another device). This request deleted nothing.
    DeviceNotFound,
    /// 401/403. Authentication cannot disprove an earlier success.
    Unauthorized,
    /// Transport failures, 400, 5xx, other codes and malformed bodies. Keeps the
    /// operation pending for an exact retry.
    Unknown,
}

fn object(body: &[u8]) -> Option<serde_json::Map<String, serde_json::Value>> {
    match serde_json::from_slice::<serde_json::Value>(body).ok()? {
        serde_json::Value::Object(map) => Some(map),
        _ => None,
    }
}
fn text<'a>(map: &'a serde_json::Map<String, serde_json::Value>, key: &str) -> Option<&'a str> {
    map.get(key)?.as_str()
}

/// Classify one HTTP answer. `status` 0 or any transport failure is `Unknown`.
pub fn classify(status: u16, body: &[u8]) -> Response {
    match status {
        200 => object(body)
            .and_then(|map| {
                if text(&map, "outcome")? != "reset" {
                    return None;
                }
                let raw = text(&map, "operation_id")?;
                let operation = OperationId::parse(raw).ok()?;
                // The service echoes the canonical form it validated; anything
                // else is not this service's answer to a reset request.
                if operation.to_lowercase() != raw {
                    return None;
                }
                let device = text(&map, "device_key_id")?;
                valid_device_id(device).then(|| Response::Reset {
                    operation,
                    device: device.to_owned(),
                })
            })
            .unwrap_or(Response::Unknown),
        401 | 403 => Response::Unauthorized,
        404 | 409 => match object(body).as_ref().and_then(|m| text(m, "code")) {
            Some("device_not_found") if status == 404 => Response::DeviceNotFound,
            Some("not_last_device") if status == 409 => Response::NotLastDevice,
            _ => Response::Unknown,
        },
        _ => Response::Unknown,
    }
}

/// `classify`, then require a success to echo exactly this request. A mismatched
/// echo is `Unknown`: it cannot prove that this account was reset.
pub fn classify_exact(status: u16, body: &[u8], operation: OperationId, device: &str) -> Response {
    match classify(status, body) {
        Response::Reset {
            operation: echoed,
            device: echoed_device,
        } if echoed != operation || echoed_device != device => Response::Unknown,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OP: &str = "5b0c5f2e-7e0f-4c4f-9d43-3f0d3c1a2b7e";
    fn op() -> OperationId {
        OperationId::parse(OP).unwrap()
    }

    #[test]
    fn request_uses_the_canonical_lowercase_path_and_exact_body() {
        let upper = OperationId::parse(&OP.to_uppercase()).unwrap();
        assert_eq!(path(upper), format!("/keys/v1/reset-operations/{OP}"));
        assert_eq!(
            body("first-device").unwrap(),
            br#"{"device_key_id":"first-device"}"#
        );
        // keysvc deviceKeyIDPattern: 8..=64 of [A-Za-z0-9_-].
        for bad in ["", "short", "bad id!!", "x\"y\\zzzzzz", &"a".repeat(65)] {
            assert_eq!(body(bad), None, "{bad:?}");
        }
        assert!(body(&"a".repeat(64)).is_some());
        assert!(body("AZaz09_-").is_some());
    }

    #[test]
    fn service_decision_table_maps_only_body_codes_to_refusals() {
        // Bodies as written by sync-service transport/errors.go writeError.
        let refusal = |code: &str, status: u16| {
            format!(r#"{{"code":"{code}","message":"m","http_status":{status},"request_id":""}}"#)
        };
        let ok = format!(
            r#"{{"operation_id":"{OP}","device_key_id":"first-device","outcome":"reset"}}"#
        );
        assert_eq!(
            classify(200, ok.as_bytes()),
            Response::Reset {
                operation: op(),
                device: "first-device".into()
            }
        );
        assert_eq!(
            classify(409, refusal("not_last_device", 409).as_bytes()),
            Response::NotLastDevice
        );
        assert_eq!(
            classify(404, refusal("device_not_found", 404).as_bytes()),
            Response::DeviceNotFound
        );
        for (status, body) in [
            // Legacy revoke's refusal is not a reset refusal (Mac maps by code).
            (409, refusal("last_device", 409)),
            (409, refusal("device_not_found", 409)),
            (404, refusal("not_last_device", 404)),
            (404, "not json".into()),
            (409, String::new()),
            (400, refusal("invalid_request", 400)),
            (500, refusal("internal", 500)),
            (0, String::new()),
            (
                200,
                format!(
                    r#"{{"operation_id":"{OP}","device_key_id":"first-device","outcome":"revoked"}}"#
                ),
            ),
            (
                200,
                format!(
                    r#"{{"operation_id":"{}","device_key_id":"first-device","outcome":"reset"}}"#,
                    OP.to_uppercase()
                ),
            ),
            (
                200,
                r#"{"operation_id":"x","device_key_id":"first-device","outcome":"reset"}"#.into(),
            ),
            (
                200,
                format!(r#"{{"operation_id":"{OP}","device_key_id":"bad id","outcome":"reset"}}"#),
            ),
            (
                200,
                format!(r#"{{"operation_id":"{OP}","outcome":"reset"}}"#),
            ),
            (200, "[]".into()),
            (201, ok.clone()),
        ] {
            assert_eq!(
                classify(status, body.as_bytes()),
                Response::Unknown,
                "{status} {body}"
            );
        }
        assert_eq!(classify(401, b""), Response::Unauthorized);
        assert_eq!(classify(403, b"{}"), Response::Unauthorized);
        // Unknown members are ignored, as by the Mac decoder.
        let extra = format!(
            r#"{{"operation_id":"{OP}","device_key_id":"first-device","outcome":"reset","later":1}}"#
        );
        assert!(matches!(
            classify(200, extra.as_bytes()),
            Response::Reset { .. }
        ));
    }

    #[test]
    fn exact_classification_refuses_a_success_for_another_request() {
        let ok = format!(
            r#"{{"operation_id":"{OP}","device_key_id":"first-device","outcome":"reset"}}"#
        );
        assert!(matches!(
            classify_exact(200, ok.as_bytes(), op(), "first-device"),
            Response::Reset { .. }
        ));
        assert_eq!(
            classify_exact(200, ok.as_bytes(), op(), "other-device"),
            Response::Unknown
        );
        assert_eq!(
            classify_exact(
                200,
                ok.as_bytes(),
                OperationId::from_bytes([1; 16]),
                "first-device"
            ),
            Response::Unknown
        );
        assert_eq!(
            classify_exact(409, br#"{"code":"not_last_device"}"#, op(), "x"),
            Response::NotLastDevice
        );
    }
}
