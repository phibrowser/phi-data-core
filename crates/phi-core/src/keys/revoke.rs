//! Removal of one exact device, `PUT /keys/v1/revoke-operations/{operation_uuid}`.
//!
//! Reviewed against sync-service `ad9913c` (`internal/transport/keys_revoke_operations.go`,
//! `internal/keysvc/revoke_operations.go`, `internal/data/keys_revoke_operations.go`,
//! `internal/model/keys.go`; `compatibility/service-contracts.json`,
//! `revocation_operations`). The endpoint was not deployed at that review. Every
//! release that production has run since service `8c5b3d8` (2026-10-26, by the
//! service's deployment repository) has it, staging too, and a device on the core
//! removed itself through it on staging on 2026-11-24 (`docs/testing.md`). The
//! owner decided on 2026-11-22 that the core keeps the design that uses it. The
//! reviewed Mac client sends the legacy
//! `POST /keys/v1/devices/{id}/revoke` instead; nothing here sends that.
//!
//! The service commits the revocation decision and an immutable outcome together
//! under the operation: a retry of the same operation for the same device answers
//! the retained outcome (`revoked`, `last_active_device` or `missing`), and the same
//! operation for another device is `409 revoke_operation_conflict`. A malformed
//! operation or device ID is `400 invalid_request`, which proves nothing.
//! This module classifies bytes. It grants no cleanup or key authority.
use super::reset::valid_device_id;
use crate::ids::OperationId;

/// Path of the request for one exact operation, in the canonical lowercase form
/// that the service requires (`uuid.Parse(op).String() == op`).
pub fn path(operation: OperationId) -> String {
    format!("/keys/v1/revoke-operations/{}", operation.to_lowercase())
}

/// The exact JSON body `{"device_key_id":"…"}`. `None` for an ID that the
/// service would refuse as malformed.
pub fn body(device: &str) -> Option<Vec<u8>> {
    valid_device_id(device).then(|| format!("{{\"device_key_id\":\"{device}\"}}").into_bytes())
}

/// The retained outcome of one operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The device is revoked (by this operation, or it was revoked before).
    Revoked,
    /// The device is the account's last active one; nothing was revoked.
    LastActiveDevice,
    /// The service does not know the device; nothing was revoked.
    Missing,
}

/// A classified answer. `Receipt` carries the echoed identities; the caller
/// compares them with the exact request before trusting the outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    /// 200 `{"operation_id","device_key_id","outcome"}`.
    Receipt {
        operation: OperationId,
        device: String,
        outcome: Outcome,
    },
    /// 409 `revoke_operation_conflict`: the service bound this operation to
    /// another device. Nothing was revoked for this request.
    OperationConflict,
    /// 401/403. Authentication cannot disprove an earlier success.
    Unauthorized,
    /// Transport failures, 400, 5xx, other codes and malformed bodies: the
    /// operation stays pending for an exact retry.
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

/// Classify one HTTP answer. A refusal is read from the error body's `code`
/// only, never from the status alone.
pub fn classify(status: u16, body: &[u8]) -> Response {
    match status {
        200 => object(body)
            .and_then(|map| {
                let outcome = match text(&map, "outcome")? {
                    "revoked" => Outcome::Revoked,
                    "last_active_device" => Outcome::LastActiveDevice,
                    "missing" => Outcome::Missing,
                    _ => return None,
                };
                let raw = text(&map, "operation_id")?;
                let operation = OperationId::parse(raw).ok()?;
                if operation.to_lowercase() != raw {
                    return None;
                }
                let device = text(&map, "device_key_id")?;
                valid_device_id(device).then(|| Response::Receipt {
                    operation,
                    device: device.to_owned(),
                    outcome,
                })
            })
            .unwrap_or(Response::Unknown),
        401 | 403 => Response::Unauthorized,
        409 if object(body).as_ref().and_then(|map| text(map, "code"))
            == Some("revoke_operation_conflict") =>
        {
            Response::OperationConflict
        }
        _ => Response::Unknown,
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
    fn the_request_names_the_operation_in_canonical_form_and_the_exact_device() {
        let upper = OperationId::parse(&OP.to_uppercase()).unwrap();
        assert_eq!(path(upper), format!("/keys/v1/revoke-operations/{OP}"));
        assert_eq!(
            body("first-device").unwrap(),
            br#"{"device_key_id":"first-device"}"#
        );
        for bad in ["", "short", "bad id!!", &"a".repeat(65)] {
            assert_eq!(body(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_the_receipt_and_the_conflict_code_settle_an_operation() {
        // Bodies as the service writes them: `c.JSON(200, receipt)` and
        // `writeError(c, status, code, message)`.
        let receipt = |outcome: &str| {
            format!(
                r#"{{"operation_id":"{OP}","device_key_id":"first-device","outcome":"{outcome}"}}"#
            )
        };
        let error = |code: &str| format!(r#"{{"code":"{code}","message":"m"}}"#);
        for (outcome, expected) in [
            ("revoked", Outcome::Revoked),
            ("last_active_device", Outcome::LastActiveDevice),
            ("missing", Outcome::Missing),
        ] {
            assert_eq!(
                classify(200, receipt(outcome).as_bytes()),
                Response::Receipt {
                    operation: op(),
                    device: "first-device".into(),
                    outcome: expected,
                }
            );
        }
        assert_eq!(
            classify(409, error("revoke_operation_conflict").as_bytes()),
            Response::OperationConflict
        );
        // The legacy revoke's 409 and every other answer settle nothing.
        for (status, body) in [
            (409, error("last_device")),
            (409, String::new()),
            (404, error("device_not_found")),
            (400, error("invalid_request")),
            (500, error("internal")),
            (200, receipt("reset")),
            (200, receipt("revoked").replace(OP, &OP.to_uppercase())),
            (200, receipt("revoked").replace("first-device", "bad id")),
            (200, "[]".to_owned()),
            (0, String::new()),
        ] {
            assert_eq!(
                classify(status, body.as_bytes()),
                Response::Unknown,
                "{status} {body}"
            );
        }
        assert_eq!(classify(401, b""), Response::Unauthorized);
        assert_eq!(classify(403, b"{}"), Response::Unauthorized);
    }
}
