//! The key service requests of the join by approval, and how their answers
//! read.
//!
//! Reviewed against the Mac client `461fd42d` (`KeyEnvelopeAPIClient`:
//! `listPendingJoinRequests`, `getJoinRequest`, `approveJoinRequest`,
//! `denyJoinRequest`; byte-identical at Mac `52a6f6e2`) and sync-service
//! `8c5b3d8`, the release that production ran from 2026-10-26
//! (`internal/transport/keys_handler.go`); staging and production run later
//! releases now, which the service's deployment repository names. The
//! reference is `compatibility/join-request-http.json`: what the unchanged
//! Mac client sends and how it reads each answer. The operation-bound
//! request of the asking device,
//! `PUT /keys/v1/join-operations/{operation_uuid}`, is not in the Mac
//! client; it follows the [S1 contract](../../../../docs/approval-recovery.md).
//!
//! One service table holds the requests of both kinds: a request that a
//! device on the core made through its operation is listed, approved and
//! denied by the legacy routes as any other, and a legacy client's request is
//! approved by the core through the same routes. There is no other approve or
//! deny route. The legacy `POST /keys/v1/join-requests` is never sent from
//! here (the S1 rule: no fallback to the unbound request).
//!
//! The readings differ from the Mac client in these ways, each on purpose:
//! - Only 401 is `Unauthorized`, as everywhere in `http`; the Mac client knows
//!   it as a failed request.
//! - A request ID that is no plain token (letters, digits, `-`, `_`, at most
//!   128 bytes) makes no request: the Mac client puts any ID into the path.
//! - The exact read also reads `operation_cancelled` (the asking device's
//!   latch; absent from an older service) and, on all reads, `expires_at`,
//!   the effective expiry that the service adds after `8c5b3d8` (in
//!   production since `ef28853`, 2026-12-01); the Mac client reads neither.
//! - A refusal of the approve is named by its code where the service names
//!   one: `409` is no longer pending, `403 not_enrolled` (the service since
//!   `ef28853` as well) is an approver that the service does not take.
//!
//! This module builds and reads bytes. It approves nothing: the runtime and
//! the Store decide what an answer means.
use super::{
    http::{Answer, Body, Method, Request, rfc3339_ms},
    key_state::{self, KeyStateId},
    reset::valid_device_id,
};
use crate::ids::OperationId;
use base64::Engine;

/// The time a request waits for its approval when the service names no
/// expiry (sync-service `internal/keysvc/service.go`, `JoinRequestTTL`).
pub const REQUEST_TTL_MS: i64 = 15 * 60 * 1000;

/// Whether `id` can stand in a request path as it is.
pub fn valid_request_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn standard() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// `GET /keys/v1/join-requests?status=pending`: the account's requests that
/// wait for an approval.
pub fn pending() -> Request {
    Request {
        method: Method::Get,
        path: "/keys/v1/join-requests?status=pending".into(),
        body: None,
    }
}

/// `GET /keys/v1/join-requests/{id}`: one request, whatever its status.
pub fn request(id: &str) -> Option<Request> {
    valid_request_id(id).then(|| Request {
        method: Method::Get,
        path: format!("/keys/v1/join-requests/{id}"),
        body: None,
    })
}

/// `POST /keys/v1/join-requests/{id}/approve`, with the account key sealed
/// for the asking device and this device's ID, named with the key state of
/// that account key when this device knows it (review of Mac `3d5863f2`).
pub fn approve(
    id: &str,
    envelope: &[u8],
    device: &str,
    key_state: Option<&KeyStateId>,
) -> Option<Request> {
    if !valid_request_id(id) || !valid_device_id(device) || envelope.is_empty() {
        return None;
    }
    let mut body = serde_json::json!({
        "granted_ark_envelope": standard().encode(envelope),
        "resolved_by_device_key_id": device,
    });
    if let Some(key_state) = key_state {
        body["key_state_id"] = key_state.as_str().into();
    }
    Some(Request {
        method: Method::Post,
        path: format!("/keys/v1/join-requests/{id}/approve"),
        body: Some(Body::Json(body.to_string().into_bytes())),
    })
}

/// `POST /keys/v1/join-requests/{id}/deny`, without a body.
pub fn deny(id: &str) -> Option<Request> {
    valid_request_id(id).then(|| Request {
        method: Method::Post,
        path: format!("/keys/v1/join-requests/{id}/deny"),
        body: None,
    })
}

/// `PUT /keys/v1/join-operations/{operation_uuid}`: the asking device's
/// request under its operation, or its withdrawal (`cancel`). The same
/// operation is always sent with the same key, name and platform.
pub fn operation(
    operation: OperationId,
    public_key: &[u8],
    name: &str,
    platform: &str,
    cancel: bool,
) -> Request {
    let body = serde_json::json!({
        "requesting_public_key": standard().encode(public_key),
        "name": name,
        "platform": platform,
        "cancel": cancel,
    });
    Request {
        method: Method::Put,
        path: format!("/keys/v1/join-operations/{}", operation.to_lowercase()),
        body: Some(Body::Json(body.to_string().into_bytes())),
    }
}

/// A request as the service lists it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JoinRequest {
    pub request_id: String,
    pub public_key: Vec<u8>,
    pub name: String,
    pub platform: String,
    pub status: String,
    pub created_ms: i64,
    /// The service's effective expiry, when it names one (service main).
    pub expires_ms: Option<i64>,
}
impl JoinRequest {
    /// When the request stops waiting: the named expiry, else the creation
    /// time and the fixed TTL.
    pub fn deadline_ms(&self) -> i64 {
        self.expires_ms
            .unwrap_or_else(|| self.created_ms.saturating_add(REQUEST_TTL_MS))
    }
}

/// One request as the exact read shows it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestDetail {
    pub request: JoinRequest,
    /// The sealed account key; empty until the request is approved.
    pub envelope: Vec<u8>,
    pub resolved_by: Option<String>,
    /// The asking device's cancel latch. `None`: the service did not say.
    pub operation_cancelled: Option<bool>,
    /// The key state that the approver named with the grant
    /// (`granted_key_state_id`); `None` when it named none.
    pub granted_key_state: Option<KeyStateId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Pending {
    Listed(Vec<JoinRequest>),
    Unauthorized,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Requested {
    Found(Box<RequestDetail>),
    /// 404: the account has no request of this ID.
    Missing,
    Unauthorized,
    Unavailable,
}

/// How an approve or a deny ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolved {
    Done,
    /// `409 key_state_changed` on an approve: the key state that the approver
    /// named is no longer the account's. The request still waits.
    KeyStateChanged,
    /// 409: the request no longer waits (resolved, withdrawn or expired).
    /// Read it again to know which.
    NotPending,
    /// 404: the account has no request of this ID.
    Missing,
    /// 403 `not_enrolled` (service main): the service does not take this
    /// device as an approver.
    NotEnrolled,
    /// 400: the service refused the request as invalid; for an approve, also
    /// an approver that is not an active device (`8c5b3d8`).
    Invalid,
    Unauthorized,
    /// Nothing is known.
    Unavailable,
}

/// How the request under an operation ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OperationAnswer {
    /// 200: the service bound the operation to this request.
    Receipt {
        operation: OperationId,
        request_id: String,
        cancelled: bool,
    },
    /// 409 `join_operation_conflict`: the operation is bound to other input.
    Conflict,
    /// 429: the account has too many waiting requests. It proves nothing
    /// about an earlier attempt of the same operation.
    TooManyPending,
    Unauthorized,
    /// Nothing is known.
    Unavailable,
}

type Object = serde_json::Map<String, serde_json::Value>;

fn object(body: &[u8]) -> Option<Object> {
    match serde_json::from_slice::<serde_json::Value>(body).ok()? {
        serde_json::Value::Object(map) => Some(map),
        _ => None,
    }
}

fn text<'a>(map: &'a Object, key: &str) -> Option<&'a str> {
    map.get(key)?.as_str()
}

fn code(body: &[u8]) -> Option<String> {
    object(body).and_then(|map| text(&map, "code").map(str::to_owned))
}

fn bytes(text: &str) -> Option<Vec<u8>> {
    standard().decode(text).ok()
}

fn summary(map: &Object) -> Option<JoinRequest> {
    Some(JoinRequest {
        request_id: text(map, "request_id")?.to_owned(),
        public_key: bytes(text(map, "requesting_public_key")?)?,
        name: text(map, "name")?.to_owned(),
        platform: text(map, "platform")?.to_owned(),
        status: text(map, "status")?.to_owned(),
        created_ms: rfc3339_ms(text(map, "created_at")?)?,
        // An expiry that does not read is no expiry: the member is not the
        // Mac client's, and the fixed TTL stands in for it.
        expires_ms: text(map, "expires_at").and_then(rfc3339_ms),
    })
}

/// Reads the answer to `pending`. A list with one unreadable request is not
/// a list, as in the Mac client.
pub fn read_pending(answer: Answer<'_>) -> Pending {
    match answer {
        Answer::Response { status: 200, body } => serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|value| {
                value
                    .as_array()?
                    .iter()
                    .map(|item| summary(item.as_object()?))
                    .collect()
            })
            .map_or(Pending::Unavailable, Pending::Listed),
        Answer::Response { status: 401, .. } => Pending::Unauthorized,
        _ => Pending::Unavailable,
    }
}

/// Reads the answer to `request`.
pub fn read_request(answer: Answer<'_>) -> Requested {
    match answer {
        Answer::Response { status: 200, body } => object(body)
            .and_then(|map| {
                let envelope = match map.get("granted_ark_envelope") {
                    None | Some(serde_json::Value::Null) => Vec::new(),
                    Some(value) => match value.as_str()? {
                        "" => Vec::new(),
                        encoded => bytes(encoded)?,
                    },
                };
                let resolved_by = match map.get("resolved_by_device_key_id") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(value) => Some(value.as_str()?.to_owned()),
                };
                let operation_cancelled = match map.get("operation_cancelled") {
                    None => None,
                    Some(value) => Some(value.as_bool()?),
                };
                let granted_key_state = key_state::member(&map, "granted_key_state_id").ok()?;
                Some(Requested::Found(Box::new(RequestDetail {
                    request: summary(&map)?,
                    envelope,
                    resolved_by,
                    operation_cancelled,
                    granted_key_state,
                })))
            })
            .unwrap_or(Requested::Unavailable),
        Answer::Response { status: 404, .. } => Requested::Missing,
        Answer::Response { status: 401, .. } => Requested::Unauthorized,
        _ => Requested::Unavailable,
    }
}

/// Reads the answer to `approve` or `deny`.
pub fn read_resolved(answer: Answer<'_>) -> Resolved {
    match answer {
        Answer::Response {
            status: 200 | 204, ..
        } => Resolved::Done,
        Answer::Response { status: 409, body } if key_state::changed(409, body) => {
            Resolved::KeyStateChanged
        }
        Answer::Response { status: 409, .. } => Resolved::NotPending,
        Answer::Response { status: 404, .. } => Resolved::Missing,
        Answer::Response { status: 400, .. } => Resolved::Invalid,
        Answer::Response { status: 401, .. } => Resolved::Unauthorized,
        Answer::Response { status: 403, body } if code(body).as_deref() == Some("not_enrolled") => {
            Resolved::NotEnrolled
        }
        _ => Resolved::Unavailable,
    }
}

/// Reads the answer to `operation`. The receipt is trusted only when it
/// names the operation in its canonical form and a request ID that can be
/// read again.
pub fn read_operation(answer: Answer<'_>) -> OperationAnswer {
    match answer {
        Answer::Response { status: 200, body } => object(body)
            .and_then(|map| {
                let raw = text(&map, "operation_id")?;
                let operation = OperationId::parse(raw).ok()?;
                if operation.to_lowercase() != raw {
                    return None;
                }
                let request_id = text(&map, "request_id")?;
                Some(OperationAnswer::Receipt {
                    operation,
                    request_id: valid_request_id(request_id).then(|| request_id.to_owned())?,
                    cancelled: map.get("cancelled")?.as_bool()?,
                })
            })
            .unwrap_or(OperationAnswer::Unavailable),
        Answer::Response { status: 409, body }
            if code(body).as_deref() == Some("join_operation_conflict") =>
        {
            OperationAnswer::Conflict
        }
        Answer::Response { status: 429, .. } => OperationAnswer::TooManyPending,
        Answer::Response { status: 401, .. } => OperationAnswer::Unauthorized,
        _ => OperationAnswer::Unavailable,
    }
}

#[cfg(test)]
#[path = "join_tests.rs"]
mod tests;
