//! The key service requests of the answering side of a request to start
//! sync over, and how their answers read.
//!
//! A device that is not set up for sync, on an account whose set-up devices
//! were all unused for a long time, may ask the service to delete the
//! account's synced data and start over (`PUT /keys/v1/reset-requests/{op}`).
//! The service then holds one pending request per account and a join request
//! of the asking device beside it (`join_request_id`): an approval of that
//! join row lets the asking device join instead, and nothing is deleted. A
//! device that is set up answers through the calls here: it reads the
//! account's pending request, reads one request by its operation, and
//! declines one (`POST …/deny` with its own device ID), which the service
//! records as this device's answer.
//!
//! Reviewed against the Mac client `3d5863f2` (`KeyEnvelopeAPIClient`:
//! `getPendingResetRequest`, `getResetRequest`, `denyResetRequest`) and
//! sync-service `b93d1a2` (`internal/transport/keys_reset_requests.go`). The
//! reference is `compatibility/reset-request-http.json`: what the unchanged
//! Mac client sends and how it reads each answer.
//!
//! The readings differ from the Mac client in these ways, each on purpose:
//! - A `404` without an error code is an instance without these routes
//!   (`RouteMissing`): the routes themselves answer every 404 with a code, and
//!   the pending read answers none at all. The Mac client knows it as a failed
//!   request and avoids the routes by its build instead.
//! - Only 401 is `Unauthorized`, as everywhere in `http`.
//! - The read of one request reads its status, which the Mac client reads as
//!   any string, as one of the statuses the service writes; another is
//!   unreadable.
//!
//! This module builds and reads bytes. It answers nothing: the runtime
//! decides what an answer means.
use super::http::{Answer, Body, Method, Request, rfc3339_ms};
use crate::ids::OperationId;
use base64::Engine;

/// The account's pending request to start over, as the service shows it to
/// any device of the account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResetRequest {
    pub operation: OperationId,
    /// The device ID that the asking device sent. It names no device of the
    /// account: the asking device holds no envelope.
    pub device_key_id: String,
    /// The asking device's public key, as it sent it.
    pub public_key: Vec<u8>,
    pub name: String,
    pub platform: String,
    pub created_ms: i64,
    /// From this time the asking device may have the data deleted; its join
    /// row expires at the same time.
    pub execute_after_ms: i64,
    /// The asking device's join request, which an approval resolves.
    pub join_request_id: String,
}

/// What the account's pending request is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Pending {
    Found(Box<ResetRequest>),
    /// 204: the account has no pending request.
    None,
    /// 404 without a code: the instance has no such route.
    RouteMissing,
    Unauthorized,
    /// Nothing is known.
    Unavailable,
}

/// The status of a request to start over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Pending,
    Approved,
    Denied,
    Cancelled,
    Blocked,
    Expired,
    Executed,
}
impl Status {
    fn read(text: &str) -> Option<Self> {
        Some(match text {
            "pending" => Self::Pending,
            "approved" => Self::Approved,
            "denied" => Self::Denied,
            "cancelled" => Self::Cancelled,
            "blocked" => Self::Blocked,
            "expired" => Self::Expired,
            "executed" => Self::Executed,
            _ => return None,
        })
    }
}

/// One request read by its operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Requested {
    Found {
        status: Status,
        execute_after_ms: i64,
        join_request_id: String,
    },
    /// 404 `reset_request_not_found`: the request is gone, or never was.
    Missing,
    /// 404 without a code: the instance has no such route.
    RouteMissing,
    Unauthorized,
    /// Nothing is known.
    Unavailable,
}

/// How a decline ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Declined {
    /// 200: the request is declined, with this device as its answer.
    Declined,
    /// 409 `not_pending`: the request had ended, with the status that the
    /// service names, if it names one.
    NotPending(Option<Status>),
    /// 403 `not_enrolled`: the service does not take this device as one
    /// that answers (it is not an active device with its envelope).
    NotEnrolled,
    /// 404 `reset_request_not_found`.
    Missing,
    /// 404 without a code: the instance has no such route.
    RouteMissing,
    Unauthorized,
    /// Nothing is known: it may or may not have been declined.
    Unavailable,
}

fn standard() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn path(operation: OperationId) -> String {
    format!("/keys/v1/reset-requests/{}", operation.to_lowercase())
}

/// `GET /keys/v1/reset-requests/pending`.
pub fn pending() -> Request {
    Request {
        method: Method::Get,
        path: "/keys/v1/reset-requests/pending".into(),
        body: None,
    }
}

/// `GET /keys/v1/reset-requests/{operation}`.
pub fn request(operation: OperationId) -> Request {
    Request {
        method: Method::Get,
        path: path(operation),
        body: None,
    }
}

/// `POST /keys/v1/reset-requests/{operation}/deny` with this device's ID.
pub fn deny(operation: OperationId, device: &str) -> Request {
    let body = serde_json::json!({ "device_key_id": device });
    Request {
        method: Method::Post,
        path: format!("{}/deny", path(operation)),
        body: Some(Body::Json(body.to_string().into_bytes())),
    }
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

/// The two dates and the join row, which every answer of a request carries.
fn dates(map: &Object) -> Option<(i64, i64, String)> {
    let join = text(map, "join_request_id")?;
    Some((
        rfc3339_ms(text(map, "created_at")?)?,
        rfc3339_ms(text(map, "execute_after")?)?,
        join.to_owned(),
    ))
}

fn pending_request(map: &Object) -> Option<ResetRequest> {
    let operation = OperationId::parse(text(map, "operation_id")?).ok()?;
    let device_key_id = text(map, "device_key_id")?.to_owned();
    let public_key = standard()
        .decode(text(map, "requesting_public_key")?)
        .ok()?;
    let name = text(map, "requesting_name")?.to_owned();
    let platform = text(map, "requesting_platform")?.to_owned();
    let (created_ms, execute_after_ms, join_request_id) = dates(map)?;
    (!join_request_id.is_empty()).then_some(ResetRequest {
        operation,
        device_key_id,
        public_key,
        name,
        platform,
        created_ms,
        execute_after_ms,
        join_request_id,
    })
}

/// A 404: a route's own answer names its code; an instance without the
/// route names none.
fn missing(body: &[u8]) -> bool {
    code(body).is_none()
}

/// Reads the answer to `pending`.
pub fn read_pending(answer: Answer<'_>) -> Pending {
    match answer {
        Answer::Response { status: 200, body } => object(body)
            .and_then(|map| pending_request(&map))
            .map_or(Pending::Unavailable, |request| {
                Pending::Found(Box::new(request))
            }),
        Answer::Response { status: 204, .. } => Pending::None,
        Answer::Response { status: 404, body } if missing(body) => Pending::RouteMissing,
        Answer::Response { status: 401, .. } => Pending::Unauthorized,
        _ => Pending::Unavailable,
    }
}

/// Reads the answer to `request`.
pub fn read_request(answer: Answer<'_>) -> Requested {
    match answer {
        Answer::Response { status: 200, body } => object(body)
            .and_then(|map| {
                text(&map, "operation_id")?;
                let status = Status::read(text(&map, "status")?)?;
                let (_, execute_after_ms, join_request_id) = dates(&map)?;
                Some(Requested::Found {
                    status,
                    execute_after_ms,
                    join_request_id,
                })
            })
            .unwrap_or(Requested::Unavailable),
        Answer::Response { status: 404, body } if missing(body) => Requested::RouteMissing,
        Answer::Response { status: 404, body }
            if code(body).as_deref() == Some("reset_request_not_found") =>
        {
            Requested::Missing
        }
        Answer::Response { status: 401, .. } => Requested::Unauthorized,
        _ => Requested::Unavailable,
    }
}

/// Reads the answer to `deny`.
pub fn read_deny(answer: Answer<'_>) -> Declined {
    match answer {
        Answer::Response { status: 200, .. } => Declined::Declined,
        Answer::Response { status: 409, body } if code(body).as_deref() == Some("not_pending") => {
            let status = object(body).and_then(|map| {
                map.get("details")?
                    .as_object()?
                    .get("status")?
                    .as_str()
                    .and_then(Status::read)
            });
            Declined::NotPending(status)
        }
        Answer::Response { status: 403, body } if code(body).as_deref() == Some("not_enrolled") => {
            Declined::NotEnrolled
        }
        Answer::Response { status: 404, body } if missing(body) => Declined::RouteMissing,
        Answer::Response { status: 404, body }
            if code(body).as_deref() == Some("reset_request_not_found") =>
        {
            Declined::Missing
        }
        Answer::Response { status: 401, .. } => Declined::Unauthorized,
        _ => Declined::Unavailable,
    }
}

#[cfg(test)]
#[path = "reset_request_tests.rs"]
mod tests;
