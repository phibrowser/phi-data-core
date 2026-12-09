//! The key service requests of a request to start sync over, on both sides,
//! and how their answers read.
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
//! records as this device's answer. The asking device makes the request,
//! reads it, withdraws it (`POST …/cancel`) and, after its date, has the
//! data deleted (`POST …/execute`), each with its own device ID.
//!
//! Reviewed against the Mac client `3d5863f2` (`KeyEnvelopeAPIClient`:
//! `getPendingResetRequest`, `getResetRequest`, `denyResetRequest`,
//! `putResetRequest`, `cancelResetRequest`, `executeResetRequest`) and
//! sync-service `b93d1a2` (`internal/transport/keys_reset_requests.go`). The
//! references are `compatibility/reset-request-http.json` (the answering
//! side and the read) and `compatibility/reset-request-requester-http.json`
//! (the asking side): what the unchanged Mac client sends and how it reads
//! each answer.
//!
//! The readings differ from the Mac client in these ways, each on purpose:
//! - A `404` without an error code is an instance without these routes
//!   (`RouteMissing`): the routes themselves answer every 404 with a code, and
//!   the pending read answers none at all. The Mac client knows it as a failed
//!   request and avoids the routes by its build instead.
//! - Only 401 is `Unauthorized`, as everywhere in `http`.
//! - The read of one request, and the answer to a request that is made,
//!   read its status, which the Mac client reads as any string, as one of the
//!   statuses the service writes; another is unreadable. A request that is
//!   made must name its join row: one without it is unreadable, since the
//!   asking device could not follow an approval.
//! - A refusal that the asking device has no use for apart from "nothing is
//!   known" (`invalid_request`, and a code that a route does not answer, such
//!   as `account_not_found` from the execution) reads as `Unavailable`.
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

/// The details of a refusal for activity (`409 devices_active`): when a
/// device of the account was last active, and its name when the service
/// knows it. Either is `None` when the service names none, or one that does
/// not read.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Activity {
    pub last_active_ms: Option<i64>,
    pub device_name: Option<String>,
}

/// How a request to start over ended (`PUT`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Created {
    /// 200: the request of this operation, new or, for the same input, as
    /// the service holds it in any status.
    Found {
        status: Status,
        execute_after_ms: i64,
        join_request_id: String,
    },
    /// 403 `stale_authentication`: the sign-in is older than the service
    /// takes. Nothing was made.
    StaleAuthentication,
    /// 404 `account_not_found`: the account has no keys.
    AccountNotFound,
    /// 400 `device_known`: the account knows this device's key.
    DeviceKnown,
    /// 409 `reset_request_exists`: another request waits, until its date.
    RequestExists {
        execute_after_ms: Option<i64>,
    },
    /// 409 `devices_active`: a device of the account was active recently.
    DevicesActive(Activity),
    /// 409 `reset_request_conflict`: the operation was made with other
    /// input.
    Conflict,
    /// 404 without a code: the instance has no such route.
    RouteMissing,
    Unauthorized,
    /// Nothing is known: it may or may not have been made.
    Unavailable,
}

/// How a withdrawal of the asking device ended (`POST …/cancel`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Withdrawn {
    /// 200: the request is withdrawn.
    Withdrawn,
    /// 409 `not_pending`: the request had ended, with the status that the
    /// service names, if it names one.
    NotPending(Option<Status>),
    /// 403 `not_requester`: the request is another device's.
    NotRequester,
    /// 404 `reset_request_not_found`.
    Missing,
    /// 404 without a code: the instance has no such route.
    RouteMissing,
    Unauthorized,
    /// Nothing is known: it may or may not have been withdrawn.
    Unavailable,
}

/// How an execution ended (`POST …/execute`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Executed {
    /// 200: the account's synced data was deleted.
    Executed,
    /// 409 `too_early`: the request's date has not come.
    TooEarly {
        execute_after_ms: Option<i64>,
    },
    /// 409 `devices_active`: a device of the account was active since the
    /// request; the service closed it as blocked.
    DevicesActive(Activity),
    /// 409 `not_pending`: the request had ended, with the status that the
    /// service names, if it names one.
    NotPending(Option<Status>),
    /// 403 `not_requester`: the request is another device's.
    NotRequester,
    /// 404 `reset_request_not_found`: the request is gone, also once the
    /// account was emptied.
    Missing,
    /// 404 without a code: the instance has no such route.
    RouteMissing,
    Unauthorized,
    /// Nothing is known: the data may or may not have been deleted.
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

/// `PUT /keys/v1/reset-requests/{operation}`: this device asks to start
/// over, with the input of a join request. The service takes it only with a
/// recent sign-in; the same input replays the request.
pub fn put(
    operation: OperationId,
    device: &str,
    public_key: &[u8],
    name: &str,
    platform: &str,
) -> Request {
    let body = serde_json::json!({
        "device_key_id": device,
        "requesting_public_key": standard().encode(public_key),
        "name": name,
        "platform": platform,
    });
    Request {
        method: Method::Put,
        path: path(operation),
        body: Some(Body::Json(body.to_string().into_bytes())),
    }
}

/// `POST /keys/v1/reset-requests/{operation}/cancel` with this device's ID.
pub fn cancel(operation: OperationId, device: &str) -> Request {
    let body = serde_json::json!({ "device_key_id": device });
    Request {
        method: Method::Post,
        path: format!("{}/cancel", path(operation)),
        body: Some(Body::Json(body.to_string().into_bytes())),
    }
}

/// `POST /keys/v1/reset-requests/{operation}/execute` with this device's ID.
pub fn execute(operation: OperationId, device: &str) -> Request {
    let body = serde_json::json!({ "device_key_id": device });
    Request {
        method: Method::Post,
        path: format!("{}/execute", path(operation)),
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

/// The `details` member of an error answer.
fn details(body: &[u8]) -> Option<Object> {
    object(body)?.get("details")?.as_object().cloned()
}

/// A date of an error's details.
fn detail_date(body: &[u8], key: &str) -> Option<i64> {
    details(body).and_then(|map| rfc3339_ms(text(&map, key)?))
}

/// The status that a `409 not_pending` names.
fn not_pending(body: &[u8]) -> Option<Status> {
    details(body).and_then(|map| Status::read(text(&map, "status")?))
}

fn activity(body: &[u8]) -> Activity {
    Activity {
        last_active_ms: detail_date(body, "last_active_at"),
        device_name: details(body).and_then(|map| text(&map, "device_name").map(str::to_owned)),
    }
}

/// Reads the answer to `put`.
pub fn read_put(answer: Answer<'_>) -> Created {
    let Answer::Response { status, body } = answer else {
        return Created::Unavailable;
    };
    match (status, code(body).as_deref()) {
        (200, _) => match read_request(answer) {
            Requested::Found {
                status,
                execute_after_ms,
                join_request_id,
            } if !join_request_id.is_empty() => Created::Found {
                status,
                execute_after_ms,
                join_request_id,
            },
            _ => Created::Unavailable,
        },
        (403, Some("stale_authentication")) => Created::StaleAuthentication,
        (404, Some("account_not_found")) => Created::AccountNotFound,
        (404, None) => Created::RouteMissing,
        (400, Some("device_known")) => Created::DeviceKnown,
        (409, Some("reset_request_exists")) => Created::RequestExists {
            execute_after_ms: detail_date(body, "execute_after"),
        },
        (409, Some("devices_active")) => Created::DevicesActive(activity(body)),
        (409, Some("reset_request_conflict")) => Created::Conflict,
        (401, _) => Created::Unauthorized,
        _ => Created::Unavailable,
    }
}

/// Reads the answer to `cancel`.
pub fn read_cancel(answer: Answer<'_>) -> Withdrawn {
    let Answer::Response { status, body } = answer else {
        return Withdrawn::Unavailable;
    };
    match (status, code(body).as_deref()) {
        (200, _) => Withdrawn::Withdrawn,
        (409, Some("not_pending")) => Withdrawn::NotPending(not_pending(body)),
        (403, Some("not_requester")) => Withdrawn::NotRequester,
        (404, Some("reset_request_not_found")) => Withdrawn::Missing,
        (404, None) => Withdrawn::RouteMissing,
        (401, _) => Withdrawn::Unauthorized,
        _ => Withdrawn::Unavailable,
    }
}

/// Reads the answer to `execute`.
pub fn read_execute(answer: Answer<'_>) -> Executed {
    let Answer::Response { status, body } = answer else {
        return Executed::Unavailable;
    };
    match (status, code(body).as_deref()) {
        (200, _) => Executed::Executed,
        (409, Some("too_early")) => Executed::TooEarly {
            execute_after_ms: detail_date(body, "execute_after"),
        },
        (409, Some("devices_active")) => Executed::DevicesActive(activity(body)),
        (409, Some("not_pending")) => Executed::NotPending(not_pending(body)),
        (403, Some("not_requester")) => Executed::NotRequester,
        (404, Some("reset_request_not_found")) => Executed::Missing,
        (404, None) => Executed::RouteMissing,
        (401, _) => Executed::Unauthorized,
        _ => Executed::Unavailable,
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
