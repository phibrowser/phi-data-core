//! The join requests of the synthetic key service, as sync-service `8c5b3d8`
//! (the release that staging and production run by the service's delivery
//! record) keeps them: one table for the legacy unbound requests
//! (`POST /keys/v1/join-requests`) and the operation-bound ones
//! (`PUT /keys/v1/join-operations/{operation_uuid}`), listed, read, approved
//! and denied by the same legacy routes.
//!
//! Modelled from `internal/transport/keys_handler.go`,
//! `internal/transport/keys_join_operations.go`, `internal/keysvc/service.go`
//! (`MaxPendingJoinRequests` 3, `JoinRequestTTL` 15 min, `ApproveJoin`: the
//! approver must be an active device) and `internal/data/keys_join.go`
//! (`ResolveJoinRequest`: only a pending, unexpired, uncancelled row; any other
//! ID, an unknown one included, is `409 join_not_pending`; `GetJoinRequest`
//! reads an expired pending row as `expired`). `main` adds what service main
//! changes and has not deployed: `expires_at` on every read, and an approver
//! that holds no envelope is `403 not_enrolled`.
//!
//! The requests to start sync over of sync-service `b93d1a2`
//! (`internal/data/keys_reset_requests.go`, `internal/transport/
//! keys_reset_requests.go`), on an instance with their routes
//! (`reset_routes`): a request and its join row, which waits until the
//! request's date; the pending read, the read by operation (a request seven
//! days past its date reads as `expired`), and the decline of an enrolled
//! device, which records that device on both. The join routes move the
//! linked request (`keys_join.go`, `resolveJoinRequest`): an approval
//! approves it with the approving device, a deny denies it with none. The
//! request's own gates (fresh sign-in, account activity) and the account
//! activity are not modelled; `compatibility/reset-request-service.json`
//! checks the rest.
use super::response;
use crate::HttpAnswer;
use base64::Engine;
use phi_core::keys::http::Method;

const TTL_MS: i64 = 15 * 60 * 1000;
const MAX_PENDING: usize = 3;
/// The waiting period of a request to start over (`CoolingOff`).
pub(super) const COOLING_OFF_MS: i64 = 48 * 60 * 60 * 1000;
/// A pending request runs out this long after its date (`PendingExpiry`).
const PENDING_EXPIRY_MS: i64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Clone, Debug)]
pub(super) struct Row {
    pub(super) request_id: String,
    pub(super) operation: Option<String>,
    pub(super) key: Vec<u8>,
    pub(super) name: String,
    pub(super) platform: String,
    /// `pending`, `approved` or `denied`; `expired` is computed on read.
    pub(super) status: String,
    pub(super) created_ms: i64,
    pub(super) envelope: Vec<u8>,
    pub(super) resolved_by: Option<String>,
    pub(super) cancelled: bool,
    /// The key state that the approver named with the grant.
    pub(super) granted_key_state: Option<String>,
    /// The explicit expiry of a request to start over's join row; the fixed
    /// TTL from its creation otherwise.
    pub(super) expires_ms: Option<i64>,
}

/// A request to start sync over (`account_reset_requests`).
#[derive(Clone, Debug)]
pub(super) struct Reset {
    pub(super) operation: String,
    pub(super) device_key_id: String,
    pub(super) key: Vec<u8>,
    pub(super) name: String,
    pub(super) platform: String,
    /// `pending`, `approved`, `denied`; `expired` is computed on read.
    pub(super) status: String,
    pub(super) created_ms: i64,
    pub(super) execute_after_ms: i64,
    pub(super) join: String,
    pub(super) resolved_by: Option<String>,
}

#[derive(Default)]
pub(super) struct Joins {
    pub(super) rows: Vec<Row>,
    /// The service's clock, in milliseconds since 1970; tests move it.
    pub(super) now_ms: i64,
    /// Model service main instead of `8c5b3d8`.
    pub(super) main: bool,
    next: u32,
    /// An instance with the key state (sync-service `b93d1a2`): `Some` with
    /// the account's current key state, set by the key service before each
    /// request; `None` for an instance without it, which ignores a name and
    /// reports none.
    pub(super) key_state: Option<Option<String>>,
    /// The instance has the routes of a request to start over.
    pub(super) reset_routes: bool,
    /// The account's requests to start over.
    pub(super) resets: Vec<Reset>,
}

fn standard() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn error(status: u16, code: &str) -> HttpAnswer {
    response(
        status,
        format!(r#"{{"code":"{code}","message":"no"}}"#).as_bytes(),
    )
}

/// RFC 3339 in UTC with microseconds, as Go's `time.Time` marshals a
/// PostgreSQL timestamp.
pub(super) fn rfc3339(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rest = ms.rem_euclid(86_400_000);
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}000Z",
        rest / 3_600_000,
        rest / 60_000 % 60,
        rest / 1000 % 60,
        rest % 1000
    )
}

impl Joins {
    fn expired(&self, row: &Row) -> bool {
        row.expires_ms.unwrap_or(row.created_ms + TTL_MS) <= self.now_ms
    }
    fn waiting(&self, row: &Row) -> bool {
        row.status == "pending" && !row.cancelled && !self.expired(row)
    }
    fn full(&self) -> bool {
        self.rows.iter().filter(|row| self.waiting(row)).count() >= MAX_PENDING
    }
    fn create(
        &mut self,
        operation: Option<String>,
        key: Vec<u8>,
        name: &str,
        platform: &str,
    ) -> String {
        self.next += 1;
        let request_id = format!("join-request-{}", self.next);
        self.rows.push(Row {
            request_id: request_id.clone(),
            operation,
            key,
            name: name.into(),
            platform: platform.into(),
            status: "pending".into(),
            created_ms: self.now_ms,
            envelope: Vec::new(),
            resolved_by: None,
            cancelled: false,
            granted_key_state: None,
            expires_ms: None,
        });
        request_id
    }
    fn summary(&self, row: &Row) -> serde_json::Value {
        let status = if row.status == "pending" && self.expired(row) {
            "expired"
        } else {
            row.status.as_str()
        };
        let mut item = serde_json::json!({
            "request_id": row.request_id,
            "requesting_public_key": standard().encode(&row.key),
            "name": row.name,
            "platform": row.platform,
            "status": status,
            "created_at": rfc3339(row.created_ms),
        });
        if self.main {
            item["expires_at"] = rfc3339(row.expires_ms.unwrap_or(row.created_ms + TTL_MS)).into();
        }
        item
    }

    /// `POST /keys/v1/join-requests`, as a legacy client sends it.
    pub(super) fn post(&mut self, body: &[u8]) -> HttpAnswer {
        let Ok(body) = serde_json::from_slice::<serde_json::Value>(body) else {
            return error(400, "invalid_request");
        };
        let key = body["requesting_public_key"]
            .as_str()
            .and_then(|text| standard().decode(text).ok());
        let (Some(key), Some(name), Some(platform)) =
            (key, body["name"].as_str(), body["platform"].as_str())
        else {
            return error(400, "invalid_request");
        };
        if key.is_empty() || key.len() > 4096 {
            return error(400, "invalid_request");
        }
        if self.full() {
            return error(429, "too_many_pending");
        }
        let id = self.create(None, key, name, platform);
        response(
            200,
            serde_json::json!({ "request_id": id })
                .to_string()
                .as_bytes(),
        )
    }

    /// `PUT /keys/v1/join-operations/{operation_uuid}` (S1).
    pub(super) fn operation(&mut self, operation: &str, body: &[u8]) -> HttpAnswer {
        let canonical = phi_core::ids::OperationId::parse(operation)
            .is_ok_and(|id| id.to_lowercase() == operation);
        let Ok(body) = serde_json::from_slice::<serde_json::Value>(body) else {
            return error(400, "invalid_request");
        };
        let key = body["requesting_public_key"]
            .as_str()
            .and_then(|text| standard().decode(text).ok());
        let (Some(key), Some(name), Some(platform), Some(cancel)) = (
            key,
            body["name"].as_str(),
            body["platform"].as_str(),
            body["cancel"].as_bool(),
        ) else {
            return error(400, "invalid_request");
        };
        let labels = |text: &str| text.len() <= 4096 && !text.contains('\0');
        if !canonical || key.is_empty() || key.len() > 4096 || !labels(name) || !labels(platform) {
            return error(400, "invalid_request");
        }
        let receipt = |row: &Row| {
            response(
                200,
                serde_json::json!({
                    "operation_id": operation,
                    "request_id": row.request_id,
                    "cancelled": row.cancelled,
                })
                .to_string()
                .as_bytes(),
            )
        };
        if let Some(index) = self
            .rows
            .iter()
            .position(|row| row.operation.as_deref() == Some(operation))
        {
            let row = &mut self.rows[index];
            if row.key != key || row.name != name || row.platform != platform {
                return error(409, "join_operation_conflict");
            }
            if cancel && !row.cancelled {
                row.cancelled = true;
                if row.status == "pending" {
                    row.status = "denied".into();
                }
            }
            return receipt(&self.rows[index]);
        }
        if cancel {
            let id = self.create(Some(operation.into()), key, name, platform);
            let row = self
                .rows
                .iter_mut()
                .find(|row| row.request_id == id)
                .unwrap();
            row.status = "denied".into();
            row.cancelled = true;
            let row = row.clone();
            return receipt(&row);
        }
        if self.full() {
            return error(429, "too_many_pending");
        }
        let id = self.create(Some(operation.into()), key, name, platform);
        let row = self
            .rows
            .iter()
            .find(|row| row.request_id == id)
            .unwrap()
            .clone();
        receipt(&row)
    }

    /// `GET /keys/v1/join-requests?status=pending`.
    pub(super) fn pending(&self) -> HttpAnswer {
        let list: Vec<_> = self
            .rows
            .iter()
            .filter(|row| self.waiting(row))
            .map(|row| self.summary(row))
            .collect();
        response(200, serde_json::to_vec(&list).unwrap().as_slice())
    }

    /// `GET /keys/v1/join-requests/{id}`.
    pub(super) fn get(&self, id: &str) -> HttpAnswer {
        let Some(row) = self.rows.iter().find(|row| row.request_id == id) else {
            return error(404, "join_not_found");
        };
        let mut item = self.summary(row);
        let approved = item["status"] == "approved";
        item["granted_ark_envelope"] = if approved {
            standard().encode(&row.envelope).into()
        } else {
            "".into()
        };
        item["operation_cancelled"] = row.cancelled.into();
        if let Some(by) = &row.resolved_by {
            item["resolved_by_device_key_id"] = by.clone().into();
        }
        if self.key_state.is_some() {
            item["granted_key_state_id"] = if approved {
                row.granted_key_state.clone().unwrap_or_default().into()
            } else {
                "".into()
            };
        }
        response(200, item.to_string().as_bytes())
    }

    /// `POST /keys/v1/join-requests/{id}/approve` or `/deny`. `active` says
    /// of a device ID whether the service holds it active, and whether it
    /// holds its envelope (enrolled); a deny names no device.
    pub(super) fn resolve(
        &mut self,
        id: &str,
        body: &[u8],
        approve: bool,
        active: impl Fn(&str) -> (bool, bool),
    ) -> HttpAnswer {
        let mut grant = None;
        if approve {
            let Ok(body) = serde_json::from_slice::<serde_json::Value>(body) else {
                return error(400, "invalid_request");
            };
            let envelope = body["granted_ark_envelope"]
                .as_str()
                .and_then(|text| standard().decode(text).ok())
                .filter(|bytes| !bytes.is_empty() && bytes.len() <= 4096);
            let (Some(envelope), Some(by)) = (envelope, body["resolved_by_device_key_id"].as_str())
            else {
                return error(400, "invalid_request");
            };
            let (active, enrolled) = active(by);
            if self.main && active && !enrolled {
                return error(403, "not_enrolled");
            }
            if !active {
                return error(400, "invalid_request");
            }
            // A named approval is checked against the account's current key
            // state (`architecture.md`, "Domain keys bound to a key state");
            // on a mismatch the request stays pending and unchanged.
            let named = match &self.key_state {
                Some(_) => body["key_state_id"].as_str().map(str::to_owned),
                None => None,
            };
            if let (Some(name), Some(current)) = (&named, &self.key_state)
                && current.as_deref() != Some(name.as_str())
            {
                return error(409, "key_state_changed");
            }
            grant = Some((envelope, by.to_owned(), named));
        }
        let Some(index) = self
            .rows
            .iter()
            .position(|row| row.request_id == id && self.waiting(row))
        else {
            return error(409, "join_not_pending");
        };
        let row = &mut self.rows[index];
        let linked = match grant {
            Some((envelope, by, named)) => {
                row.status = "approved".into();
                row.envelope = envelope;
                row.resolved_by = Some(by.clone());
                row.granted_key_state = named;
                ("approved", by)
            }
            None => {
                row.status = "denied".into();
                row.resolved_by = Some(String::new());
                ("denied", String::new())
            }
        };
        // The request to start over whose join row this is follows it.
        if let Some(reset) = self
            .resets
            .iter_mut()
            .find(|reset| reset.join == id && reset.status == "pending")
        {
            reset.status = linked.0.into();
            reset.resolved_by = Some(linked.1);
        }
        response(204, b"")
    }

    /// A device that is not set up asks to start over (the two inserts of
    /// `CreateResetRequest`, without its gates): the request, and its join
    /// row, which waits until the request's date. Returns the operation and
    /// the join row.
    pub(super) fn start_over(
        &mut self,
        device_key_id: &str,
        key: Vec<u8>,
        name: &str,
    ) -> (String, String) {
        let join = self.create(None, key.clone(), name, "macos");
        let execute_after_ms = self.now_ms + COOLING_OFF_MS;
        if let Some(row) = self.rows.iter_mut().find(|row| row.request_id == join) {
            row.expires_ms = Some(execute_after_ms);
        }
        let operation = format!("3c9d2e7a-5b1f-4a8e-9c3d-{:012x}", self.resets.len() + 1);
        self.resets.push(Reset {
            operation: operation.clone(),
            device_key_id: device_key_id.into(),
            key,
            name: name.into(),
            platform: "macos".into(),
            status: "pending".into(),
            created_ms: self.now_ms,
            execute_after_ms,
            join: join.clone(),
            resolved_by: None,
        });
        (operation, join)
    }

    /// Moves a request's date (and its join row's expiry) by `ms`.
    pub(super) fn move_date(&mut self, operation: &str, ms: i64) {
        let reset = self
            .resets
            .iter_mut()
            .find(|reset| reset.operation == operation)
            .unwrap();
        reset.execute_after_ms += ms;
        let (join, after) = (reset.join.clone(), reset.execute_after_ms);
        if let Some(row) = self.rows.iter_mut().find(|row| row.request_id == join) {
            row.expires_ms = Some(after);
        }
    }

    fn reset_status(&self, reset: &Reset) -> &'static str {
        match reset.status.as_str() {
            "pending" if self.now_ms > reset.execute_after_ms + PENDING_EXPIRY_MS => "expired",
            "pending" => "pending",
            "approved" => "approved",
            "denied" => "denied",
            other => panic!("{other}"),
        }
    }

    fn reset_item(&self, reset: &Reset) -> serde_json::Value {
        let mut item = serde_json::json!({
            "operation_id": reset.operation,
            "device_key_id": reset.device_key_id,
            "requesting_public_key": standard().encode(&reset.key),
            "requesting_name": reset.name,
            "requesting_platform": reset.platform,
            "status": self.reset_status(reset),
            "created_at": rfc3339(reset.created_ms),
            "execute_after": rfc3339(reset.execute_after_ms),
            "join_request_id": reset.join,
        });
        if let Some(by) = &reset.resolved_by {
            item["resolved_by_device_key_id"] = by.clone().into();
        }
        item
    }

    /// The routes under `/keys/v1/reset-requests/`: `rest` is the path after
    /// it. `enrolled` says of a device ID whether it is active with its
    /// envelope.
    pub(super) fn reset_route(
        &mut self,
        method: Method,
        rest: &str,
        body: &[u8],
        enrolled: impl Fn(&str) -> bool,
    ) -> HttpAnswer {
        if !self.reset_routes {
            return response(404, br#"{"message":"Not Found"}"#);
        }
        match (method, rest.split_once('/')) {
            (Method::Get, None) if rest == "pending" => {
                match self
                    .resets
                    .iter()
                    .find(|reset| self.reset_status(reset) == "pending")
                {
                    Some(reset) => response(200, self.reset_item(reset).to_string().as_bytes()),
                    None => response(204, b""),
                }
            }
            (Method::Get, None) => match self.resets.iter().find(|reset| reset.operation == rest) {
                Some(reset) => response(200, self.reset_item(reset).to_string().as_bytes()),
                None => error(404, "reset_request_not_found"),
            },
            (Method::Post, Some((operation, "deny"))) => {
                let Ok(body) = serde_json::from_slice::<serde_json::Value>(body) else {
                    return error(400, "invalid_request");
                };
                let Some(device) = body["device_key_id"].as_str() else {
                    return error(400, "invalid_request");
                };
                let Some(index) = self
                    .resets
                    .iter()
                    .position(|reset| reset.operation == operation)
                else {
                    return error(404, "reset_request_not_found");
                };
                if !enrolled(device) {
                    return error(403, "not_enrolled");
                }
                let status = self.reset_status(&self.resets[index]);
                if status != "pending" {
                    return response(
                        409,
                        serde_json::json!({"code": "not_pending", "message": "no", "details": {"status": status}})
                            .to_string()
                            .as_bytes(),
                    );
                }
                let reset = &mut self.resets[index];
                reset.status = "denied".into();
                reset.resolved_by = Some(device.into());
                let join = reset.join.clone();
                if let Some(row) = self
                    .rows
                    .iter_mut()
                    .find(|row| row.request_id == join && row.status == "pending")
                {
                    row.status = "denied".into();
                    row.resolved_by = Some(device.into());
                }
                response(
                    200,
                    serde_json::json!({"operation_id": operation, "status": "denied"})
                        .to_string()
                        .as_bytes(),
                )
            }
            _ => response(404, br#"{"message":"Not Found"}"#),
        }
    }
}

/// The model against the core's readers (`phi_core::keys::join`): both kinds
/// of request share the list and the routes, as on the deployed service.
#[test]
fn both_kinds_of_request_share_one_table() {
    use phi_core::{
        ids::OperationId,
        keys::{
            http::{Answer, Body},
            join::{self, OperationAnswer, Pending, Requested, Resolved},
        },
    };
    fn read(answer: &HttpAnswer) -> (u16, Vec<u8>) {
        match answer {
            HttpAnswer::Response { status, body, .. } => (*status, body.clone()),
            other => panic!("{other:?}"),
        }
    }
    fn pending(joins: &Joins) -> Vec<join::JoinRequest> {
        let (status, body) = read(&joins.pending());
        match join::read_pending(Answer::Response {
            status,
            body: &body,
        }) {
            Pending::Listed(list) => list,
            other => panic!("{other:?}"),
        }
    }
    fn put(joins: &mut Joins, op: &str, key: u8, cancel: bool) -> OperationAnswer {
        let request = join::operation(
            OperationId::parse(op).unwrap(),
            &[key; 32],
            "New Mac",
            "macos",
            cancel,
        );
        let Some(Body::Json(body)) = request.body else {
            panic!()
        };
        let (status, body) = read(&joins.operation(op, &body));
        join::read_operation(Answer::Response {
            status,
            body: &body,
        })
    }
    fn resolved(reply: (u16, Vec<u8>)) -> Resolved {
        join::read_resolved(Answer::Response {
            status: reply.0,
            body: &reply.1,
        })
    }
    fn detail(joins: &Joins, id: &str) -> join::RequestDetail {
        let (status, body) = read(&joins.get(id));
        match join::read_request(Answer::Response {
            status,
            body: &body,
        }) {
            Requested::Found(detail) => *detail,
            other => panic!("{other:?}"),
        }
    }
    const LEGACY: &[u8] =
        br#"{"requesting_public_key":"AQID","name":"Old Mac","platform":"macos"}"#;
    const OP: &str = "032169a1-118a-4cd9-987e-954bfab287e9";
    const OTHER_OP: &str = "132169a1-118a-4cd9-987e-954bfab287e9";
    const APPROVE: &[u8] =
        br#"{"granted_ark_envelope":"AQID","resolved_by_device_key_id":"approver-0001"}"#;
    const STRANGER: &[u8] =
        br#"{"granted_ark_envelope":"AQID","resolved_by_device_key_id":"stranger-0001"}"#;
    let mut joins = Joins {
        now_ms: 1_796_379_072_000,
        ..Joins::default()
    };
    let active = |id: &str| (id == "approver-0001", id == "approver-0001");
    // A legacy request and an operation-bound one.
    let legacy = read(&joins.post(LEGACY));
    assert_eq!(legacy.0, 200);
    let OperationAnswer::Receipt {
        request_id,
        cancelled: false,
        ..
    } = put(&mut joins, OP, 9, false)
    else {
        panic!()
    };
    // A retry answers the same request and takes no other slot.
    assert!(matches!(
        put(&mut joins, OP, 9, false),
        OperationAnswer::Receipt { request_id: ref again, .. } if *again == request_id
    ));
    let list = pending(&joins);
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].created_ms, joins.now_ms);
    assert_eq!(list[0].expires_ms, None);
    // Other input under the operation is a conflict.
    assert_eq!(put(&mut joins, OP, 8, false), OperationAnswer::Conflict);
    // The legacy approve takes the bound request, only from an active device.
    assert_eq!(
        resolved(read(&joins.resolve(&request_id, STRANGER, true, active))),
        Resolved::Invalid
    );
    assert_eq!(
        resolved(read(&joins.resolve(&request_id, APPROVE, true, active))),
        Resolved::Done
    );
    assert_eq!(
        resolved(read(&joins.resolve(&request_id, APPROVE, true, active))),
        Resolved::NotPending
    );
    assert_eq!(
        resolved(read(&joins.resolve("unknown", b"", false, active))),
        Resolved::NotPending
    );
    let approved = detail(&joins, &request_id);
    assert_eq!(approved.request.status, "approved");
    assert_eq!(approved.envelope, [1, 2, 3]);
    assert_eq!(approved.resolved_by.as_deref(), Some("approver-0001"));
    assert_eq!(approved.operation_cancelled, Some(false));
    // A cancel that comes first latches; the list never shows the request.
    assert!(matches!(
        put(&mut joins, OTHER_OP, 7, true),
        OperationAnswer::Receipt {
            cancelled: true,
            ..
        }
    ));
    assert!(matches!(
        put(&mut joins, OTHER_OP, 7, false),
        OperationAnswer::Receipt {
            cancelled: true,
            ..
        }
    ));
    assert_eq!(pending(&joins).len(), 1);
    // The quota counts waiting requests only, and the TTL ends them.
    for _ in 0..2 {
        assert_eq!(read(&joins.post(LEGACY)).0, 200);
    }
    assert_eq!(read(&joins.post(LEGACY)).0, 429);
    joins.now_ms += TTL_MS;
    assert!(pending(&joins).is_empty());
    let legacy_id = serde_json::from_slice::<serde_json::Value>(&legacy.1).unwrap()["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(detail(&joins, &legacy_id).request.status, "expired");
    assert_eq!(
        resolved(read(&joins.resolve(&legacy_id, b"", false, active))),
        Resolved::NotPending
    );
    // Service main names the expiry and wants an enrolled approver.
    joins.main = true;
    assert_eq!(read(&joins.post(LEGACY)).0, 200);
    let list = pending(&joins);
    assert_eq!(list[0].expires_ms, Some(joins.now_ms + TTL_MS));
    let half = |id: &str| (id == "approver-0001", false);
    assert_eq!(
        resolved(read(&joins.resolve(
            &list[0].request_id,
            APPROVE,
            true,
            half
        ))),
        Resolved::NotEnrolled
    );
}

/// The requests to start over of the model against the service's SQL
/// (`compatibility/reset-request-service.json`, recorded from sync-service
/// `b93d1a2` in a disposable PostgreSQL cluster): each recorded scenario is
/// played on the model through its routes, and what the model then answers
/// is compared with the recorded observation. The account activity and the
/// written expiry are not modelled; those observations are skipped by name.
#[test]
fn the_requests_to_start_over_follow_the_recorded_service_rules() {
    use serde_json::{Value, json};
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/reset-request-service.json"
    ))
    .unwrap();
    let recorded = reference["cases"].as_array().unwrap();
    let status_of = |answer: &HttpAnswer| match answer {
        HttpAnswer::Response { status, .. } => *status,
        other => panic!("{other:?}"),
    };
    let body_of = |answer: &HttpAnswer| match answer {
        HttpAnswer::Response { body, .. } => serde_json::from_slice::<Value>(body).ok(),
        other => panic!("{other:?}"),
    };
    let model = || Joins {
        main: true,
        reset_routes: true,
        now_ms: 1_796_379_072_345,
        ..Joins::default()
    };
    let enrolled = |device: &str| device == "d1";
    // The names that the recorded rows carry, for the model's IDs.
    let named = |joins: &Joins, name: &str, id: &str| {
        if joins.resets.iter().any(|reset| reset.join == id) {
            format!("join-{name}")
        } else {
            "join-ordinary".into()
        }
    };
    let pending = |joins: &mut Joins, name: &str| {
        let answer = joins.reset_route(Method::Get, "pending", b"", enrolled);
        body_of(&answer).map_or(Value::Null, |item| {
            json!({
                "operation": format!("00000000-0000-4000-8000-00000000000{}", " abcdef".find(name).unwrap()),
                "join": named(joins, name, item["join_request_id"].as_str().unwrap()),
                "status": item["status"],
            })
        })
    };
    let status = |joins: &mut Joins, operation: &str| {
        let item = body_of(&joins.reset_route(Method::Get, operation, b"", enrolled)).unwrap();
        json!({
            "status": item["status"],
            "resolved_by": item["resolved_by_device_key_id"].as_str().unwrap_or(""),
        })
    };
    let listed = |joins: &Joins, name: &str| {
        let list = body_of(&joins.pending()).unwrap();
        let mut names: Vec<String> = list
            .as_array()
            .unwrap()
            .iter()
            .map(|item| named(joins, name, item["request_id"].as_str().unwrap()))
            .collect();
        names.sort();
        json!(names)
    };
    let join_row = |joins: &Joins, id: &str| {
        let row = joins.rows.iter().find(|row| row.request_id == id).unwrap();
        json!({"status": row.status, "resolved_by": row.resolved_by.clone().unwrap_or_default()})
    };
    let decline = |joins: &mut Joins, operation: &str| {
        let body = json!({"device_key_id": "d1"}).to_string();
        let answer = joins.reset_route(
            Method::Post,
            &format!("{operation}/deny"),
            body.as_bytes(),
            enrolled,
        );
        u8::from(status_of(&answer) == 200)
    };
    let resolve = |joins: &mut Joins, id: &str, approve: bool| {
        let before = joins
            .resets
            .iter()
            .filter(|reset| reset.status == "pending")
            .count();
        let body = json!({"granted_ark_envelope": standard().encode([1; 48]), "resolved_by_device_key_id": "d1"})
            .to_string();
        let answer = joins.resolve(id, body.as_bytes(), approve, |_| (true, true));
        let changed = u8::from(status_of(&answer) == 204);
        let after = joins
            .resets
            .iter()
            .filter(|reset| reset.status == "pending")
            .count();
        json!({"join": changed, "linked": before - after})
    };
    let mut seen = Vec::new();
    let key = vec![7; 32];

    let mut a = model();
    let (op, join) = a.start_over("asker", key.clone(), "Mac");
    seen.push(
        json!({"case": "created", "pending": pending(&mut a, "a"), "joins": listed(&a, "a"),
                     "status": status(&mut a, &op)}),
    );
    let declined = decline(&mut a, &op);
    seen.push(json!({"case": "declined_by_the_reset_route", "changed": declined, "pending": pending(&mut a, "a"),
                     "joins": listed(&a, "a"), "status": status(&mut a, &op), "join_row": join_row(&a, &join)}));
    seen.push(json!({"case": "declined_again", "changed": decline(&mut a, &op)}));

    let mut b = model();
    let (op, join) = b.start_over("asker", key.clone(), "Mac");
    let moved = resolve(&mut b, &join, false);
    seen.push(json!({"case": "denied_by_the_join_route", "resolved": moved, "pending": pending(&mut b, "b"),
                     "status": status(&mut b, &op), "join_row": join_row(&b, &join)}));

    let mut c = model();
    let (op, join) = c.start_over("asker", key.clone(), "Mac");
    let moved = resolve(&mut c, &join, true);
    seen.push(json!({"case": "approved_by_the_join_route", "resolved": moved, "pending": pending(&mut c, "c"),
                     "status": status(&mut c, &op), "join_row": join_row(&c, &join)}));

    let mut d = model();
    let (op, join) = d.start_over("asker", key.clone(), "Mac");
    d.move_date(&op, -COOLING_OFF_MS - 60 * 60 * 1000);
    let approve = resolve(&mut d, &join, true);
    seen.push(
        json!({"case": "past_its_date", "pending": pending(&mut d, "d"), "joins": listed(&d, "d"),
                     "status": status(&mut d, &op), "approve": approve}),
    );
    let declined = decline(&mut d, &op);
    seen.push(json!({"case": "declined_past_its_date", "changed": declined, "status": status(&mut d, &op)}));

    let mut e = model();
    let (op, _) = e.start_over("asker", key.clone(), "Mac");
    e.move_date(&op, -COOLING_OFF_MS - 8 * 24 * 60 * 60 * 1000);
    seen.push(
        json!({"case": "run_out", "pending": pending(&mut e, "e"), "status": status(&mut e, &op)}),
    );

    let mut f = model();
    f.start_over("asker", key.clone(), "Mac");
    let ordinary = f.create(None, vec![1], "Other", "ios");
    let joins = listed(&f, "f");
    let pending_f = pending(&mut f, "f");
    let denied = resolve(&mut f, &ordinary, false);
    seen.push(
        json!({"case": "listed_beside_an_ordinary_join", "joins": joins, "pending": pending_f,
                     "ordinary_deny": denied}),
    );

    // The observations of the account activity and of the written expiry
    // are the service's own; the model keeps neither.
    let compared: Vec<Value> = recorded
        .iter()
        .filter(|case| {
            !matches!(
                case["case"].as_str().unwrap(),
                "a_device_unused_for_40_days" | "run_out_written"
            )
        })
        .map(|case| {
            let mut case = case.clone();
            case.as_object_mut().unwrap().remove("active");
            case
        })
        .collect();
    assert_eq!(Value::from(seen), Value::from(compared));
}
