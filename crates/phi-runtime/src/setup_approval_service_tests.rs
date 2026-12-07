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
use super::response;
use crate::HttpAnswer;
use base64::Engine;

const TTL_MS: i64 = 15 * 60 * 1000;
const MAX_PENDING: usize = 3;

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
}

#[derive(Default)]
pub(super) struct Joins {
    pub(super) rows: Vec<Row>,
    /// The service's clock, in milliseconds since 1970; tests move it.
    pub(super) now_ms: i64,
    /// Model service main instead of `8c5b3d8`.
    pub(super) main: bool,
    next: u32,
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
        row.created_ms + TTL_MS <= self.now_ms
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
            item["expires_at"] = rfc3339(row.created_ms + TTL_MS).into();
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
            grant = Some((envelope, by.to_owned()));
        }
        let Some(index) = self
            .rows
            .iter()
            .position(|row| row.request_id == id && self.waiting(row))
        else {
            return error(409, "join_not_pending");
        };
        let row = &mut self.rows[index];
        match grant {
            Some((envelope, by)) => {
                row.status = "approved".into();
                row.envelope = envelope;
                row.resolved_by = Some(by);
            }
            None => {
                row.status = "denied".into();
                row.resolved_by = Some(String::new());
            }
        }
        response(204, b"")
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
            Requested::Found(detail) => detail,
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
