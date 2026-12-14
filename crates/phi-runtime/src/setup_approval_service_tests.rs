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
//! reads an expired pending row as `expired`). `main` adds what the service
//! changed after `8c5b3d8` (in production since `ef28853`, 2026-12-01):
//! `expires_at` on every read, and an approver that holds no envelope is
//! `403 not_enrolled`.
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
//! asking side (`CreateResetRequest`, `CancelResetRequest`,
//! `ExecuteResetRequest`): the request with its gates in the source's order
//! (a sign-in that is not recent, an account without keys, a device that
//! the account knows, another pending request, activity within 30 days),
//! the replay of the same input and the conflict of other input, the
//! withdrawal by the requester, which is no activity, and the execution
//! after the date, which activity since the gate blocks (committed) and
//! which otherwise empties the account (the key service model drops its
//! account then). The account activity is the newest of what a test sets
//! (a device seen or enrolled, `activity`) and the resolutions that the
//! service counts. `compatibility/reset-request-service.json` and
//! `compatibility/reset-request-requester-service.json` check the model;
//! a device that comes back during the deletes (the purge's own check) is
//! not modelled.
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
/// The account is active while its newest activity is younger than this
/// (`InactivityThreshold`).
pub(super) const INACTIVITY_MS: i64 = 30 * 24 * 60 * 60 * 1000;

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
    /// When it was resolved.
    pub(super) resolved_ms: Option<i64>,
}

/// A request to start sync over (`account_reset_requests`).
#[derive(Clone, Debug)]
pub(super) struct Reset {
    pub(super) operation: String,
    pub(super) device_key_id: String,
    pub(super) key: Vec<u8>,
    pub(super) name: String,
    pub(super) platform: String,
    /// `pending`, `approved`, `denied`, `cancelled`, `blocked` or
    /// `expired`; a pending one past its expiry reads as `expired`.
    pub(super) status: String,
    pub(super) created_ms: i64,
    pub(super) execute_after_ms: i64,
    pub(super) join: String,
    pub(super) resolved_by: Option<String>,
    /// When it was resolved.
    pub(super) resolved_ms: Option<i64>,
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
    /// The sign-in is older than a request to start over takes (the token's
    /// `auth_time`).
    pub(super) stale_sign_in: bool,
    /// The account has keys; the key service model sets it before each
    /// request of these routes.
    pub(super) has_keys: bool,
    /// Every device ID that the account knows, revoked ones included; set
    /// like `has_keys`.
    pub(super) known_devices: Vec<String>,
    /// The newest activity of a device of the account apart from the
    /// resolutions (a device seen by its rounds, or one enrolled), with the
    /// name of a device seen; a test sets it.
    pub(super) activity: Option<(i64, String)>,
    /// An execution emptied the account; the key service model takes it and
    /// drops the account.
    pub(super) executed: bool,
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

/// An error with its details.
fn coded(status: u16, code: &str, details: serde_json::Value) -> HttpAnswer {
    response(
        status,
        serde_json::json!({"code": code, "message": "no", "details": details})
            .to_string()
            .as_bytes(),
    )
}

fn not_pending(status: &str) -> HttpAnswer {
    coded(409, "not_pending", serde_json::json!({"status": status}))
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
            resolved_ms: None,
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
        let now = self.now_ms;
        let row = &mut self.rows[index];
        row.resolved_ms = Some(now);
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
            reset.resolved_ms = Some(now);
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
            resolved_ms: None,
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
            "cancelled" => "cancelled",
            "blocked" => "blocked",
            "expired" => "expired",
            other => panic!("{other}"),
        }
    }

    /// The account activity (`accountActivity`): the newest of what a test
    /// set and the resolutions that count (a join row resolved by a device,
    /// a request blocked, or approved or declined by a device), with the
    /// name of a device seen when that is the newest.
    pub(super) fn last_activity(&self) -> Option<(i64, String)> {
        let resolutions = self
            .rows
            .iter()
            .filter(|row| row.resolved_by.as_ref().is_some_and(|by| !by.is_empty()))
            .filter_map(|row| row.resolved_ms)
            .chain(
                self.resets
                    .iter()
                    .filter(|reset| {
                        reset.status == "blocked"
                            || (matches!(reset.status.as_str(), "approved" | "denied")
                                && reset.resolved_by.as_ref().is_some_and(|by| !by.is_empty()))
                    })
                    .filter_map(|reset| reset.resolved_ms),
            )
            .max();
        match (&self.activity, resolutions) {
            (Some((at, name)), Some(resolved)) if *at >= resolved => Some((*at, name.clone())),
            (_, Some(resolved)) => Some((resolved, String::new())),
            (activity, None) => activity.clone(),
        }
    }

    /// The lazy expiry of a write (`expireStaleResetRequests`).
    fn expire_stale(&mut self) {
        let now = self.now_ms;
        let mut joins = Vec::new();
        for reset in &mut self.resets {
            if reset.status == "pending" && reset.execute_after_ms + PENDING_EXPIRY_MS < now {
                reset.status = "expired".into();
                reset.resolved_ms = Some(now);
                joins.push(reset.join.clone());
            }
        }
        self.deny_join_rows(&joins, "");
    }

    /// Denies the waiting join rows of these IDs, recording `by`.
    fn deny_join_rows(&mut self, ids: &[String], by: &str) {
        let now = self.now_ms;
        for row in &mut self.rows {
            if ids.contains(&row.request_id) && row.status == "pending" {
                row.status = "denied".into();
                row.resolved_by = Some(by.into());
                row.resolved_ms = Some(now);
            }
        }
    }

    /// Closes a pending request (`closeResetRequest`): its status and
    /// resolver, and its join row denied with `join_by`.
    fn close(&mut self, index: usize, status: &str, by: &str, join_by: &str) {
        let now = self.now_ms;
        let reset = &mut self.resets[index];
        reset.status = status.into();
        reset.resolved_by = Some(by.into());
        reset.resolved_ms = Some(now);
        let join = reset.join.clone();
        self.deny_join_rows(&[join], join_by);
    }

    /// `PUT /keys/v1/reset-requests/{operation}` (`CreateResetRequest`).
    fn put_reset(&mut self, operation: &str, body: &[u8]) -> HttpAnswer {
        let canonical = phi_core::ids::OperationId::parse(operation)
            .is_ok_and(|id| id.to_lowercase() == operation);
        let Ok(body) = serde_json::from_slice::<serde_json::Value>(body) else {
            return error(400, "invalid_request");
        };
        let key = body["requesting_public_key"]
            .as_str()
            .and_then(|text| standard().decode(text).ok());
        let (Some(device), Some(key), Some(name), Some(platform)) = (
            body["device_key_id"].as_str(),
            key,
            body["name"].as_str(),
            body["platform"].as_str(),
        ) else {
            return error(400, "invalid_request");
        };
        if !canonical || device.is_empty() || key.is_empty() {
            return error(400, "invalid_request");
        }
        // The sign-in is checked before the operation is looked up.
        if self.stale_sign_in {
            return error(403, "stale_authentication");
        }
        self.expire_stale();
        if let Some(reset) = self
            .resets
            .iter()
            .find(|reset| reset.operation == operation)
        {
            if reset.device_key_id != device
                || reset.key != key
                || reset.name != name
                || reset.platform != platform
            {
                return error(409, "reset_request_conflict");
            }
            return response(200, self.reset_item(reset).to_string().as_bytes());
        }
        if !self.has_keys {
            return error(404, "account_not_found");
        }
        if self.known_devices.iter().any(|known| known == device) {
            return error(400, "device_known");
        }
        if let Some(reset) = self.resets.iter().find(|reset| reset.status == "pending") {
            return coded(
                409,
                "reset_request_exists",
                serde_json::json!({"execute_after": rfc3339(reset.execute_after_ms)}),
            );
        }
        if let Some((at, name)) = self.last_activity()
            && self.now_ms - at < INACTIVITY_MS
        {
            let mut details = serde_json::json!({"last_active_at": rfc3339(at)});
            if !name.is_empty() {
                details["device_name"] = name.into();
            }
            return coded(409, "devices_active", details);
        }
        let join = self.create(None, key.clone(), name, platform);
        let execute_after_ms = self.now_ms + COOLING_OFF_MS;
        if let Some(row) = self.rows.iter_mut().find(|row| row.request_id == join) {
            row.expires_ms = Some(execute_after_ms);
        }
        self.resets.push(Reset {
            operation: operation.into(),
            device_key_id: device.into(),
            key,
            name: name.into(),
            platform: platform.into(),
            status: "pending".into(),
            created_ms: self.now_ms,
            execute_after_ms,
            join,
            resolved_by: None,
            resolved_ms: None,
        });
        let item = self.reset_item(self.resets.last().unwrap());
        response(200, item.to_string().as_bytes())
    }

    /// `POST …/cancel` (`CancelResetRequest`): the requester withdraws it.
    fn cancel_reset(&mut self, operation: &str, device: &str) -> HttpAnswer {
        self.expire_stale();
        let Some(index) = self
            .resets
            .iter()
            .position(|reset| reset.operation == operation)
        else {
            return error(404, "reset_request_not_found");
        };
        if self.resets[index].device_key_id != device {
            return error(403, "not_requester");
        }
        let status = self.reset_status(&self.resets[index]);
        if status != "pending" {
            return not_pending(status);
        }
        self.close(index, "cancelled", device, "");
        response(
            200,
            serde_json::json!({"operation_id": operation, "status": "cancelled"})
                .to_string()
                .as_bytes(),
        )
    }

    /// `POST …/execute` (`ExecuteResetRequest`): after the date, activity
    /// since the gate blocks it; otherwise the account is emptied.
    fn execute_reset(&mut self, operation: &str, device: &str) -> HttpAnswer {
        self.expire_stale();
        let Some(index) = self
            .resets
            .iter()
            .position(|reset| reset.operation == operation)
        else {
            return error(404, "reset_request_not_found");
        };
        let reset = &self.resets[index];
        if reset.device_key_id != device {
            return error(403, "not_requester");
        }
        let status = self.reset_status(reset);
        if status != "pending" {
            return not_pending(status);
        }
        if self.now_ms < reset.execute_after_ms {
            return coded(
                409,
                "too_early",
                serde_json::json!({"execute_after": rfc3339(reset.execute_after_ms)}),
            );
        }
        let gate = (self.now_ms - INACTIVITY_MS).min(reset.created_ms);
        if let Some((at, _)) = self.last_activity()
            && at > gate
        {
            self.close(index, "blocked", "", "");
            return coded(
                409,
                "devices_active",
                serde_json::json!({"last_active_at": rfc3339(at)}),
            );
        }
        self.rows.clear();
        self.resets.clear();
        self.activity = None;
        self.executed = true;
        response(
            200,
            serde_json::json!({"operation_id": operation, "device_key_id": device,
                               "status": "executed", "outcome": "reset"})
            .to_string()
            .as_bytes(),
        )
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
            (Method::Put, None) => self.put_reset(rest, body),
            (Method::Post, Some((operation, action @ ("cancel" | "execute")))) => {
                let device = serde_json::from_slice::<serde_json::Value>(body)
                    .ok()
                    .and_then(|body| body["device_key_id"].as_str().map(str::to_owned));
                let Some(device) = device else {
                    return error(400, "invalid_request");
                };
                if action == "cancel" {
                    self.cancel_reset(operation, &device)
                } else {
                    self.execute_reset(operation, &device)
                }
            }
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
                    return not_pending(status);
                }
                self.close(index, "denied", device, device);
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

/// The asking side of the model against the service's SQL
/// (`compatibility/reset-request-requester-service.json`, recorded from
/// sync-service `b93d1a2` in a disposable PostgreSQL cluster): each recorded
/// scenario is played on the model through its routes, and what the model
/// answers is compared with the recorded observation. The rows that the
/// account holds before and after an execution and its reset mark are the
/// key service model's (`Service::start_over_executed`), not the join
/// model's; those members are left out, and the account's keys are dropped
/// here as that model drops them.
#[test]
fn the_asking_side_follows_the_recorded_service_rules() {
    use serde_json::{Value, json};
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/reset-request-requester-service.json"
    ))
    .unwrap();
    let recorded = reference["cases"].as_array().unwrap();
    const DAY: i64 = 24 * 60 * 60 * 1000;
    let now = 1_796_379_072_345;
    let model = |keys: bool| Joins {
        main: true,
        reset_routes: true,
        now_ms: now,
        has_keys: keys,
        ..Joins::default()
    };
    let read = |answer: HttpAnswer| match answer {
        HttpAnswer::Response { status, body, .. } => (
            status,
            serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
        ),
        other => panic!("{other:?}"),
    };
    let operation = |letter: char| {
        format!(
            "00000000-0000-4000-8000-00000000000{}",
            " abcdefghi".find(letter).unwrap()
        )
    };
    let put = |joins: &mut Joins, letter: char, device: &str, name: &str, key: u8| {
        let before = joins.resets.len();
        let body =
            json!({"device_key_id": device, "requesting_public_key": standard().encode([key; 8]),
                          "name": name, "platform": "macos"})
            .to_string();
        let (status, item) =
            read(joins.reset_route(Method::Put, &operation(letter), body.as_bytes(), |_| false));
        let code = item["code"].as_str().unwrap_or_default().to_owned();
        match (status, code.as_str()) {
            (200, _) if joins.resets.len() > before => {
                let reset = joins.resets.last().unwrap();
                let row = joins
                    .rows
                    .iter()
                    .find(|row| row.request_id == reset.join)
                    .unwrap();
                json!({"outcome": "created", "status": item["status"],
                       "waits_seconds": (reset.execute_after_ms - reset.created_ms) / 1000,
                       "join_row_expires_at_the_date": row.expires_ms == Some(reset.execute_after_ms)})
            }
            (200, _) => json!({"outcome": "replayed", "status": item["status"]}),
            (409, "reset_request_exists") => {
                let pending = joins
                    .resets
                    .iter()
                    .find(|reset| reset.status == "pending")
                    .unwrap();
                json!({"outcome": "reset_request_exists", "execute_after_is_the_pending_ones":
                       item["details"]["execute_after"] == rfc3339(pending.execute_after_ms).as_str()})
            }
            (409, "devices_active") => json!({"outcome": "devices_active",
                "device_name": item["details"]["device_name"].as_str().unwrap_or_default()}),
            (409, "reset_request_conflict") => json!({"outcome": "conflict"}),
            (_, code) => json!({ "outcome": code }),
        }
    };
    let resolve = |joins: &mut Joins, letter: char, device: &str, action: &str| {
        let body = json!({ "device_key_id": device }).to_string();
        let path = format!("{}/{action}", operation(letter));
        let (status, item) =
            read(joins.reset_route(Method::Post, &path, body.as_bytes(), |_| false));
        let code = item["code"].as_str().unwrap_or_default().to_owned();
        match (status, code.as_str(), action) {
            (200, _, "cancel") => json!({"outcome": "cancelled", "changed": 1}),
            (200, _, _) => json!({"outcome": "executed"}),
            (409, "not_pending", _) => {
                json!({"outcome": "not_pending", "status": item["details"]["status"]})
            }
            (409, "too_early", _) => {
                let reset = joins
                    .resets
                    .iter()
                    .find(|reset| reset.operation == operation(letter))
                    .unwrap();
                json!({"outcome": "too_early", "execute_after_is_the_requests":
                       item["details"]["execute_after"] == rfc3339(reset.execute_after_ms).as_str()})
            }
            (409, "devices_active", _) => json!({"outcome": "devices_active", "blocked": joins
                .resets
                .iter()
                .any(|reset| reset.operation == operation(letter) && reset.status == "blocked")}),
            (_, code, _) => json!({ "outcome": code }),
        }
    };
    let status = |joins: &mut Joins, letter: char| {
        let (code, item) = read(joins.reset_route(Method::Get, &operation(letter), b"", |_| false));
        if code == 200 {
            item["status"].clone()
        } else {
            Value::Null
        }
    };
    let pending = |joins: &mut Joins| {
        let (_, item) = read(joins.reset_route(Method::Get, "pending", b"", |_| false));
        item["operation_id"].clone()
    };
    let join_row = |joins: &Joins, letter: char| {
        let Some(reset) = joins
            .resets
            .iter()
            .find(|reset| reset.operation == operation(letter))
        else {
            return Value::Null;
        };
        let row = joins
            .rows
            .iter()
            .find(|row| row.request_id == reset.join)
            .unwrap();
        json!({"status": row.status, "resolved_by": row.resolved_by.clone().unwrap_or("<null>".into())})
    };
    let active = |joins: &Joins| {
        joins
            .last_activity()
            .is_some_and(|(at, _)| joins.now_ms - at < INACTIVITY_MS)
    };
    let date = |joins: &mut Joins, letter: char, created: i64, after: i64| {
        let now = joins.now_ms;
        let reset = joins
            .resets
            .iter_mut()
            .find(|reset| reset.operation == operation(letter))
            .unwrap();
        reset.created_ms = now - created * DAY;
        reset.execute_after_ms = now - after * DAY;
    };
    let mut seen = Vec::new();

    let mut a = model(false);
    seen.push(
        json!({"case": "an_account_without_keys", "put": put(&mut a, 'a', "asker", "Mac", 7)}),
    );
    a.has_keys = true;
    a.known_devices = vec!["asker".into()];
    seen.push(json!({"case": "a_device_known_to_the_account_even_revoked",
                     "put": put(&mut a, 'a', "asker", "Mac", 7)}));
    let mut b = model(true);
    b.activity = Some((now - DAY / 20, "Office Mac".into()));
    seen.push(json!({"case": "a_device_seen_within_the_threshold", "put": put(&mut b, 'b', "asker", "Mac", 7),
                     "pending": pending(&mut b)}));
    let mut d = model(true);
    d.activity = Some((now - 5 * DAY, String::new()));
    seen.push(json!({"case": "a_device_enrolled_within_the_threshold",
                     "put": put(&mut d, 'a', "asker", "Mac", 7)}));

    let mut c = model(true);
    c.activity = Some((now - 40 * DAY, "Office Mac".into()));
    let created = put(&mut c, 'c', "asker", "Mac", 7);
    seen.push(json!({"case": "created", "put": created, "pending": pending(&mut c), "status": status(&mut c, 'c'),
                     "join_row": join_row(&c, 'c'), "active": active(&c)}));
    seen.push(json!({"case": "replayed", "put": put(&mut c, 'c', "asker", "Mac", 7), "pending": pending(&mut c)}));
    seen.push(
        json!({"case": "replayed_with_another_name", "put": put(&mut c, 'c', "asker", "Other", 7)}),
    );
    seen.push(
        json!({"case": "replayed_with_another_key", "put": put(&mut c, 'c', "asker", "Mac", 8)}),
    );
    seen.push(
        json!({"case": "replayed_by_another_device", "put": put(&mut c, 'c', "other", "Mac", 7)}),
    );
    seen.push(json!({"case": "a_second_request", "put": put(&mut c, 'd', "asker", "Mac", 7)}));
    let early = resolve(&mut c, 'c', "asker", "execute");
    seen.push(json!({"case": "executed_before_its_date", "execute": early, "status": status(&mut c, 'c')}));
    seen.push(json!({"case": "executed_by_another_device", "execute": resolve(&mut c, 'c', "other", "execute")}));
    let other = resolve(&mut c, 'c', "other", "cancel");
    seen.push(json!({"case": "cancelled_by_another_device", "cancel": other, "status": status(&mut c, 'c')}));
    let cancelled = resolve(&mut c, 'c', "asker", "cancel");
    seen.push(json!({"case": "cancelled", "cancel": cancelled, "status": status(&mut c, 'c'),
                     "pending": pending(&mut c), "join_row": join_row(&c, 'c'), "active": active(&c)}));
    seen.push(
        json!({"case": "cancelled_again", "cancel": resolve(&mut c, 'c', "asker", "cancel")}),
    );
    seen.push(json!({"case": "replayed_after_its_cancellation", "put": put(&mut c, 'c', "asker", "Mac", 7)}));
    seen.push(json!({"case": "executed_after_its_cancellation",
                     "execute": resolve(&mut c, 'c', "asker", "execute")}));
    let again = put(&mut c, 'e', "asker", "Mac", 7);
    seen.push(json!({"case": "asked_again_after_a_cancellation", "put": again, "pending": pending(&mut c)}));
    date(&mut c, 'e', 3, 1);
    c.activity = Some((now - 2 * DAY, "Office Mac".into()));
    let blocked = resolve(&mut c, 'e', "asker", "execute");
    seen.push(json!({"case": "a_device_seen_since_the_request", "execute": blocked, "status": status(&mut c, 'e'),
                     "join_row": join_row(&c, 'e'), "pending": pending(&mut c), "active": active(&c)}));
    seen.push(json!({"case": "executed_after_its_block", "execute": resolve(&mut c, 'e', "asker", "execute")}));
    seen.push(
        json!({"case": "replayed_after_its_block", "put": put(&mut c, 'e', "asker", "Mac", 7)}),
    );

    let mut f = model(true);
    f.activity = Some((now - 40 * DAY, "Office Mac".into()));
    put(&mut f, 'f', "asker", "Mac", 7);
    date(&mut f, 'f', 3, 1);
    let executed = resolve(&mut f, 'f', "asker", "execute");
    assert!(std::mem::take(&mut f.executed));
    // The key service model drops the account with it.
    f.has_keys = false;
    seen.push(
        json!({"case": "executed", "execute": executed, "status": status(&mut f, 'f'),
                     "pending": pending(&mut f)}),
    );
    seen.push(
        json!({"case": "executed_again", "execute": resolve(&mut f, 'f', "asker", "execute")}),
    );
    seen.push(json!({"case": "cancelled_after_its_execution", "cancel": resolve(&mut f, 'f', "asker", "cancel")}));
    seen.push(json!({"case": "asked_again_after_its_execution", "put": put(&mut f, 'g', "asker", "Mac", 7)}));

    let mut h = model(true);
    put(&mut h, 'h', "asker", "Mac", 7);
    date(&mut h, 'h', 10, 8);
    let run_out = (status(&mut h, 'h'), pending(&mut h));
    seen.push(
        json!({"case": "run_out", "status": run_out.0, "pending": run_out.1,
                     "execute": resolve(&mut h, 'h', "asker", "execute")}),
    );
    let again = put(&mut h, 'i', "asker", "Mac", 7);
    seen.push(
        json!({"case": "asked_again_after_it_ran_out", "put": again, "status": status(&mut h, 'h'),
                     "join_row": join_row(&h, 'h')}),
    );

    let compared: Vec<Value> = recorded
        .iter()
        .map(|case| {
            let mut case = case.clone();
            for member in ["rows_before", "rows_after", "reset_marked"] {
                case.as_object_mut().unwrap().remove(member);
            }
            case
        })
        .collect();
    assert_eq!(Value::from(seen), Value::from(compared));
}
