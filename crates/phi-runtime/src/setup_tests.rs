//! The creation of the account's keys through the runtime, with a synthetic
//! host and a synthetic key service. Nothing here reaches a network or a
//! secret store.
use super::*;
use crate::{
    JoinCancellation, ProfileCreation, ProfileNames, ProfileNamesCompared, ProfileObservation,
    ProfileRename, SetupStage, SetupState,
};
use base64::Engine;
use phi_core::commands::Rejection;
use phi_core::ids::EffectId;
use phi_core::keys::{
    DevicePrivateKey, RecoveryEntropy, SecretText,
    http::{self, Body, Method},
    open_symmetric_key, recovery,
};
use phi_store::data::profile_deletion::NativeResult;
use phi_store::data::{Store, enrollment::Phase, read::Family};
use std::collections::{BTreeMap, BTreeSet};

#[path = "setup_device_tests.rs"]
mod device;
#[path = "setup_approval_service_tests.rs"]
mod join_service;
#[path = "setup_pairing_tests.rs"]
mod pairing;
/// The service model of the Store's replica witnesses, for the commands of
/// the sync protocol.
use super::unlock::service as sync_service;

/// The private key of the synthetic device, and that of another one.
const DEVICE_KEY: [u8; 32] = [111; 32];
const OTHER_DEVICE_KEY: [u8; 32] = [112; 32];

fn response(status: u16, body: &[u8]) -> HttpAnswer {
    HttpAnswer::Response {
        status,
        body: body.to_vec(),
        date: Vec::new(),
        retry_after: Vec::new(),
    }
}

/// A recovery code that is well formed and opens no keys of a test.
fn foreign_code() -> SecretText {
    recovery::encode(&RecoveryEntropy::from_bytes(&[23; 16]).unwrap())
}

/// What the synthetic key service holds for the account: the body of the
/// create that it took, the devices with their envelopes of the account key,
/// and the Phi data key. It creates each once and never replaces one.
#[derive(Default)]
struct Service {
    account: Option<serde_json::Value>,
    /// The bodies of the registrations that it took, each with its status.
    devices: Vec<serde_json::Value>,
    /// The sealed Phi data key, in base64 as it arrived.
    domain: Option<String>,
    /// The Profiles of the account in the order of their creation, each with
    /// its sealed key in base64 as it arrived.
    profiles: Vec<(String, String)>,
    /// The retained outcome of each removal operation: its device and
    /// outcome (sync-service `ad9913c`, `ReconcileRevokeOperation`).
    revocations: BTreeMap<String, (String, String)>,
    /// How many times the account was reset.
    resets: usize,
    /// The operation of every reset request that it took, in order.
    reset_operations: Vec<String>,
    /// The join requests of the account, legacy and operation-bound.
    joins: join_service::Joins,
    /// The service has the key state (sync-service `b93d1a2`). Without it
    /// the model is an instance from before it: it ignores a name and
    /// reports none.
    key_states: bool,
    /// The account's current key state, and how many it ever had.
    key_state: Option<String>,
    key_state_count: u32,
    /// The key state that the recovery envelope was stored with.
    recovery_key_state: Option<String>,
    /// The body of every request that it answered, in order.
    seen: Vec<String>,
    /// The method and path of every request that it answered, in order.
    requests: Vec<String>,
    /// The create answers 204 even with the key state, so that only the
    /// read after it reports the key state (the case for which the Mac
    /// client reads the account back).
    quiet_create: bool,
    /// The key state that the `phi` key is bound to (`keys_domains.go`).
    domain_bound: Option<String>,
    /// The account was reset: its key state is no longer reported with the
    /// `phi` key (`account_reset_marks`).
    reset_marked: bool,
    /// Answers given in place of the model's, in order, each to the next
    /// request whose method and path start with its prefix. Nothing is
    /// applied for them.
    scripted: std::collections::VecDeque<(&'static str, u16, &'static [u8])>,
}
impl Service {
    fn device_list(&self) -> HttpAnswer {
        let list: Vec<_> = self
            .devices
            .iter()
            .map(|device| {
                // The name and the platform as the registration sent them,
                // and the two times that the service keeps (ABI 1.42 reads
                // them; the unlock does not).
                let mut listed = serde_json::json!({
                    "device_key_id": device["device_key_id"],
                    "public_key": device["public_key"],
                    "name": device["name"],
                    "platform": device["platform"],
                    "status": device["status"],
                    "created_at": device
                        .get("created_at")
                        .cloned()
                        .unwrap_or_else(|| "2026-01-02T03:04:05Z".into()),
                });
                if let Some(revoked) = device.get("revoked_at") {
                    listed["revoked_at"] = revoked.clone();
                }
                listed
            })
            .collect();
        response(200, &serde_json::to_vec(&list).unwrap())
    }
    /// Registers a device, or stores the envelope of one that it holds
    /// without one. It refuses another key under a known name and a revoked
    /// device with the reason that the service names.
    fn register(&mut self, body: &[u8]) -> HttpAnswer {
        let mut device: serde_json::Value = serde_json::from_slice(body).unwrap();
        // A named write with an envelope is checked first (`keys_devices.go`,
        // `UpsertAccountDevice`); the binding follows the envelope.
        let named = device
            .as_object_mut()
            .unwrap()
            .remove("key_state_id")
            .and_then(|name| name.as_str().map(str::to_owned));
        if self.key_states && device.get("ark_envelope").is_some() {
            if named.is_some() && named != self.key_state {
                return response(409, br#"{"code":"key_state_changed","message":"no"}"#);
            }
            device["bound"] = named.map_or(serde_json::Value::Null, Into::into);
        }
        let known = self
            .devices
            .iter_mut()
            .find(|held| held["device_key_id"] == device["device_key_id"]);
        match known {
            Some(held) if held["status"] == "revoked" => {
                response(409, br#"{"code":"device_revoked","message":"no"}"#)
            }
            Some(held) if held["public_key"] != device["public_key"] => {
                response(409, br#"{"code":"public_key_mismatch","message":"no"}"#)
            }
            Some(held) => {
                if device.get("ark_envelope").is_some() {
                    held["ark_envelope"] = device["ark_envelope"].clone();
                    held["bound"] = device["bound"].clone();
                }
                response(204, b"")
            }
            None => {
                device["status"] = "active".into();
                self.devices.push(device);
                response(204, b"")
            }
        }
    }
    fn device_envelope(&self, id: &str) -> HttpAnswer {
        let device = self
            .devices
            .iter()
            .find(|device| device["device_key_id"] == id);
        let held = device.and_then(|device| device["ark_envelope"].as_str());
        match held {
            Some(envelope) => {
                let mut answer = serde_json::json!({"ark_envelope": envelope});
                if self.key_states {
                    answer["key_state_id"] = device
                        .and_then(|device| device["bound"].as_str())
                        .unwrap_or_default()
                        .into();
                }
                response(200, &serde_json::to_vec(&answer).unwrap())
            }
            None => response(404, br#"{"code":"not_found"}"#),
        }
    }
    fn domain_key(&self) -> HttpAnswer {
        match &self.domain {
            Some(envelope) => {
                let mut answer = serde_json::json!({"domain_key_envelope": envelope});
                if self.key_states {
                    // The key's binding, and the account's key state while
                    // no reset is recorded (`GetDomainKey`).
                    answer["key_state_id"] = self.domain_bound.clone().unwrap_or_default().into();
                    answer["account_key_state_id"] = if self.reset_marked {
                        String::new()
                    } else {
                        self.key_state.clone().unwrap_or_default()
                    }
                    .into();
                }
                response(200, &serde_json::to_vec(&answer).unwrap())
            }
            None => response(404, br#"{"code":"not_found"}"#),
        }
    }
    fn create_domain_key(&mut self, body: &[u8]) -> HttpAnswer {
        // The unnamed create needs a key state (`unnamed_create_needs_a_key_state`).
        if self.key_states && self.key_state.is_none() {
            return response(404, br#"{"code":"not_initialized","message":"no"}"#);
        }
        if self.domain.is_some() {
            return response(409, br#"{"code":"already_exists"}"#);
        }
        let body: serde_json::Value = serde_json::from_slice(body).unwrap();
        self.domain = Some(body["domain_key_envelope"].as_str().unwrap().to_owned());
        response(201, b"")
    }
    /// `PUT /keys/v1/key-states/{id}/domains/phi`: the conditional create,
    /// and the vouch for the same bytes (`keys_domains.go`).
    fn bound_domain_key(&mut self, id: &str, body: &[u8]) -> HttpAnswer {
        if !self.key_states {
            return response(404, br#"{"message":"Not Found"}"#);
        }
        if self.key_state.as_deref() != Some(id) {
            return response(409, br#"{"code":"key_state_changed","message":"no"}"#);
        }
        let body: serde_json::Value = serde_json::from_slice(body).unwrap();
        let envelope = body["domain_key_envelope"].as_str().unwrap().to_owned();
        match &self.domain {
            None => {
                self.domain = Some(envelope);
                self.domain_bound = Some(id.to_owned());
                response(201, b"")
            }
            Some(held) if *held == envelope => {
                self.domain_bound.get_or_insert_with(|| id.to_owned());
                response(200, b"")
            }
            Some(_) => response(409, br#"{"code":"already_exists","message":"no"}"#),
        }
    }
    /// `PUT /keys/v1/devices/{id}/envelope`: named after the check, unnamed
    /// without it (`SetDeviceEnvelope`).
    fn set_device_envelope(&mut self, id: &str, body: &[u8]) -> HttpAnswer {
        let body: serde_json::Value = serde_json::from_slice(body).unwrap();
        let named = body["key_state_id"].as_str().map(str::to_owned);
        if self.key_states && named.is_some() && named != self.key_state {
            return response(409, br#"{"code":"key_state_changed","message":"no"}"#);
        }
        let key_states = self.key_states;
        let Some(device) = self
            .devices
            .iter_mut()
            .find(|device| device["device_key_id"] == id && device["status"] == "active")
        else {
            return response(404, br#"{"code":"device_not_found","message":"no"}"#);
        };
        device["ark_envelope"] = body["ark_envelope"].clone();
        device["bound"] = match named {
            Some(named) if key_states => named.into(),
            _ => serde_json::Value::Null,
        };
        response(204, b"")
    }
    fn profile_list(&self) -> HttpAnswer {
        let list: Vec<_> = self
            .profiles
            .iter()
            .map(|(id, _)| serde_json::json!({"profile_uuid": id, "has_envelope": true}))
            .collect();
        response(200, &serde_json::to_vec(&list).unwrap())
    }
    fn profile_key(&self, id: &str) -> HttpAnswer {
        match self.profiles.iter().find(|(held, _)| held == id) {
            Some((id, envelope)) => response(
                200,
                &serde_json::to_vec(
                    &serde_json::json!({"profile_uuid": id, "profile_key_envelope": envelope}),
                )
                .unwrap(),
            ),
            None => response(404, br#"{"code":"not_found"}"#),
        }
    }
    /// Replaces the envelope of a Profile key when the service still holds
    /// the expected one, as the service's compare-and-swap does.
    fn replace_profile_key(&mut self, id: &str, body: &[u8]) -> HttpAnswer {
        let body: serde_json::Value = serde_json::from_slice(body).unwrap();
        let expected = body["expected_profile_key_envelope"].as_str().unwrap();
        match self.profiles.iter_mut().find(|(held, _)| held == id) {
            Some((_, envelope)) if envelope == expected => {
                *envelope = body["profile_key_envelope"].as_str().unwrap().to_owned();
                response(204, b"")
            }
            Some(_) => response(409, br#"{"code":"conflict"}"#),
            None => response(404, br#"{"code":"not_found"}"#),
        }
    }
    fn create_profile_key(&mut self, id: &str, body: &[u8]) -> HttpAnswer {
        if self.profiles.iter().any(|(held, _)| held == id) {
            return response(409, br#"{"code":"already_exists"}"#);
        }
        let body: serde_json::Value = serde_json::from_slice(body).unwrap();
        self.profiles.push((
            id.to_owned(),
            body["profile_key_envelope"].as_str().unwrap().to_owned(),
        ));
        response(204, b"")
    }
    /// `PUT /keys/v1/revoke-operations/{operation}`, as the service decides
    /// it: an operation keeps its first outcome, and another device under it
    /// is a conflict.
    fn revoke_operation(&mut self, operation: &str, body: &[u8]) -> HttpAnswer {
        let device = serde_json::from_slice::<serde_json::Value>(body).unwrap()["device_key_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let receipt = |outcome: &str| {
            response(
                200,
                &serde_json::to_vec(&serde_json::json!({
                    "operation_id": operation,
                    "device_key_id": device,
                    "outcome": outcome,
                }))
                .unwrap(),
            )
        };
        if let Some((bound, outcome)) = self.revocations.get(operation) {
            if *bound != device {
                return response(
                    409,
                    br#"{"code":"revoke_operation_conflict","message":"m"}"#,
                );
            }
            return receipt(outcome);
        }
        let active = |held: &serde_json::Value| held["status"] == "active";
        let others = self
            .devices
            .iter()
            .any(|held| held["device_key_id"] != device.as_str() && active(held));
        let outcome = match self
            .devices
            .iter_mut()
            .find(|held| held["device_key_id"] == device.as_str())
        {
            Some(held) if active(held) && others => {
                held["status"] = "revoked".into();
                held["revoked_at"] = "2026-11-22T10:00:00Z".into();
                "revoked"
            }
            Some(held) if active(held) => "last_active_device",
            Some(_) => "revoked",
            None => "missing",
        };
        self.revocations
            .insert(operation.to_owned(), (device.clone(), outcome.to_owned()));
        receipt(outcome)
    }
    /// `PUT /keys/v1/reset-operations/{operation}`, as the service decides
    /// it (`keys_reset.go`): only the last active device purges the account;
    /// no receipt is kept.
    fn reset_operation(&mut self, operation: &str, body: &[u8]) -> HttpAnswer {
        let device = serde_json::from_slice::<serde_json::Value>(body).unwrap()["device_key_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let active = |held: &serde_json::Value| held["status"] == "active";
        let target = self
            .devices
            .iter()
            .any(|held| held["device_key_id"] == device.as_str() && active(held));
        let others = self
            .devices
            .iter()
            .any(|held| held["device_key_id"] != device.as_str() && active(held));
        if target && others {
            return response(409, br#"{"code":"not_last_device","message":"m"}"#);
        }
        if !target && (others || self.account.is_some()) {
            return response(404, br#"{"code":"device_not_found","message":"m"}"#);
        }
        let mut reset_operations = std::mem::take(&mut self.reset_operations);
        reset_operations.push(operation.to_owned());
        *self = Self {
            resets: self.resets + 1,
            reset_operations,
            key_states: self.key_states,
            key_state_count: self.key_state_count,
            reset_marked: true,
            ..Self::default()
        };
        response(
            200,
            &serde_json::to_vec(&serde_json::json!({
                "operation_id": operation,
                "device_key_id": device,
                "outcome": "reset",
            }))
            .unwrap(),
        )
    }
    /// A request to start over was executed: every row of the account is
    /// deleted (`purgeAccountRowsUnlessActive`), the account is marked as
    /// reset, and the join model keeps its configuration (its clock, its
    /// routes, the sign-in) with no rows.
    fn start_over_executed(&mut self) {
        let mut joins = join_service::Joins::default();
        joins.now_ms = self.joins.now_ms;
        joins.main = self.joins.main;
        joins.reset_routes = self.joins.reset_routes;
        joins.stale_sign_in = self.joins.stale_sign_in;
        *self = Self {
            resets: self.resets,
            reset_operations: std::mem::take(&mut self.reset_operations),
            key_states: self.key_states,
            key_state_count: self.key_state_count,
            reset_marked: true,
            joins,
            seen: std::mem::take(&mut self.seen),
            requests: std::mem::take(&mut self.requests),
            scripted: std::mem::take(&mut self.scripted),
            ..Self::default()
        };
    }
    /// Answers one request as the service does.
    fn answer(&mut self, request: &http::Request) -> HttpAnswer {
        let body = match &request.body {
            Some(Body::Json(body)) => body.as_slice(),
            Some(Body::Octets(_)) => panic!("{request:?}"),
            None => &[],
        };
        self.seen.push(String::from_utf8_lossy(body).into_owned());
        self.requests.push(Host::named(request));
        if let Some(&(prefix, status, body)) = self.scripted.front()
            && Host::named(request).starts_with(prefix)
        {
            self.scripted.pop_front();
            return response(status, body);
        }
        match (request.method, request.path.as_str()) {
            (Method::Get, "/keys/v1/account") => self.read(),
            (Method::Put, "/keys/v1/account") => self.create(body),
            (Method::Get, "/keys/v1/devices") => self.device_list(),
            (Method::Post, "/keys/v1/devices") => self.register(body),
            (Method::Get, "/keys/v1/domains/phi") => self.domain_key(),
            (Method::Put, "/keys/v1/domains/phi") => self.create_domain_key(body),
            (Method::Get, "/keys/v1/profiles") => self.profile_list(),
            (Method::Put, path)
                if path.starts_with("/keys/v1/key-states/") && path.ends_with("/domains/phi") =>
            {
                let id = &path["/keys/v1/key-states/".len()..path.len() - "/domains/phi".len()];
                self.bound_domain_key(id, body)
            }
            (Method::Put, path) if path.starts_with("/keys/v1/devices/") => {
                let id = path
                    .strip_prefix("/keys/v1/devices/")
                    .and_then(|rest| rest.strip_suffix("/envelope"))
                    .unwrap_or_else(|| panic!("{request:?}"));
                self.set_device_envelope(id, body)
            }
            (Method::Put, path) if path.starts_with("/keys/v1/revoke-operations/") => {
                self.revoke_operation(&path["/keys/v1/revoke-operations/".len()..], body)
            }
            (Method::Put, path) if path.starts_with("/keys/v1/reset-operations/") => {
                self.reset_operation(&path["/keys/v1/reset-operations/".len()..], body)
            }
            (Method::Post, "/keys/v1/join-requests") => self.joins.post(body),
            (Method::Get, "/keys/v1/join-requests?status=pending") => self.joins.pending(),
            (Method::Put, path) if path.starts_with("/keys/v1/join-operations/") => self
                .joins
                .operation(&path["/keys/v1/join-operations/".len()..], body),
            (method, path) if path.starts_with("/keys/v1/reset-requests/") => {
                let rest = &path["/keys/v1/reset-requests/".len()..];
                self.joins.has_keys = self.account.is_some();
                self.joins.known_devices = self
                    .devices
                    .iter()
                    .filter_map(|device| device["device_key_id"].as_str().map(str::to_owned))
                    .collect();
                let devices = &self.devices;
                let enrolled = |id: &str| {
                    devices.iter().any(|device| {
                        device["device_key_id"] == id
                            && device["status"] == "active"
                            && device.get("ark_envelope").is_some_and(|e| !e.is_null())
                    })
                };
                let answer = self.joins.reset_route(method, rest, body, enrolled);
                if std::mem::take(&mut self.joins.executed) {
                    self.start_over_executed();
                }
                answer
            }
            (method, path) if path.starts_with("/keys/v1/join-requests/") => {
                self.joins.key_state = self.key_states.then(|| self.key_state.clone());
                let rest = &path["/keys/v1/join-requests/".len()..];
                let devices = &self.devices;
                let active = |id: &str| {
                    devices
                        .iter()
                        .find(|device| device["device_key_id"] == id)
                        .map_or((false, false), |device| {
                            (
                                device["status"] == "active",
                                device.get("ark_envelope").is_some_and(|e| !e.is_null()),
                            )
                        })
                };
                match (method, rest.split_once('/')) {
                    (Method::Get, None) => self.joins.get(rest),
                    (Method::Post, Some((id, "approve"))) => {
                        self.joins.resolve(id, body, true, active)
                    }
                    (Method::Post, Some((id, "deny"))) => {
                        self.joins.resolve(id, body, false, active)
                    }
                    _ => panic!("{request:?}"),
                }
            }
            (method, path) if path.starts_with("/keys/v1/profiles/") => {
                let id = &path["/keys/v1/profiles/".len()..];
                match method {
                    Method::Get => self.profile_key(id),
                    Method::Put => self.create_profile_key(id, body),
                    Method::Patch => self.replace_profile_key(id, body),
                    Method::Post => panic!("{request:?}"),
                }
            }
            (Method::Get, path) => {
                let id = path
                    .strip_prefix("/keys/v1/devices/")
                    .and_then(|rest| rest.strip_suffix("/envelope"))
                    .unwrap_or_else(|| panic!("{request:?}"));
                self.device_envelope(id)
            }
            _ => panic!("{request:?}"),
        }
    }
    fn read(&self) -> HttpAnswer {
        match &self.account {
            Some(account) => {
                let mut held = account.clone();
                held["ark_generation"] = 1.into();
                if self.key_states {
                    held["key_state_id"] =
                        self.recovery_key_state.clone().unwrap_or_default().into();
                }
                response(200, &serde_json::to_vec(&held).unwrap())
            }
            None => response(404, br#"{"code":"not_found"}"#),
        }
    }
    fn create(&mut self, body: &[u8]) -> HttpAnswer {
        if self.account.is_some() {
            return response(409, br#"{"code":"already_exists"}"#);
        }
        self.account = Some(serde_json::from_slice(body).unwrap());
        if !self.key_states {
            return response(204, b"");
        }
        self.key_state_count += 1;
        let id = format!("0e5c8a52-4b1d-4c7e-9a3f-{:012x}", self.key_state_count);
        self.key_state = Some(id.clone());
        self.recovery_key_state = Some(id.clone());
        if self.quiet_create {
            return response(204, b"");
        }
        response(
            200,
            serde_json::json!({ "key_state_id": id })
                .to_string()
                .as_bytes(),
        )
    }
    /// The service gains the key state, and an account from before it gets
    /// its first one (the migration `20261202120000_key_state_id.sql`); no
    /// device and no key is bound to it.
    fn adopt_key_states(&mut self) {
        self.key_states = true;
        self.key_state_count += 1;
        self.key_state = Some(format!(
            "0e5c8a52-4b1d-4c7e-9a3f-{:012x}",
            self.key_state_count
        ));
        self.recovery_key_state = self.key_state.clone();
    }
    /// The account is reset and set up again by another device: a new key
    /// state, and a recovery envelope that is not this test's.
    fn replace_key_state(&mut self) {
        self.key_state_count += 1;
        self.key_state = Some(format!(
            "0e5c8a52-4b1d-4c7e-9a3f-{:012x}",
            self.key_state_count
        ));
        // The model keeps the recovery envelope's bytes (a test reuses its
        // code); its binding is the new key state's.
        self.recovery_key_state = self.key_state.clone();
        self.reset_marked = true;
    }
    /// Keys that another device created.
    fn foreign() -> Self {
        let standard = base64::engine::general_purpose::STANDARD;
        Self {
            account: Some(serde_json::json!({
                "recovery_salt": standard.encode([9; 16]),
                "kdf_version": "hkdf-sha256-v1",
                "kdf_params": {},
                "recovery_ark_envelope": standard.encode([1; 61]),
            })),
            ..Self::default()
        }
    }
}

/// The phase of the store's bootstrap, read from the closed store.
fn bootstrap(account: &Account) -> Option<Phase> {
    let mut lock = AccountLock::acquire(&account.directory).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    let store = Store::open(&mut control, &account.directory.join("data.sqlite")).unwrap();
    store
        .current_bootstrap(store.token())
        .unwrap()
        .map(|bootstrap| bootstrap.phase)
}

/// A mounted account that has not joined sync, with its synthetic host.
struct Host {
    account: Account,
    runtime: Runtime,
    handle: Handle,
    store: StoreId,
    service: Service,
    /// The sync service of the account.
    sync: sync_service::Service,
    /// The most entities that one pull page of the sync service carries.
    pull_limit: usize,
    /// The native Profiles that the host lists; `None` when it cannot list
    /// them.
    natives: Option<Vec<NativeProfileName>>,
    /// The private key of this host's device.
    key: [u8; 32],
    /// Every status of the unlock that the host took, in order.
    statuses: Vec<SyncStatus>,
    /// The commands of the sync protocol that a round ran while a command
    /// of the test waited for its answer (`Host::commands`), for the next
    /// loop that tells rounds.
    meanwhile: Vec<String>,
    /// The view revisions that the host was told, in order.
    revisions: Vec<i64>,
    /// The families that each change named, in order, over every mount.
    announced: Vec<Vec<Family>>,
    next_operation: u8,
    /// The native Profiles that the host made, each under the creation that
    /// it was made for, with its incarnation: the host's own record.
    made: BTreeMap<EffectId, (LocalProfileId, [u8; 32])>,
    /// The creations that the host will never run.
    sealed: BTreeSet<EffectId>,
    /// The creations whose Profile the host knows to be gone.
    gone: BTreeSet<EffectId>,
    /// What the host does with the next creation.
    making: Making,
    /// The host cannot say which names its creation would refuse.
    no_names: bool,
    /// The host cannot say what became of a creation.
    forgetful: bool,
    /// The candidates and the reserved names that the host was asked about.
    checked: Vec<(Vec<String>, Vec<String>)>,
    /// The names that the host was asked to compare: the name of a Profile
    /// of the account, and the names of Profiles of the device.
    compared: Vec<(String, Vec<String>)>,
    /// The Profiles whose own names a check of names did not count.
    excluded: Vec<LocalProfileId>,
    /// The renames that ran, each with its Profile: the host's own record.
    renamed: BTreeMap<OperationId, LocalProfileId>,
    /// The renames that the host will never run.
    unrenamed: BTreeSet<OperationId>,
    /// What the host does with each rename, until a test says otherwise.
    renaming: Renaming,
    /// Every rename that the host was asked for, in order: its operation,
    /// the Profile, the name and whether it was a lookup.
    renames: Vec<(OperationId, LocalProfileId, String, bool)>,
    /// The physical Profile that each of those renames was bound to, if
    /// any, in the same order.
    bound: Vec<Option<[u8; 32]>>,
    /// The incarnation of each native Profile that the host observed or
    /// made: the host's own record.
    incarnations: BTreeMap<LocalProfileId, [u8; 32]>,
    /// The deletions that ran, each with the Profile and its incarnation.
    deleted: BTreeMap<OperationId, (LocalProfileId, [u8; 32])>,
    /// The deletions that the host will never run.
    undeleted: BTreeSet<OperationId>,
    /// What the host does with each deletion, until a test says otherwise.
    deleting: Deleting,
    /// An import runs into a Space of every Profile.
    importing: bool,
    /// An agent works in every Profile (ABI 1.45).
    agent: bool,
    /// What the host does with the Spaces' effects (ABI 1.45).
    spaces: SpaceHost,
    /// A native Profile that leaves the device outside the core when the
    /// host is asked to observe it.
    vanishing: Option<LocalProfileId>,
    /// The native Profiles that the host cannot observe now.
    unobservable: BTreeSet<LocalProfileId>,
    /// Every deletion that the host was asked for, in order: its operation,
    /// the Profile and whether it was a lookup.
    deletions: Vec<(OperationId, LocalProfileId, bool)>,
    /// The host's side of a cleanup of the sync setup (ABI 1.43).
    cleanup: CleanupHost,
    /// The last reduced status that the host took.
    report: Option<crate::SyncReport>,
}

/// What the synthetic host does with `ObserveSpace` and `HideSpace`, and
/// what it keeps of each hide: by default every Space is there with no
/// import, and every hide takes the windows off.
#[derive(Default)]
struct SpaceHost {
    /// The host cannot observe a Space.
    unobservable: bool,
    /// An import runs.
    importing: bool,
    /// The host declines each hide that it did not run before.
    declines: bool,
    /// The operations whose hide ran: the host's own record.
    hidden: BTreeSet<OperationId>,
    /// Every hide asked for, in order: the operation, the Space and whether
    /// it was a lookup.
    asked: Vec<(OperationId, LocalSpaceId, bool)>,
}

/// What the synthetic host keeps for a cleanup of the sync setup: its
/// barriers, its sync artifacts with their receipts, and its key storage
/// (the active key is `Host::key`).
#[derive(Default)]
struct CleanupHost {
    /// The references whose barrier the host holds.
    barriers: BTreeSet<String>,
    /// The artifacts (their places in the allowlist) whose instances the
    /// host still holds.
    held: BTreeSet<u8>,
    /// The references under which the host wrote the receipt of a removal.
    receipts: BTreeSet<String>,
    /// The staged candidate under each reference.
    staged: BTreeMap<String, [u8; 32]>,
    /// The old key that each activation kept.
    old: BTreeMap<String, [u8; 32]>,
    /// The references whose old key is deleted.
    retired: BTreeSet<String>,
    /// Every new private key that the host took, as it came (hex).
    taken: Vec<String>,
    /// The host takes no key of a stage and keeps nothing.
    ignores_keys: bool,
    /// The host's next removal clears part of its artifacts and writes no
    /// receipt.
    partial: bool,
    /// The host cannot answer these effects now. With `"device key"` its
    /// secret store cannot be read or written (ABI 1.67).
    unavailable: BTreeSet<&'static str>,
    /// The account-scoped device key of a deleted account is removed (ABI
    /// 1.50); before that it is `Host::key`.
    account_item_removed: bool,
    /// The host's removal leaves the account-scoped item in place.
    keeps_account_item: bool,
    /// The host holds no device key until a rotation activates its
    /// candidate: a lookup names no current key (M6-4, an imported store
    /// whose Keychain item is gone).
    missing_key: bool,
    /// Every key removal asked for, in order: its step, its reference and
    /// its rotation references.
    key_removals: Vec<(crate::DeviceKeyRemovalStep, String, Vec<String>)>,
    /// The references of the removals of the data root that the host
    /// accepted, in order.
    data_roots: Vec<String>,
    /// The host answers the removal of the data root with another
    /// reference.
    echoes_another_root: bool,
}

/// What the synthetic host does when it is asked to delete a native Profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Deleting {
    /// It deletes the Profile and says so.
    Deletes,
    /// It deletes nothing, for good, and says so.
    Refuses,
    /// It deletes the Profile, and its answer says nothing.
    DeletesInSilence,
    /// It declines the effect: it deletes nothing, and its answer says
    /// nothing, as `EffectRequest.declined()` of the Swift binding answers.
    Declines,
    /// Before it deletes, the physical Profile it is asked about is gone and
    /// another one has the same ID: it deletes nothing, and says so.
    Recreates,
}

/// What the synthetic host does when it is asked to rename a native
/// Profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Renaming {
    /// It renames the Profile and says so.
    Renames,
    /// It renames nothing, for good, and says so.
    Refuses,
    /// It renames the Profile, and its answer says nothing.
    RenamesInSilence,
}

/// What the synthetic host does when it is asked to make a native Profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Making {
    /// It makes the Profile and says so.
    Makes,
    /// It makes none, for good, and says so.
    Refuses,
    /// It makes the Profile, and its answer says nothing.
    MakesInSilence,
    /// It makes none, and its answer says nothing.
    DoesNotSay,
}
impl Host {
    /// An account with its first rows.
    fn new() -> Self {
        Self::with_profiles(&[("Default", "Person 1")])
    }

    /// An account with its first rows for these native Profiles. The first
    /// one owns the default Space.
    fn with_profiles(profiles: &[(&str, &str)]) -> Self {
        let account = Account::new();
        let runtime = Runtime::new();
        let handle = runtime.open(account.fresh()).unwrap();
        let store = ready(&runtime, handle);
        let natives: Vec<NativeProfileName> = profiles
            .iter()
            .map(|(id, name)| NativeProfileName {
                id: LocalProfileId::new((*id).into()).unwrap(),
                name: (*name).into(),
                device_only: false,
            })
            .collect();
        let Command::InitializeAccount(mut rows) = first_rows() else {
            panic!()
        };
        rows.owner = natives[0].id.clone();
        rows.profiles = natives.clone();
        assert!(matches!(
            run(&runtime, handle, store, 1, Command::InitializeAccount(rows)),
            Outcome::Changed(_)
        ));
        Self::mounted(account, runtime, handle, store, natives)
    }

    /// A host of a store that is mounted already (for example one that an
    /// import made), whose native Profiles are `natives`.
    fn mounted(
        account: Account,
        runtime: Runtime,
        handle: Handle,
        store: StoreId,
        natives: Vec<NativeProfileName>,
    ) -> Self {
        Self {
            account,
            runtime,
            handle,
            store,
            service: Service::default(),
            sync: sync_service::Service::default(),
            pull_limit: 100,
            natives: Some(natives),
            key: DEVICE_KEY,
            statuses: Vec::new(),
            meanwhile: Vec::new(),
            revisions: Vec::new(),
            announced: Vec::new(),
            next_operation: 100,
            made: BTreeMap::new(),
            sealed: BTreeSet::new(),
            gone: BTreeSet::new(),
            making: Making::Makes,
            no_names: false,
            forgetful: false,
            checked: Vec::new(),
            compared: Vec::new(),
            excluded: Vec::new(),
            renamed: BTreeMap::new(),
            unrenamed: BTreeSet::new(),
            renaming: Renaming::Renames,
            renames: Vec::new(),
            bound: Vec::new(),
            incarnations: BTreeMap::new(),
            deleted: BTreeMap::new(),
            undeleted: BTreeSet::new(),
            deleting: Deleting::Deletes,
            importing: false,
            agent: false,
            spaces: SpaceHost::default(),
            vanishing: None,
            unobservable: BTreeSet::new(),
            deletions: Vec::new(),
            cleanup: CleanupHost::default(),
            report: None,
        }
    }

    /// The incarnation of a native Profile: the one that the host made it
    /// with, or one that it keeps from its first observation on. Every
    /// Profile has its own.
    fn incarnation_of(&mut self, profile: &LocalProfileId) -> [u8; 32] {
        if let Some(incarnation) = self.incarnations.get(profile) {
            return *incarnation;
        }
        let made = self
            .made
            .values()
            .find(|(local, _)| local == profile)
            .map(|(_, incarnation)| *incarnation);
        let incarnation = made.unwrap_or([0xC0 + self.incarnations.len() as u8; 32]);
        self.incarnations.insert(profile.clone(), incarnation);
        incarnation
    }

    /// What the host observes of a native Profile: there, with its
    /// incarnation; absent, when the host deleted that incarnation; or
    /// nothing that it can tell.
    fn observe_profile(&mut self, profile: &LocalProfileId) -> ProfileObservation {
        if self.unobservable.contains(profile) {
            return ProfileObservation::Unavailable;
        }
        if self.vanishing.as_ref() == Some(profile) {
            // The Profile leaves the device outside the core, just before
            // the host observes it.
            self.incarnation_of(profile);
            self.natives
                .as_mut()
                .unwrap()
                .retain(|native| &native.id != profile);
        }
        if self
            .natives
            .as_deref()
            .unwrap()
            .iter()
            .any(|native| &native.id == profile)
        {
            return ProfileObservation::Present {
                profile: profile.clone(),
                incarnation: self.incarnation_of(profile),
                importing: self.importing,
                agent: self.agent,
            };
        }
        match self.incarnations.get(profile) {
            Some(incarnation) => ProfileObservation::Absent {
                profile: profile.clone(),
                incarnation: *incarnation,
            },
            None => ProfileObservation::Unavailable,
        }
    }

    /// Deletes a native Profile of this incarnation, as the host's deletion
    /// does, and keeps the deletion. Returns whether it deleted it.
    fn deletes_profile(
        &mut self,
        operation: OperationId,
        profile: &LocalProfileId,
        incarnation: [u8; 32],
    ) -> bool {
        let natives = self.natives.as_mut().unwrap();
        let Some(index) = natives.iter().position(|native| &native.id == profile) else {
            return false;
        };
        if self.incarnations.get(profile) != Some(&incarnation) {
            return false;
        }
        natives.remove(index);
        assert!(
            self.deleted
                .insert(operation, (profile.clone(), incarnation))
                .is_none()
        );
        true
    }

    /// What the host answers to the deletion of a native Profile, or to
    /// the question what one did.
    fn delete(
        &mut self,
        operation: OperationId,
        profile: &LocalProfileId,
        incarnation: [u8; 32],
        lookup: bool,
    ) -> NativeResult {
        if self.deleted.contains_key(&operation) {
            return NativeResult::Deleted;
        }
        if lookup || self.undeleted.contains(&operation) {
            // The host never ran it. It keeps that it never will.
            self.undeleted.insert(operation);
            return NativeResult::NotDeleted;
        }
        match self.deleting {
            Deleting::Deletes => {
                if self.deletes_profile(operation, profile, incarnation) {
                    NativeResult::Deleted
                } else {
                    self.undeleted.insert(operation);
                    NativeResult::NotDeleted
                }
            }
            Deleting::Refuses => {
                self.undeleted.insert(operation);
                NativeResult::NotDeleted
            }
            Deleting::DeletesInSilence => {
                self.deletes_profile(operation, profile, incarnation);
                NativeResult::Unknown
            }
            Deleting::Declines => NativeResult::Unknown,
            Deleting::Recreates => {
                let fresh = [0xE0 + self.incarnations.len() as u8; 32];
                self.incarnations.insert(profile.clone(), fresh);
                assert!(!self.deletes_profile(operation, profile, incarnation));
                self.undeleted.insert(operation);
                NativeResult::NotDeleted
            }
        }
    }

    /// Which of these names the host's creation of a Profile, or the rename
    /// of `excluding`, would refuse: those that a native Profile other than
    /// `excluding` has, and those that are reserved. It compares without
    /// regard to case.
    fn refused_names(
        &self,
        candidates: &[String],
        reserved: &[String],
        excluding: Option<&LocalProfileId>,
    ) -> Vec<String> {
        let natives = self.natives.as_deref().unwrap_or_default();
        candidates
            .iter()
            .filter(|candidate| {
                natives
                    .iter()
                    .filter(|profile| Some(&profile.id) != excluding)
                    .map(|profile| &profile.name)
                    .chain(reserved)
                    .any(|taken| taken.eq_ignore_ascii_case(candidate))
            })
            .cloned()
            .collect()
    }

    /// Renames a native Profile as the host's rename does: to the name,
    /// or, when another Profile has it, to the first free name with a
    /// suffix. Keeps the rename beside the Profile.
    fn renames_profile(&mut self, operation: OperationId, profile: &LocalProfileId, name: &str) {
        let taken: Vec<String> = self
            .natives
            .as_deref()
            .unwrap()
            .iter()
            .filter(|native| &native.id != profile)
            .map(|native| native.name.clone())
            .collect();
        let free = |name: &str| !taken.iter().any(|held| held.eq_ignore_ascii_case(name));
        let actual = std::iter::once(name.to_owned())
            .chain((2..).map(|n| format!("{name} ({n})")))
            .find(|candidate| free(candidate))
            .unwrap();
        let native = self
            .natives
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|native| &native.id == profile)
            .unwrap();
        native.name = actual;
        assert!(self.renamed.insert(operation, profile.clone()).is_none());
    }

    /// The name that a native Profile has now.
    fn native_name(&self, profile: &LocalProfileId) -> String {
        self.natives
            .as_deref()
            .unwrap()
            .iter()
            .find(|native| &native.id == profile)
            .unwrap()
            .name
            .clone()
    }

    /// What the host answers to the rename of a native Profile, or to the
    /// question what one did.
    fn rename(
        &mut self,
        operation: OperationId,
        profile: &LocalProfileId,
        name: &str,
        lookup: bool,
        incarnation: Option<[u8; 32]>,
    ) -> ProfileRename {
        if let Some(renamed) = self.renamed.get(&operation).cloned() {
            return ProfileRename::Renamed {
                name: self.native_name(&renamed),
                profile: renamed,
            };
        }
        if lookup || self.unrenamed.contains(&operation) {
            // The host never ran it. It keeps that it never will.
            self.unrenamed.insert(operation);
            return ProfileRename::NotRenamed;
        }
        // A rename bound to a physical Profile runs only while the native
        // Profile is that one.
        if incarnation.is_some_and(|incarnation| {
            !self
                .natives
                .as_deref()
                .unwrap()
                .iter()
                .any(|native| &native.id == profile)
                || self.incarnation_of(profile) != incarnation
        }) {
            self.unrenamed.insert(operation);
            return ProfileRename::NotRenamed;
        }
        match self.renaming {
            Renaming::Renames => {
                self.renames_profile(operation, profile, name);
                ProfileRename::Renamed {
                    profile: profile.clone(),
                    name: self.native_name(profile),
                }
            }
            Renaming::Refuses => {
                self.unrenamed.insert(operation);
                ProfileRename::NotRenamed
            }
            Renaming::RenamesInSilence => {
                self.renames_profile(operation, profile, name);
                ProfileRename::Unresolved
            }
        }
    }

    /// Makes a native Profile for a creation, as the host's creation does:
    /// once, under the next free native ID, with the creation kept beside it.
    fn makes_profile(&mut self, creation: EffectId, name: &str) {
        let natives = self.natives.as_mut().unwrap();
        // A Profile that left the host gives neither its ID nor its
        // incarnation to a later one.
        let ordinal = natives.len() + self.gone.len();
        let id = LocalProfileId::new(format!("Profile {ordinal}")).unwrap();
        natives.push(NativeProfileName {
            id: id.clone(),
            name: name.into(),
            device_only: false,
        });
        let previous = self.made.insert(creation, (id, [ordinal as u8; 32]));
        assert!(previous.is_none(), "a creation made two Profiles");
    }

    /// What the host answers to the creation of a native Profile, or to the
    /// question what became of one.
    fn creation(&mut self, creation: EffectId, name: &str, lookup: bool) -> ProfileCreation {
        if lookup && self.forgetful {
            return ProfileCreation::Unresolved;
        }
        if let Some((local, incarnation)) = self.made.get(&creation) {
            // The host's record of the creation names the Profile, also
            // when the Profile exists no more.
            if self.gone.contains(&creation) {
                return ProfileCreation::Gone {
                    local: local.clone(),
                    incarnation: *incarnation,
                };
            }
            return ProfileCreation::Created {
                local: local.clone(),
                incarnation: *incarnation,
            };
        }
        if lookup || self.sealed.contains(&creation) {
            // The host never ran it. It keeps that it never will.
            self.sealed.insert(creation);
            return ProfileCreation::NotCreated;
        }
        match std::mem::replace(&mut self.making, Making::Makes) {
            Making::Makes => {
                self.makes_profile(creation, name);
                let (local, incarnation) = &self.made[&creation];
                ProfileCreation::Created {
                    local: local.clone(),
                    incarnation: *incarnation,
                }
            }
            Making::Refuses => {
                self.sealed.insert(creation);
                ProfileCreation::NotCreated
            }
            Making::MakesInSilence => {
                self.makes_profile(creation, name);
                ProfileCreation::Unresolved
            }
            Making::DoesNotSay => ProfileCreation::Unresolved,
        }
    }

    /// Closes the mount and mounts the account again. Returns what no poll
    /// had taken.
    fn remount(&mut self) -> Vec<Event> {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        self.handle = self.runtime.open(self.account.config()).unwrap();
        self.store = match next(&self.runtime, self.handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => store,
            other => panic!("{other:?}"),
        };
        self.revisions.clear();
        closed.undelivered
    }

    /// The next ordered event that is no change of the view. A change names
    /// a higher revision than the one before, and its families: every one
    /// for a step of the setup, the Profiles for the creation of a Profile.
    fn event(&mut self) -> Event {
        loop {
            match next(&self.runtime, self.handle) {
                Event::Changed { revision, families } => {
                    // The startup of sync tells a revision without a family,
                    // a step of the setup names every family, and a round
                    // names the families that its steps changed (precise
                    // announcements): the witness of the worker's steps
                    // checks that none that changed is left out.
                    self.announced.push(families);
                    assert!(
                        self.revisions
                            .last()
                            .is_none_or(|last| *last < revision.get())
                    );
                    self.revisions.push(revision.get());
                }
                other => return other,
            }
        }
    }

    /// Nothing more arrives.
    fn quiet(&mut self) {
        let event = polled(&self.runtime, self.handle, Duration::from_millis(200));
        assert!(event.is_none(), "{event:?}");
    }

    fn create_keys(&mut self) -> Ticket {
        self.runtime
            .submit(self.handle, Work::CreateAccountKeys { store: self.store })
            .unwrap()
    }

    fn confirm(&mut self, code: &str) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::ConfirmRecovery {
                    store: self.store,
                    code: SecretText::from_utf8(code.as_bytes()).unwrap(),
                },
            )
            .unwrap()
    }

    fn account_keys(&mut self, ticket: Ticket) -> AccountKeys {
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::AccountKeys(state),
            } if answered == ticket => state,
            other => panic!("{other:?}"),
        }
    }

    fn recovery(&mut self, ticket: Ticket) -> Recovery {
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::Recovery(outcome),
            } if answered == ticket => outcome,
            other => panic!("{other:?}"),
        }
    }

    /// Asks where the setup stands. The work asks nothing of the host and
    /// announces nothing: its answer is the next event.
    fn setup_state(&mut self) -> SetupState {
        let ticket = self
            .runtime
            .submit(self.handle, Work::InspectSetup { store: self.store })
            .unwrap();
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::SetupState(state),
            } if answered == ticket => state,
            other => panic!("{other:?}"),
        }
    }

    /// The stage of a setup in which no step and no review waits.
    fn stage(&mut self) -> SetupStage {
        let state = self.setup_state();
        assert!(!state.busy && !state.review_waits, "{state:?}");
        state.stage
    }

    /// Cancels the join. The work asks nothing of the host.
    fn cancels_join(&mut self) -> JoinCancellation {
        let ticket = self
            .runtime
            .submit(self.handle, Work::CancelJoin { store: self.store })
            .unwrap();
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::JoinCancellation(outcome),
            } if answered == ticket => outcome,
            other => panic!("{other:?}"),
        }
    }

    /// The next ordered event is the read of the account's keys.
    /// Answers the read of the account after a create that answered 204,
    /// through the service model.
    fn reads_back(&mut self) {
        let read = self.read_effect();
        let answer = self.service.read();
        self.answer(read, answer);
    }

    fn read_effect(&mut self) -> EffectToken {
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::Http(request),
            } => {
                assert_eq!(request, http::account());
                token
            }
            other => panic!("{other:?}"),
        }
    }

    /// The next ordered event is the create of the account's keys. Returns
    /// its body.
    fn create_effect(&mut self) -> (EffectToken, Vec<u8>) {
        match self.event() {
            Event::Effect {
                token,
                effect:
                    Effect::Http(http::Request {
                        method: Method::Put,
                        path,
                        body: Some(Body::Json(body)),
                    }),
            } => {
                assert_eq!(path, "/keys/v1/account");
                (token, body)
            }
            other => panic!("{other:?}"),
        }
    }

    /// The next ordered event asks for the device key, and says whether the
    /// host is to create one.
    fn key_effect(&mut self, create: bool) -> EffectToken {
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::CreateDeviceKey,
            } if create => token,
            Event::Effect {
                token,
                effect: Effect::ReadDeviceKey,
            } if !create => token,
            other => panic!("{other:?}"),
        }
    }

    /// The next ordered event is a request to the service.
    fn request(&mut self) -> (EffectToken, http::Request) {
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::Http(request),
            } => (token, request),
            other => panic!("{other:?}"),
        }
    }

    /// Answers the next request as the service does, and names it by its
    /// method and its path.
    /// Serves a create of the account's keys that the service takes and,
    /// where it answers 204 as an instance before the key state does, the
    /// read of the account after it.
    fn serves_create(&mut self) {
        assert_eq!(self.serve(), "PUT /keys/v1/account");
        if !self.service.key_states || self.service.quiet_create {
            assert_eq!(self.serve(), "GET /keys/v1/account");
        }
    }

    fn serve(&mut self) -> String {
        let (token, request) = self.request();
        let answer = self.service.answer(&request);
        self.answer(token, answer);
        Self::named(&request)
    }

    fn named(request: &http::Request) -> String {
        let method = match request.method {
            Method::Get => "GET",
            Method::Put => "PUT",
            Method::Post => "POST",
            Method::Patch => "PATCH",
        };
        format!("{method} {}", request.path)
    }

    /// Answers one command of the sync protocol through the service model
    /// and names it: `pull`, or `commit` with the kind of each entity and
    /// the service's answer for it.
    fn command(&mut self, request: &http::Request) -> (String, HttpAnswer) {
        assert_eq!(request.method, Method::Post);
        let (_, device) = request
            .path
            .split_once("/chromium-sync/phi/command/?client_id=")
            .unwrap_or_else(|| panic!("{request:?}"));
        let Some(Body::Octets(body)) = &request.body else {
            panic!("{request:?}")
        };
        match phi_core::wire::commits::Request::restore(body) {
            Ok(commit) => {
                let answer = self.sync.commit(device, body);
                let replies = &self.sync.deliveries.last().unwrap().replies;
                let entities: Vec<String> = commit
                    .entries()
                    .iter()
                    .zip(replies)
                    .map(|(entry, reply)| format!("{:?} {}", entry.kind, reply.code))
                    .collect();
                (
                    format!("commit {}", entities.join(", ")),
                    response(200, &answer),
                )
            }
            Err(_) => (
                "pull".to_owned(),
                response(200, &self.sync.pull(body, self.pull_limit)),
            ),
        }
    }

    /// Answers one request as the key service or the sync service does, and
    /// names it. The ID of a Profile in a path is written as `<profile>`.
    fn served(&mut self, request: &http::Request) -> (String, HttpAnswer) {
        if request.path.starts_with("/chromium-sync/") {
            return self.command(request);
        }
        let answer = self.service.answer(request);
        let mut name = Self::named(request);
        if let Some(id) = request.path.strip_prefix("/keys/v1/profiles/") {
            name = name.replace(id, "<profile>");
        }
        (name, answer)
    }

    /// Does one effect of a cleanup as this host does, and returns its name
    /// and its answer, which the caller delivers or loses.
    fn performs_cleanup(&mut self, effect: &Effect) -> (String, EffectResult) {
        use crate::{ArtifactStep, RotationState, RotationStep, SyncArtifact, SyncArtifactsState};
        let public = |key: &[u8; 32]| {
            DevicePrivateKey::from_bytes(key)
                .unwrap()
                .public_key()
                .unwrap()
        };
        match effect {
            Effect::QuiesceSync { reference, .. } => {
                let quiesced = !self.cleanup.unavailable.contains("quiesce");
                if quiesced {
                    self.cleanup.barriers.insert(reference.clone());
                }
                (
                    "quiesce".into(),
                    EffectResult::SyncQuiesced(quiesced.then(|| reference.clone())),
                )
            }
            Effect::SyncArtifacts {
                step,
                reference,
                epoch,
                retired_revision,
                manifest_version,
                artifacts,
            } => {
                // The whole allowlist, in its order, and nothing else.
                assert_eq!(*artifacts, SyncArtifact::ALL.to_vec());
                let name = match step {
                    ArtifactStep::Lookup => "artifacts lookup",
                    ArtifactStep::Remove => "artifacts remove",
                };
                if self.cleanup.unavailable.contains("artifacts") {
                    return (name.into(), EffectResult::SyncArtifacts(None));
                }
                if *step == ArtifactStep::Remove && !self.cleanup.receipts.contains(reference) {
                    if std::mem::take(&mut self.cleanup.partial) {
                        self.cleanup.held.retain(|artifact| *artifact >= 5);
                    } else {
                        self.cleanup.held.clear();
                        self.cleanup.receipts.insert(reference.clone());
                    }
                }
                let state = SyncArtifactsState {
                    reference: reference.clone(),
                    epoch: *epoch,
                    retired_revision: *retired_revision,
                    manifest_version: *manifest_version,
                    barrier_intact: self.cleanup.barriers.contains(reference),
                    receipt: self.cleanup.receipts.contains(reference),
                    removed: SyncArtifact::ALL
                        .into_iter()
                        .filter(|artifact| !self.cleanup.held.contains(&(*artifact as u8)))
                        .collect(),
                };
                (name.into(), EffectResult::SyncArtifacts(Some(state)))
            }
            Effect::DeviceKeyRotation {
                step,
                reference,
                expected_old,
                candidate,
                secret_ticket,
            } => {
                let name = match step {
                    RotationStep::Lookup => "key lookup",
                    RotationStep::Stage => "key stage",
                    RotationStep::Activate => "key activate",
                    RotationStep::Retire => "key retire",
                };
                if self.cleanup.unavailable.contains("rotation") {
                    return (
                        name.into(),
                        EffectResult::DeviceKeyRotation(RotationState::Unavailable),
                    );
                }
                match step {
                    RotationStep::Lookup => {}
                    // A host that cannot keep a key takes none and says so.
                    RotationStep::Stage if self.cleanup.ignores_keys => {
                        return (
                            name.into(),
                            EffectResult::DeviceKeyRotation(RotationState::Unavailable),
                        );
                    }
                    RotationStep::Stage => {
                        let ticket = secret_ticket.unwrap();
                        {
                            let secret = self.take(ticket).unwrap();
                            assert_eq!(secret.len(), 64);
                            assert!(
                                secret
                                    .bytes()
                                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                            );
                            let bytes: Vec<u8> = (0..32)
                                .map(|at| {
                                    u8::from_str_radix(&secret[2 * at..2 * at + 2], 16).unwrap()
                                })
                                .collect();
                            // The first candidate under a reference stays.
                            self.cleanup
                                .staged
                                .entry(reference.clone())
                                .or_insert(bytes.try_into().unwrap());
                            self.cleanup.taken.push(secret);
                        }
                    }
                    // Strict, as the Mac host is (M6-4 fix B, 2026-12-03):
                    // the candidate replaces the expected old key and keeps
                    // it, or becomes active over no key at all (the
                    // coordinator's ruling B1); a host that holds any other
                    // key cannot activate.
                    RotationStep::Activate => {
                        let staged = self.cleanup.staged[reference];
                        assert_eq!(Some(public(&staged)), *candidate);
                        if std::mem::take(&mut self.cleanup.missing_key) {
                            self.key = staged;
                        } else if public(&self.key) == *expected_old {
                            self.cleanup.old.insert(reference.clone(), self.key);
                            self.key = staged;
                        } else if self.key != staged {
                            return (
                                name.into(),
                                EffectResult::DeviceKeyRotation(RotationState::Unavailable),
                            );
                        }
                    }
                    RotationStep::Retire => {
                        self.cleanup.old.remove(reference);
                        self.cleanup.retired.insert(reference.clone());
                    }
                }
                let current = (!self.cleanup.missing_key).then(|| public(&self.key));
                let state = match self.cleanup.staged.get(reference) {
                    None => RotationState::Absent { current },
                    Some(staged) => RotationState::Present {
                        reference: reference.clone(),
                        expected_old: expected_old.clone(),
                        candidate: public(staged),
                        current: current.clone(),
                        // As the Mac host reports it: the candidate is
                        // active and no old key is kept under the
                        // reference.
                        old_retired: current == Some(public(staged))
                            && !self.cleanup.old.contains_key(reference),
                    },
                };
                (name.into(), EffectResult::DeviceKeyRotation(state))
            }
            Effect::DeviceKeyRemoval {
                step,
                reference,
                rotation_references,
            } => {
                use crate::{DeviceKeyRemovalState, DeviceKeyRemovalStep};
                self.cleanup.key_removals.push((
                    *step,
                    reference.clone(),
                    rotation_references.clone(),
                ));
                let name = match step {
                    DeviceKeyRemovalStep::Lookup => "account keys lookup",
                    DeviceKeyRemovalStep::Remove => "account keys remove",
                };
                if self.cleanup.unavailable.contains("key removal") {
                    return (name.into(), EffectResult::DeviceKeyRemoval(None));
                }
                if *step == DeviceKeyRemovalStep::Remove {
                    if !self.cleanup.keeps_account_item {
                        self.cleanup.account_item_removed = true;
                    }
                    for reference in rotation_references {
                        self.cleanup.staged.remove(reference);
                    }
                }
                let state = DeviceKeyRemovalState {
                    reference: reference.clone(),
                    account_item_absent: self.cleanup.account_item_removed,
                    absent_references: rotation_references
                        .iter()
                        .filter(|reference| !self.cleanup.staged.contains_key(*reference))
                        .cloned()
                        .collect(),
                };
                (name.into(), EffectResult::DeviceKeyRemoval(Some(state)))
            }
            Effect::RemoveAccountData { reference, items } => {
                // The whole allowlist, and nothing else.
                assert_eq!(*items, crate::AccountDataItem::ALL.to_vec());
                if self.cleanup.unavailable.contains("data root") {
                    return ("data root".into(), EffectResult::AccountDataRemoval(None));
                }
                if self.cleanup.echoes_another_root {
                    return (
                        "data root".into(),
                        EffectResult::AccountDataRemoval(Some("another".into())),
                    );
                }
                self.cleanup.data_roots.push(reference.clone());
                (
                    "data root".into(),
                    EffectResult::AccountDataRemoval(Some(reference.clone())),
                )
            }
            other => panic!("{other:?}"),
        }
    }

    /// Does one effect of a cleanup and answers it.
    fn does_cleanup(&mut self, token: EffectToken, effect: &Effect) -> String {
        let (name, result) = self.performs_cleanup(effect);
        self.runtime
            .complete_effect(self.handle, token, result)
            .unwrap();
        name
    }

    fn give_key(&self, token: EffectToken, key: [u8; 32]) {
        self.runtime
            .complete_effect_with_key(
                self.handle,
                token,
                DevicePrivateKey::from_bytes(&key).unwrap(),
            )
            .unwrap();
    }

    fn no_key(&self, token: EffectToken) {
        self.runtime
            .complete_effect(self.handle, token, EffectResult::DeviceKeyMissing)
            .unwrap();
    }

    /// The host's secret store cannot be read or written now (ABI 1.67).
    fn key_unavailable(&self, token: EffectToken) {
        self.runtime
            .complete_effect(self.handle, token, EffectResult::DeviceKeyUnavailable)
            .unwrap();
    }

    fn answer(&self, token: EffectToken, answer: HttpAnswer) {
        self.runtime
            .complete_effect(self.handle, token, EffectResult::Http(answer))
            .unwrap();
    }

    fn take(&self, ticket: Ticket) -> Option<String> {
        self.runtime
            .take_secret(self.handle, ticket)
            .unwrap()
            .map(|secret| secret.expose().to_owned())
    }

    /// Begins the creation on an account without keys and takes the code.
    fn code(&mut self) -> String {
        let ticket = self.create_keys();
        let read = self.read_effect();
        self.answer(read, self.service.read());
        let key = self.key_effect(true);
        self.give_key(key, self.key);
        assert_eq!(self.account_keys(ticket), AccountKeys::RecoveryCode);
        self.take(ticket).unwrap()
    }

    /// Sends the code and answers the device key.
    fn confirm_with_key(&mut self, code: &str) -> Ticket {
        let ticket = self.confirm(code);
        let key = self.key_effect(false);
        self.give_key(key, self.key);
        ticket
    }

    /// Runs a command that changes nothing against the revision that the
    /// host was told last. Returns whether the Store took that revision.
    fn revision_is_current(&mut self) -> bool {
        let expected = self.revisions.last().copied();
        self.next_operation += 1;
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::Execute(Box::new(Request {
                    operation: operation(self.next_operation),
                    store: self.store,
                    expected_revision: expected.map(|value| StoreRevision::new(value).unwrap()),
                    command: Command::SetDefaultSpace(LocalSpaceId::new("missing".into()).unwrap()),
                })),
            )
            .unwrap();
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::Outcome(outcome),
            } if answered == ticket => !matches!(
                outcome,
                Outcome::Rejected {
                    reason: Rejection::StaleRevision,
                    ..
                }
            ),
            other => panic!("{other:?}"),
        }
    }
}

/// The salt and the recovery envelope of a create.
fn created_keys(body: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let standard = base64::engine::general_purpose::STANDARD;
    let body: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body["kdf_version"], "hkdf-sha256-v1");
    assert_eq!(body["kdf_params"], serde_json::json!({}));
    assert_eq!(body.as_object().unwrap().len(), 4);
    (
        standard
            .decode(body["recovery_salt"].as_str().unwrap())
            .unwrap(),
        standard
            .decode(body["recovery_ark_envelope"].as_str().unwrap())
            .unwrap(),
    )
}

/// Whether `code` opens the account key of a create.
fn opens(code: &str, body: &[u8]) -> bool {
    let (salt, envelope) = created_keys(body);
    let Ok(entropy) = recovery::decode(code) else {
        return false;
    };
    let key = recovery::derive_key(&entropy, &salt).unwrap();
    open_symmetric_key(&envelope, &key).is_ok()
}

fn contains(bytes: &[u8], secret: &[u8]) -> bool {
    bytes.windows(secret.len()).any(|window| window == secret)
}

#[test]
fn the_keys_of_a_new_account_are_created_when_the_user_typed_the_code_again() {
    let mut host = Host::new();
    assert_eq!(host.stage(), SetupStage::NotBegun);
    let ticket = host.create_keys();
    // The account is asked first, and a key is made for the device only
    // when the account has no keys.
    let read = host.read_effect();
    // Where the setup stands is answered while the step waits, and says so.
    assert_eq!(
        host.setup_state(),
        SetupState {
            stage: SetupStage::NotBegun,
            busy: true,
            review_waits: false,
            verification_code: None,
        }
    );
    host.answer(read, host.service.read());
    let key = host.key_effect(true);
    host.give_key(key, DEVICE_KEY);
    assert_eq!(host.account_keys(ticket), AccountKeys::RecoveryCode);
    assert_eq!(host.stage(), SetupStage::RecoveryCode);
    // The code is handed over once, apart from every event.
    let code = host.take(ticket).unwrap();
    assert_eq!(host.take(ticket), None);
    assert!(recovery::decode(&code).is_ok());
    // Up to here nothing was written and nothing of the keys was sent.
    assert!(host.revisions.is_empty());
    assert!(host.service.account.is_none());

    let ticket = host.confirm(&code);
    let key = host.key_effect(false);
    host.give_key(key, DEVICE_KEY);
    let (create, body) = host.create_effect();
    // The keys are staged and their create is recorded before it goes out.
    assert_eq!(host.revisions.len(), 2);
    assert!(opens(&code, &body));
    assert!(!opens(foreign_code().expose(), &body));
    let answer = host.service.create(&body);
    host.answer(create, answer);
    host.reads_back();
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    assert_eq!(host.revisions.len(), 4);
    assert_eq!(host.stage(), SetupStage::KeysConfirmed);
    // The host knows the revision that its next command is checked against.
    assert!(host.revision_is_current());

    // The work again says where the keys stand, and asks for nothing.
    let ticket = host.create_keys();
    assert_eq!(host.account_keys(ticket), AccountKeys::Confirmed);
    assert_eq!(host.take(ticket), None);
    // A confirmed code is checked again by opening the keys.
    let ticket = host.confirm_with_key(foreign_code().expose());
    assert_eq!(host.recovery(ticket), Recovery::WrongCode);
    let ticket = host.confirm_with_key(&code);
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    host.quiet();

    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert_eq!(bootstrap(&host.account), Some(Phase::RecoveryConfirmed));
    // Neither the code nor the device key reached a file of the store.
    for name in ["data.sqlite", "data.sqlite-wal"] {
        if let Ok(bytes) = fs::read(host.account.directory.join(name)) {
            assert!(!contains(&bytes, code.as_bytes()), "{name}");
            assert!(!contains(&bytes, &DEVICE_KEY), "{name}");
        }
    }
}

#[test]
fn a_code_that_was_shown_and_never_typed_leaves_nothing_behind() {
    let mut host = Host::new();
    let first = host.code();
    // The same work again makes no new keys and asks for nothing: it hands
    // out the same code.
    let ticket = host.create_keys();
    assert_eq!(host.account_keys(ticket), AccountKeys::RecoveryCode);
    assert_eq!(host.take(ticket).as_deref(), Some(first.as_str()));
    // A code that no one took is replaced by the next one.
    let earlier = host.create_keys();
    assert_eq!(host.account_keys(earlier), AccountKeys::RecoveryCode);
    let later = host.create_keys();
    assert_eq!(host.account_keys(later), AccountKeys::RecoveryCode);
    assert_eq!(host.take(earlier), None);
    assert_eq!(host.take(later).as_deref(), Some(first.as_str()));
    assert_eq!(host.stage(), SetupStage::RecoveryCode);
    host.quiet();
    assert!(host.revisions.is_empty());

    // The mount ends. No record of the keys exists, and the service was
    // never asked to create anything.
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert_eq!(bootstrap(&host.account), None);
    assert!(host.service.account.is_none());
    host.handle = host.runtime.open(host.account.config()).unwrap();
    host.store = match next(&host.runtime, host.handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    // The old code confirms nothing, and a new beginning makes new keys.
    assert_eq!(host.stage(), SetupStage::NotBegun);
    let ticket = host.confirm(&first);
    assert_eq!(host.recovery(ticket), Recovery::NothingToConfirm);
    let second = host.code();
    assert_ne!(first, second);
    let ticket = host.confirm_with_key(&first);
    assert_eq!(host.recovery(ticket), Recovery::WrongCode);
    host.quiet();
    assert!(host.revisions.is_empty());
}

#[test]
fn a_code_that_does_not_open_the_keys_sends_and_writes_nothing() {
    let mut host = Host::new();
    // No keys wait: the host is not even asked for the device key.
    let ticket = host.confirm(foreign_code().expose());
    assert_eq!(host.recovery(ticket), Recovery::NothingToConfirm);
    let code = host.code();
    for wrong in [
        foreign_code().expose().to_owned(),
        String::new(),
        "not a code".into(),
        format!("{code}0"),
    ] {
        let ticket = host.confirm_with_key(&wrong);
        assert_eq!(host.recovery(ticket), Recovery::WrongCode, "{wrong:?}");
    }
    host.quiet();
    assert!(host.revisions.is_empty());
    // The keys still wait for the right code, in the spelling that the
    // recovery decoder takes.
    let spelled = code.to_lowercase().replace('-', " ");
    let ticket = host.confirm_with_key(&spelled);
    let (create, body) = host.create_effect();
    assert!(opens(&code, &body));
    let answer = host.service.create(&body);
    host.answer(create, answer);
    host.reads_back();
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
}

#[test]
fn nothing_is_made_for_an_account_that_has_keys_or_gives_no_answer() {
    let mut host = Host::new();
    for (answer, expected) in [
        (Service::foreign().read(), AccountKeys::JoinRequired),
        (response(401, b"{}"), AccountKeys::NotSignedIn),
        (response(403, b"{}"), AccountKeys::Unavailable),
        (response(500, b"{}"), AccountKeys::Unavailable),
        (response(200, b"<html>"), AccountKeys::Unavailable),
        (HttpAnswer::NoResponse, AccountKeys::Unavailable),
    ] {
        let ticket = host.create_keys();
        let read = host.read_effect();
        host.answer(read, answer);
        // The host is not asked for a device key.
        assert_eq!(host.account_keys(ticket), expected);
        assert_eq!(host.take(ticket), None);
        let ticket = host.confirm(foreign_code().expose());
        assert_eq!(host.recovery(ticket), Recovery::NothingToConfirm);
    }
    // A host that can keep no key gets no keys for the account.
    let ticket = host.create_keys();
    let read = host.read_effect();
    host.answer(read, host.service.read());
    let key = host.key_effect(true);
    host.no_key(key);
    assert_eq!(host.account_keys(ticket), AccountKeys::DeviceKeyMissing);
    assert_eq!(host.take(ticket), None);
    let ticket = host.confirm(foreign_code().expose());
    assert_eq!(host.recovery(ticket), Recovery::NothingToConfirm);
    host.quiet();
    assert!(host.revisions.is_empty());
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert_eq!(bootstrap(&host.account), None);
}

#[test]
fn a_create_without_an_answer_is_settled_with_the_service() {
    // The create reached the service and its answer was lost: the service
    // holds these keys, so the same confirmation ends confirmed.
    let mut host = Host::new();
    let code = host.code();
    let ticket = host.confirm_with_key(&code);
    let (create, body) = host.create_effect();
    host.service.create(&body);
    host.answer(create, HttpAnswer::NoResponse);
    let read = host.read_effect();
    host.answer(read, host.service.read());
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    host.quiet();

    // The create never reached the service: the service says that the
    // account has no keys, and the same keys are sent once more.
    let mut host = Host::new();
    let code = host.code();
    let ticket = host.confirm_with_key(&code);
    let (create, first) = host.create_effect();
    host.answer(create, response(503, b""));
    let read = host.read_effect();
    host.answer(read, host.service.read());
    let (create, second) = host.create_effect();
    assert_eq!(first, second);
    // Still no answer, and still no keys: this confirmation ends here.
    host.answer(create, HttpAnswer::NoResponse);
    let read = host.read_effect();
    host.answer(read, host.service.read());
    assert_eq!(host.recovery(ticket), Recovery::Unavailable);
    host.quiet();
    assert_eq!(host.stage(), SetupStage::ConfirmRecovery);
    // The beginning says that the code is typed again, without a request.
    let ticket = host.create_keys();
    assert_eq!(host.account_keys(ticket), AccountKeys::ConfirmRecovery);
    assert_eq!(host.take(ticket), None);
    // A code that does not open the staged keys sends nothing.
    let ticket = host.confirm_with_key(foreign_code().expose());
    assert_eq!(host.recovery(ticket), Recovery::WrongCode);
    // The next confirmation sends the same keys, and the service takes them.
    let ticket = host.confirm_with_key(&code);
    let (create, third) = host.create_effect();
    assert_eq!(first, third);
    let answer = host.service.create(&third);
    host.answer(create, answer);
    host.reads_back();
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    assert!(host.revision_is_current());
    host.quiet();

    // Neither the create nor the read has an answer.
    let mut host = Host::new();
    let code = host.code();
    let ticket = host.confirm_with_key(&code);
    let (create, first) = host.create_effect();
    host.answer(create, HttpAnswer::NoResponse);
    let read = host.read_effect();
    host.answer(read, HttpAnswer::NoResponse);
    assert_eq!(host.recovery(ticket), Recovery::Unavailable);
    // A create whose fate is unknown is a code to type again as well.
    assert_eq!(host.stage(), SetupStage::ConfirmRecovery);
    // The next confirmation asks the service before it sends anything.
    let ticket = host.confirm_with_key(&code);
    let read = host.read_effect();
    host.answer(read, response(401, b"{}"));
    assert_eq!(host.recovery(ticket), Recovery::NotSignedIn);
    let ticket = host.confirm_with_key(&code);
    let read = host.read_effect();
    host.answer(read, host.service.read());
    let (create, second) = host.create_effect();
    assert_eq!(first, second);
    // A refused token is no answer about the keys.
    host.answer(create, response(401, b"{}"));
    assert_eq!(host.recovery(ticket), Recovery::NotSignedIn);
    let ticket = host.confirm_with_key(&code);
    let read = host.read_effect();
    host.answer(read, host.service.read());
    let (create, third) = host.create_effect();
    assert_eq!(first, third);
    let answer = host.service.create(&third);
    host.answer(create, answer);
    host.reads_back();
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    host.quiet();
}

#[test]
fn keys_that_another_device_created_first_are_never_replaced() {
    let mut host = Host::new();
    let code = host.code();
    // Another device creates the account's keys while the user types.
    host.service = Service::foreign();
    let foreign = host.service.account.clone();
    let ticket = host.confirm_with_key(&code);
    let (create, body) = host.create_effect();
    let answer = host.service.create(&body);
    host.answer(create, answer);
    // The service refused the create: what it holds decides.
    let read = host.read_effect();
    host.answer(read, host.service.read());
    assert_eq!(host.recovery(ticket), Recovery::JoinRequired);
    assert_eq!(host.service.account, foreign);
    assert_eq!(host.stage(), SetupStage::JoinRequired);
    // From here on the device joins. The setup asks the account once (B3:
    // it can have been emptied since) and nothing else; the confirmation
    // asks nothing.
    let asks_account = |host: &mut Host| {
        let ticket = host.create_keys();
        let read = host.read_effect();
        host.answer(read, host.service.read());
        host.account_keys(ticket)
    };
    assert_eq!(asks_account(&mut host), AccountKeys::JoinRequired);
    let ticket = host.confirm(&code);
    assert_eq!(host.recovery(ticket), Recovery::JoinRequired);
    host.quiet();
    host.remount();
    assert_eq!(host.stage(), SetupStage::JoinRequired);
    // It never joined, so it has no join to cancel.
    assert_eq!(host.cancels_join(), JoinCancellation::NothingStaged);
    assert_eq!(asks_account(&mut host), AccountKeys::JoinRequired);
    assert_eq!(host.service.account, foreign);
    host.quiet();
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert_eq!(bootstrap(&host.account), Some(Phase::JoinRequired));
}

/// Keys of this device that met another device's keys are created once the
/// account was emptied since (a request to start over, B3): the setup asks
/// the account, finds no keys, and the same keys are created when the user
/// types their code again, as for a create without an answer. Before, the
/// setup answered that the device joins, for an account that it could not
/// join.
#[test]
fn keys_that_met_another_devices_are_created_once_that_account_is_emptied() {
    let mut host = Host::new();
    let code = host.code();
    host.service = Service::foreign();
    let ticket = host.confirm_with_key(&code);
    let (create, body) = host.create_effect();
    let answer = host.service.create(&body);
    host.answer(create, answer);
    let read = host.read_effect();
    host.answer(read, host.service.read());
    assert_eq!(host.recovery(ticket), Recovery::JoinRequired);
    // The account is emptied.
    host.service.account = None;
    let ticket = host.create_keys();
    let read = host.read_effect();
    host.answer(read, host.service.read());
    assert_eq!(host.account_keys(ticket), AccountKeys::ConfirmRecovery);
    let ticket = host.confirm_with_key(&code);
    host.serves_create();
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    assert_eq!(
        host.service
            .account
            .as_ref()
            .map(|account| account["recovery_salt"].clone()),
        serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .map(|sent| sent["recovery_salt"].clone())
    );
    host.quiet();
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert_eq!(bootstrap(&host.account), Some(Phase::RecoveryConfirmed));
}

#[test]
fn a_creation_that_the_end_of_the_mount_interrupted_continues_with_the_typed_code() {
    for landed in [false, true] {
        let mut host = Host::new();
        let code = host.code();
        let ticket = host.confirm_with_key(&code);
        let (_create, first) = host.create_effect();
        if landed {
            host.service.create(&first);
        }
        // The mount closes while the create has no answer.
        let undelivered = host.remount();
        assert!(
            undelivered.iter().any(|event| matches!(
                event,
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Recovery(Recovery::Unavailable),
                } if *answered == ticket
            )),
            "{undelivered:?}"
        );
        // The new mount holds no code: the user has it. The beginning asks
        // the service what became of the create.
        let ticket = host.create_keys();
        let read = host.read_effect();
        host.answer(read, host.service.read());
        assert_eq!(host.account_keys(ticket), AccountKeys::ConfirmRecovery);
        assert_eq!(host.take(ticket), None);
        let ticket = host.confirm_with_key(foreign_code().expose());
        assert_eq!(host.recovery(ticket), Recovery::WrongCode);
        host.quiet();
        let ticket = host.confirm_with_key(&code);
        if !landed {
            // The same keys, never new ones.
            let (create, second) = host.create_effect();
            assert_eq!(first, second);
            let answer = host.service.create(&second);
            host.answer(create, answer);
            host.reads_back();
        }
        assert_eq!(host.recovery(ticket), Recovery::Confirmed, "{landed}");
        assert!(opens(&code, &first));
        host.quiet();
        assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
        assert_eq!(bootstrap(&host.account), Some(Phase::RecoveryConfirmed));
    }
}

/// A secret store that cannot be read or written now (ABI 1.67) makes no
/// keys and is not taken for a missing key: the first setup answers
/// `DeviceKeyUnavailable`, nothing is sent or written, and the same work
/// sent again makes the keys. A code sent while the store is unavailable
/// confirms nothing, the keys keep waiting, and the code confirms them once
/// the key can be read.
#[test]
fn a_secret_store_that_cannot_be_read_makes_no_keys_and_the_same_work_goes_on() {
    let mut host = Host::new();
    let ticket = host.create_keys();
    let read = host.read_effect();
    host.answer(read, host.service.read());
    let key = host.key_effect(true);
    host.key_unavailable(key);
    assert_eq!(host.account_keys(ticket), AccountKeys::DeviceKeyUnavailable);
    assert_eq!(host.take(ticket), None);
    // Nothing follows: no request, no other effect, no write.
    host.quiet();
    assert!(host.revisions.is_empty());
    // The same work again, with the store readable, makes the keys.
    let first = host.code();
    // The store is unavailable when the code comes back: the keys wait.
    let ticket = host.confirm(&first);
    let key = host.key_effect(false);
    host.key_unavailable(key);
    assert_eq!(host.recovery(ticket), Recovery::DeviceKeyUnavailable);
    host.quiet();
    let ticket = host.confirm_with_key(&first);
    let (create, body) = host.create_effect();
    let answer = host.service.create(&body);
    host.answer(create, answer);
    host.reads_back();
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    host.quiet();
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert_eq!(bootstrap(&host.account), Some(Phase::RecoveryConfirmed));
}

#[test]
fn keys_are_confirmed_only_with_the_device_key_that_they_were_made_for() {
    let mut host = Host::new();
    let first = host.code();
    // The host has no key any more: the keys keep waiting.
    let ticket = host.confirm(&first);
    let key = host.key_effect(false);
    host.no_key(key);
    assert_eq!(host.recovery(ticket), Recovery::DeviceKeyMissing);
    // The host answers with another key: the keys in memory are dropped.
    let ticket = host.confirm(&first);
    let key = host.key_effect(false);
    host.give_key(key, OTHER_DEVICE_KEY);
    assert_eq!(host.recovery(ticket), Recovery::DeviceKeyChanged);
    let ticket = host.confirm(&first);
    assert_eq!(host.recovery(ticket), Recovery::NothingToConfirm);
    host.quiet();
    assert!(host.revisions.is_empty());
    // A new beginning makes new keys with a new code.
    let second = host.code();
    assert_ne!(first, second);

    // Staged keys stay: another device key confirms nothing and sends
    // nothing.
    let ticket = host.confirm_with_key(&second);
    let (create, body) = host.create_effect();
    host.answer(create, response(500, b""));
    let read = host.read_effect();
    host.answer(read, HttpAnswer::NoResponse);
    assert_eq!(host.recovery(ticket), Recovery::Unavailable);
    let ticket = host.confirm(&second);
    let key = host.key_effect(false);
    host.give_key(key, OTHER_DEVICE_KEY);
    assert_eq!(host.recovery(ticket), Recovery::DeviceKeyChanged);
    host.quiet();
    let ticket = host.confirm_with_key(&second);
    let read = host.read_effect();
    host.answer(read, host.service.read());
    let (create, again) = host.create_effect();
    assert_eq!(body, again);
    let answer = host.service.create(&again);
    host.answer(create, answer);
    host.reads_back();
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
}

#[test]
fn one_step_of_the_setup_runs_at_a_time_and_a_close_ends_it() {
    let mut host = Host::new();
    let waiting = host.create_keys();
    let read = host.read_effect();
    let second = host.create_keys();
    assert_eq!(host.account_keys(second), AccountKeys::Busy);
    let third = host.confirm(foreign_code().expose());
    assert_eq!(host.recovery(third), Recovery::Busy);
    // The step that waits is not disturbed.
    host.answer(read, host.service.read());
    let key = host.key_effect(true);
    host.give_key(key, DEVICE_KEY);
    assert_eq!(host.account_keys(waiting), AccountKeys::RecoveryCode);

    // A step that wrote nothing ends as cancelled when the mount closes,
    // and the code that no one took is gone with the worker.
    let confirming = host.confirm(foreign_code().expose());
    let _key = host.key_effect(false);
    host.runtime.begin_close(host.handle, None).unwrap();
    loop {
        match next(&host.runtime, host.handle) {
            Event::Completed { ticket, completion } => {
                assert_eq!(ticket, confirming);
                assert!(
                    matches!(completion, Completion::Cancelled),
                    "{completion:?}"
                );
            }
            Event::Closed { report, .. } => {
                assert_eq!(report, CloseReport::Clean);
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(host.take(waiting), None);
    host.runtime
        .join_close(host.handle, Some(WAIT))
        .unwrap()
        .unwrap();
    assert_eq!(
        host.runtime.take_secret(host.handle, waiting).err(),
        Some(Error::InvalidHandle)
    );
    assert_eq!(bootstrap(&host.account), None);
}

#[test]
fn a_work_of_the_setup_for_another_store_is_refused() {
    let mut host = Host::new();
    let other = StoreId::from_bytes([7; 16]);
    let ticket = host
        .runtime
        .submit(host.handle, Work::CreateAccountKeys { store: other })
        .unwrap();
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(data::Error::StaleSession),
        } if answered == ticket
    ));
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::ConfirmRecovery {
                store: other,
                code: foreign_code(),
            },
        )
        .unwrap();
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(data::Error::StaleSession),
        } if answered == ticket
    ));
    for work in [
        Work::InspectSetup { store: other },
        Work::CancelJoin { store: other },
    ] {
        let ticket = host.runtime.submit(host.handle, work).unwrap();
        assert!(matches!(
            host.event(),
            Event::Completed {
                ticket: answered,
                completion: Completion::Failed(data::Error::StaleSession),
            } if answered == ticket
        ));
    }
    host.quiet();
    // The work and its code are never printed.
    let work = Work::ConfirmRecovery {
        store: other,
        code: foreign_code(),
    };
    assert!(!format!("{work:?}").contains(foreign_code().expose()));
}
