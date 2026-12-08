//! The key service requests of the unlock path, of a Profile key and of the
//! setup of an account, and how their answers read.
//!
//! Reviewed against the Mac client `094e85c` (`KeyEnvelopeAPIClient`:
//! `listDevices`, `getDeviceEnvelope`, `getDomainKey`, `putDomainKey`,
//! `getProfileKey`, `putProfileKey`, `replaceProfileKeyEnvelope`,
//! `getAccount`, `putAccount`, `postDevice`) and sync-service `a5a32f6`
//! (`internal/transport/keys_handler.go`). The references are
//! `compatibility/key-service-http.json`,
//! `compatibility/profile-key-http.json`,
//! `compatibility/profile-key-replace-http.json` and
//! `compatibility/account-setup-http.json`: what the unchanged Mac client
//! sends and how it reads each answer.
//!
//! As in that client, an answer is read from its status and, for 200, its
//! body: 404 is absence and 409 is a lost create, whatever the error body
//! says (the service's codes are `device_not_found`, `domain_key_not_found`
//! and `already_exists`). Only 401 is `Unauthorized`; every other failure,
//! a 403 included, is `Unavailable` and a later pass tries again.
//!
//! The device list is read in two ways. For the unlock (`read_devices`) two
//! differences from the Mac client are deliberate. A device needs its
//! public key here, because the Store compares it; the Mac client ignores the
//! member. And only the three members that the Store uses are read, so a
//! device without a name or with an unreadable date is still listed. For the
//! user's list of the account's devices (`read_account_devices`, ABI 1.42)
//! the answer is read exactly as the Mac client reads it, with its two times
//! (`rfc3339_ms`).
//!
//! A Profile key differs in the same two ways. Its answer must name the
//! Profile that was asked for (`pairing::registry::decode_envelope`), which
//! the Mac client does not check; and its creation date is not read. The
//! create of a Profile key succeeds with 200 or 204 only: the reviewed client
//! does not take 201, which it does take for the domain key. The replacement
//! of a Profile key succeeds with 204 only.
//!
//! The account's keys differ in the second way only: the three members that
//! a bootstrap compares are read, so an answer without KDF parameters or
//! without a key generation, which the Mac client refuses, is read here. Its
//! create succeeds with 200 or 204, as that of a Profile key.
//!
//! The registration of a device is sent as the Mac client sends it. Its
//! answer is read as `docs/local-transactions.md` lays down under "Host
//! result mapping": the Mac client knows success and
//! failure only, and the Store needs to tell a refusal of the request, of the
//! key and of a revoked device apart from an answer that proves nothing.
//!
//! The account key state (review of Mac `3d5863f2` and sync-service
//! `b93d1a2`, slice K1): the named writes and the readers of the key state
//! members, against `compatibility/key-state-http.json`
//! ([`super::key_state`]).
//!
//! This module builds and reads bytes. It grants no key use: the Store
//! decides what an answer means.
use super::{
    bootstrap::{AccountEnvelope, KDF_VERSION},
    devices::Device,
    key_state::{self, KeyStateId},
    reset::valid_device_id,
};
use crate::{ids::ProfileUuid, pairing::registry};
use base64::Engine;

/// The domain of the account-wide Phi data key.
pub const PHI_DOMAIN: &str = "phi";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Get,
    Put,
    Post,
    Patch,
}

/// The body of a request, with the content type that the host sends it as.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Body {
    /// `application/json`: the key service.
    Json(Vec<u8>),
    /// `application/octet-stream`: a command of the sync protocol
    /// ([`crate::sync::http::command`]).
    Octets(Vec<u8>),
}
impl Body {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Json(bytes) | Self::Octets(bytes) => bytes,
        }
    }
}

/// One request to the sync service: to its key service (this module) or a
/// command of the sync protocol ([`crate::sync::http::command`]). A host
/// sends it to its sync host with the account's bearer token. It never
/// answers a `Get` from a cache, and it sends a body with the content type
/// that the body names. `path` can end with a query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub method: Method,
    pub path: String,
    pub body: Option<Body>,
}

/// What came back for one request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Answer<'a> {
    Response {
        status: u16,
        body: &'a [u8],
    },
    /// Nothing came back: no connection, a timeout, or no token to send the
    /// request with.
    NoResponse,
}

/// `GET /keys/v1/devices`.
pub fn list_devices() -> Request {
    Request {
        method: Method::Get,
        path: "/keys/v1/devices".into(),
        body: None,
    }
}

/// `GET /keys/v1/devices/{id}/envelope`. `None` for an ID that the service
/// refuses as malformed.
pub fn device_envelope(device: &str) -> Option<Request> {
    valid_device_id(device).then(|| Request {
        method: Method::Get,
        path: format!("/keys/v1/devices/{device}/envelope"),
        body: None,
    })
}

/// `GET /keys/v1/domains/phi`.
pub fn domain_key() -> Request {
    Request {
        method: Method::Get,
        path: format!("/keys/v1/domains/{PHI_DOMAIN}"),
        body: None,
    }
}

/// `PUT /keys/v1/domains/phi`: create the domain key without naming a key
/// state. The first writer wins. Only a writer that knows no key state uses
/// it; one that knows the key state of its account key creates the key with
/// `put_bound_domain_key` alone, and nothing falls back to this route.
pub fn put_domain_key(envelope: &[u8]) -> Request {
    let encoded = base64::engine::general_purpose::STANDARD.encode(envelope);
    Request {
        method: Method::Put,
        path: format!("/keys/v1/domains/{PHI_DOMAIN}"),
        // Standard base64 has no character that JSON escapes.
        body: Some(Body::Json(
            format!("{{\"domain_key_envelope\":\"{encoded}\"}}").into_bytes(),
        )),
    }
}

/// `PUT /keys/v1/key-states/{id}/domains/phi`: create the domain key bound to
/// the key state `key_state`, or bind an existing byte-identical key that has
/// no binding (a vouch). `None` for an id that is no canonical lowercase UUID:
/// the service refuses it, and it would not fit a path.
pub fn put_bound_domain_key(key_state: &KeyStateId, envelope: &[u8]) -> Option<Request> {
    let id = key_state.as_str();
    let canonical = id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        });
    let encoded = base64::engine::general_purpose::STANDARD.encode(envelope);
    canonical.then(|| Request {
        method: Method::Put,
        path: format!("/keys/v1/key-states/{id}/domains/{PHI_DOMAIN}"),
        // Standard base64 has no character that JSON escapes.
        body: Some(Body::Json(
            format!("{{\"domain_key_envelope\":\"{encoded}\"}}").into_bytes(),
        )),
    })
}

/// `PUT /keys/v1/devices/{id}/envelope`: replace this device's envelope of the
/// account key, named with `key_state` when it is known. `None` for an ID that
/// the service refuses as malformed.
pub fn put_device_envelope(
    device: &str,
    envelope: &[u8],
    key_state: Option<&KeyStateId>,
) -> Option<Request> {
    if !valid_device_id(device) {
        return None;
    }
    let mut body = serde_json::json!({
        "ark_envelope": base64::engine::general_purpose::STANDARD.encode(envelope),
    });
    if let Some(key_state) = key_state {
        body["key_state_id"] = key_state.as_str().into();
    }
    Some(Request {
        method: Method::Put,
        path: format!("/keys/v1/devices/{device}/envelope"),
        body: Some(Body::Json(body.to_string().into_bytes())),
    })
}

/// `GET /keys/v1/profiles/{uuid}`.
pub fn profile_key(profile: &ProfileUuid) -> Request {
    Request {
        method: Method::Get,
        path: registry::profile_path(profile),
        body: None,
    }
}

/// `PUT /keys/v1/profiles/{uuid}`: create the key of a Profile. The first
/// writer wins.
pub fn put_profile_key(profile: &ProfileUuid, envelope: &[u8]) -> Request {
    let encoded = base64::engine::general_purpose::STANDARD.encode(envelope);
    Request {
        method: Method::Put,
        path: registry::profile_path(profile),
        // Standard base64 has no character that JSON escapes.
        body: Some(Body::Json(
            format!("{{\"profile_key_envelope\":\"{encoded}\"}}").into_bytes(),
        )),
    }
}

/// `PATCH /keys/v1/profiles/{uuid}`: replace the key envelope of a Profile
/// when the service still holds `expected`. The create keeps its own
/// request; this one never creates.
pub fn replace_profile_key(profile: &ProfileUuid, expected: &[u8], envelope: &[u8]) -> Request {
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    Request {
        method: Method::Patch,
        path: registry::profile_path(profile),
        // Standard base64 has no character that JSON escapes.
        body: Some(Body::Json(
            format!(
                "{{\"expected_profile_key_envelope\":\"{}\",\"profile_key_envelope\":\"{}\"}}",
                encode(expected),
                encode(envelope)
            )
            .into_bytes(),
        )),
    }
}

/// `GET /keys/v1/account`.
pub fn account() -> Request {
    Request {
        method: Method::Get,
        path: "/keys/v1/account".into(),
        body: None,
    }
}

/// `PUT /keys/v1/account`: create the account's keys from the salt and the
/// recovery envelope of a bootstrap draft. The first writer wins.
pub fn put_account(salt: &[u8], recovery_envelope: &[u8]) -> Request {
    let standard = base64::engine::general_purpose::STANDARD;
    let body = serde_json::json!({
        "recovery_salt": standard.encode(salt),
        "kdf_version": KDF_VERSION,
        "kdf_params": {},
        "recovery_ark_envelope": standard.encode(recovery_envelope),
    });
    Request {
        method: Method::Put,
        path: "/keys/v1/account".into(),
        body: Some(Body::Json(body.to_string().into_bytes())),
    }
}

/// `POST /keys/v1/devices`: register this device, with the envelope of the
/// account key for it when the device has one, named with the key state of
/// that account key when it is known (never without an envelope). `None` for
/// an ID that the service refuses as malformed.
pub fn register_device(
    device: &str,
    public_key: &[u8],
    name: &str,
    platform: &str,
    envelope: Option<&[u8]>,
    key_state: Option<&KeyStateId>,
) -> Option<Request> {
    if !valid_device_id(device) {
        return None;
    }
    let standard = base64::engine::general_purpose::STANDARD;
    let mut body = serde_json::json!({
        "device_key_id": device,
        "public_key": standard.encode(public_key),
        "name": name,
        "platform": platform,
    });
    if let Some(envelope) = envelope {
        body["ark_envelope"] = standard.encode(envelope).into();
        if let Some(key_state) = key_state {
            body["key_state_id"] = key_state.as_str().into();
        }
    }
    Some(Request {
        method: Method::Post,
        path: "/keys/v1/devices".into(),
        body: Some(Body::Json(body.to_string().into_bytes())),
    })
}

/// What the service holds for the account's keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Account {
    /// The members as the service holds them. They are not validated here.
    Found(AccountEnvelope),
    /// The account has no keys yet.
    Missing,
    Unauthorized,
    Unavailable,
}

/// How the create of the account's keys ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountCreated {
    Created,
    /// The account already has keys. Read them.
    AlreadyExists,
    Unauthorized,
    Unavailable,
}

/// How the registration of a device ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Registered {
    /// The service took the request. The device and its envelope are still
    /// read afresh before anything is trusted.
    Acknowledged,
    /// The service refused this exact request as invalid.
    InvalidRequest,
    /// The service holds another key under this device's ID.
    PublicKeyMismatch,
    /// The service holds this device as revoked.
    Revoked,
    /// `409 key_state_changed`: the key state that the request named is no
    /// longer the account's (it was reset since); nothing was written.
    KeyStateChanged,
    Unauthorized,
    /// Nothing is known: another status, no answer, or an answer that names
    /// no reason.
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Devices {
    Listed(Vec<Device>),
    Unauthorized,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Envelope {
    /// The bytes as the service holds them. They are not validated here.
    Found(Vec<u8>),
    Missing,
    Unauthorized,
    Unavailable,
}

/// How a write of this device's envelope ended
/// (`PUT /keys/v1/devices/{id}/envelope`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopeWritten {
    Applied,
    /// `409 key_state_changed`: nothing was written.
    KeyStateChanged,
    Unauthorized,
    Unavailable,
}

/// How the conditional create of the domain key ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundWritten {
    /// 200, 201 or 204: created bound, or an existing byte-identical key now
    /// carries the binding.
    Written,
    /// 404: an instance without the route. Nothing was written.
    RouteMissing,
    /// `409 key_state_changed`: nothing was written.
    KeyStateChanged,
    /// Any other 409: another key exists. Read it again.
    Conflict,
    Unauthorized,
    Unavailable,
}

/// What `GET /keys/v1/domains/phi` reports about key states: the key's own
/// binding and the account's current key state (`""` from the service for an
/// account with a recorded reset; not a binding).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DomainKeyStates {
    pub key: Option<KeyStateId>,
    pub account: Option<KeyStateId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Written {
    Applied,
    /// The account already has a key. Read it again.
    Conflict,
    Unauthorized,
    Unavailable,
}

fn bytes(value: &serde_json::Value) -> Option<Vec<u8>> {
    // Standard alphabet with its padding, as the service writes it.
    base64::engine::general_purpose::STANDARD
        .decode(value.as_str()?)
        .ok()
}

fn device(value: &serde_json::Value) -> Option<Device> {
    let item = value.as_object()?;
    let id = item.get("device_key_id")?.as_str()?;
    Some(Device {
        id: valid_device_id(id).then(|| id.to_owned())?,
        public_key: bytes(item.get("public_key")?)?,
        status: item.get("status")?.as_str()?.to_owned(),
    })
}

/// Reads the answer to `list_devices`. A list with one unreadable device is
/// not a list.
pub fn read_devices(answer: Answer<'_>) -> Devices {
    match answer {
        Answer::Response { status: 200, body } => serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|value| value.as_array()?.iter().map(device).collect())
            .map_or(Devices::Unavailable, Devices::Listed),
        Answer::Response { status: 401, .. } => Devices::Unauthorized,
        _ => Devices::Unavailable,
    }
}

/// A device of the account as the account's list of devices shows it to the
/// user: read as the reviewed Mac `AccountDeviceDTO` reads it, every member
/// that it requires and nothing else. The public key is not read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountDevice {
    /// The service's identity of the device (`device_key_id`), never empty.
    pub id: String,
    pub name: String,
    pub platform: String,
    /// The service's status text, as it came (`active`, `revoked`, or
    /// another word).
    pub status: String,
    /// `created_at`, in milliseconds since 1970 (UTC).
    pub created_ms: i64,
    /// `revoked_at`, in milliseconds since 1970 (UTC), when the service
    /// names one. It is read apart from the status, as the Mac client
    /// reads it.
    pub revoked_ms: Option<i64>,
}

/// The answer to `list_devices`, read for the user's list of devices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountDevices {
    /// The devices in the service's order.
    Listed(Vec<AccountDevice>),
    Unauthorized,
    Unavailable,
}

/// The digits of `text` as a number, when `text` is exactly `count` ASCII
/// digits.
fn digits(text: &str, count: usize) -> Option<i64> {
    (text.len() == count && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// Days from 1970-01-01 to the first of `month` in `year` (proleptic
/// Gregorian calendar).
fn days_to_month(year: i64, month: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5;
    let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + of_era_days - 719_468
}

/// An RFC 3339 time as the reviewed Mac client reads it
/// (`KeyEnvelopeAPIClient.parseRFC3339`, an `ISO8601DateFormatter` with and
/// without fractional seconds, then without the fraction), in milliseconds
/// since 1970: `YYYY-MM-DDThh:mm:ss`, an optional fraction of any number of
/// digits that is cut to milliseconds, and `Z` or an offset `±hh:mm`. The
/// letters are upper case. As that formatter, it takes a day past the end
/// of its month and the hour 24 as the days and hours that follow; it
/// refuses a month outside 1 to 12, the second 60 and a time without
/// seconds or zone. The reference `compatibility/key-service-http.json`
/// records each of these spellings.
pub fn rfc3339_ms(text: &str) -> Option<i64> {
    let text = text.as_bytes();
    if text.len() < 20 || text[10] != b'T' {
        return None;
    }
    let part = |range: std::ops::Range<usize>| std::str::from_utf8(&text[range]).ok();
    let (year, month, day) = (
        digits(part(0..4)?, 4)?,
        digits(part(5..7)?, 2)?,
        digits(part(8..10)?, 2)?,
    );
    let (hour, minute, second) = (
        digits(part(11..13)?, 2)?,
        digits(part(14..16)?, 2)?,
        digits(part(17..19)?, 2)?,
    );
    if [text[4], text[7], text[13], text[16]] != [b'-', b'-', b':', b':'] {
        return None;
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 24 || minute > 59 {
        return None;
    }
    if second > 59 {
        return None;
    }
    let mut rest = &text[19..];
    let mut fraction = 0;
    if let Some(after) = rest.strip_prefix(b".") {
        let count = after
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        for (place, digit) in after[..count].iter().take(3).enumerate() {
            fraction += i64::from(digit - b'0') * [100, 10, 1][place];
        }
        rest = &after[count..];
    }
    let offset = match rest {
        b"Z" => 0,
        [sign @ (b'+' | b'-'), zone @ ..] if zone.len() == 5 && zone[2] == b':' => {
            let zone = std::str::from_utf8(zone).ok()?;
            let (hours, minutes) = (digits(&zone[0..2], 2)?, digits(&zone[3..5], 2)?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            let minutes = hours * 60 + minutes;
            if *sign == b'+' { minutes } else { -minutes }
        }
        _ => return None,
    };
    let days = days_to_month(year, month) + day - 1;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - offset * 60;
    Some(seconds * 1_000 + fraction)
}

fn account_device(value: &serde_json::Value) -> Option<AccountDevice> {
    let item = value.as_object()?;
    let text = |member: &str| Some(item.get(member)?.as_str()?.to_owned());
    let id = text("device_key_id").filter(|id| !id.is_empty())?;
    // A `revoked_at` of null is no time, as `decodeIfPresent` reads it.
    let revoked_ms = match item.get("revoked_at") {
        None | Some(serde_json::Value::Null) => None,
        Some(time) => Some(rfc3339_ms(time.as_str()?)?),
    };
    Some(AccountDevice {
        id,
        name: text("name")?,
        platform: text("platform")?,
        status: text("status")?,
        created_ms: rfc3339_ms(item.get("created_at")?.as_str()?)?,
        revoked_ms,
    })
}

/// Reads the answer to `list_devices` for the user's list of the account's
/// devices. A list with one unreadable device is not a list, as in the Mac
/// client.
pub fn read_account_devices(answer: Answer<'_>) -> AccountDevices {
    match answer {
        Answer::Response { status: 200, body } => serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|value| value.as_array()?.iter().map(account_device).collect())
            .map_or(AccountDevices::Unavailable, AccountDevices::Listed),
        Answer::Response { status: 401, .. } => AccountDevices::Unauthorized,
        _ => AccountDevices::Unavailable,
    }
}

/// An envelope answer with the key state members `states` read beside it; a
/// member that is not a string makes the answer unreadable.
fn read_envelope<const N: usize>(
    answer: Answer<'_>,
    member: &str,
    states: [&str; N],
) -> (Envelope, [Option<KeyStateId>; N]) {
    let none = || std::array::from_fn(|_| None);
    match answer {
        Answer::Response { status: 200, body } => serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|value| {
                let object = value.as_object()?;
                let envelope = bytes(object.get(member)?)?;
                let mut read: [Option<KeyStateId>; N] = none();
                for (slot, name) in read.iter_mut().zip(states) {
                    *slot = key_state::member(object, name).ok()?;
                }
                Some((Envelope::Found(envelope), read))
            })
            .unwrap_or_else(|| (Envelope::Unavailable, none())),
        Answer::Response { status: 404, .. } => (Envelope::Missing, none()),
        Answer::Response { status: 401, .. } => (Envelope::Unauthorized, none()),
        _ => (Envelope::Unavailable, none()),
    }
}

/// Reads the answer to `device_envelope`.
pub fn read_device_envelope(answer: Answer<'_>) -> Envelope {
    read_device_envelope_named(answer).0
}

/// Reads the answer to `device_envelope` with the key state that the
/// envelope's writer named (`key_state_id`).
pub fn read_device_envelope_named(answer: Answer<'_>) -> (Envelope, Option<KeyStateId>) {
    let (envelope, [state]) = read_envelope(answer, "ark_envelope", ["key_state_id"]);
    (envelope, state)
}

/// Reads the answer to `domain_key`.
pub fn read_domain_key(answer: Answer<'_>) -> Envelope {
    read_domain_key_named(answer).0
}

/// Reads the answer to `domain_key` with what it reports about key states.
pub fn read_domain_key_named(answer: Answer<'_>) -> (Envelope, DomainKeyStates) {
    let (envelope, [key, account]) = read_envelope(
        answer,
        "domain_key_envelope",
        ["key_state_id", "account_key_state_id"],
    );
    (envelope, DomainKeyStates { key, account })
}

/// Reads the answer to `put_bound_domain_key`.
pub fn read_put_bound_domain_key(answer: Answer<'_>) -> BoundWritten {
    match answer {
        Answer::Response {
            status: 200 | 201 | 204,
            ..
        } => BoundWritten::Written,
        Answer::Response { status: 404, .. } => BoundWritten::RouteMissing,
        Answer::Response { status: 409, body } if key_state::changed(409, body) => {
            BoundWritten::KeyStateChanged
        }
        Answer::Response { status: 409, .. } => BoundWritten::Conflict,
        Answer::Response { status: 401, .. } => BoundWritten::Unauthorized,
        _ => BoundWritten::Unavailable,
    }
}

/// Reads the answer to `put_device_envelope`.
pub fn read_put_device_envelope(answer: Answer<'_>) -> EnvelopeWritten {
    match answer {
        Answer::Response {
            status: 200 | 204, ..
        } => EnvelopeWritten::Applied,
        Answer::Response { status: 409, body } if key_state::changed(409, body) => {
            EnvelopeWritten::KeyStateChanged
        }
        Answer::Response { status: 401, .. } => EnvelopeWritten::Unauthorized,
        _ => EnvelopeWritten::Unavailable,
    }
}

/// Reads the answer to `put_domain_key`.
pub fn read_put_domain_key(answer: Answer<'_>) -> Written {
    match answer {
        Answer::Response {
            status: 200 | 201 | 204,
            ..
        } => Written::Applied,
        Answer::Response { status: 409, .. } => Written::Conflict,
        Answer::Response { status: 401, .. } => Written::Unauthorized,
        _ => Written::Unavailable,
    }
}

/// Reads the answer to `account`.
pub fn read_account(answer: Answer<'_>) -> Account {
    read_account_named(answer).0
}

/// Reads the answer to `account` with the key state of its recovery envelope
/// (`key_state_id`): the key state of the account key that the envelope holds,
/// when the service stored it with a check.
pub fn read_account_named(answer: Answer<'_>) -> (Account, Option<KeyStateId>) {
    let found = |body: &[u8]| {
        let value: serde_json::Value = serde_json::from_slice(body).ok()?;
        let item = value.as_object()?;
        let state = key_state::member(item, "key_state_id").ok()?;
        Some((
            AccountEnvelope {
                kdf_version: item.get("kdf_version")?.as_str()?.to_owned(),
                salt: bytes(item.get("recovery_salt")?)?,
                recovery_envelope: bytes(item.get("recovery_ark_envelope")?)?,
            },
            state,
        ))
    };
    match answer {
        Answer::Response { status: 200, body } => found(body)
            .map_or((Account::Unavailable, None), |(account, state)| {
                (Account::Found(account), state)
            }),
        Answer::Response { status: 404, .. } => (Account::Missing, None),
        Answer::Response { status: 401, .. } => (Account::Unauthorized, None),
        _ => (Account::Unavailable, None),
    }
}

/// The key state that a create of the account's keys reports
/// (`200 {"key_state_id"}`); `None` for a 204, an instance without key states.
/// As in the Mac client, a body that does not read names nothing.
pub fn read_put_account_key_state(answer: Answer<'_>) -> Option<KeyStateId> {
    match answer {
        Answer::Response { status: 200, body } => {
            let value: serde_json::Value = serde_json::from_slice(body).ok()?;
            key_state::member(value.as_object()?, "key_state_id").ok()?
        }
        _ => None,
    }
}

/// Reads the answer to `put_account`. 201 is no success here.
pub fn read_put_account(answer: Answer<'_>) -> AccountCreated {
    match answer {
        Answer::Response {
            status: 200 | 204, ..
        } => AccountCreated::Created,
        Answer::Response { status: 409, .. } => AccountCreated::AlreadyExists,
        Answer::Response { status: 401, .. } => AccountCreated::Unauthorized,
        _ => AccountCreated::Unavailable,
    }
}

/// The reason that an error body of the service names.
fn error_code(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    Some(value.as_object()?.get("code")?.as_str()?.to_owned())
}

/// Reads the answer to `register_device`. A refusal counts only with the
/// reason that the service names for it.
pub fn read_register_device(answer: Answer<'_>) -> Registered {
    match answer {
        Answer::Response {
            status: 200 | 204, ..
        } => Registered::Acknowledged,
        Answer::Response {
            status: 401 | 403, ..
        } => Registered::Unauthorized,
        Answer::Response { status: 400, body }
            if error_code(body).as_deref() == Some("invalid_request") =>
        {
            Registered::InvalidRequest
        }
        Answer::Response { status: 409, body } => match error_code(body).as_deref() {
            Some("public_key_mismatch") => Registered::PublicKeyMismatch,
            Some("device_revoked") => Registered::Revoked,
            Some("key_state_changed") => Registered::KeyStateChanged,
            _ => Registered::Unknown,
        },
        _ => Registered::Unknown,
    }
}

/// Reads the answer to `profile_key`. An answer that names another Profile
/// is no answer.
pub fn read_profile_key(profile: &ProfileUuid, answer: Answer<'_>) -> Envelope {
    match answer {
        Answer::Response { status: 200, body } => {
            registry::decode_envelope(profile, body).map_or(Envelope::Unavailable, Envelope::Found)
        }
        Answer::Response { status: 404, .. } => Envelope::Missing,
        Answer::Response { status: 401, .. } => Envelope::Unauthorized,
        _ => Envelope::Unavailable,
    }
}

/// Reads the answer to `put_profile_key`. 201 is no success here.
pub fn read_put_profile_key(answer: Answer<'_>) -> Written {
    match answer {
        Answer::Response {
            status: 200 | 204, ..
        } => Written::Applied,
        Answer::Response { status: 409, .. } => Written::Conflict,
        Answer::Response { status: 401, .. } => Written::Unauthorized,
        _ => Written::Unavailable,
    }
}

/// Reads the answer to `replace_profile_key`. Only 204 replaced the
/// envelope; 409 says that the service holds another one, which is read
/// again before anything else is written.
pub fn read_replace_profile_key(answer: Answer<'_>) -> Written {
    match answer {
        Answer::Response { status: 204, .. } => Written::Applied,
        Answer::Response { status: 409, .. } => Written::Conflict,
        Answer::Response { status: 401, .. } => Written::Unauthorized,
        _ => Written::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// The Mac client lists these devices, because it never reads the public
    /// key. The Store needs the key, so here the answer is no list.
    const NEEDS_THE_PUBLIC_KEY: [&str; 2] = [
        "devices_without_public_key",
        "devices_public_key_not_base64",
    ];
    /// The Mac client refuses these answers for a member that the unlock's
    /// reading does not read: the name, the platform and the two times. The
    /// reading of the user's list (`read_account_devices`) agrees with the
    /// Mac client on every case.
    const NOT_READ_HERE: [&str; 13] = [
        "devices_without_name",
        "devices_bad_date",
        "devices_created_lowercase",
        "devices_created_space",
        "devices_created_no_zone",
        "devices_created_date_only",
        "devices_created_no_seconds",
        "devices_created_month_13",
        "devices_created_leap_second",
        "devices_created_number",
        "devices_revoked_bad_date",
        "devices_without_platform",
        "devices_name_number",
    ];

    fn standard(text: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .unwrap()
    }

    #[test]
    fn requests_and_readings_follow_the_reviewed_mac_client() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../compatibility/key-service-http.json"
        ))
        .unwrap();
        // Format 2 adds the two times of a listed device and their cases.
        assert_eq!(fixture["format"], 2);
        let cases = fixture["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 110);
        let mut differences = Vec::new();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let call = case["call"].as_str().unwrap();
            let arguments = &case["arguments"];
            let request = match call {
                "listDevices" => list_devices(),
                "getDeviceEnvelope" => {
                    device_envelope(arguments["device"].as_str().unwrap()).unwrap()
                }
                "getDomainKey" => {
                    assert_eq!(arguments["domain"], PHI_DOMAIN);
                    domain_key()
                }
                "putDomainKey" => {
                    assert_eq!(arguments["domain"], PHI_DOMAIN);
                    put_domain_key(&standard(arguments["envelope"].as_str().unwrap()))
                }
                other => panic!("{other}"),
            };
            // What the Mac client put on the wire, when it sent anything.
            let sent = &case["request"];
            if !sent.is_null() {
                let method = match request.method {
                    Method::Get => "GET",
                    Method::Put => "PUT",
                    Method::Post | Method::Patch => {
                        panic!("{name}: the key service of the unlock reads and creates")
                    }
                };
                assert_eq!(sent["method"], method, "{name}");
                assert_eq!(sent["path"], request.path.as_str(), "{name}");
                assert!(sent["query"].is_null(), "{name}");
                match &request.body {
                    None => assert!(sent["body"].is_null(), "{name}"),
                    Some(Body::Json(body)) => {
                        assert_eq!(sent["content_type"], "application/json", "{name}");
                        assert_eq!(
                            serde_json::from_slice::<Value>(body).unwrap(),
                            sent["body"],
                            "{name}"
                        );
                    }
                    Some(Body::Octets(_)) => panic!("{name}: the key service takes JSON"),
                }
                // A read is never answered from a cache.
                assert_eq!(
                    sent["ignores_cache"].as_bool().unwrap(),
                    request.method == Method::Get,
                    "{name}"
                );
            }
            // The answer as a host reports it: nothing came back when the
            // client sent nothing or the transport failed.
            let body = case["body"].as_str().unwrap().as_bytes();
            let answer = match (sent.is_null(), case["status"].as_u64()) {
                (false, Some(status)) => Answer::Response {
                    status: u16::try_from(status).unwrap(),
                    body,
                },
                _ => Answer::NoResponse,
            };
            let result = &case["result"];
            let kind = result["kind"].as_str().unwrap();
            let unauthorized = kind == "http" && result["status"] == 401;
            assert_eq!(
                kind == "transport",
                answer == Answer::NoResponse,
                "{name}: a transport error is the only case without an answer"
            );
            match call {
                "listDevices" => {
                    // The user's list reads every case as the Mac client.
                    let expected = match kind {
                        "value" => AccountDevices::Listed(
                            result["value"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|seen| AccountDevice {
                                    id: seen["id"].as_str().unwrap().to_owned(),
                                    name: seen["name"].as_str().unwrap().to_owned(),
                                    platform: seen["platform"].as_str().unwrap().to_owned(),
                                    status: seen["status"].as_str().unwrap().to_owned(),
                                    created_ms: seen["created_ms"].as_i64().unwrap(),
                                    revoked_ms: seen["revoked_ms"].as_i64(),
                                })
                                .collect(),
                        ),
                        _ if unauthorized => AccountDevices::Unauthorized,
                        _ => AccountDevices::Unavailable,
                    };
                    if let AccountDevices::Listed(devices) = &expected {
                        for (device, seen) in
                            devices.iter().zip(result["value"].as_array().unwrap())
                        {
                            assert_eq!(
                                device.revoked_ms.is_some(),
                                seen["revoked"].as_bool().unwrap(),
                                "{name}"
                            );
                        }
                    }
                    assert_eq!(read_account_devices(answer), expected, "{name}");
                    let read = read_devices(answer);
                    let expected = if NEEDS_THE_PUBLIC_KEY.contains(&name) {
                        assert_eq!(kind, "value", "{name}");
                        differences.push(name);
                        Devices::Unavailable
                    } else if NOT_READ_HERE.contains(&name) {
                        assert_eq!(kind, "decode", "{name}");
                        differences.push(name);
                        assert!(matches!(&read, Devices::Listed(listed) if listed.len() == 1));
                        read.clone()
                    } else if kind == "value" {
                        // The same devices in the same order, with the keys of
                        // the answer.
                        let answered: Value = serde_json::from_slice(body).unwrap();
                        Devices::Listed(
                            result["value"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .zip(answered.as_array().unwrap())
                                .map(|(seen, item)| Device {
                                    id: seen["id"].as_str().unwrap().to_owned(),
                                    public_key: standard(item["public_key"].as_str().unwrap()),
                                    status: seen["status"].as_str().unwrap().to_owned(),
                                })
                                .collect(),
                        )
                    } else if unauthorized {
                        Devices::Unauthorized
                    } else {
                        Devices::Unavailable
                    };
                    assert_eq!(read, expected, "{name}");
                }
                "getDeviceEnvelope" | "getDomainKey" => {
                    let read = if call == "getDeviceEnvelope" {
                        read_device_envelope(answer)
                    } else {
                        read_domain_key(answer)
                    };
                    let expected = match (kind, &result["value"]) {
                        ("value", Value::String(found)) => Envelope::Found(standard(found)),
                        ("value", Value::Null) => Envelope::Missing,
                        _ if unauthorized => Envelope::Unauthorized,
                        _ => Envelope::Unavailable,
                    };
                    assert_eq!(read, expected, "{name}");
                }
                "putDomainKey" => {
                    let expected = match (kind, &result["value"]) {
                        ("value", Value::Bool(true)) => Written::Applied,
                        ("value", Value::Bool(false)) => Written::Conflict,
                        _ if unauthorized => Written::Unauthorized,
                        _ => Written::Unavailable,
                    };
                    assert_eq!(read_put_domain_key(answer), expected, "{name}");
                }
                other => panic!("{other}"),
            }
        }
        // Every listed difference is a case of the reference.
        differences.sort_unstable();
        let mut listed: Vec<&str> = NEEDS_THE_PUBLIC_KEY
            .into_iter()
            .chain(NOT_READ_HERE)
            .collect();
        listed.sort_unstable();
        assert_eq!(differences, listed);
    }

    #[test]
    fn the_replacement_of_a_profile_key_follows_the_reviewed_mac_client() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../compatibility/profile-key-replace-http.json"
        ))
        .unwrap();
        assert_eq!(fixture["format"], 1);
        let cases = fixture["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 16);
        let mut applied = Vec::new();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            assert_eq!(case["call"], "replaceProfileKeyEnvelope", "{name}");
            let arguments = &case["arguments"];
            let profile = ProfileUuid::new(arguments["profile"].as_str().unwrap().into()).unwrap();
            let request = replace_profile_key(
                &profile,
                &standard(arguments["expected"].as_str().unwrap()),
                &standard(arguments["envelope"].as_str().unwrap()),
            );
            assert_eq!(request.method, Method::Patch, "{name}");
            let sent = &case["request"];
            if !sent.is_null() {
                assert_eq!(sent["method"], "PATCH", "{name}");
                assert_eq!(sent["path"], request.path.as_str(), "{name}");
                assert!(sent["query"].is_null(), "{name}");
                assert_eq!(sent["content_type"], "application/json", "{name}");
                assert_eq!(sent["ignores_cache"], false, "{name}");
                let Some(Body::Json(body)) = &request.body else {
                    panic!("{name}: the key service takes JSON")
                };
                assert_eq!(
                    serde_json::from_slice::<Value>(body).unwrap(),
                    sent["body"],
                    "{name}"
                );
            }
            let answer = match (sent.is_null(), case["status"].as_u64()) {
                (false, Some(status)) => Answer::Response {
                    status: u16::try_from(status).unwrap(),
                    body: case["body"].as_str().unwrap().as_bytes(),
                },
                _ => Answer::NoResponse,
            };
            let result = &case["result"];
            let kind = result["kind"].as_str().unwrap();
            assert_eq!(
                kind == "transport",
                answer == Answer::NoResponse,
                "{name}: a transport error is the only case without an answer"
            );
            let expected = match (kind, &result["value"]) {
                ("value", Value::Bool(true)) => Written::Applied,
                ("value", Value::Bool(false)) => Written::Conflict,
                _ if kind == "http" && result["status"] == 401 => Written::Unauthorized,
                _ => Written::Unavailable,
            };
            assert_eq!(read_replace_profile_key(answer), expected, "{name}");
            if expected == Written::Applied {
                applied.push(name);
            }
        }
        // 204 alone replaces: 200 and 201, which create a key, do not.
        assert_eq!(
            applied,
            [
                "replace_profile_key_204",
                "replace_profile_key_204_with_body"
            ]
        );
    }

    #[test]
    fn profile_key_requests_and_readings_follow_the_reviewed_mac_client() {
        /// The Mac client takes a key that the answer names for another
        /// Profile. Here that is no answer.
        const NAMES_ANOTHER_PROFILE: [&str; 1] = ["profile_key_other_profile"];
        /// The Mac client refuses these answers for the creation date, which
        /// nothing here reads.
        const DATE_NOT_READ_HERE: [&str; 2] = ["profile_key_without_date", "profile_key_bad_date"];
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../compatibility/profile-key-http.json"
        ))
        .unwrap();
        assert_eq!(fixture["format"], 1);
        let cases = fixture["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 45);
        let mut differences = Vec::new();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let call = case["call"].as_str().unwrap();
            let arguments = &case["arguments"];
            let profile = ProfileUuid::new(arguments["profile"].as_str().unwrap().into()).unwrap();
            let request = match call {
                "getProfileKey" => profile_key(&profile),
                "putProfileKey" => {
                    put_profile_key(&profile, &standard(arguments["envelope"].as_str().unwrap()))
                }
                other => panic!("{other}"),
            };
            let sent = &case["request"];
            if !sent.is_null() {
                let method = match request.method {
                    Method::Get => "GET",
                    Method::Put => "PUT",
                    Method::Post | Method::Patch => {
                        panic!("{name}: a Profile key is read and created")
                    }
                };
                assert_eq!(sent["method"], method, "{name}");
                assert_eq!(sent["path"], request.path.as_str(), "{name}");
                assert!(sent["query"].is_null(), "{name}");
                match &request.body {
                    None => assert!(sent["body"].is_null(), "{name}"),
                    Some(Body::Json(body)) => {
                        assert_eq!(sent["content_type"], "application/json", "{name}");
                        assert_eq!(
                            serde_json::from_slice::<Value>(body).unwrap(),
                            sent["body"],
                            "{name}"
                        );
                    }
                    Some(Body::Octets(_)) => panic!("{name}: the key service takes JSON"),
                }
                assert_eq!(
                    sent["ignores_cache"].as_bool().unwrap(),
                    request.method == Method::Get,
                    "{name}"
                );
            }
            let body = case["body"].as_str().unwrap().as_bytes();
            let answer = match (sent.is_null(), case["status"].as_u64()) {
                (false, Some(status)) => Answer::Response {
                    status: u16::try_from(status).unwrap(),
                    body,
                },
                _ => Answer::NoResponse,
            };
            let result = &case["result"];
            let kind = result["kind"].as_str().unwrap();
            let unauthorized = kind == "http" && result["status"] == 401;
            assert_eq!(
                kind == "transport",
                answer == Answer::NoResponse,
                "{name}: a transport error is the only case without an answer"
            );
            match call {
                "getProfileKey" => {
                    let read = read_profile_key(&profile, answer);
                    let expected = if NAMES_ANOTHER_PROFILE.contains(&name) {
                        assert_eq!(kind, "value", "{name}");
                        assert_ne!(result["value"]["profile"], profile.as_str(), "{name}");
                        differences.push(name);
                        Envelope::Unavailable
                    } else if DATE_NOT_READ_HERE.contains(&name) {
                        assert_eq!(kind, "decode", "{name}");
                        differences.push(name);
                        assert!(matches!(read, Envelope::Found(_)), "{name}");
                        read.clone()
                    } else {
                        match (kind, &result["value"]) {
                            ("value", Value::Object(found)) => {
                                assert_eq!(found["profile"], profile.as_str(), "{name}");
                                Envelope::Found(standard(found["envelope"].as_str().unwrap()))
                            }
                            ("value", Value::Null) => Envelope::Missing,
                            _ if unauthorized => Envelope::Unauthorized,
                            _ => Envelope::Unavailable,
                        }
                    };
                    assert_eq!(read, expected, "{name}");
                }
                "putProfileKey" => {
                    let expected = match (kind, &result["value"]) {
                        ("value", Value::Bool(true)) => Written::Applied,
                        ("value", Value::Bool(false)) => Written::Conflict,
                        _ if unauthorized => Written::Unauthorized,
                        _ => Written::Unavailable,
                    };
                    assert_eq!(read_put_profile_key(answer), expected, "{name}");
                }
                other => panic!("{other}"),
            }
        }
        // 201 creates a domain key and does not create a Profile key.
        let created = Answer::Response {
            status: 201,
            body: b"",
        };
        assert_eq!(read_put_domain_key(created), Written::Applied);
        assert_eq!(read_put_profile_key(created), Written::Unavailable);
        // Every listed difference is a case of the reference.
        differences.sort_unstable();
        let mut listed: Vec<&str> = NAMES_ANOTHER_PROFILE
            .into_iter()
            .chain(DATE_NOT_READ_HERE)
            .collect();
        listed.sort_unstable();
        assert_eq!(differences, listed);
    }

    #[test]
    fn account_setup_requests_and_readings_follow_the_reviewed_mac_client() {
        /// The Mac client refuses these answers for the KDF parameters and
        /// the key generation, which nothing here reads.
        const NOT_READ_HERE: [&str; 3] = [
            "account_without_kdf_params",
            "account_without_generation",
            "account_generation_text",
        ];
        /// The Mac client knows these refusals only as a failed request. The
        /// Store's contract names what each of them means.
        const NAMED_REFUSALS: [(&str, Registered); 3] = [
            ("post_device_invalid_request", Registered::InvalidRequest),
            (
                "post_device_public_key_mismatch",
                Registered::PublicKeyMismatch,
            ),
            ("post_device_revoked", Registered::Revoked),
        ];
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../compatibility/account-setup-http.json"
        ))
        .unwrap();
        assert_eq!(fixture["format"], 1);
        let cases = fixture["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 71);
        let mut differences = Vec::new();
        let mut refusals = Vec::new();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let call = case["call"].as_str().unwrap();
            let arguments = &case["arguments"];
            let argument = |key: &str| arguments[key].as_str().unwrap();
            let request = match call {
                "getAccount" => account(),
                "putAccount" => {
                    put_account(&standard(argument("salt")), &standard(argument("envelope")))
                }
                "postDevice" => register_device(
                    argument("device"),
                    &standard(argument("key")),
                    argument("label"),
                    argument("platform"),
                    arguments["envelope"].as_str().map(standard).as_deref(),
                    None,
                )
                .unwrap(),
                other => panic!("{other}"),
            };
            let sent = &case["request"];
            if !sent.is_null() {
                let method = match request.method {
                    Method::Get => "GET",
                    Method::Put => "PUT",
                    Method::Post => "POST",
                    Method::Patch => panic!("{name}: the setup of an account replaces nothing"),
                };
                assert_eq!(sent["method"], method, "{name}");
                assert_eq!(sent["path"], request.path.as_str(), "{name}");
                assert!(sent["query"].is_null(), "{name}");
                match &request.body {
                    None => assert!(sent["body"].is_null(), "{name}"),
                    Some(Body::Json(body)) => {
                        assert_eq!(sent["content_type"], "application/json", "{name}");
                        assert_eq!(
                            serde_json::from_slice::<Value>(body).unwrap(),
                            sent["body"],
                            "{name}"
                        );
                    }
                    Some(Body::Octets(_)) => panic!("{name}: the key service takes JSON"),
                }
                assert_eq!(
                    sent["ignores_cache"].as_bool().unwrap(),
                    request.method == Method::Get,
                    "{name}"
                );
            }
            let body = case["body"].as_str().unwrap().as_bytes();
            let answer = match (sent.is_null(), case["status"].as_u64()) {
                (false, Some(status)) => Answer::Response {
                    status: u16::try_from(status).unwrap(),
                    body,
                },
                _ => Answer::NoResponse,
            };
            let result = &case["result"];
            let kind = result["kind"].as_str().unwrap();
            let status = result["status"].as_u64();
            assert_eq!(
                kind == "transport",
                answer == Answer::NoResponse,
                "{name}: a transport error is the only case without an answer"
            );
            match call {
                "getAccount" => {
                    let read = read_account(answer);
                    let expected = if NOT_READ_HERE.contains(&name) {
                        assert_eq!(kind, "decode", "{name}");
                        differences.push(name);
                        assert!(matches!(read, Account::Found(_)), "{name}");
                        read.clone()
                    } else {
                        match (kind, &result["value"]) {
                            ("value", Value::Object(found)) => Account::Found(AccountEnvelope {
                                kdf_version: found["kdf_version"].as_str().unwrap().to_owned(),
                                salt: standard(found["salt"].as_str().unwrap()),
                                recovery_envelope: standard(found["envelope"].as_str().unwrap()),
                            }),
                            ("value", Value::Null) => Account::Missing,
                            _ if status == Some(401) => Account::Unauthorized,
                            _ => Account::Unavailable,
                        }
                    };
                    assert_eq!(read, expected, "{name}");
                }
                "putAccount" => {
                    let expected = match (kind, &result["value"]) {
                        ("value", Value::Bool(true)) => AccountCreated::Created,
                        ("value", Value::Bool(false)) => AccountCreated::AlreadyExists,
                        _ if status == Some(401) => AccountCreated::Unauthorized,
                        _ => AccountCreated::Unavailable,
                    };
                    assert_eq!(read_put_account(answer), expected, "{name}");
                }
                "postDevice" => {
                    let named = NAMED_REFUSALS.iter().find(|(refusal, _)| *refusal == name);
                    let expected = if let Some((_, refusal)) = named {
                        assert_eq!(kind, "http", "{name}");
                        refusals.push(name);
                        *refusal
                    } else {
                        match (kind, status) {
                            ("value", _) => Registered::Acknowledged,
                            ("http", Some(401 | 403)) => Registered::Unauthorized,
                            _ => Registered::Unknown,
                        }
                    };
                    assert_eq!(read_register_device(answer), expected, "{name}");
                }
                other => panic!("{other}"),
            }
        }
        // Every listed difference and every named refusal is a case of the
        // reference.
        differences.sort_unstable();
        let mut listed = NOT_READ_HERE.to_vec();
        listed.sort_unstable();
        assert_eq!(differences, listed);
        assert_eq!(refusals.len(), NAMED_REFUSALS.len());
        // A device ID that the service refuses makes no registration.
        assert_eq!(
            register_device("a/b", &[1; 32], "Mac", "macos", None, None),
            None
        );
        // The create carries the one KDF that a bootstrap draft uses.
        let create = put_account(&[0; 16], &[1; 61]);
        let Some(Body::Json(body)) = &create.body else {
            panic!()
        };
        let body: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(body["kdf_version"], KDF_VERSION);
        assert_eq!(body.as_object().unwrap().len(), 4);
    }

    #[test]
    fn a_device_id_that_the_service_refuses_makes_no_request() {
        for id in ["", "short", "a/b/c/d/e", "with space1", "../../etc/passwd"] {
            assert_eq!(device_envelope(id), None, "{id:?}");
        }
        assert!(device_envelope("dGVzdC1kZXZpY2UtaWQx").is_some());
        // A listed device with such an ID makes the list unreadable.
        let body = br#"[{"device_key_id":"a/b","public_key":"AQI=","status":"active"}]"#;
        assert_eq!(
            read_devices(Answer::Response { status: 200, body }),
            Devices::Unavailable
        );
    }
}
