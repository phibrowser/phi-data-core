//! Test-only Phi service model: the protocol part, which needs nothing of a
//! store. Decisions follow the pinned Go commit/read paths listed in
//! supplemental-sources.json, not the Rust merge policy. This is not a
//! PostgreSQL/service-process or native-client acceptance test.
//!
//! The Store's replica witnesses use it through `data_sync_replica_service.rs`
//! and the runtime's round witnesses include it by path, so that both drive
//! their stores against the same model.
use base64::Engine;
use phi_core::{
    keys::SymmetricKey,
    sync::prepared::EntityKey,
    wire::{Message, PhiEntity, commits},
};
use std::collections::BTreeMap;

fn varint(mut n: u64) -> Vec<u8> {
    let mut b = Vec::new();
    while n >= 128 {
        b.push(n as u8 | 128);
        n >>= 7;
    }
    b.push(n as u8);
    b
}
fn int(n: u64, v: u64) -> Vec<u8> {
    [varint(n << 3), varint(v)].concat()
}
fn bytes(n: u64, v: &[u8]) -> Vec<u8> {
    [varint(n << 3 | 2), varint(v.len() as u64), v.to_vec()].concat()
}

#[derive(Clone, Debug)]
pub struct Row {
    pub id: String,
    pub tag: String,
    pub version: u64,
    pub kind: commits::Kind,
    pub specifics: Vec<u8>,
    pub deleted: bool,
}
#[derive(Debug)]
pub struct Reply {
    pub code: u64,
    pub id: String,
    pub version: u64,
}
#[derive(Debug)]
pub struct Delivery {
    pub device: String,
    pub body: Vec<u8>,
    pub replies: Vec<Reply>,
}
#[derive(Default)]
pub struct Service {
    pub rows: BTreeMap<String, Row>,
    pub deliveries: Vec<Delivery>,
    sequence: u64,
    /// Account-level key-service state for the reset and purge model below.
    /// `devices` maps a device key ID to its `active` status; `key_state` is
    /// the `account_key_state` row's presence.
    pub devices: BTreeMap<String, bool>,
    pub key_state: bool,
    /// Store-birthday generation. Deleting the `accounts` row rotates the
    /// birthday; generation 0 is the fixed historical `birthday`.
    pub birthday_generation: u64,
    /// Requests refused with NOT_MY_BIRTHDAY, by device or "pull".
    pub stale: Vec<String>,
    /// A deployment's `sync.max_commit_entries` below the client's 25-entry
    /// request bound. `None` is the 500-entry source default, which a client
    /// request never reaches. See [`Service::commit`].
    pub entry_cap: Option<usize>,
    /// Upcoming multi-entry commits that [`Service::commit_http`] answers with
    /// the typed decompressed-size 413 before the command handler runs.
    pub size_rejections: usize,
}
/// Account reset and account purge, following sync-service `f82283c`
/// `internal/data/keys_reset.go` and `keys_purge.go` (decision table, no
/// receipt, purge of every account table, birthday rotation by deleting the
/// `accounts` row) and `keysvc` request validation. Not PostgreSQL, locking,
/// HTTP routing or authentication.
impl Service {
    pub fn birthday(&self) -> String {
        if self.birthday_generation == 0 {
            "birthday".into()
        } else {
            format!("birthday-{}", self.birthday_generation)
        }
    }
    /// An enrolled account: key state plus these active devices.
    pub fn enroll(&mut self, devices: &[&str]) {
        self.key_state = true;
        for device in devices {
            self.devices.insert((*device).into(), true);
        }
    }
    pub fn revoke(&mut self, device: &str) {
        *self.devices.get_mut(device).unwrap() = false;
    }
    /// `PUT /keys/v1/reset-operations/{operation}` with `{"device_key_id"}`.
    /// Returns (status, body) as the transport would.
    pub fn reset(&mut self, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let error = |status: u16, code: &str| {
            (
                status,
                format!(
                    r#"{{"code":"{code}","message":"m","http_status":{status},"request_id":""}}"#
                )
                .into_bytes(),
            )
        };
        let operation = path.strip_prefix("/keys/v1/reset-operations/").unwrap();
        let device: Option<String> = serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("device_key_id")?.as_str().map(str::to_owned));
        // keysvc: uuid.Parse(op).String() == op, and ^[A-Za-z0-9_-]{8,64}$.
        // Written out here rather than reusing the Core classifier's check.
        let canonical = operation.len() == 36
            && operation.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
            });
        let pattern = |d: &str| {
            (8..=64).contains(&d.len())
                && d.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        let Some(device) = device.filter(|d| canonical && pattern(d)) else {
            return error(400, "invalid_request");
        };
        let target = self.devices.get(&device) == Some(&true);
        let others = self
            .devices
            .iter()
            .filter(|(id, active)| **active && **id != device)
            .count();
        if target && others > 0 {
            return error(409, "not_last_device");
        }
        if !target && (others > 0 || self.key_state) {
            return error(404, "device_not_found");
        }
        self.purge();
        (
            200,
            format!(
                r#"{{"operation_id":"{operation}","device_key_id":"{device}","outcome":"reset"}}"#
            )
            .into_bytes(),
        )
    }
    /// Account-deletion purge: unconditional, deletes zero rows when empty.
    pub fn purge(&mut self) -> usize {
        let deleted = self.rows.len() + self.devices.len() + usize::from(self.key_state);
        self.rows.clear();
        self.devices.clear();
        self.key_state = false;
        // Only an actual `accounts` row deletion rotates the birthday; the
        // model treats any account that ever served data as holding one.
        self.birthday_generation += 1;
        deleted
    }
    /// NOT_MY_BIRTHDAY (error_code 2) for a persisted birthday the account no
    /// longer has. The first cycle with an empty birthday is the re-enrollment
    /// path and is accepted, as by the service.
    fn stale_birthday(&self, birthday: &str) -> Option<Vec<u8>> {
        (!birthday.is_empty() && birthday != self.birthday()).then(|| int(4, 2))
    }
    pub fn seed(&mut self, kind: commits::Kind, payload: &[u8]) {
        let tag = EntityKey::from_payload(payload).unwrap().tag().unwrap();
        let encrypted =
            phi_core::keys::seal_symmetric(payload, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
                .unwrap();
        self.sequence += 1;
        self.rows.insert(
            tag.clone(),
            Row {
                id: format!("service-{}", self.sequence),
                tag,
                version: self.sequence,
                kind,
                specifics: commits::specifics(&encrypted).unwrap(),
                deleted: false,
            },
        );
    }
    /// A peer outside the replicas under test edits the live row that
    /// `payload` names, as an accepted update would: the same server ID, the
    /// next sequence version, the new content.
    pub fn revise(&mut self, payload: &[u8]) {
        let tag = EntityKey::from_payload(payload).unwrap().tag().unwrap();
        let encrypted =
            phi_core::keys::seal_symmetric(payload, &SymmetricKey::from_bytes(&[34; 32]).unwrap())
                .unwrap();
        self.sequence += 1;
        let row = self.rows.get_mut(&tag).unwrap();
        assert!(!row.deleted);
        row.version = self.sequence;
        row.specifics = commits::specifics(&encrypted).unwrap();
    }
    /// A peer outside the replicas under test (for example a native client
    /// unpinning one half of a split view) tombstones the row with this tag,
    /// as a deleting commit would: next sequence version, no specifics.
    pub fn tombstone(&mut self, tag: &str) {
        self.sequence += 1;
        let row = self.rows.get_mut(tag).unwrap();
        assert!(!row.deleted);
        row.version = self.sequence;
        row.deleted = true;
        row.specifics = bytes(2000, &[]);
    }
    pub fn commit(&mut self, device: &str, body: &[u8]) -> Vec<u8> {
        // The request decoder requires canonical framing, including the fixed
        // generic name and absent parent. Never inspect a local journal/snapshot
        // to choose server content or a response.
        let request = commits::Request::restore(body).unwrap();
        if let Some(refusal) = self.stale_birthday(request.birthday()) {
            self.stale.push(device.into());
            return refusal;
        }
        // `internal/chromiumsync/commit.go:49-52`: an entry at or past the
        // configured cap is not applied and gets TRANSIENT_ERROR echoing its
        // own ID string (omitted when empty) and version; earlier entries of
        // the same request still apply.
        let cap = self.entry_cap.unwrap_or(usize::MAX);
        let replies: Vec<_> = request
            .entries()
            .iter()
            .enumerate()
            .map(|(i, e)| {
                if i < cap {
                    self.apply(e)
                } else {
                    Reply {
                        code: 6,
                        id: e.server_id.clone().unwrap_or_default(),
                        version: e.base_version as u64,
                    }
                }
            })
            .collect();
        let groups: Vec<u8> = replies
            .iter()
            .flat_map(|r| {
                [
                    vec![11],
                    int(2, r.code),
                    if r.id.is_empty() {
                        vec![]
                    } else {
                        bytes(3, r.id.as_bytes())
                    },
                    int(6, r.version),
                    vec![12],
                ]
                .concat()
            })
            .collect();
        self.deliveries.push(Delivery {
            device: device.into(),
            body: body.to_vec(),
            replies,
        });
        [
            bytes(1, &groups),
            int(4, 0),
            bytes(6, self.birthday().as_bytes()),
        ]
        .concat()
    }
    /// [`Service::commit`] behind the HTTP router: while `size_rejections` is
    /// nonzero, a request with more than one entry gets the frozen typed
    /// gzip-size 413 (`compatibility/sync-transport.json` case `gzip-over`)
    /// before the command handler, so nothing is applied or delivered.
    pub fn commit_http(&mut self, device: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let entries = commits::Request::restore(body).unwrap().entries().len();
        if self.size_rejections > 0 && entries > 1 {
            self.size_rejections -= 1;
            let fixture: serde_json::Value =
                serde_json::from_str(include_str!("../../../compatibility/sync-transport.json"))
                    .unwrap();
            let case = fixture["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["case"] == "gzip-over")
                .unwrap();
            return (413, serde_json::to_vec(&case["response"]).unwrap());
        }
        (200, self.commit(device, body))
    }
    fn apply(&mut self, e: &commits::RetainedEntry) -> Reply {
        let existing = if e.base_version == 0 {
            self.rows.get(&e.tag)
        } else {
            self.rows
                .values()
                .find(|r| Some(&r.id) == e.server_id.as_ref())
        }
        .cloned();
        let specifics = e.specifics.clone().unwrap_or_else(|| bytes(2000, &[]));
        if let Some(row) = &existing {
            let same = row.specifics == specifics && row.deleted == e.deleted && row.kind == e.kind;
            // A stale CAS conflicts even when its stored content is identical.
            // A create conflicts only with a different live same-tag row.
            if (e.base_version > 0 && row.version != e.base_version as u64)
                || (e.base_version == 0 && !row.deleted && !same)
            {
                return Reply {
                    code: 2,
                    id: row.id.clone(),
                    version: row.version,
                };
            }
            if same {
                return Reply {
                    code: 1,
                    id: row.id.clone(),
                    version: row.version,
                };
            }
        } else if e.base_version > 0 {
            return Reply {
                code: 4,
                id: e.server_id.clone().unwrap(),
                version: if e.specifics.is_some() {
                    0
                } else {
                    e.base_version as u64
                },
            };
        }
        self.sequence += 1;
        let row = Row {
            id: existing
                .as_ref()
                .map_or_else(|| format!("service-{}", self.sequence), |r| r.id.clone()),
            // Updates ignore the supplied tag; resurrection retains the old ID.
            tag: existing
                .as_ref()
                .map_or_else(|| e.tag.clone(), |r| r.tag.clone()),
            version: self.sequence,
            kind: e.kind,
            specifics,
            deleted: e.deleted,
        };
        let reply = Reply {
            code: 1,
            id: row.id.clone(),
            version: row.version,
        };
        self.rows.insert(row.tag.clone(), row);
        reply
    }
    pub fn pull(&self, body: &[u8], limit: usize) -> Vec<u8> {
        assert!(limit > 0);
        let birthday = std::str::from_utf8(field(body, 7)).unwrap();
        if let Some(refusal) = self.stale_birthday(birthday) {
            return refusal;
        }
        let marker = field(field(field(body, 5), 6), 2);
        let version = if marker.is_empty() {
            0
        } else {
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(marker)
                .unwrap();
            std::str::from_utf8(&decoded)
                .unwrap()
                .strip_prefix("v1|2000|")
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        let mut rows: Vec<_> = self.rows.values().filter(|r| r.version > version).collect();
        rows.sort_by_key(|r| r.version);
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next = rows.last().map_or_else(
            || marker.to_vec(),
            |r| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(format!("v1|2000|{}", r.version))
                    .into_bytes()
            },
        );
        let entries: Vec<_> = rows
            .iter()
            .map(|r| {
                [
                    bytes(1, r.id.as_bytes()),
                    int(4, r.version),
                    bytes(7, r.kind.name().as_bytes()),
                    int(18, u64::from(r.deleted)),
                    bytes(21, &r.specifics),
                    bytes(23, r.tag.as_bytes()),
                ]
                .concat()
            })
            .collect();
        let mut updates: Vec<u8> = entries.iter().flat_map(|e| bytes(1, e)).collect();
        updates.extend(int(4, u64::from(more)));
        updates.extend(bytes(5, &[int(1, 2000), bytes(2, &next)].concat()));
        [bytes(2, &updates), bytes(6, self.birthday().as_bytes())].concat()
    }
    pub fn rules(&self) -> Vec<PhiEntity> {
        self.entities(commits::Kind::UrlRule)
    }
    pub fn entities(&self, kind: commits::Kind) -> Vec<PhiEntity> {
        self.rows
            .values()
            .filter(|r| r.kind == kind && !r.deleted)
            .map(|r| {
                let ciphertext = commits::encrypted_payload(&r.specifics).unwrap();
                let payload = phi_core::keys::open_symmetric(
                    ciphertext,
                    &SymmetricKey::from_bytes(&[34; 32]).unwrap(),
                )
                .unwrap();
                PhiEntity::decode(payload.expose()).unwrap()
            })
            .collect()
    }
}

// Minimal independent request-field reader for the bounded synthetic transport.
// The model accepts only the length/varint fields used by actual Core pulls.
fn field(mut input: &[u8], wanted: u64) -> &[u8] {
    fn integer(input: &mut &[u8]) -> u64 {
        let mut result = 0;
        for shift in (0..70).step_by(7) {
            let byte = input[0];
            *input = &input[1..];
            assert!(shift < 63 || byte <= 1);
            result |= u64::from(byte & 127) << shift;
            if byte < 128 {
                return result;
            }
        }
        panic!("invalid varint")
    }
    while !input.is_empty() {
        let key = integer(&mut input);
        match key & 7 {
            0 => {
                integer(&mut input);
            }
            2 => {
                let length = usize::try_from(integer(&mut input)).unwrap();
                let (value, rest) = input.split_at(length);
                if key >> 3 == wanted {
                    return value;
                }
                input = rest;
            }
            _ => panic!("unexpected request field"),
        }
    }
    panic!("missing request field {wanted}")
}
