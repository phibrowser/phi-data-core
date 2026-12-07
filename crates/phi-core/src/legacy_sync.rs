//! Typed reading of a Mac account's legacy sync state from a legacy export
//! (M6-4): the three owned cursor files and `marker.json` of the account's
//! `sync/` directory, and the account defaults that hold the Space and
//! Profile sync table, the mappings, the enrollment record, the local-reset
//! marker and the Profile deletion journal.
//!
//! The shapes are those that the reviewed Mac client writes with Swift's
//! `JSONEncoder` (Mac `3d5863f2`, the development line reviewed on 2026-12-07;
//! the earlier reviewed `52a6f6e2` writes the same shapes without the owned
//! cursor's `pendingServer`): `PhiOwnedItemState.swift` (`PhiOwnedItemTable`,
//! `PhiOwnedItemCursor`), `PhiSyncMarkerFile.swift`, `PhiSpaceSyncState.swift`
//! (`PhiSpaceSyncTable` with its explicit decoder, `PhiSpaceCursor`,
//! `PhiProfileCursor`), `SyncPairingState.swift` (`SyncPairingRecord`),
//! `SyncPairingLocalResetMarker.swift` and the codable dictionaries of
//! `AccountSpaceSyncMappingStore.swift`, `AccountProfileSyncMappingStore.swift`
//! and `PhiProfileDeletionIntents.swift`. A key that the Swift decoder requires
//! is required here; an optional key may be absent or `null`. Unlike Swift,
//! which ignores unknown keys, a key that the reviewed shape does not have is
//! refused: it is state of a newer client that the import cannot carry. A
//! format version other than the reviewed one is refused too, where the
//! legacy client would discard the table and replay. Data members are
//! standard base64 with padding (`JSONEncoder`'s default), never decoded
//! further here. Nothing in these shapes is a secret.
use crate::legacy_export::{Body, DefaultsDomain, FileKind, Record};
use crate::legacy_import::plist;
use base64::Engine;
use serde::{Deserialize, Deserializer, de::Error as _};
use std::collections::{BTreeMap, BTreeSet};

/// The owned cursor files, in the order of [`OwnedKind`].
pub const OWNED_FILES: [&str; 3] = [
    "bookmarks-cursors.json",
    "pins-cursors.json",
    "urlrules-cursors.json",
];
pub const MARKER_FILE: &str = "marker.json";
pub const SPACE_TABLE_KEY: &str = "sync.phiSpaces";
pub const SPACE_MAPPINGS_KEY: &str = "sync.spaceGlobalUuids";
pub const PROFILE_MAPPINGS_KEY: &str = "sync.profileGlobalUuids";
pub const ENROLLMENT_KEY: &str = "sync.pairingEnrollment";
pub const LOCAL_RESET_KEY: &str = "sync.pairingLocalReset";
pub const DELETION_INTENTS_KEY: &str = "sync.profileDeletionIntents";

/// `PhiOwnedItemTable.currentFormatVersion`.
pub const OWNED_FORMAT: i64 = 1;
/// `PhiSyncMarkerFile.currentFormatVersion`.
pub const MARKER_FORMAT: i64 = 1;
/// `PhiSpaceSyncTable.currentFormatVersion`.
pub const SPACE_TABLE_FORMAT: i64 = 2;
/// `SyncPairingRecord.version` of a valid record (`SyncPairingEligibility`).
pub const ENROLLMENT_VERSION: i64 = 1;
/// `SyncPairingLocalResetMarker.currentVersion`.
pub const LOCAL_RESET_VERSION: i64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum OwnedKind {
    Bookmarks,
    Pins,
    UrlRules,
}
impl OwnedKind {
    pub const ALL: [Self; 3] = [Self::Bookmarks, Self::Pins, Self::UrlRules];
    pub fn file(self) -> &'static str {
        OWNED_FILES[self as usize]
    }
}

/// Which part of the legacy sync state could not be read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// A part whose bytes are not the reviewed shape (malformed JSON or
    /// property list, a missing required key, an unknown key, a wrong type,
    /// bad base64 or UUID text).
    Malformed(&'static str),
    /// A part whose format version is not the reviewed one.
    Format(&'static str),
    /// File parts of one file that do not join without a gap or an overlap,
    /// or two entries of one defaults key.
    Parts(&'static str),
}

/// `SyncHeldReason` raw values (Mac `Sources/Sync/SyncStatusSnapshot.swift`).
pub const HELD_REASONS: [&str; 7] = [
    "unmappedProfileOwner",
    "unmappedSpaceOwner",
    "ineligibleSpaceOwner",
    "lineageExists",
    "landingFailed",
    "storeError",
    "unknown",
];

/// One `PhiOwnedItemCursor`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnedCursor {
    pub entity_id: String,
    #[serde(deserialize_with = "int")]
    pub version: i64,
    #[serde(default, deserialize_with = "data_opt")]
    pub reconciled: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "data_opt")]
    pub server: Option<Vec<u8>>,
    #[serde(default)]
    pub owner_uuid: Option<String>,
    #[serde(default, deserialize_with = "data_opt")]
    pub pending_apply: Option<Vec<u8>>,
    /// The remote entity that `pending_apply` was parked with (Mac `81abea43`,
    /// reviewed at `3d5863f2`): inbound work like `pending_apply`, which the
    /// import does not carry. The Mac writes it only beside a pending apply;
    /// the decoder, like Swift's, does not check that.
    #[serde(default, deserialize_with = "data_opt")]
    pub pending_server: Option<Vec<u8>>,
    #[serde(default)]
    pub pending_owner_uuid: Option<String>,
    #[serde(default)]
    pub parked_for_scope: Option<bool>,
    #[serde(default, deserialize_with = "held_reason")]
    pub park_reason: Option<String>,
    pub pending_tombstone: bool,
    #[serde(default)]
    pub pending_partner_lineage: Option<String>,
    pub pending_delete: bool,
    #[serde(deserialize_with = "int")]
    pub delete_decided_at_ms: i64,
    #[serde(deserialize_with = "int")]
    pub delete_reject_rounds: i64,
    #[serde(default, deserialize_with = "int_opt")]
    pub rekey_reject_rounds: Option<i64>,
    #[serde(default, deserialize_with = "int_opt")]
    pub deleted_at_ms: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OwnedTableShape {
    #[serde(deserialize_with = "int")]
    format_version: i64,
    cursors: BTreeMap<String, OwnedCursor>,
}

/// `PhiSyncMarkerFile`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MarkerFile {
    #[serde(deserialize_with = "int")]
    format_version: i64,
    #[serde(default, deserialize_with = "data_opt")]
    pub marker: Option<Vec<u8>>,
    pub store_birthday: String,
    #[serde(default)]
    pub removal_pending: Option<bool>,
    #[serde(default)]
    pub requires_reconfiguration: Option<bool>,
    #[serde(default, deserialize_with = "uuid_opt")]
    pub reset_operation_id: Option<[u8; 16]>,
}

/// `PhiSpaceCursor` (synthesized decoding: the defaulted members are required).
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpaceCursor {
    #[serde(default)]
    pub entity_id: Option<String>,
    #[serde(deserialize_with = "int")]
    pub version: i64,
    #[serde(default, deserialize_with = "data_opt")]
    pub reconciled: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "data_opt")]
    pub server: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "data_opt")]
    pub pending_apply: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "data_opt")]
    pub pending_projection: Option<Vec<u8>>,
    #[serde(default)]
    pub held_profile_uuid: Option<String>,
    #[serde(default)]
    pub held_for_local_profile_id: Option<String>,
    pub pending_delete: bool,
    #[serde(deserialize_with = "int")]
    pub delete_reject_rounds: i64,
    pub pending_tombstone: bool,
    #[serde(default, deserialize_with = "int_opt")]
    pub deleted_at_ms: Option<i64>,
    pub hidden: bool,
    #[serde(default, deserialize_with = "int_opt")]
    pub refused_at_ms: Option<i64>,
    #[serde(default, deserialize_with = "int_opt")]
    pub purged_at_ms: Option<i64>,
}

/// `PhiProfileCursor` (synthesized decoding: the defaulted members are required).
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProfileCursor {
    #[serde(default)]
    pub entity_id: Option<String>,
    #[serde(deserialize_with = "int")]
    pub version: i64,
    #[serde(default, deserialize_with = "data_opt")]
    pub reconciled: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "data_opt")]
    pub server: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "data_opt")]
    pub pending_apply: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "data_opt")]
    pub pending_projection: Option<Vec<u8>>,
    #[serde(default)]
    pub local_name_at_baseline: Option<String>,
    #[serde(default)]
    pub converged_local_name: Option<String>,
    pub pending_delete: bool,
    #[serde(deserialize_with = "int")]
    pub delete_reject_rounds: i64,
    pub pending_tombstone: bool,
    #[serde(deserialize_with = "int")]
    pub tombstone_defer_rounds: i64,
    #[serde(default, deserialize_with = "int_opt")]
    pub first_deferred_at_ms: Option<i64>,
    #[serde(default, deserialize_with = "int_opt")]
    pub deleted_at_ms: Option<i64>,
    #[serde(default)]
    pub deleted_before_publish: Option<bool>,
    #[serde(default, deserialize_with = "int_opt")]
    pub purged_at_ms: Option<i64>,
}

/// `PhiUnmatchedTombstone`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnmatchedTombstone {
    pub client_tag_hash: String,
    pub entity_id: String,
    #[serde(deserialize_with = "int")]
    pub version: i64,
}

/// `PhiSpaceSyncTable` as its explicit `init(from:)` reads it: the original
/// format-2 members are required, the later ones default when absent
/// (`inboundAcceptanceVersion` to 0).
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpaceTable {
    #[serde(deserialize_with = "int")]
    format_version: i64,
    pub cursors: BTreeMap<String, SpaceCursor>,
    pub drain_in_progress: bool,
    pub has_drained_full_replay: bool,
    pub had_records: bool,
    pub space_section_enabled: bool,
    pub marker_moved_while_gate_shut: bool,
    #[serde(default, deserialize_with = "uuid_opt")]
    pub last_enrollment_replay_token: Option<[u8; 16]>,
    pub did_replay_for_empty_table: bool,
    #[serde(default)]
    pub last_drained_birthday: Option<String>,
    #[serde(deserialize_with = "int_map")]
    pub unreadable_tag_hashes: BTreeMap<String, i64>,
    #[serde(default, deserialize_with = "flag")]
    pub bookmarks_had_records: bool,
    #[serde(default, deserialize_with = "flag")]
    pub pins_had_records: bool,
    #[serde(default, deserialize_with = "flag")]
    pub url_rules_had_records: bool,
    #[serde(default, deserialize_with = "flag")]
    pub bookmarks_replayed_for_empty_table: bool,
    #[serde(default, deserialize_with = "flag")]
    pub pins_replayed_for_empty_table: bool,
    #[serde(default, deserialize_with = "flag")]
    pub url_rules_replayed_for_empty_table: bool,
    #[serde(default, deserialize_with = "flag")]
    pub profiles_replayed_for_empty_table: bool,
    #[serde(default, deserialize_with = "profile_cursors")]
    pub profile_cursors: BTreeMap<String, ProfileCursor>,
    #[serde(default, deserialize_with = "tombstones")]
    pub unmatched_tombstones: Vec<UnmatchedTombstone>,
    #[serde(default, deserialize_with = "acceptance")]
    pub inbound_acceptance_version: i64,
}

/// `SyncPairingRecord`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Enrollment {
    #[serde(deserialize_with = "int")]
    pub version: i64,
    #[serde(rename = "deviceKeyID")]
    pub device_key_id: String,
    pub paired: bool,
    #[serde(default)]
    pub recovery_confirmation_required: Option<bool>,
    #[serde(default, deserialize_with = "uuid_opt")]
    pub space_replay_token: Option<[u8; 16]>,
}
impl Enrollment {
    /// `SyncPairingEligibility.isPaired` without the device key: the record
    /// says paired for the key that it names.
    pub fn paired(&self) -> bool {
        self.version == ENROLLMENT_VERSION
            && !self.device_key_id.is_empty()
            && self.paired
            && self.recovery_confirmation_required != Some(true)
    }
}

/// `SyncPairingLocalResetMarker`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalReset {
    #[serde(deserialize_with = "int")]
    pub v: i64,
    #[serde(rename = "deviceKeyID")]
    pub device_key_id: String,
    #[serde(rename = "deleteProfileIds")]
    pub delete_profile_ids: BTreeSet<String>,
    #[serde(rename = "startedAtMs")]
    #[serde(deserialize_with = "int")]
    pub started_at_ms: i64,
}

/// The legacy sync state of one account as the export carries it. A part
/// that the export does not carry is `None` (or empty for the dictionaries).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct State {
    /// In the order of [`OwnedKind::ALL`].
    pub owned: [Option<BTreeMap<String, OwnedCursor>>; 3],
    pub marker: Option<MarkerFile>,
    pub spaces: Option<SpaceTable>,
    /// Local Space ID to the Space's global UUID.
    pub space_mappings: Option<BTreeMap<String, String>>,
    /// Local Profile ID to the account Profile's UUID.
    pub profile_mappings: Option<BTreeMap<String, String>>,
    pub enrollment: Option<Enrollment>,
    pub local_reset: Option<LocalReset>,
    /// Account Profile UUID to local Profile ID.
    pub deletion_intents: Option<BTreeMap<String, String>>,
}
impl State {
    /// Whether the export carries any legacy sync state at all.
    pub fn any(&self) -> bool {
        self.owned.iter().any(Option::is_some)
            || self.marker.is_some()
            || self.spaces.is_some()
            || self.space_mappings.is_some()
            || self.profile_mappings.is_some()
            || self.enrollment.is_some()
            || self.local_reset.is_some()
            || self.deletion_intents.is_some()
    }
}

/// Reads the legacy sync state from the records of a complete export.
pub fn read(records: &[Record]) -> Result<State, Error> {
    let mut state = State::default();
    for kind in OwnedKind::ALL {
        if let Some(bytes) = file(records, kind.file())? {
            let table: OwnedTableShape = json(&bytes, kind.file())?;
            if table.format_version != OWNED_FORMAT {
                return Err(Error::Format(kind.file()));
            }
            state.owned[kind as usize] = Some(table.cursors);
        }
    }
    if let Some(bytes) = file(records, MARKER_FILE)? {
        let marker: MarkerFile = json(&bytes, MARKER_FILE)?;
        if marker.format_version != MARKER_FORMAT {
            return Err(Error::Format(MARKER_FILE));
        }
        state.marker = Some(marker);
    }
    if let Some(bytes) = account(records, SPACE_TABLE_KEY)? {
        let table: SpaceTable = json(&bytes, SPACE_TABLE_KEY)?;
        if table.format_version != SPACE_TABLE_FORMAT {
            return Err(Error::Format(SPACE_TABLE_KEY));
        }
        state.spaces = Some(table);
    }
    if let Some(bytes) = account(records, SPACE_MAPPINGS_KEY)? {
        state.space_mappings = Some(json(&bytes, SPACE_MAPPINGS_KEY)?);
    }
    if let Some(bytes) = account(records, PROFILE_MAPPINGS_KEY)? {
        state.profile_mappings = Some(json(&bytes, PROFILE_MAPPINGS_KEY)?);
    }
    if let Some(bytes) = account(records, ENROLLMENT_KEY)? {
        state.enrollment = Some(json(&bytes, ENROLLMENT_KEY)?);
    }
    if let Some(bytes) = account(records, LOCAL_RESET_KEY)? {
        state.local_reset = Some(json(&bytes, LOCAL_RESET_KEY)?);
    }
    if let Some(bytes) = account(records, DELETION_INTENTS_KEY)? {
        state.deletion_intents = Some(json(&bytes, DELETION_INTENTS_KEY)?);
    }
    Ok(state)
}

/// Decodes the bytes of one `sync.pairingEnrollment` value (the JSON that
/// the account's defaults entry holds), as [`read`] does.
pub fn enrollment(bytes: &[u8]) -> Result<Enrollment, Error> {
    json(bytes, ENROLLMENT_KEY)
}

/// The whole content of the `sync/` file `name`, joined from its parts in
/// offset order; `None` when the export carries no part of it.
pub fn file(records: &[Record], name: &'static str) -> Result<Option<Vec<u8>>, Error> {
    let mut parts: Vec<(u64, &[u8])> = records
        .iter()
        .filter_map(|r| match &r.body {
            Body::FilePart(p) if p.kind == FileKind::MacSync && p.name == name => {
                Some((p.offset, p.content.as_slice()))
            }
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return Ok(None);
    }
    parts.sort_by_key(|(offset, _)| *offset);
    let mut bytes = Vec::new();
    for (offset, content) in parts {
        if offset != bytes.len() as u64 {
            return Err(Error::Parts(name));
        }
        bytes.extend_from_slice(content);
    }
    Ok(Some(bytes))
}

/// The JSON bytes of the account defaults entry `key`: a binary property
/// list whose one value is the data that `AccountUserDefaults.set(_:forCodableKey:)`
/// (or the record stores' raw data) wrote.
fn account(records: &[Record], key: &'static str) -> Result<Option<Vec<u8>>, Error> {
    let mut found = None;
    for record in records {
        if let Body::Default(d) = &record.body
            && d.domain == DefaultsDomain::Account
            && d.key == key
        {
            if found.is_some() {
                return Err(Error::Parts(key));
            }
            found = Some(match plist::decode(&d.value) {
                Ok(plist::Value::Data(bytes)) => bytes,
                _ => return Err(Error::Malformed(key)),
            });
        }
    }
    Ok(found)
}

fn json<'a, T: Deserialize<'a>>(bytes: &'a [u8], part: &'static str) -> Result<T, Error> {
    serde_json::from_slice(bytes).map_err(|_| Error::Malformed(part))
}

fn data_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|text| {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(D::Error::custom)
        })
        .transpose()
}

fn uuid_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 16]>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|text| parse_uuid(&text).ok_or_else(|| D::Error::custom("uuid")))
        .transpose()
}

fn held_reason<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(d)?;
    match value {
        Some(text) if !HELD_REASONS.contains(&text.as_str()) => Err(D::Error::custom("reason")),
        value => Ok(value),
    }
}

// The explicit decoder's `decodeIfPresent(...) ?? default`: absent and `null`
// read as the default.
fn flag<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(d)?.unwrap_or(false))
}
fn acceptance<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    Ok(int_opt(d)?.unwrap_or(0))
}

/// Foundation's integer decoding: an integer literal in range, or a number
/// literal with an integral value strictly inside the `Int64` range (`1.0`
/// and `1e0` read as 1; `1.5`, `2^63` and anything below `-2^63` fail).
fn integer(number: &serde_json::Number) -> Option<i64> {
    number.as_i64().or_else(|| {
        let value = number.as_f64()?;
        const LIMIT: f64 = 9_223_372_036_854_775_808.0;
        (value.is_finite() && value.fract() == 0.0 && value > -LIMIT && value < LIMIT)
            .then_some(value as i64)
    })
}
fn int<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let number = serde_json::Number::deserialize(d)?;
    integer(&number).ok_or_else(|| D::Error::custom("integer"))
}
fn int_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    Option::<serde_json::Number>::deserialize(d)?
        .map(|n| integer(&n).ok_or_else(|| D::Error::custom("integer")))
        .transpose()
}
fn int_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, i64>, D::Error> {
    BTreeMap::<String, serde_json::Number>::deserialize(d)?
        .into_iter()
        .map(|(k, n)| Ok((k, integer(&n).ok_or_else(|| D::Error::custom("integer"))?)))
        .collect()
}
fn profile_cursors<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, ProfileCursor>, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}
fn tombstones<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<UnmatchedTombstone>, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

/// Foundation's `UUID(uuidString:)`: 36 characters, hyphens at 8, 13, 18 and
/// 23, hexadecimal digits of either case elsewhere.
pub fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut nibbles = 0;
    for (index, &c) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return None;
            }
            continue;
        }
        let value = (c as char).to_digit(16)? as u8;
        out[nibbles / 2] |= if nibbles % 2 == 0 { value << 4 } else { value };
        nibbles += 1;
    }
    Some(out)
}

/// The core's `PhiEntity` envelope around a legacy baseline that the Mac
/// keeps as the bare entity (`PhiSpaceEntity`, `PhiProfileEntity`, the
/// settings baseline's `PhiSettingEntity`): the `PhiEntity` field whose
/// number is the entity's kind (1 settings, 2 Space, 6 Profile), with wire
/// type 2, framing the inner bytes unchanged. Pure framing: the caller names
/// the kind, and the inner bytes are neither decoded nor rewritten here.
pub fn envelope(kind: u32, inner: &[u8]) -> Vec<u8> {
    fn varint(out: &mut Vec<u8>, mut value: u64) {
        while value >= 0x80 {
            out.push(value as u8 | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }
    let mut out = Vec::with_capacity(inner.len() + 16);
    varint(&mut out, (u64::from(kind) << 3) | 2);
    varint(&mut out, inner.len() as u64);
    out.extend_from_slice(inner);
    out
}

#[cfg(test)]
#[path = "legacy_sync_tests.rs"]
mod tests;
