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
//! refused: it is state of a newer client that the import cannot carry (the
//! normalization removes such a key with [`prune`] and keeps the part). A
//! format version other than the reviewed one is refused too. The legacy
//! client discards only an older one and replays; the normalization takes a
//! newer one for the reviewed one ([`reviewed_format`]), as that client does.
//! An object that names one key twice is refused as well: that client reads the
//! first of the two, which the normalization keeps ([`first_of_repeated`]).
//! Data members are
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
/// The prefix of a deletion journal value whose Profile left the account and
/// stays on the device as an agents' Profile: `detached:<local ID>`
/// (`PhiProfileDeletionIntent.detachedPrefix`, Mac `ea473d12`,
/// `Sources/Sync/Phi/PhiProfileDeletionIntents.swift:45-48`). Any other value
/// is the local ID of a deleted Profile.
pub const DETACHED_PREFIX: &str = "detached:";

/// Every account defaults key of the legacy sync state.
pub const ACCOUNT_KEYS: [&str; 6] = [
    SPACE_TABLE_KEY,
    SPACE_MAPPINGS_KEY,
    PROFILE_MAPPINGS_KEY,
    ENROLLMENT_KEY,
    LOCAL_RESET_KEY,
    DELETION_INTENTS_KEY,
];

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
            && device_key_id(&self.device_key_id)
            && self.paired
            && self.recovery_confirmation_required != Some(true)
    }
}

/// Whether `id` is a device key's ID as the legacy client makes it: the
/// unpadded base64url text of 16 bytes (22 characters, the last one carrying
/// two bits only). A record that names any other ID matches no device key, so
/// the legacy client reads the device as not set up.
pub fn device_key_id(id: &str) -> bool {
    id.len() == 22 && crate::keys::reset::valid_device_id(id) && id.ends_with(['A', 'Q', 'g', 'w'])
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

/// The keys of one JSON object of a legacy sync part, for [`prune`].
enum Shape {
    /// Any value.
    Leaf,
    /// An object whose keys are data.
    Map(&'static Shape),
    List(&'static Shape),
    /// An object with the reviewed keys; an omitted shape is a leaf.
    Object(&'static [&'static str], &'static [(&'static str, Shape)]),
}

const OWNED_CURSOR_KEYS: &[&str] = &[
    "entityId",
    "version",
    "reconciled",
    "server",
    "ownerUuid",
    "pendingApply",
    "pendingServer",
    "pendingOwnerUuid",
    "parkedForScope",
    "parkReason",
    "pendingTombstone",
    "pendingPartnerLineage",
    "pendingDelete",
    "deleteDecidedAtMs",
    "deleteRejectRounds",
    "rekeyRejectRounds",
    "deletedAtMs",
];
const MARKER_KEYS: &[&str] = &[
    "formatVersion",
    "marker",
    "storeBirthday",
    "removalPending",
    "requiresReconfiguration",
    "resetOperationId",
];
const SPACE_CURSOR_KEYS: &[&str] = &[
    "entityId",
    "version",
    "reconciled",
    "server",
    "pendingApply",
    "pendingProjection",
    "heldProfileUuid",
    "heldForLocalProfileId",
    "pendingDelete",
    "deleteRejectRounds",
    "pendingTombstone",
    "deletedAtMs",
    "hidden",
    "refusedAtMs",
    "purgedAtMs",
];
const PROFILE_CURSOR_KEYS: &[&str] = &[
    "entityId",
    "version",
    "reconciled",
    "server",
    "pendingApply",
    "pendingProjection",
    "localNameAtBaseline",
    "convergedLocalName",
    "pendingDelete",
    "deleteRejectRounds",
    "pendingTombstone",
    "tombstoneDeferRounds",
    "firstDeferredAtMs",
    "deletedAtMs",
    "deletedBeforePublish",
    "purgedAtMs",
];
const TOMBSTONE_KEYS: &[&str] = &["clientTagHash", "entityId", "version"];
const SPACE_TABLE_KEYS: &[&str] = &[
    "formatVersion",
    "cursors",
    "drainInProgress",
    "hasDrainedFullReplay",
    "hadRecords",
    "spaceSectionEnabled",
    "markerMovedWhileGateShut",
    "lastEnrollmentReplayToken",
    "didReplayForEmptyTable",
    "lastDrainedBirthday",
    "unreadableTagHashes",
    "bookmarksHadRecords",
    "pinsHadRecords",
    "urlRulesHadRecords",
    "bookmarksReplayedForEmptyTable",
    "pinsReplayedForEmptyTable",
    "urlRulesReplayedForEmptyTable",
    "profilesReplayedForEmptyTable",
    "profileCursors",
    "unmatchedTombstones",
    "inboundAcceptanceVersion",
];
const ENROLLMENT_KEYS: &[&str] = &[
    "version",
    "deviceKeyID",
    "paired",
    "recoveryConfirmationRequired",
    "spaceReplayToken",
];
const LOCAL_RESET_KEYS: &[&str] = &["v", "deviceKeyID", "deleteProfileIds", "startedAtMs"];

const OWNED_TABLE: Shape = Shape::Object(
    &["formatVersion", "cursors"],
    &[(
        "cursors",
        Shape::Map(&Shape::Object(OWNED_CURSOR_KEYS, &[])),
    )],
);
const SPACE_TABLE: Shape = Shape::Object(
    SPACE_TABLE_KEYS,
    &[
        (
            "cursors",
            Shape::Map(&Shape::Object(SPACE_CURSOR_KEYS, &[])),
        ),
        (
            "profileCursors",
            Shape::Map(&Shape::Object(PROFILE_CURSOR_KEYS, &[])),
        ),
        (
            "unmatchedTombstones",
            Shape::List(&Shape::Object(TOMBSTONE_KEYS, &[])),
        ),
    ],
);

/// Removes from `value`, the JSON of the sync part `name`, every key that the
/// reviewed shape does not have, as the legacy client's decoder ignores it;
/// answers whether there was one. What the part says stays: a setup that has
/// to be done again, above all, is not lost with the part.
pub fn prune(name: &str, value: &mut serde_json::Value) -> bool {
    fn walk(shape: &Shape, value: &mut serde_json::Value) -> bool {
        let mut changed = false;
        match (shape, value) {
            (Shape::Map(inner), serde_json::Value::Object(map)) => {
                for child in map.values_mut() {
                    changed |= walk(inner, child);
                }
            }
            (Shape::List(inner), serde_json::Value::Array(list)) => {
                for child in list {
                    changed |= walk(inner, child);
                }
            }
            (Shape::Object(keys, shapes), serde_json::Value::Object(map)) => {
                let before = map.len();
                map.retain(|key, _| keys.contains(&key.as_str()));
                changed = map.len() != before;
                for (key, inner) in *shapes {
                    if let Some(child) = map.get_mut(*key) {
                        changed |= walk(inner, child);
                    }
                }
            }
            _ => {}
        }
        changed
    }
    let shape = match name {
        MARKER_FILE => Shape::Object(MARKER_KEYS, &[]),
        SPACE_TABLE_KEY => SPACE_TABLE,
        ENROLLMENT_KEY => Shape::Object(ENROLLMENT_KEYS, &[]),
        LOCAL_RESET_KEY => Shape::Object(LOCAL_RESET_KEYS, &[]),
        name if OWNED_FILES.contains(&name) => OWNED_TABLE,
        // The dictionaries: every key is data.
        _ => Shape::Leaf,
    };
    walk(&shape, value)
}

/// Sets the format version of `value`, the JSON of the sync part `name`, to
/// the reviewed one when it names a newer one; answers whether it did. The
/// legacy client discards older formats only (`formatVersion >=
/// currentFormatVersion` in each of its loaders).
pub fn reviewed_format(name: &str, value: &mut serde_json::Value) -> bool {
    let reviewed = match name {
        MARKER_FILE => MARKER_FORMAT,
        SPACE_TABLE_KEY => SPACE_TABLE_FORMAT,
        name if OWNED_FILES.contains(&name) => OWNED_FORMAT,
        _ => return false,
    };
    let Some(format) = value.get_mut("formatVersion") else {
        return false;
    };
    let newer = format
        .as_number()
        .and_then(integer)
        .is_some_and(|f| f > reviewed);
    if newer {
        *format = reviewed.into();
    }
    newer
}

/// The members of `marker.json` that say that sync has to be set up again
/// (`PhiSyncMarkerFile`). A marker without a required setup has none of them:
/// the encoder leaves out a member that is not set.
pub const SETUP_FLAGS: [&str; 3] = [
    "removalPending",
    "requiresReconfiguration",
    "resetOperationId",
];

/// The [`SETUP_FLAGS`] that the marker `bytes`, which could not be read as the
/// reviewed shape, may set. In doubt a flag is set: a setup that is asked for
/// once more costs less than sync that goes on without it. The legacy decoder
/// reads more than this one (UTF-16, a trailing comma, a repeated key, loose
/// base64, text that is no UTF-8), so bytes that are no JSON here are searched
/// for the names, in plain and in escaped spelling: a letter of a JSON string
/// is written as itself or as `\uXXXX`, in no other way.
pub fn setup_flags(bytes: &[u8]) -> Vec<&'static str> {
    let value = match parse(bytes) {
        Some((value, false)) => Some(value),
        _ => None,
    };
    // UTF-16 and UTF-32 text of these names is their ASCII with zeros between.
    let text: Vec<u8> = bytes.iter().copied().filter(|b| *b != 0).collect();
    let text = unescaped(&text);
    SETUP_FLAGS
        .into_iter()
        .filter(|flag| match &value {
            Some(value) => value
                .get(flag)
                .is_some_and(|v| !v.is_null() && *v != serde_json::Value::Bool(false)),
            None => text.windows(flag.len()).any(|w| w == flag.as_bytes()),
        })
        .collect()
}

/// `text` with each `\uXXXX` of an ASCII character replaced by it. An escaped
/// backslash before a `u` is not told apart: that can only find a name more.
fn unescaped(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let code = text[at..]
            .strip_prefix(b"\\u")
            .and_then(|rest| rest.get(..4))
            .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok())
            .filter(u8::is_ascii);
        match code {
            Some(c) => {
                out.push(c);
                at += 6;
            }
            None => {
                out.push(text[at]);
                at += 1;
            }
        }
    }
    out
}

/// The JSON `bytes` as the legacy client's decoder reads them: of a key that
/// one object names twice the first counts (`serde_json` takes the last).
/// `None` when they are no JSON.
pub fn first_of_repeated(bytes: &[u8]) -> Option<serde_json::Value> {
    parse(bytes).map(|(value, _)| value)
}

/// Whether an object in the JSON `bytes` names one key twice. Bytes that are
/// no JSON do not.
pub fn repeats_a_key(bytes: &[u8]) -> bool {
    parse(bytes).is_some_and(|(_, repeated)| repeated)
}

/// [`first_of_repeated`], with whether a key was repeated.
fn parse(bytes: &[u8]) -> Option<(serde_json::Value, bool)> {
    use serde_json::Value;
    struct Reader<'a>(&'a std::cell::Cell<bool>);
    impl<'de> serde::de::DeserializeSeed<'de> for Reader<'_> {
        type Value = Value;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
            d.deserialize_any(self)
        }
    }
    impl<'de> serde::de::Visitor<'de> for Reader<'_> {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_str<E>(self, v: &str) -> Result<Value, E> {
            Ok(v.into())
        }
        fn visit_unit<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
            let mut out = Vec::new();
            while let Some(value) = seq.next_element_seed(Reader(self.0))? {
                out.push(value);
            }
            Ok(Value::Array(out))
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
            let mut out = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                let value = map.next_value_seed(Reader(self.0))?;
                if out.contains_key(&key) {
                    self.0.set(true);
                } else {
                    out.insert(key, value);
                }
            }
            Ok(Value::Object(out))
        }
    }
    let repeated = std::cell::Cell::new(false);
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let value = serde::de::DeserializeSeed::deserialize(Reader(&repeated), &mut json).ok()?;
    json.end().ok()?;
    Some((value, repeated.get()))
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
    // A repeated key of a dictionary would pass the decoder, which keeps its
    // last value: the legacy client reads the first, and of two cursors of one
    // item they could be a live one and a deletion.
    if repeats_a_key(bytes) {
        return Err(Error::Malformed(part));
    }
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
