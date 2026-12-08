//! The legacy export, format 1 (M6-2): what a host hands the core of an
//! account's legacy data before anything is imported.
//!
//! An export is a manifest and its chunks. The manifest names the attempt (its
//! migration UUID) and the source (kind, schema version and the digest that the
//! migration journal recorded at the begin); it lists each chunk by its SHA-256,
//! record count and size, the number of records of each kind, each opaque file
//! with its size and SHA-256, and each defaults entry with the SHA-256 of its
//! value. A chunk is a run of records of one global order.
//!
//! One source gives one byte sequence, which is what lets an interrupted
//! submission resume against the digest that the journal bound: records are
//! sorted strictly by kind and then by handle, so a handle is unique; the handle
//! of a file part and of a defaults entry is derived from what it names; a
//! file is cut into parts at fixed multiples of [`FILE_PART`]; chunks are cut
//! by the exporter's fixed rule (fill a chunk up to [`MAX_CHUNK_RECORDS`]
//! records and [`MAX_CHUNK_BYTES`] bytes); and every message is in the one
//! canonical encoding of the host schema, which the host boundary checks by
//! encoding the decoded message again.
//!
//! Secrets never enter an export: no record has a member for a key, a token,
//! a recovery code or a passphrase; the opaque files are a closed list of the
//! `sync/` directory's files, which hold none; and the defaults entries are a
//! closed list of keys per domain ([`default_listed`], [`MAC_ACCOUNT_DEFAULTS`],
//! [`MAC_DEVICE_DEFAULTS`] and the synced settings), so a key that a later
//! legacy build adds is refused until a revision of the list admits it. A key
//! that names secret material is refused on its own ([`secret_key`]), before
//! the list is consulted.
//!
//! This module holds the types and the pure checks. The Store stages an
//! export; the host boundary decodes it through [`Decoder`].
#[cfg(test)]
#[path = "legacy_export_tests.rs"]
mod tests;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const FORMAT: u32 = 1;
/// The bounds of one chunk: its encoded bytes, well under the host schema's
/// 16 MiB message bound, and its records.
pub const MAX_CHUNK_BYTES: u64 = 8 << 20;
pub const MAX_CHUNK_RECORDS: u32 = 4096;
pub const MAX_CHUNKS: usize = 65_536;
/// A file travels in parts of this size; only its last part is shorter.
pub const FILE_PART: u64 = 1 << 20;
pub const MAX_FILE_SIZE: u64 = 1 << 30;
pub const MAX_HANDLE: usize = 256;
pub const MAX_NAME: usize = 256;
/// The Mac store schema versions that format 1 carries. Schema 15 (Mac
/// `52a6f6e2`) keeps the five models of schema 14 unchanged and adds the
/// entities of `MAC_OUT_OF_SCOPE` (`compatibility/store/mac-v15.json`).
pub const MAC_SCHEMAS: [u32; 3] = [13, 14, 15];

/// The entities of the Mac store that format 1 never carries, with their
/// properties and the first schema that has them. Each is classified out of
/// the import's scope with its reason; the exporter counts their rows for its
/// log and the host's record of the attempt and never reads their content
/// into an export. An import leaves them only in the retained legacy store.
///
/// The three device-local tab archive models of schema 15 are here because
/// their home in the core is undecided (the owner's question 8 of
/// `docs/m6-plan.md`); until it is answered, an import does not carry them.
pub const MAC_OUT_OF_SCOPE: &[(&str, &[&str], u32)] = &[
    (
        "TabArchiveModel",
        &[
            "archivedAt",
            "id",
            "isPending",
            "payload",
            "profileId",
            "reason",
            "spaceId",
        ],
        15,
    ),
    (
        "TabArchivePreferenceModel",
        &["enabledAt", "idleMinutes", "profileId"],
        15,
    ),
    (
        "TabArchiveActivityModel",
        &["key", "lastUsedAt", "profileId"],
        15,
    ),
];

/// The files of a Mac account's `sync/` directory in the reviewed Mac client
/// (`PhiChromiumCoordinator.swift`): the owned-item cursor tables of the three
/// kinds and the progress marker. They hold sync state, payload bytes and the
/// server's opaque progress token, never a credential. A file not on this
/// list is refused.
pub const MAC_SYNC_FILES: [&str; 4] = [
    "bookmarks-cursors.json",
    "marker.json",
    "pins-cursors.json",
    "urlrules-cursors.json",
];

/// Defaults keys that hold secret material and never travel. In the reviewed
/// Mac client one family exists (`AccountKeyManager.swift`,
/// `DefaultsPendingDeviceRegistrationStore`): the account root key sealed to
/// this device's public key, parked in the device's defaults under one key per
/// device ID until the device's registration is finished.
pub const SECRET_KEY_PREFIXES: [&str; 1] = ["phi.sync.pendingDeviceRegistration."];

/// The closed list of the account's defaults keys that format 1 carries
/// (`defaults/account_defaults.plist`; its values are that account's by
/// construction), each with the file of the reviewed Mac client that writes
/// it. Exact keys only: no key carries an identifier.
pub const MAC_ACCOUNT_DEFAULTS: &[(&str, &str)] = &[
    // The local default-Space pointer (the role register's local side).
    (
        "defaultSpaceId",
        "Sources/AccountController/AccountUserDefaults.swift",
    ),
    // Space appearance kept beside the rows. `spaceOverlayOpacities` was
    // added by a revision of the list inside format 1 (M6-3).
    (
        "spaceOverlayOpacities",
        "Sources/AccountController/AccountUserDefaults.swift",
    ),
    (
        "spacePureThemeSliderValues",
        "Sources/AccountController/AccountUserDefaults.swift",
    ),
    (
        "spaceThemeIds",
        "Sources/AccountController/AccountUserDefaults.swift",
    ),
    (
        "spaceThemePalettes",
        "Sources/AccountController/AccountUserDefaults.swift",
    ),
    (
        "spaceThemeSaturations",
        "Sources/AccountController/AccountUserDefaults.swift",
    ),
    // Enrollment (the pairing record) and the Mac marker of a local reset.
    (
        "sync.pairingEnrollment",
        "Sources/Sync/Keys/UI/ProfilePairingGate.swift",
    ),
    (
        "sync.pairingLocalReset",
        "Sources/Sync/Keys/SyncPairingLocalResetMarker.swift",
    ),
    // The Space sync table, with `inboundAcceptanceVersion`.
    ("sync.phiSpaces", "Sources/Sync/Phi/PhiSpaceSyncState.swift"),
    // The deletion journal of Profiles.
    (
        "sync.profileDeletionIntents",
        "Sources/Sync/Phi/PhiProfileDeletionIntents.swift",
    ),
    // The Profile and Space mappings.
    (
        "sync.profileGlobalUuids",
        "Sources/Sync/Keys/AccountProfileSyncMappingStore.swift",
    ),
    (
        "sync.spaceGlobalUuids",
        "Sources/Sync/Keys/AccountSpaceSyncMappingStore.swift",
    ),
];

/// The closed list of the device's defaults keys that format 1 carries beside
/// the synced settings, with the file of the reviewed Mac client that writes
/// each: the settings engine's cursor, its HLC maximum and wall-clock offset,
/// and `phi.sync.cursorAccount`, the account that the cursor and the settings'
/// sidecars belong to. The device's defaults hold one value of each key for
/// the whole device: none is another account's by name, and the import reads
/// them only as evidence attributed through `phi.sync.cursorAccount` (the
/// design's settings attribution), never as the migrating account's values
/// when that owner is another account or absent.
pub const MAC_DEVICE_DEFAULTS: &[(&str, &str)] = &[
    (
        "phi.sync.cursorAccount",
        "Sources/ChromiumBridge/PhiChromiumCoordinator.swift",
    ),
    ("phi.sync.entityId", "Sources/Sync/Phi/PhiSyncEngine.swift"),
    (
        "phi.sync.hasAdopted",
        "Sources/Sync/Phi/PhiSyncEngine.swift",
    ),
    ("phi.sync.hlcMax", "Sources/Sync/Phi/PhiSyncEngine.swift"),
    (
        "phi.sync.lastEntity",
        "Sources/Sync/Phi/PhiSyncEngine.swift",
    ),
    (
        "phi.sync.tombstoneRounds",
        "Sources/Sync/Phi/PhiSyncEngine.swift",
    ),
    (
        "phi.sync.unreadableSettings",
        "Sources/Sync/Phi/PhiSyncEngine.swift",
    ),
    ("phi.sync.version", "Sources/Sync/Phi/PhiSyncEngine.swift"),
    (
        "phi.sync.wallClockOffsetMs",
        "Sources/Sync/Phi/PhiSyncEngine.swift",
    ),
    // The Profiles that the device keeps for its agents (Mac `3d5863f2`;
    // `crate::legacy_agent_profiles`): the import keeps them on the device.
    (
        crate::legacy_agent_profiles::AGENT_ONLY_IDS_KEY,
        "Sources/UserInterface/Preferences/PhiPreferences.swift",
    ),
    (
        crate::legacy_agent_profiles::FALLBACK_ID_KEY,
        "Sources/UserInterface/Preferences/PhiPreferences.swift",
    ),
];

/// The sidecars of a synced setting in the device's defaults
/// (`Sources/Sync/Phi/SyncableSettings.swift`): its stamp and the value it was
/// stamped with.
pub const MAC_SETTING_SIDECARS: [&str; 2] = [".phiSyncTs", ".phiSyncVal"];

/// Whether format 1 carries the defaults entry `key` of `domain`. In the
/// device's domain: [`MAC_DEVICE_DEFAULTS`], and each synced setting's key
/// (the Mac's defaults key is the setting's wire key, `crate::settings::ALL`,
/// written by `SyncableSettings.swift` and the two mirrors) with or without one
/// of [`MAC_SETTING_SIDECARS`]. A key that names secret material is never
/// listed.
pub fn default_listed(domain: DefaultsDomain, key: &str) -> bool {
    if secret_key(key) {
        return false;
    }
    match domain {
        DefaultsDomain::Account => MAC_ACCOUNT_DEFAULTS.iter().any(|(k, _)| *k == key),
        DefaultsDomain::Device => {
            MAC_DEVICE_DEFAULTS.iter().any(|(k, _)| *k == key)
                || crate::settings::ALL.iter().any(|setting| {
                    let name = setting.as_str();
                    key == name
                        || MAC_SETTING_SIDECARS
                            .iter()
                            .any(|suffix| key.strip_prefix(name) == Some(*suffix))
                })
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SourceKind {
    Mac,
    Windows,
}

/// The kinds of record, in their order in an export.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RecordKind {
    MacProfile,
    MacSpace,
    MacTab,
    MacUrlRule,
    MacDataSettings,
    FilePart,
    Default,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FileKind {
    /// A file of a Mac account's `sync/` directory, carried as it is.
    MacSync,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum DefaultsDomain {
    /// The account's own defaults (on the Mac, the account's
    /// `defaults/account_defaults.plist`).
    Account,
    /// The device's defaults, which hold values of every account and of none.
    Device,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtensionClass {
    /// A field that only this device keeps.
    LocalOnly,
    /// A field that the exporter found and the format does not know.
    Unclassified,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkEntry {
    pub digest: [u8; 32],
    pub records: u32,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileEntry {
    pub kind: FileKind,
    pub name: String,
    pub size: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DefaultEntry {
    pub domain: DefaultsDomain,
    pub key: String,
    /// The SHA-256 of the entry's value bytes.
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub format: u32,
    pub migration: [u8; 16],
    pub source_kind: SourceKind,
    pub source_schema: u32,
    pub source_digest: [u8; 32],
    pub chunks: Vec<ChunkEntry>,
    /// The number of records of each kind that has any, in kind order.
    pub counts: Vec<(RecordKind, u64)>,
    /// In (kind, name) order.
    pub files: Vec<FileEntry>,
    /// In (domain, key) order.
    pub defaults: Vec<DefaultEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Chunk {
    pub migration: [u8; 16],
    pub index: u32,
    pub records: Vec<Record>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    /// The source record's handle (the design's source-record token): unique in the export and the target of
    /// every reference. It is the exporter's, never a business GUID, which a
    /// legacy store can hold twice.
    pub handle: Vec<u8>,
    pub body: Body,
    /// Fields of the source record that no typed member carries, in field
    /// order.
    pub extensions: Vec<Extension>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Body {
    MacProfile(MacProfile),
    MacSpace(MacSpace),
    MacTab(Box<MacTab>),
    MacUrlRule(MacUrlRule),
    MacDataSettings(MacDataSettings),
    FilePart(FilePart),
    Default(DefaultValue),
}
impl Body {
    pub fn kind(&self) -> RecordKind {
        match self {
            Self::MacProfile(_) => RecordKind::MacProfile,
            Self::MacSpace(_) => RecordKind::MacSpace,
            Self::MacTab(_) => RecordKind::MacTab,
            Self::MacUrlRule(_) => RecordKind::MacUrlRule,
            Self::MacDataSettings(_) => RecordKind::MacDataSettings,
            Self::FilePart(_) => RecordKind::FilePart,
            Self::Default(_) => RecordKind::Default,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Extension {
    pub field: String,
    pub class: ExtensionClass,
    pub value: Vec<u8>,
}

// The Mac records carry every property of the reflected inventory
// (`compatibility/store/mac-v13.json`, `mac-v14.json`, `mac-v15.json`; see
// `MAC_FIELDS`), except the entities of `MAC_OUT_OF_SCOPE`. A
// date is the IEEE-754 bit pattern of the reference-epoch seconds that the
// store holds, so no conversion changes a bit. A relationship is a handle, or a
// list of handles in the order the store returns. `None` is the store's nil;
// an empty string or blob is present and empty.

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacProfile {
    pub guid: String,
    pub profile_id: String,
    pub display_name: Option<String>,
    pub sync_id: Option<String>,
    pub created_date: Option<u64>,
    pub tabs: Vec<Vec<u8>>,
    pub bookmark_root: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacSpace {
    pub space_id: String,
    pub profile_id: String,
    pub name: String,
    pub color_hex: String,
    pub icon_name: String,
    pub sort_order: i64,
    pub created_date: u64,
    pub updated_date: u64,
    pub bookmark_root: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacTab {
    pub guid: String,
    pub title: String,
    pub index: i64,
    pub url: String,
    pub favicon: Option<Vec<u8>>,
    pub created_date: u64,
    pub updated_date: u64,
    /// The store's `type`.
    pub kind: i64,
    pub override_title: Option<String>,
    pub is_openned: bool,
    pub is_created_by_chromium: bool,
    pub need_update_meta_data: bool,
    pub space_id: Option<String>,
    pub profile_id: Option<String>,
    pub source: i64,
    pub secondary_url: Option<String>,
    pub secondary_title: Option<String>,
    /// Schema 14 and later.
    pub split_extra_panes: Option<String>,
    pub split_partner_guid: Option<String>,
    /// Schema 14 and later.
    pub split_pane_guids: Option<String>,
    pub layout: Option<String>,
    pub last_seen: Option<u64>,
    pub icon: String,
    pub pin_lineage_id: Option<String>,
    pub is_pinned_tab_dormant: bool,
    pub sync_id: Option<String>,
    pub content_updated_date: Option<u64>,
    pub location_updated_date: Option<u64>,
    pub parent: Option<Vec<u8>>,
    pub children: Vec<Vec<u8>>,
    pub profile: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacUrlRule {
    pub id: String,
    pub space_id: String,
    pub host: String,
    pub path_prefix: Option<String>,
    pub ask_before_routing: bool,
    pub sort_order: i64,
    pub created_date: u64,
    pub sync_id: Option<String>,
    pub content_updated_date: Option<u64>,
    pub target_updated_date: Option<u64>,
    pub deleted_date: Option<u64>,
    pub pending_local_edit: bool,
    pub merge_partner_sync_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacDataSettings {
    pub id: String,
    /// The Pin scope state: the store's `pinnedTabScopeRawValue`.
    pub pinned_tab_scope: String,
}

/// One part of a file: `content` is the file's bytes from `offset`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilePart {
    pub kind: FileKind,
    pub name: String,
    pub offset: u64,
    pub content: Vec<u8>,
}

/// One defaults entry. `value` is the host's encoding of that one value (for
/// the Mac, a binary property list), carried as it is and not interpreted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DefaultValue {
    pub domain: DefaultsDomain,
    pub key: String,
    pub value: Vec<u8>,
}

/// Every typed member of a Mac record: its kind, the inventory's entity and
/// property, the member's name in the host schema, and the first store schema
/// that has the property. The witness in the tests compares this list and
/// `MAC_OUT_OF_SCOPE` with the reflected inventories, and the host boundary's
/// tests compare it with
/// the schema's members, so a new legacy field fails a test, not an import.
pub const MAC_FIELDS: &[(RecordKind, &str, &str, &str, u32)] = &[
    (
        RecordKind::MacProfile,
        "ProfileModel",
        "bookmarkRoot",
        "bookmark_root",
        13,
    ),
    (
        RecordKind::MacProfile,
        "ProfileModel",
        "createdDate",
        "created_date",
        13,
    ),
    (
        RecordKind::MacProfile,
        "ProfileModel",
        "displayName",
        "display_name",
        13,
    ),
    (RecordKind::MacProfile, "ProfileModel", "guid", "guid", 13),
    (
        RecordKind::MacProfile,
        "ProfileModel",
        "profileId",
        "profile_id",
        13,
    ),
    (
        RecordKind::MacProfile,
        "ProfileModel",
        "syncId",
        "sync_id",
        13,
    ),
    (RecordKind::MacProfile, "ProfileModel", "tabs", "tabs", 13),
    (
        RecordKind::MacSpace,
        "SpaceModel",
        "bookmarkRoot",
        "bookmark_root",
        13,
    ),
    (
        RecordKind::MacSpace,
        "SpaceModel",
        "colorHex",
        "color_hex",
        13,
    ),
    (
        RecordKind::MacSpace,
        "SpaceModel",
        "createdDate",
        "created_date",
        13,
    ),
    (
        RecordKind::MacSpace,
        "SpaceModel",
        "iconName",
        "icon_name",
        13,
    ),
    (RecordKind::MacSpace, "SpaceModel", "name", "name", 13),
    (
        RecordKind::MacSpace,
        "SpaceModel",
        "profileId",
        "profile_id",
        13,
    ),
    (
        RecordKind::MacSpace,
        "SpaceModel",
        "sortOrder",
        "sort_order",
        13,
    ),
    (
        RecordKind::MacSpace,
        "SpaceModel",
        "spaceId",
        "space_id",
        13,
    ),
    (
        RecordKind::MacSpace,
        "SpaceModel",
        "updatedDate",
        "updated_date",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "children",
        "children",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "contentUpdatedDate",
        "content_updated_date",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "createdDate",
        "created_date",
        13,
    ),
    (RecordKind::MacTab, "TabDataModel", "favicon", "favicon", 13),
    (RecordKind::MacTab, "TabDataModel", "guid", "guid", 13),
    (RecordKind::MacTab, "TabDataModel", "icon", "icon", 13),
    (RecordKind::MacTab, "TabDataModel", "index", "index", 13),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "isCreatedByChromium",
        "is_created_by_chromium",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "isOpenned",
        "is_openned",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "isPinnedTabDormant",
        "is_pinned_tab_dormant",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "lastSeen",
        "last_seen",
        13,
    ),
    (RecordKind::MacTab, "TabDataModel", "layout", "layout", 13),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "locationUpdatedDate",
        "location_updated_date",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "needUpdateMetaData",
        "need_update_meta_data",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "overrideTitle",
        "override_title",
        13,
    ),
    (RecordKind::MacTab, "TabDataModel", "parent", "parent", 13),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "pinLineageId",
        "pin_lineage_id",
        13,
    ),
    (RecordKind::MacTab, "TabDataModel", "profile", "profile", 13),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "profileId",
        "profile_id",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "secondaryTitle",
        "secondary_title",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "secondaryUrl",
        "secondary_url",
        13,
    ),
    (RecordKind::MacTab, "TabDataModel", "source", "source", 13),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "spaceId",
        "space_id",
        13,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "splitExtraPanes",
        "split_extra_panes",
        14,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "splitPaneGuids",
        "split_pane_guids",
        14,
    ),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "splitPartnerGuid",
        "split_partner_guid",
        13,
    ),
    (RecordKind::MacTab, "TabDataModel", "syncId", "sync_id", 13),
    (RecordKind::MacTab, "TabDataModel", "title", "title", 13),
    (RecordKind::MacTab, "TabDataModel", "type", "kind", 13),
    (
        RecordKind::MacTab,
        "TabDataModel",
        "updatedDate",
        "updated_date",
        13,
    ),
    (RecordKind::MacTab, "TabDataModel", "url", "url", 13),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "askBeforeRouting",
        "ask_before_routing",
        13,
    ),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "contentUpdatedDate",
        "content_updated_date",
        13,
    ),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "createdDate",
        "created_date",
        13,
    ),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "deletedDate",
        "deleted_date",
        13,
    ),
    (RecordKind::MacUrlRule, "SpaceURLRule", "host", "host", 13),
    (RecordKind::MacUrlRule, "SpaceURLRule", "id", "id", 13),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "mergePartnerSyncId",
        "merge_partner_sync_id",
        13,
    ),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "pathPrefix",
        "path_prefix",
        13,
    ),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "pendingLocalEdit",
        "pending_local_edit",
        13,
    ),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "sortOrder",
        "sort_order",
        13,
    ),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "spaceId",
        "space_id",
        13,
    ),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "syncId",
        "sync_id",
        13,
    ),
    (
        RecordKind::MacUrlRule,
        "SpaceURLRule",
        "targetUpdatedDate",
        "target_updated_date",
        13,
    ),
    (
        RecordKind::MacDataSettings,
        "BrowserDataSettingsModel",
        "id",
        "id",
        13,
    ),
    (
        RecordKind::MacDataSettings,
        "BrowserDataSettingsModel",
        "pinnedTabScopeRawValue",
        "pinned_tab_scope",
        13,
    ),
];

/// Why a manifest or a chunk is not a valid export of format 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invalid {
    /// Not the one canonical encoding of a message of the host schema.
    Encoding,
    Format,
    /// A source kind or schema that format 1 does not carry (Windows, for
    /// now), or a member that the source's schema does not have.
    UnsupportedSource,
    Bounds,
    Counts,
    Files,
    Defaults,
    /// A manifest or chunk of another attempt, or a chunk that is not its
    /// manifest entry: another index or another number of records.
    Entry,
    /// A chunk whose bytes are not its manifest entry's: another SHA-256 or
    /// size.
    Digest,
    /// Records out of order, so also a handle twice.
    Order,
    Handle,
    /// A record of a kind that the manifest does not count.
    Kind,
    Extension,
    FilePart,
    /// A defaults entry that names secret material.
    Secret,
    /// A defaults entry whose key is not on the closed list of its domain.
    UnlistedDefault,
    /// The staged chunks, all of them, disagree with the manifest's counts,
    /// files or defaults.
    Total,
}

/// Decodes the host's bytes of a manifest and of a chunk, refusing any byte
/// form but the canonical one.
pub trait Decoder {
    fn manifest(&self, bytes: &[u8]) -> Result<Manifest, Invalid>;
    fn chunk(&self, bytes: &[u8]) -> Result<Chunk, Invalid>;
}

/// Whether a defaults key names secret material.
pub fn secret_key(key: &str) -> bool {
    SECRET_KEY_PREFIXES.iter().any(|p| key.starts_with(p))
}

fn file_kind_code(kind: FileKind) -> u8 {
    match kind {
        FileKind::MacSync => 1,
    }
}

fn domain_code(domain: DefaultsDomain) -> u8 {
    match domain {
        DefaultsDomain::Account => 1,
        DefaultsDomain::Device => 2,
    }
}

/// The handle of a file part: the file's kind, its name, a zero byte and the
/// part's offset in big-endian order, so the parts of a file sort by offset.
pub fn file_part_handle(kind: FileKind, name: &str, offset: u64) -> Vec<u8> {
    let mut handle = vec![file_kind_code(kind)];
    handle.extend_from_slice(name.as_bytes());
    handle.push(0);
    handle.extend_from_slice(&offset.to_be_bytes());
    handle
}

/// The handle of a defaults entry: its domain and its key.
pub fn default_handle(domain: DefaultsDomain, key: &str) -> Vec<u8> {
    let mut handle = vec![domain_code(domain)];
    handle.extend_from_slice(key.as_bytes());
    handle
}

/// The number of parts of a file of `size` bytes; an empty file has one.
pub fn parts_of(size: u64) -> u64 {
    size.div_ceil(FILE_PART).max(1)
}

/// The digest of the format: SHA-256.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn file_valid(kind: FileKind, name: &str) -> bool {
    match kind {
        FileKind::MacSync => MAC_SYNC_FILES.contains(&name),
    }
}

fn key_valid(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_NAME
}

fn handle_valid(handle: &[u8]) -> bool {
    !handle.is_empty() && handle.len() <= MAX_HANDLE
}

impl Manifest {
    /// The checks that need no chunk.
    pub fn check(&self) -> Result<(), Invalid> {
        if self.format != FORMAT || self.migration == [0; 16] || self.source_digest == [0; 32] {
            return Err(Invalid::Format);
        }
        if self.source_kind != SourceKind::Mac || !MAC_SCHEMAS.contains(&self.source_schema) {
            return Err(Invalid::UnsupportedSource);
        }
        if self.chunks.is_empty() || self.chunks.len() > MAX_CHUNKS {
            return Err(Invalid::Bounds);
        }
        let mut records: u64 = 0;
        for chunk in &self.chunks {
            if chunk.records == 0
                || chunk.records > MAX_CHUNK_RECORDS
                || chunk.size == 0
                || chunk.size > MAX_CHUNK_BYTES
            {
                return Err(Invalid::Bounds);
            }
            records += u64::from(chunk.records);
        }
        let mut previous = None;
        let mut counted: u64 = 0;
        for (kind, count) in &self.counts {
            if *count == 0 || previous.is_some_and(|p| p >= *kind) {
                return Err(Invalid::Counts);
            }
            previous = Some(*kind);
            counted = counted.checked_add(*count).ok_or(Invalid::Counts)?;
        }
        if counted != records {
            return Err(Invalid::Counts);
        }
        let mut parts: u64 = 0;
        let mut previous: Option<(FileKind, &str)> = None;
        for file in &self.files {
            if !file_valid(file.kind, &file.name)
                || file.size > MAX_FILE_SIZE
                || previous.is_some_and(|p| p >= (file.kind, file.name.as_str()))
            {
                return Err(Invalid::Files);
            }
            previous = Some((file.kind, file.name.as_str()));
            parts += parts_of(file.size);
        }
        if parts != self.count(RecordKind::FilePart) {
            return Err(Invalid::Files);
        }
        let mut previous: Option<(DefaultsDomain, &str)> = None;
        for entry in &self.defaults {
            if secret_key(&entry.key) {
                return Err(Invalid::Secret);
            }
            if !default_listed(entry.domain, &entry.key) {
                return Err(Invalid::UnlistedDefault);
            }
            if !key_valid(&entry.key)
                || previous.is_some_and(|p| p >= (entry.domain, entry.key.as_str()))
            {
                return Err(Invalid::Defaults);
            }
            previous = Some((entry.domain, entry.key.as_str()));
        }
        if self.defaults.len() as u64 != self.count(RecordKind::Default) {
            return Err(Invalid::Defaults);
        }
        Ok(())
    }

    pub fn count(&self, kind: RecordKind) -> u64 {
        self.counts
            .iter()
            .find(|(k, _)| *k == kind)
            .map_or(0, |(_, count)| *count)
    }
}

impl Chunk {
    /// The checks of one chunk against its manifest, which has passed
    /// [`Manifest::check`].
    pub fn check(&self, manifest: &Manifest, index: u32) -> Result<(), Invalid> {
        let entry = usize::try_from(index)
            .ok()
            .and_then(|i| manifest.chunks.get(i))
            .ok_or(Invalid::Entry)?;
        if self.migration != manifest.migration
            || self.index != index
            || u32::try_from(self.records.len()).ok() != Some(entry.records)
        {
            return Err(Invalid::Entry);
        }
        let mut previous: Option<(RecordKind, &[u8])> = None;
        for record in &self.records {
            let kind = record.body.kind();
            if manifest.count(kind) == 0 {
                return Err(Invalid::Kind);
            }
            if !handle_valid(&record.handle) {
                return Err(Invalid::Handle);
            }
            let key = (kind, record.handle.as_slice());
            if previous.is_some_and(|p| p >= key) {
                return Err(Invalid::Order);
            }
            previous = Some(key);
            check_extensions(kind, &record.extensions)?;
            check_body(manifest, record)?;
        }
        Ok(())
    }
}

fn check_extensions(kind: RecordKind, extensions: &[Extension]) -> Result<(), Invalid> {
    if !extensions.is_empty() && matches!(kind, RecordKind::FilePart | RecordKind::Default) {
        return Err(Invalid::Extension);
    }
    let mut previous: Option<&str> = None;
    for extension in extensions {
        let typed = MAC_FIELDS
            .iter()
            .any(|(k, _, property, _, _)| *k == kind && *property == extension.field);
        if !key_valid(&extension.field)
            || typed
            || previous.is_some_and(|p| p >= extension.field.as_str())
        {
            return Err(Invalid::Extension);
        }
        previous = Some(&extension.field);
    }
    Ok(())
}

fn check_body(manifest: &Manifest, record: &Record) -> Result<(), Invalid> {
    fn references<'a>(mut handles: impl Iterator<Item = &'a Vec<u8>>) -> Result<(), Invalid> {
        if handles.all(|handle| handle_valid(handle)) {
            Ok(())
        } else {
            Err(Invalid::Handle)
        }
    }
    match &record.body {
        Body::MacProfile(profile) => {
            references(profile.tabs.iter().chain(&profile.bookmark_root))?;
        }
        Body::MacSpace(space) => references(space.bookmark_root.iter())?,
        Body::MacTab(tab) => {
            if manifest.source_schema < 14
                && (tab.split_extra_panes.is_some() || tab.split_pane_guids.is_some())
            {
                return Err(Invalid::UnsupportedSource);
            }
            references(tab.children.iter().chain(&tab.parent).chain(&tab.profile))?;
        }
        Body::MacUrlRule(_) | Body::MacDataSettings(_) => {}
        Body::FilePart(part) => {
            if !file_valid(part.kind, &part.name)
                || part.offset % FILE_PART != 0
                || part.content.len() as u64 > FILE_PART
            {
                return Err(Invalid::FilePart);
            }
            if record.handle != file_part_handle(part.kind, &part.name, part.offset) {
                return Err(Invalid::Handle);
            }
        }
        Body::Default(value) => {
            if secret_key(&value.key) {
                return Err(Invalid::Secret);
            }
            if !default_listed(value.domain, &value.key) {
                return Err(Invalid::UnlistedDefault);
            }
            if !key_valid(&value.key) || record.handle != default_handle(value.domain, &value.key) {
                return Err(Invalid::Handle);
            }
        }
    }
    Ok(())
}

/// The checks of the whole export, fed every chunk in index order after each
/// passed [`Chunk::check`]: the order across chunks, the counts of each kind,
/// each file from its parts, and each defaults entry's digest.
pub struct Totals<'a> {
    manifest: &'a Manifest,
    counts: BTreeMap<RecordKind, u64>,
    last: Option<(RecordKind, Vec<u8>)>,
    /// The file being read: its entry's position, the next offset and the
    /// digest of its parts so far.
    file: Option<(usize, u64, Sha256)>,
    files_done: usize,
    defaults_done: usize,
}

impl<'a> Totals<'a> {
    pub fn new(manifest: &'a Manifest) -> Self {
        Self {
            manifest,
            counts: BTreeMap::new(),
            last: None,
            file: None,
            files_done: 0,
            defaults_done: 0,
        }
    }

    pub fn add(&mut self, chunk: &Chunk) -> Result<(), Invalid> {
        for record in &chunk.records {
            let key = (record.body.kind(), record.handle.clone());
            if self.last.as_ref().is_some_and(|last| *last >= key) {
                return Err(Invalid::Order);
            }
            self.last = Some(key);
            *self.counts.entry(record.body.kind()).or_insert(0) += 1;
            match &record.body {
                Body::FilePart(part) => self.part(part)?,
                Body::Default(value) => {
                    let entry = self
                        .manifest
                        .defaults
                        .get(self.defaults_done)
                        .ok_or(Invalid::Defaults)?;
                    if entry.domain != value.domain
                        || entry.key != value.key
                        || entry.digest != sha256(&value.value)
                    {
                        return Err(Invalid::Defaults);
                    }
                    self.defaults_done += 1;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn part(&mut self, part: &FilePart) -> Result<(), Invalid> {
        if part.offset == 0 {
            self.close_file()?;
            self.file = Some((self.files_done, 0, Sha256::new()));
        }
        let Some((position, next, hasher)) = self.file.as_mut() else {
            return Err(Invalid::Files);
        };
        let entry = self.manifest.files.get(*position).ok_or(Invalid::Files)?;
        let remaining = entry.size.checked_sub(*next).ok_or(Invalid::Files)?;
        if entry.kind != part.kind
            || entry.name != part.name
            || part.offset != *next
            || part.content.len() as u64 != remaining.min(FILE_PART)
            || (part.offset > 0 && remaining == 0)
        {
            return Err(Invalid::Files);
        }
        hasher.update(&part.content);
        *next += FILE_PART;
        Ok(())
    }

    fn close_file(&mut self) -> Result<(), Invalid> {
        if let Some((position, next, hasher)) = self.file.take() {
            let entry = self.manifest.files.get(position).ok_or(Invalid::Files)?;
            if next < entry.size || <[u8; 32]>::from(hasher.finalize()) != entry.digest {
                return Err(Invalid::Files);
            }
            self.files_done += 1;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<(), Invalid> {
        self.close_file()?;
        let expected: BTreeMap<RecordKind, u64> = self.manifest.counts.iter().copied().collect();
        if self.counts != expected
            || self.files_done != self.manifest.files.len()
            || self.defaults_done != self.manifest.defaults.len()
        {
            return Err(Invalid::Total);
        }
        Ok(())
    }
}
