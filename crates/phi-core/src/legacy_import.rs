//! The import of a Mac legacy store's local data into a fresh target (M6-3):
//! the mapping of every inventory property, and the planner that turns a
//! complete export of format 1 into typed target rows or refuses it.
//!
//! The planner is pure. It reads the records of an export (every chunk, in
//! order) and checks every reference between them before anything is
//! written: a handle that names no record, a record of the wrong kind or role,
//! a folder cycle, two records with one identity, a second root of one
//! Profile's default Space, a value that the core cannot store as the legacy
//! store holds it, and a row without a valid place each refuse the export by
//! class ([`RefusalClass`]), counted once per record and class. Each refusal
//! also names its rule ([`RefusalReason`]) and the kind of the refused record
//! ([`RefusedRecordKind`]), counted once per record and reason (ABI 1.69). A
//! refusal says nothing of a record's content. An export that passes gives a
//! [`Plan`] of rows in a deterministic order.
//!
//! The rules (the implementer's, M6-3; `docs/migration-design.md`, the import
//! mapping): a value goes to its column only when the column holds it exactly;
//! a value that the core has no column for, or whose column cannot hold it as
//! the source holds it, is kept in `legacy_extensions` beside the row; a
//! store that the core cannot represent without a repair is refused. No
//! logical stamp, rank, cursor, mapping, setting register or local-state row
//! is planned: dates stay dates (`LocalTimestamp` tag 2), and the sync state
//! is a later slice (M6-4). One exception (M6-4a, the coordinator's reading
//! of 2026-12-02): an item of a family whose legacy sync state the export
//! does not carry was never published, and the legacy store holds it as a
//! pending create. It is planned as the core's own unpublished item: a URL
//! rule as [`Unpublished`], every other family in [`ImportState`] (stamps
//! derived from its own dates by the legacy client's first-publication rule,
//! ranks at stamp 0, a rule's claiming cursor, a Pin's intent, a Space's
//! local state).
#[path = "legacy_import_plist.rs"]
pub mod plist;
#[path = "legacy_import_published.rs"]
pub mod published;
#[path = "legacy_import_settings.rs"]
pub mod settings_import;
#[path = "legacy_import_state.rs"]
mod state;
#[path = "legacy_import_sync.rs"]
pub mod sync;
pub use state::{
    ImportState, LEGACY_DEFAULT_SPACE_COLOR, LEGACY_DEFAULT_SPACE_ICONS, LEGACY_DEFAULT_SPACE_NAME,
    SPACE_SYNC_KEYS, SpaceState, TabState, untouched_default_space,
};
#[cfg(test)]
#[path = "legacy_import_tests.rs"]
mod tests;
use crate::{
    commands::{PaletteHarmony, palette_hue, palette_unit},
    legacy_export::{
        Body, DefaultsDomain, ExtensionClass, FileKind, MAC_SYNC_FILES, MacDataSettings,
        MacProfile, MacSpace, MacTab, MacUrlRule, Manifest, Record,
    },
    numeric::RawNumber,
    pin_identity, rank, split_wire, text,
    timestamp::{LocalTimestamp, MillisecondRounding},
};
use std::collections::{BTreeMap, BTreeSet};

/// Where an inventory property lands in the target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    /// Exactly in this column (`table.column`).
    Column(&'static str),
    /// Not stored as such: the target rows derive it, and the planner checks
    /// that the source agrees with that derivation.
    Derived(&'static str),
    /// In `legacy_extensions` (source `mac`, the record's handle, the
    /// property's name) in the case named.
    Extension(&'static str),
    /// Not imported by this slice, with the reason.
    NotImported(&'static str),
}

/// Every property of the reflected Mac inventories (`mac-v13.json`,
/// `mac-v14.json`) and where the import puts it. A property may also reach
/// `legacy_extensions` in the cases that [`MAC_IMPORT_EXTENSIONS`] lists.
pub const MAC_IMPORT_MAP: &[(&str, &str, Target)] = &[
    (
        "BrowserDataSettingsModel",
        "id",
        Target::NotImported(
            "the singleton's fixed id `browser-data-settings`; another id is kept as an extension",
        ),
    ),
    (
        "BrowserDataSettingsModel",
        "pinnedTabScopeRawValue",
        Target::Derived(
            "data_settings.actual_pin_scope and desired_pin_scope: app 0, profile 1, space 2",
        ),
    ),
    (
        "ProfileModel",
        "bookmarkRoot",
        Target::Derived(
            "bookmark_roots(profile, 0, '', root) for the root of the Profile's default Space; a root of another Space is an extension",
        ),
    ),
    (
        "ProfileModel",
        "createdDate",
        Target::Column("profiles.created_at"),
    ),
    (
        "ProfileModel",
        "displayName",
        Target::Column("profiles.display_name"),
    ),
    ("ProfileModel", "guid", Target::Column("profiles.guid")),
    (
        "ProfileModel",
        "profileId",
        Target::Column("profiles.local_id"),
    ),
    (
        "ProfileModel",
        "syncId",
        Target::Column("profiles.sync_uuid"),
    ),
    (
        "ProfileModel",
        "tabs",
        Target::Derived("tab_rows.profile_id of the Tabs whose `profile` is the Profile"),
    ),
    (
        "SpaceModel",
        "bookmarkRoot",
        Target::Derived(
            "bookmark_roots(profile, 1, space, root), or (profile, 0, '', root) for `default-space`",
        ),
    ),
    ("SpaceModel", "colorHex", Target::Column("spaces.color_hex")),
    (
        "SpaceModel",
        "createdDate",
        Target::Column("spaces.created_at"),
    ),
    ("SpaceModel", "iconName", Target::Column("spaces.icon_name")),
    ("SpaceModel", "name", Target::Column("spaces.name")),
    (
        "SpaceModel",
        "profileId",
        Target::Column("spaces.profile_id"),
    ),
    (
        "SpaceModel",
        "sortOrder",
        Target::Column("spaces.sort_order"),
    ),
    ("SpaceModel", "spaceId", Target::Column("spaces.local_id")),
    (
        "SpaceModel",
        "updatedDate",
        Target::Column("spaces.updated_at"),
    ),
    (
        "SpaceURLRule",
        "askBeforeRouting",
        Target::Column("url_rules.ask"),
    ),
    (
        "SpaceURLRule",
        "contentUpdatedDate",
        Target::Column("url_rules.content_edited_at"),
    ),
    (
        "SpaceURLRule",
        "createdDate",
        Target::Column("url_rules.created_at"),
    ),
    (
        "SpaceURLRule",
        "deletedDate",
        Target::Column("url_rules.deleted_at"),
    ),
    ("SpaceURLRule", "host", Target::Column("url_rules.host")),
    ("SpaceURLRule", "id", Target::Column("url_rules.local_id")),
    (
        "SpaceURLRule",
        "mergePartnerSyncId",
        Target::Column("url_rules.merge_partner_uuid"),
    ),
    (
        "SpaceURLRule",
        "pathPrefix",
        Target::Column("url_rules.path_prefix"),
    ),
    (
        "SpaceURLRule",
        "pendingLocalEdit",
        Target::Derived(
            "url_rules.pending_local_edit: the source value, or 1 for a never-published rule (pending by definition)",
        ),
    ),
    (
        "SpaceURLRule",
        "sortOrder",
        Target::Column("url_rules.sort_order"),
    ),
    (
        "SpaceURLRule",
        "spaceId",
        Target::Derived(
            "url_rules.target_kind and space_id: `default-space` 0, a Space 1, `__phi_kiosk__` 2, `space.incognito` 3",
        ),
    ),
    (
        "SpaceURLRule",
        "syncId",
        Target::Column("url_rules.sync_uuid"),
    ),
    (
        "SpaceURLRule",
        "targetUpdatedDate",
        Target::Column("url_rules.target_edited_at"),
    ),
    (
        "TabDataModel",
        "children",
        Target::Derived("tab_rows.parent_id of the children"),
    ),
    (
        "TabDataModel",
        "contentUpdatedDate",
        Target::Column("tab_rows.content_edited_at"),
    ),
    (
        "TabDataModel",
        "createdDate",
        Target::Column("tab_rows.created_at"),
    ),
    (
        "TabDataModel",
        "favicon",
        Target::Column("tab_assets.bytes (pane 0, format 0)"),
    ),
    ("TabDataModel", "guid", Target::Column("tab_rows.local_id")),
    ("TabDataModel", "icon", Target::Column("tab_rows.icon")),
    (
        "TabDataModel",
        "index",
        Target::Column("tab_rows.local_index"),
    ),
    (
        "TabDataModel",
        "isCreatedByChromium",
        Target::Column("tab_rows.created_by_chromium"),
    ),
    (
        "TabDataModel",
        "isOpenned",
        Target::Column("tab_rows.is_opened"),
    ),
    (
        "TabDataModel",
        "isPinnedTabDormant",
        Target::Column("tab_rows.pin_dormant"),
    ),
    (
        "TabDataModel",
        "lastSeen",
        Target::Column("tab_rows.last_seen"),
    ),
    ("TabDataModel", "layout", Target::Column("tab_rows.layout")),
    (
        "TabDataModel",
        "locationUpdatedDate",
        Target::Column("tab_rows.location_edited_at"),
    ),
    (
        "TabDataModel",
        "needUpdateMetaData",
        Target::Column("tab_rows.needs_metadata"),
    ),
    (
        "TabDataModel",
        "overrideTitle",
        Target::Column("tab_rows.override_title"),
    ),
    (
        "TabDataModel",
        "parent",
        Target::Column("tab_rows.parent_id"),
    ),
    (
        "TabDataModel",
        "pinLineageId",
        Target::Column("tab_rows.pin_lineage"),
    ),
    (
        "TabDataModel",
        "profile",
        Target::Derived("tab_rows.profile_id; it must name the Profile of `profileId`"),
    ),
    (
        "TabDataModel",
        "profileId",
        Target::Column("tab_rows.profile_id"),
    ),
    (
        "TabDataModel",
        "secondaryTitle",
        Target::Column("tab_rows.secondary_title"),
    ),
    (
        "TabDataModel",
        "secondaryUrl",
        Target::Column("tab_rows.secondary_url"),
    ),
    ("TabDataModel", "source", Target::Column("tab_rows.source")),
    (
        "TabDataModel",
        "spaceId",
        Target::Derived(
            "tab_rows.space_ref_kind and space_id: `default-space` (0, NULL), a Space (1, id), nil (NULL, NULL)",
        ),
    ),
    (
        "TabDataModel",
        "splitExtraPanes",
        Target::Derived("tab_rows.pane3_url, pane3_title, pane4_url, pane4_title, decoded"),
    ),
    (
        "TabDataModel",
        "splitPaneGuids",
        Target::Derived("tab_rows.split_anchor and split_slot, by the V14 normalization"),
    ),
    (
        "TabDataModel",
        "splitPartnerGuid",
        Target::Column("tab_rows.split_partner"),
    ),
    (
        "TabDataModel",
        "syncId",
        Target::Column("tab_rows.sync_uuid"),
    ),
    ("TabDataModel", "title", Target::Column("tab_rows.title")),
    (
        "TabDataModel",
        "type",
        Target::Column("tab_rows.source_type (row_kind derived)"),
    ),
    (
        "TabDataModel",
        "updatedDate",
        Target::Column("tab_rows.updated_at"),
    ),
    ("TabDataModel", "url", Target::Column("tab_rows.url")),
];

/// The cases in which a property, beside or instead of its target, is kept
/// in `legacy_extensions` (source `mac`, the record's handle, the property).
pub const MAC_IMPORT_EXTENSIONS: &[(&str, &str, &str)] = &[
    (
        "BrowserDataSettingsModel",
        "id",
        "an id other than `browser-data-settings`",
    ),
    (
        "ProfileModel",
        "bookmarkRoot",
        "the root of a Space other than the default one (value: the root's handle)",
    ),
    (
        "TabDataModel",
        "layout",
        "a member of a split list that the V14 normalization dissolved (its layout is cleared)",
    ),
    (
        "TabDataModel",
        "splitExtraPanes",
        "a value that the pane columns cannot hold, or whose text is not the Mac's encoding of the decoded panes",
    ),
    (
        "TabDataModel",
        "splitPaneGuids",
        "any list that the stored unit does not reproduce in the Mac's encoding",
    ),
    (
        "TabDataModel",
        "syncId",
        "a Pin, temporary or unknown row (sync_uuid holds only a bookmark's or folder's identity)",
    ),
];

/// Where each account-defaults key of format 1 goes (M6-3). The device's
/// defaults are not read by this slice.
pub const MAC_DEFAULTS_IMPORT_MAP: &[(&str, Target)] = &[
    (
        "defaultSpaceId",
        Target::NotImported(
            "the default-Space role belongs with the sync state (M6-4); it must name a Space",
        ),
    ),
    (
        "spaceOverlayOpacities",
        Target::Column("space_preferences 'opacity.<member>' raw_number"),
    ),
    (
        "spacePureThemeSliderValues",
        Target::Column("space_preferences 'pureTheme.slider' raw_number"),
    ),
    (
        "spaceThemeIds",
        Target::Column("space_preferences 'theme' text_value"),
    ),
    (
        "spaceThemePalettes",
        Target::Derived(
            "space_preferences 'palette.hue', 'palette.saturation', 'palette.brightness', 'palette.harmony'",
        ),
    ),
    (
        "spaceThemeSaturations",
        Target::Column("space_preferences 'saturation.<member>' raw_number"),
    ),
    (
        "sync.pairingEnrollment",
        Target::NotImported("sync state (M6-4)"),
    ),
    (
        "sync.pairingLocalReset",
        Target::NotImported("sync state (M6-4)"),
    ),
    ("sync.phiSpaces", Target::NotImported("sync state (M6-4)")),
    (
        "sync.profileDeletionIntents",
        Target::NotImported("sync state (M6-4)"),
    ),
    (
        "sync.profileGlobalUuids",
        Target::NotImported("sync state (M6-4)"),
    ),
    (
        "sync.spaceGlobalUuids",
        Target::NotImported("sync state (M6-4)"),
    ),
];

/// The class of a refusal. Codes are stable: the control journal stores them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RefusalClass {
    /// A reference whose handle, GUID or ID names no record.
    DanglingReference,
    /// A reference to a record of the wrong kind or role, or a relationship
    /// and its denormalized field that disagree.
    WrongKind,
    /// A folder (or a temporary row) that contains itself.
    FolderCycle,
    /// Two records with one identity.
    DuplicateIdentity,
    /// Two roots of one Profile's default Space, or a `defaultSpaceId` that
    /// names no Space.
    DefaultSpace,
    /// A value that the core cannot store as the legacy store holds it.
    UnsupportedValue,
    /// A row with no valid place: a bookmark that no root reaches, a Pin
    /// without a valid owner, a split pair that does not hold together.
    Unplaced,
    /// A local Profile deletion whose tombstone the legacy client had not
    /// published, in a form the core cannot carry (M6-4).
    ProfileDeletionInProgress,
    /// A Pin scope change that the legacy client had not finished: the
    /// account's row and this account's device mirror differ (M6-4).
    PinScopeMigrationPending,
    /// A legacy Pin cursor whose identity names no local owner or does not
    /// decode as a Pin key (M6-4).
    PinIdentityDivergent,
    /// Legacy sync state that the import cannot carry: an unreadable or
    /// unknown part or format, a bookmark identity without its cursor, a
    /// Space or Profile cursor in a state the core does not hold (M6-4).
    SyncStateUnsupported,
}
impl RefusalClass {
    pub const ALL: [Self; 11] = [
        Self::DanglingReference,
        Self::WrongKind,
        Self::FolderCycle,
        Self::DuplicateIdentity,
        Self::DefaultSpace,
        Self::UnsupportedValue,
        Self::Unplaced,
        Self::ProfileDeletionInProgress,
        Self::PinScopeMigrationPending,
        Self::PinIdentityDivergent,
        Self::SyncStateUnsupported,
    ];
    pub fn code(self) -> i64 {
        match self {
            Self::DanglingReference => 1,
            Self::WrongKind => 2,
            Self::FolderCycle => 3,
            Self::DuplicateIdentity => 4,
            Self::DefaultSpace => 5,
            Self::UnsupportedValue => 6,
            Self::Unplaced => 7,
            Self::ProfileDeletionInProgress => 8,
            Self::PinScopeMigrationPending => 9,
            Self::PinIdentityDivergent => 10,
            Self::SyncStateUnsupported => 11,
        }
    }
    pub fn from_code(code: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|class| class.code() == code)
    }
}

/// Declares [`RefusalReason`] from one table: each reason's name, its stable
/// code and its one class.
macro_rules! refusal_reasons {
    ($($(#[doc = $doc:literal])+ $name:ident = $code:literal, $class:ident;)+) => {
        /// Which rule refused a record (ABI 1.69): one reason per distinct rule
        /// of the planner. Codes are stable and never reused; each reason
        /// belongs to exactly one [`RefusalClass`]. A reason names a rule and
        /// the kind of reference it checks, never a record's content.
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub enum RefusalReason {
            $($(#[doc = $doc])+ $name,)+
        }
        impl RefusalReason {
            /// Every reason, in code order.
            pub const ALL: &'static [Self] = &[$(Self::$name,)+];
            pub fn code(self) -> i64 {
                match self {
                    $(Self::$name => $code,)+
                }
            }
            pub fn class(self) -> RefusalClass {
                match self {
                    $(Self::$name => RefusalClass::$class,)+
                }
            }
            pub fn from_code(code: i64) -> Option<Self> {
                Self::ALL.iter().copied().find(|reason| reason.code() == code)
            }
        }
    };
}

refusal_reasons! {
    /// An entry of a Profile's `tabs` names no record.
    ProfileTabsEntryDangling = 1, DanglingReference;
    /// A Tab's `profile` relationship names no record.
    TabProfileDangling = 2, DanglingReference;
    /// A Tab's `parent` names no record.
    TabParentDangling = 3, DanglingReference;
    /// An entry of a Tab's `children` names no record.
    TabChildDangling = 4, DanglingReference;
    /// A Space's `bookmarkRoot` names no record.
    SpaceRootDangling = 5, DanglingReference;
    /// A Profile's `bookmarkRoot` names no record.
    ProfileRootDangling = 6, DanglingReference;
    /// A Space's `profileId` names no Profile.
    SpaceProfileMissing = 7, DanglingReference;
    /// A Tab's denormalized `profileId` names no Profile.
    TabProfileIdMissing = 8, DanglingReference;
    /// A Tab's `spaceId` names no Space (and is not `default-space`).
    TabSpaceIdMissing = 9, DanglingReference;
    /// A Tab's `splitPartnerGuid` names no Tab.
    SplitPartnerMissing = 10, DanglingReference;
    /// A live URL rule's `spaceId` names no Space (and no reserved target).
    /// A deleted one is decided by `RuleTombstoneSpaceMissing` or dropped.
    RuleSpaceMissing = 11, DanglingReference;
    /// A legacy Profile mapping names a local Profile that the export does
    /// not hold, without a deletion intent for it; or one that the legacy
    /// sync did not count as its own: a Profile of the device's agents, or
    /// one that a `detached:` deletion intent names (it left the account and
    /// stays on the device) once the account holds its tombstone.
    ProfileMappingLocalMissing = 12, DanglingReference;
    /// A legacy Space mapping names a local Space that the export does not
    /// hold.
    SpaceMappingLocalMissing = 13, DanglingReference;
    /// An entry of a Profile's `tabs` names a record that is not a Tab.
    ProfileTabsEntryNotTab = 14, WrongKind;
    /// A Profile's `tabs` names one Tab twice.
    ProfileTabsEntryRepeated = 15, WrongKind;
    /// A Profile's `tabs` is not the set of Tabs whose `profile` is the
    /// Profile.
    ProfileTabsMismatch = 16, WrongKind;
    /// A Tab's `profile` relationship names a record that is not a Profile.
    TabProfileNotProfile = 17, WrongKind;
    /// A Tab's `profile` relationship and its denormalized `profileId`
    /// disagree.
    TabProfileIdDisagrees = 18, WrongKind;
    /// A Tab's `parent` names a record that is not a Tab.
    TabParentNotTab = 19, WrongKind;
    /// An entry of a Tab's `children` names a record that is not a Tab.
    TabChildNotTab = 20, WrongKind;
    /// A Tab's `children` names one Tab twice.
    TabChildrenEntryRepeated = 21, WrongKind;
    /// A Tab's `children` is not the set of Tabs whose `parent` is the Tab.
    TabChildrenMismatch = 22, WrongKind;
    /// A Pin's split partner is not a Pin, or another row's partner is a Pin.
    SplitPartnerKindMismatch = 23, WrongKind;
    /// A bookmark's or folder's parent is not a folder.
    BookmarkParentNotFolder = 24, WrongKind;
    /// A Pin has a parent.
    PinHasParent = 25, WrongKind;
    /// An open or other Tab row's parent is a bookmark, folder or Pin.
    TabParentWrongKind = 26, WrongKind;
    /// A Space's `bookmarkRoot` names a record that is not a Tab.
    SpaceRootNotTab = 27, WrongKind;
    /// A Profile's `bookmarkRoot` names a record that is not a Tab.
    ProfileRootNotTab = 28, WrongKind;
    /// A root pointer (of a Space or a Profile) names a Tab that is not a
    /// folder without a parent.
    RootNotTopLevelFolder = 29, WrongKind;
    /// A Space's root belongs to another Profile or another Space.
    SpaceRootOtherPlace = 30, WrongKind;
    /// A Profile's root belongs to another Profile.
    ProfileRootOtherProfile = 31, WrongKind;
    /// A Profile's root lies in an ordinary Space that does not point to it,
    /// or in no Space.
    ProfileRootOtherSpace = 32, WrongKind;
    /// Folders, or open or other Tab rows, that contain themselves.
    ParentCycle = 33, FolderCycle;
    /// Two Profiles with one `profileId`.
    ProfileIdDuplicate = 34, DuplicateIdentity;
    /// Two Profiles with one GUID.
    ProfileGuidDuplicate = 35, DuplicateIdentity;
    /// Two Profiles with one sync ID.
    ProfileSyncIdDuplicate = 36, DuplicateIdentity;
    /// Two Spaces with one `spaceId`.
    SpaceIdDuplicate = 37, DuplicateIdentity;
    /// Two Tabs with one GUID.
    TabGuidDuplicate = 38, DuplicateIdentity;
    /// Two bookmarks or folders with one sync ID.
    BookmarkSyncIdDuplicate = 39, DuplicateIdentity;
    /// More than one data settings record.
    SettingsRecordDuplicate = 40, DuplicateIdentity;
    /// Two roots of one ordinary Space.
    SpaceRootDuplicate = 41, DuplicateIdentity;
    /// Two live Pins of one owner whose lineages are one in the native lookup
    /// form.
    PinLineageDuplicate = 42, DuplicateIdentity;
    /// Two URL rules with one ID.
    RuleIdDuplicate = 43, DuplicateIdentity;
    /// Two spellings of one URL rule identity or merge partner that are
    /// canonically equal.
    RuleIdentitySpellings = 44, DuplicateIdentity;
    /// Two URL rules with one sync ID.
    RuleSyncIdDuplicate = 45, DuplicateIdentity;
    /// A legacy Profile mapping with an empty global UUID.
    ProfileMappingGlobalEmpty = 46, DuplicateIdentity;
    /// Two legacy Profile mappings with one global UUID.
    ProfileMappingGlobalDuplicate = 47, DuplicateIdentity;
    /// A legacy Space mapping with an empty global UUID.
    SpaceMappingGlobalEmpty = 48, DuplicateIdentity;
    /// Two legacy Space mappings with one global UUID.
    SpaceMappingGlobalDuplicate = 49, DuplicateIdentity;
    /// Two legacy bookmark cursors claim one local row.
    BookmarkCursorClaimDuplicate = 50, DuplicateIdentity;
    /// Two legacy Pin cursors claim one local row.
    PinCursorClaimDuplicate = 51, DuplicateIdentity;
    /// Two legacy URL rule cursors claim one local row.
    RuleCursorClaimDuplicate = 52, DuplicateIdentity;
    /// Two roots of one Profile's default Space.
    DefaultSpaceRootDuplicate = 53, DefaultSpace;
    /// The account default `defaultSpaceId` names no Space.
    DefaultSpaceIdMissing = 54, DefaultSpace;
    /// A date that the core cannot store (not finite or out of range).
    DateUnrepresentable = 55, UnsupportedValue;
    /// An empty sync ID of a Profile, a Tab or a URL rule.
    SyncIdEmpty = 56, UnsupportedValue;
    /// An empty Pin lineage.
    PinLineageEmpty = 57, UnsupportedValue;
    /// An empty URL rule merge partner.
    MergePartnerEmpty = 58, UnsupportedValue;
    /// An empty `profileId`.
    ProfileIdEmpty = 59, UnsupportedValue;
    /// An empty `spaceId`.
    SpaceIdEmpty = 60, UnsupportedValue;
    /// An empty Tab GUID.
    TabGuidEmpty = 61, UnsupportedValue;
    /// An empty URL rule ID.
    RuleIdEmpty = 62, UnsupportedValue;
    /// A Pin scope value that the core does not know.
    PinScopeUnknown = 63, UnsupportedValue;
    /// A bookmark's or folder's sync ID that the owned-ID guard refuses.
    BookmarkSyncIdInvalid = 64, UnsupportedValue;
    /// A Pin without a lineage.
    PinLineageMissing = 65, UnsupportedValue;
    /// A Pin lineage that the native guard refuses.
    PinLineageInvalid = 66, UnsupportedValue;
    /// A bookmark root with a sync ID.
    RootHasSyncId = 67, UnsupportedValue;
    /// A URL rule target under `space.incognito` other than the bare one.
    RuleTargetIncognitoVariant = 68, UnsupportedValue;
    /// A URL rule's sync ID that the owned-ID guard refuses.
    RuleSyncIdInvalid = 69, UnsupportedValue;
    /// A URL rule's merge partner without a sync ID, refused by the owned-ID
    /// guard, or equal to the rule's own sync ID.
    RuleMergePartnerInvalid = 70, UnsupportedValue;
    /// A never-published URL rule whose first-publication stamps cannot be
    /// derived from its dates.
    RuleStampUnrepresentable = 71, UnsupportedValue;
    /// The account default `defaultSpaceId` is not text.
    DefaultSpaceIdNotText = 72, UnsupportedValue;
    /// A never-published bookmark, folder or Pin whose stamps cannot be
    /// derived from its dates.
    UnpublishedTabStampUnrepresentable = 73, UnsupportedValue;
    /// A never-published Pin whose content intent the core's rules refuse.
    UnpublishedPinIntentRefused = 74, UnsupportedValue;
    /// A never-published Space whose local state cannot be built from its
    /// row and its preferences.
    UnpublishedSpaceStateRefused = 75, UnsupportedValue;
    /// A device setting of a proven account whose value the setting does not
    /// accept.
    DeviceSettingValueInvalid = 76, UnsupportedValue;
    /// A bookmark or folder without a Profile or a Space.
    BookmarkWithoutPlace = 77, Unplaced;
    /// A bookmark's or folder's Space belongs to another Profile.
    BookmarkSpaceOtherProfile = 78, Unplaced;
    /// A bookmark's or folder's parent folder is in another place.
    BookmarkParentOtherPlace = 79, Unplaced;
    /// A bookmark or folder that no root reaches.
    BookmarkUnrooted = 80, Unplaced;
    /// A Pin with a Space but no Profile.
    PinSpaceWithoutProfile = 81, Unplaced;
    /// Under Space scope, a Pin's Space belongs to another Profile.
    PinSpaceOtherProfile = 82, Unplaced;
    /// A dormant Pin outside a Profile owner under Space scope.
    DormantPinMisplaced = 83, Unplaced;
    /// An open or other Tab row with a Space but no Profile.
    TabSpaceWithoutProfile = 84, Unplaced;
    /// An open or other Tab row whose parent is in another place.
    TabParentOtherPlace = 85, Unplaced;
    /// The halves of a split pair differ in owner or dormancy, are one row,
    /// or are not reciprocal.
    SplitPairMismatch = 86, Unplaced;
    /// Two Pins name one split partner.
    SplitPartnerShared = 87, Unplaced;
    /// A legacy Pin cursor key that is no Pin identity, or the legacy
    /// client's unresolved-owner placeholder.
    PinCursorKeyNotIdentity = 88, PinIdentityDivergent;
    /// A legacy Pin cursor of an owner that this device does not map, with a
    /// baseline or a pending deletion.
    PinCursorOwnerUnmapped = 89, PinIdentityDivergent;
    /// A legacy sync part that is not of the reviewed shape.
    SyncPartMalformed = 90, SyncStateUnsupported;
    /// A legacy sync part of a format version that is not the reviewed one.
    SyncPartFormatUnknown = 91, SyncStateUnsupported;
    /// File parts of one legacy sync file that do not join, or two entries of
    /// one defaults key.
    SyncPartsDisjoint = 92, SyncStateUnsupported;
    /// A bookmark or folder with a sync identity that no carried cursor
    /// claims.
    BookmarkCursorMissing = 93, SyncStateUnsupported;
    /// A legacy bookmark cursor whose pending deletion has a live row or no
    /// decision time.
    BookmarkCursorDeleteInconsistent = 94, SyncStateUnsupported;
    /// A legacy Pin cursor whose pending deletion has a live row or no
    /// decision time.
    PinCursorDeleteInconsistent = 95, SyncStateUnsupported;
    /// A legacy URL rule cursor whose pending deletion has a live row or no
    /// decision time.
    RuleCursorDeleteInconsistent = 96, SyncStateUnsupported;
    /// A legacy bookmark cursor whose baseline is not a bookmark entity.
    BookmarkCursorPayloadUnreadable = 97, SyncStateUnsupported;
    /// A legacy bookmark cursor whose local state the core cannot carry.
    BookmarkCursorStateUnsupported = 98, SyncStateUnsupported;
    /// A legacy Pin cursor whose baseline is not a Pin entity.
    PinCursorPayloadUnreadable = 99, SyncStateUnsupported;
    /// A legacy Pin cursor whose local state the core cannot carry.
    PinCursorStateUnsupported = 100, SyncStateUnsupported;
    /// A legacy URL rule cursor whose baseline is not a URL rule entity.
    RuleCursorPayloadUnreadable = 101, SyncStateUnsupported;
    /// A legacy URL rule cursor whose local state the core cannot carry.
    RuleCursorStateUnsupported = 102, SyncStateUnsupported;
    /// A legacy Profile cursor renamed here whose baseline is not a Profile
    /// entity.
    ProfileCursorPayloadUnreadable = 103, SyncStateUnsupported;
    /// A published Space changed here whose edit stamp cannot be derived from
    /// its date.
    SpaceEditStampUnrepresentable = 104, SyncStateUnsupported;
    /// A deleted URL rule whose `spaceId` names no Space while the account
    /// still awaits its deletion (a carried legacy cursor with a pending
    /// deletion): the Store publishes a rule's tombstone only from its row,
    /// which needs the Space, or from its own record of the Space's removal.
    RuleTombstoneSpaceMissing = 105, DanglingReference;
    /// Bookmarks or folders of one folder with equal indices, which the core
    /// would order other than the legacy sidebar did. Never a refusal: only
    /// the normalization reports it (import as shown).
    SiblingIndexTie = 106, WrongKind;
    /// An extra pane of a split bookmark with an empty title, which the
    /// legacy client showed without a title. Never a refusal: only the
    /// normalization reports it (import as shown).
    SplitPaneTitleEmpty = 107, UnsupportedValue;
    /// Pins whose split links or member lists disagree with each other,
    /// which the legacy grid still grouped by its own reading. Never a
    /// refusal: only the normalization reports it (import as shown).
    SplitMembersInconsistent = 108, DanglingReference;
    /// A deleted URL rule without a sync identity whose target the export
    /// holds (ABI 1.72). The Store holds a deleted rule only with the stamp
    /// of its deletion's decision, which the import takes from the rule's
    /// carried cursor or derives for a never-published identity; a rule
    /// without an identity has neither, and a target with its row does not
    /// mount. Nothing is owed to the account for it, and the legacy client
    /// does not show it.
    RuleDeletedWithoutIdentity = 109, UnsupportedValue;
}

/// The kind of a refused record (ABI 1.69). Codes are stable and never
/// reused. A Tab-entity record is told by its row kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RefusedRecordKind {
    Profile,
    Space,
    UrlRule,
    /// The data settings record.
    Settings,
    /// An account or device defaults entry.
    Default,
    /// A part of a legacy `sync/` file.
    FilePart,
    /// A Tab of type 2 (row kind 1).
    Bookmark,
    /// A Tab of type 3 (row kind 2).
    Folder,
    /// A Tab of type 1 (row kind 3).
    PinnedTab,
    /// A Tab of type 0, an open tab that the legacy store keeps (row kind 4,
    /// temporary).
    OpenTab,
    /// A Tab of another type (row kind 5, unknown).
    OtherTab,
}
impl RefusedRecordKind {
    pub const ALL: [Self; 11] = [
        Self::Profile,
        Self::Space,
        Self::UrlRule,
        Self::Settings,
        Self::Default,
        Self::FilePart,
        Self::Bookmark,
        Self::Folder,
        Self::PinnedTab,
        Self::OpenTab,
        Self::OtherTab,
    ];
    pub fn code(self) -> i64 {
        match self {
            Self::Profile => 1,
            Self::Space => 2,
            Self::UrlRule => 3,
            Self::Settings => 4,
            Self::Default => 5,
            Self::FilePart => 6,
            Self::Bookmark => 7,
            Self::Folder => 8,
            Self::PinnedTab => 9,
            Self::OpenTab => 10,
            Self::OtherTab => 11,
        }
    }
    pub fn from_code(code: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.code() == code)
    }
    /// The kind of an export record.
    pub fn of(record: &Record) -> Self {
        match &record.body {
            Body::MacProfile(_) => Self::Profile,
            Body::MacSpace(_) => Self::Space,
            Body::MacUrlRule(_) => Self::UrlRule,
            Body::MacDataSettings(_) => Self::Settings,
            Body::Default(_) => Self::Default,
            Body::FilePart(_) => Self::FilePart,
            Body::MacTab(tab) => match tab.kind {
                2 => Self::Bookmark,
                3 => Self::Folder,
                1 => Self::PinnedTab,
                0 => Self::OpenTab,
                _ => Self::OtherTab,
            },
        }
    }
}

/// The records that one reason refused, of one kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefusalDetail {
    pub reason: RefusalReason,
    pub record: RefusedRecordKind,
    /// Records, each counted once for this reason.
    pub count: u64,
}
impl RefusalDetail {
    pub fn class(&self) -> RefusalClass {
        self.reason.class()
    }
}

/// A refused export. `classes` is the number of records of each class, in
/// class order, each record counted once per class (what the control
/// journal stores). `detail` says which rule refused which kind of record:
/// the records of each (class, reason, record kind), each record counted
/// once per reason, ordered by the class's, the reason's and the kind's
/// codes. A record refused by two reasons of one class counts once in
/// `classes` and once under each reason. Neither says anything of a
/// record's content.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Refusals {
    pub classes: BTreeMap<RefusalClass, u64>,
    pub detail: Vec<RefusalDetail>,
}

/// The `legacy_extensions` sources.
pub const SOURCE_RECORD: &str = "mac";
pub const SOURCE_DEFAULTS: &str = "mac-defaults";
pub const SOURCE_PREFERENCES: &str = "mac-space-preferences";

/// `legacy_extensions.value_kind`: how `raw_value` encodes the kept value.
pub mod value_kind {
    /// UTF-8 text.
    pub const TEXT: i64 = 1;
    /// An export record's handle.
    pub const HANDLE: i64 = 2;
    /// A defaults value exactly as the host encoded it (a binary property
    /// list on the Mac).
    pub const PLIST: i64 = 3;
    /// A `RawNumber` in its stored encoding.
    pub const RAW_NUMBER: i64 = 4;
    /// An export extension that the exporter classified as local only; the
    /// exporter's bytes.
    pub const LOCAL_ONLY: i64 = 5;
    /// An export extension that the exporter did not classify; its bytes.
    pub const UNCLASSIFIED: i64 = 6;
}

/// The store revision of every planned row.
pub const BUILD_REVISION: i64 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpaceRef {
    Default,
    Space(String),
}
impl SpaceRef {
    /// `(space_ref_kind, space_id)`.
    pub fn columns(&self) -> (i64, Option<&str>) {
        match self {
            Self::Default => (0, None),
            Self::Space(id) => (1, Some(id)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileRow {
    pub local_id: String,
    pub guid: String,
    pub display_name: Option<String>,
    pub sync_uuid: Option<String>,
    pub created_at: Option<LocalTimestamp>,
    /// The legacy client kept this Profile for its agents
    /// (`crate::legacy_agent_profiles`): the store keeps it on the device
    /// only. Never `Default`; its legacy mapping is never carried.
    pub device_only: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceRow {
    pub local_id: String,
    pub profile_id: String,
    pub name: String,
    pub color_hex: String,
    pub icon_name: String,
    pub sort_order: i64,
    pub display_order: i64,
    pub created_at: LocalTimestamp,
    pub updated_at: LocalTimestamp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TabRow {
    pub local_id: String,
    /// 1 bookmark, 2 folder, 3 Pin, 4 temporary, 5 unknown.
    pub row_kind: i64,
    pub source_type: i64,
    pub title: String,
    pub url: String,
    pub override_title: Option<String>,
    pub local_index: i64,
    pub created_at: LocalTimestamp,
    pub updated_at: LocalTimestamp,
    pub source: i64,
    pub icon: String,
    pub is_opened: bool,
    pub created_by_chromium: bool,
    pub needs_metadata: bool,
    pub profile_id: Option<String>,
    pub space: Option<SpaceRef>,
    pub secondary_url: Option<String>,
    pub secondary_title: Option<String>,
    pub layout: Option<String>,
    pub split_partner: Option<String>,
    pub last_seen: Option<LocalTimestamp>,
    pub pin_lineage: Option<String>,
    pub pin_dormant: bool,
    pub sync_uuid: Option<String>,
    pub content_edited_at: Option<LocalTimestamp>,
    pub location_edited_at: Option<LocalTimestamp>,
    pub parent_id: Option<String>,
    /// Pins only: `(pin_owner_kind, pin_owner_id)`.
    pub pin_owner: Option<(i64, String)>,
    /// A non-root bookmark or folder: `bookmark_adoption_manifest` is the
    /// export digest.
    pub adoption_mark: bool,
    /// `(split_anchor, split_slot)`.
    pub split: Option<(String, i64)>,
    pub pane3_url: Option<String>,
    pub pane3_title: Option<String>,
    pub pane4_url: Option<String>,
    pub pane4_title: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetRow {
    pub tab_id: String,
    pub pane: i64,
    pub format: i64,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RootRow {
    pub profile_id: String,
    pub space_ref_kind: i64,
    pub space_ref_id: String,
    pub root_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleRow {
    pub local_id: String,
    pub host: String,
    pub path_prefix: Option<String>,
    pub target_kind: i64,
    pub space_id: Option<String>,
    pub ask: bool,
    pub sort_order: i64,
    pub created_at: LocalTimestamp,
    pub sync_uuid: Option<String>,
    pub content_edited_at: Option<LocalTimestamp>,
    pub target_edited_at: Option<LocalTimestamp>,
    pub deleted_at: Option<LocalTimestamp>,
    pub pending_local_edit: bool,
    pub merge_partner_uuid: Option<String>,
    /// The state of a never-published rule (M6-4a); `None` outside that case.
    pub unpublished: Option<Unpublished>,
}

/// A never-published URL rule as the core's own Store leaves a local create
/// (`data_rules.rs`, the create and the deletion before publication), with
/// values that come only from the record (the coordinator's reading of
/// 2026-12-02 of the rule that an import creates no fresh stamp).
///
/// The stamps are the legacy client's first-publication stamps of the rule
/// (`URLRuleKind.stamp` without a baseline): the content stamp is the
/// content edit date, else the creation date, and the target stamp the target
/// edit date, else the creation date, in wire milliseconds. The legacy floor
/// (`hlcMax + 1`) is not applied: it would only raise the stamps above what
/// the device had seen, and the import's stamps stay the recorded edit times,
/// never higher than that client would have used. A live rule's rank is
/// derived at stamp 0 from its bucket's order (`sort_order`, then the local
/// ID), as that client publishes a rank without a baseline. A deleted rule
/// carries its deletion date as the decided stamp and as the deletion's wall
/// time, as the core's deletion before publication does.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Unpublished {
    pub content_stamp: i64,
    pub target_stamp: i64,
    /// A live rule's rank value (stamp 0); `None` for a deleted rule.
    pub rank: Option<String>,
    /// A deleted rule's `ms(deletedDate)`.
    pub deleted_ms: Option<i64>,
}

/// The legacy client's date in wire milliseconds (`URLRuleKind.milliseconds`:
/// Unix seconds times 1000, rounded half away from zero).
pub fn rule_ms(date: LocalTimestamp) -> Option<i64> {
    date.to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .ok()
}

/// The stamp that the legacy client's first publication gives an edit made
/// at `date` (`PhiHybridClock.editStamp(editWallMs:overwrittenStampMs:)` with
/// nothing overwritten: the date in milliseconds, at least 1), without the
/// floor of the device's logical clock. Recorded from the Mac source in
/// `crates/phi-core/tests/fixtures/first_publication.json`.
pub fn first_publication_stamp(date: LocalTimestamp) -> Option<i64> {
    rule_ms(date).map(|ms| ms.max(1))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreferenceValue {
    Text(String),
    Number(RawNumber),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreferenceRow {
    pub space_id: String,
    pub key: String,
    pub value: PreferenceValue,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ExtensionRow {
    pub source: &'static str,
    pub record_id: Vec<u8>,
    pub field: String,
    pub value_kind: i64,
    /// `None` is presence 0.
    pub raw_value: Option<Vec<u8>>,
}

/// The rows of a target, each list in key order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    /// The source schema version (`legacy_extensions.source_schema`).
    pub source_schema: i64,
    pub profiles: Vec<ProfileRow>,
    pub spaces: Vec<SpaceRow>,
    pub tabs: Vec<TabRow>,
    pub assets: Vec<AssetRow>,
    pub roots: Vec<RootRow>,
    pub rules: Vec<RuleRow>,
    /// The Pin scope state: 0 App, 1 Profile, 2 Space, actual and desired.
    pub pin_scope: i64,
    pub preferences: Vec<PreferenceRow>,
    pub extensions: Vec<ExtensionRow>,
    /// The publication state of never-published items (M6-4a).
    pub state: ImportState,
    /// The legacy sync state of a store that synced (M6-4); `None` for a
    /// store that never synced.
    pub sync: Option<sync::SyncPlan>,
    /// The device's legacy settings (M6-4, rulings R6 and R9).
    pub settings: settings_import::SettingsPlan,
    /// How many fields took the build's declared stamp `t` (ruling R6): the
    /// published items' local changes that the record dates no edit of
    /// (`sync.state.declared`, also a Profile's rename on this device) and
    /// the settings registers without their sidecar (`settings.declared`).
    /// The build's result inside the core; the host does not see it.
    pub declared: u64,
}

const DEFAULT_SPACE: &str = "default-space";
const KIOSK: &str = "__phi_kiosk__";
const INCOGNITO: &str = "space.incognito";
pub(crate) const SETTINGS_ID: &str = "browser-data-settings";

/// Plan the target of a complete export whose manifest is `manifest` and
/// whose records, every chunk in index order, are `records`.
pub fn plan(manifest: &Manifest, records: &[Record]) -> Result<Plan, Refusals> {
    plan_at(manifest, records, Context::default())
}

/// What the build adds to a plan of an export with legacy sync state (M6-4).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Context<'c> {
    /// The declared stamp `t` (ruling R6): the core clock drawn once by the
    /// build, for the fields that the legacy client stamps at its next
    /// snapshot with its clock.
    pub now: i64,
    /// The account's storage ID, against which the legacy settings'
    /// `phi.sync.cursorAccount` proves their account.
    pub account: Option<&'c str>,
}

/// [`plan`] with the build's context.
pub fn plan_at(
    manifest: &Manifest,
    records: &[Record],
    context: Context<'_>,
) -> Result<Plan, Refusals> {
    faults_at(manifest, records, context).map_err(|(refusals, _)| refusals)
}

/// Internal Windows bridge. Record-shaped inputs share the reference planner,
/// but dates are signed Unix milliseconds carried bit-for-bit, never Mac dates.
/// This does not accept a Mac export or grant migration authority. The Windows
/// adapter must preserve all source fields and validate the sealed source first.
pub fn plan_windows_at(
    manifest: &Manifest,
    records: &[Record],
    context: Context<'_>,
) -> Result<Plan, Refusals> {
    if manifest.source_kind != crate::legacy_export::SourceKind::Windows
        || manifest.source_schema != 13
    {
        return Err(Refusals::default());
    }
    let mut planner = Planner::new(manifest, records);
    planner.windows_dates = true;
    // Windows sync-file adapters carry replay coverage as an extension of
    // the actual source container. Domain record paths already preserve their
    // own extensions; defaults/file parts need the same retention explicitly.
    for record in records {
        if matches!(record.body, Body::Default(_) | Body::FilePart(_)) {
            planner.record_extensions(record);
        }
    }
    planner.now = context.now;
    planner.account = context.account.map(str::to_owned);
    let mut plan = planner.run().map_err(|(r, _)| r)?;
    for extension in &mut plan.extensions {
        if extension.source == SOURCE_RECORD {
            extension.source = "windows".into();
        }
    }
    Ok(plan)
}

/// Where the refusals of [`plan_at`] fall, for the normalization
/// ([`crate::legacy_normalize`]), which repairs the export until none is
/// left.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Faults {
    /// `(reason, record handle)`, once per record and reason.
    pub records: BTreeSet<(RefusalReason, Vec<u8>)>,
    /// `(reason, sync part, entry key)`: an entry of a legacy sync part (a
    /// cursor of an owned cursor file by its key, a mapping by its local ID,
    /// a Profile cursor of the Space table by its UUID, a Space by its local
    /// ID). The part's record is in `records` as well.
    pub entries: BTreeSet<(RefusalReason, String, String)>,
}

/// [`plan_at`] with the place of each refusal.
pub fn faults_at(
    manifest: &Manifest,
    records: &[Record],
    context: Context<'_>,
) -> Result<Plan, (Refusals, Faults)> {
    let mut planner = Planner::new(manifest, records);
    planner.now = context.now;
    planner.account = context.account.map(str::to_owned);
    planner.run()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ref {
    Profile(usize),
    Space(usize),
    Tab(usize),
    Other,
}

/// A handle reference to a Tab, with the reasons that refuse it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Link {
    ProfileTabs,
    TabParent,
    TabChild,
    SpaceRoot,
    ProfileRoot,
}
impl Link {
    /// `(names no record, names a record that is not a Tab)`.
    fn reasons(self) -> (RefusalReason, RefusalReason) {
        use RefusalReason as R;
        match self {
            Self::ProfileTabs => (R::ProfileTabsEntryDangling, R::ProfileTabsEntryNotTab),
            Self::TabParent => (R::TabParentDangling, R::TabParentNotTab),
            Self::TabChild => (R::TabChildDangling, R::TabChildNotTab),
            Self::SpaceRoot => (R::SpaceRootDangling, R::SpaceRootNotTab),
            Self::ProfileRoot => (R::ProfileRootDangling, R::ProfileRootNotTab),
        }
    }
}

struct Planner<'a> {
    /// Every record of the export.
    all: &'a [Record],
    /// The build's context (M6-4).
    now: i64,
    account: Option<String>,
    schema: i64,
    windows_dates: bool,
    /// The export carries no `urlrules-cursors.json`: no rule was published
    /// by the legacy engine (M6-4a).
    rules_unsynced: bool,
    /// The names of the export's `sync/` files.
    files: Vec<String>,
    profiles: Vec<(&'a Record, &'a MacProfile)>,
    spaces: Vec<(&'a Record, &'a MacSpace)>,
    tabs: Vec<(&'a Record, &'a MacTab)>,
    rules: Vec<(&'a Record, &'a MacUrlRule)>,
    settings: Vec<(&'a Record, &'a MacDataSettings)>,
    defaults: Vec<(&'a Record, &'a str, &'a [u8])>,
    /// The device's marks of the agents' Profiles.
    agent_marks: crate::legacy_agent_profiles::Marks,
    handles: BTreeMap<&'a [u8], Ref>,
    faults: BTreeSet<(RefusalClass, &'a [u8])>,
    /// The reason of each refusal, once per record and reason, with the
    /// record's kind.
    detail: BTreeMap<(RefusalReason, &'a [u8]), RefusedRecordKind>,
    extensions: Vec<ExtensionRow>,
    /// Tabs whose parent reference was refused: their place is not judged
    /// again.
    broken: BTreeSet<usize>,
    /// Every row that a valid pointer names as a root, also one whose alias
    /// is refused, so that its subtree is not refused a second time.
    named_roots: BTreeSet<String>,
    /// Deleted URL rules whose `spaceId` names no Space, by local ID: the
    /// legacy client keeps such rows after the user deleted their Space.
    orphan_rules: BTreeMap<String, &'a Record>,
    /// The entries of legacy sync parts that a refusal names (see
    /// [`Faults::entries`]).
    entries: BTreeSet<(RefusalReason, String, String)>,
    /// The legacy key of each carried owned cursor, by `(kind, identity)`.
    cursor_keys: BTreeMap<(i64, Vec<u8>), String>,
}

fn date(bits: u64) -> Option<LocalTimestamp> {
    LocalTimestamp::from_apple_reference_bits(bits).ok()
}

impl<'a> Planner<'a> {
    fn new(manifest: &Manifest, records: &'a [Record]) -> Self {
        let mut planner = Self {
            all: records,
            now: 0,
            account: None,
            schema: i64::from(manifest.source_schema),
            windows_dates: false,
            rules_unsynced: !manifest
                .files
                .iter()
                .any(|f| f.kind == FileKind::MacSync && f.name == MAC_SYNC_FILES[3]),
            files: manifest.files.iter().map(|f| f.name.clone()).collect(),
            profiles: Vec::new(),
            spaces: Vec::new(),
            tabs: Vec::new(),
            rules: Vec::new(),
            settings: Vec::new(),
            defaults: Vec::new(),
            agent_marks: Default::default(),
            handles: BTreeMap::new(),
            faults: BTreeSet::new(),
            detail: BTreeMap::new(),
            extensions: Vec::new(),
            broken: BTreeSet::new(),
            named_roots: BTreeSet::new(),
            orphan_rules: BTreeMap::new(),
            entries: BTreeSet::new(),
            cursor_keys: BTreeMap::new(),
        };
        for record in records {
            let reference = match &record.body {
                Body::MacProfile(p) => {
                    planner.profiles.push((record, p));
                    Ref::Profile(planner.profiles.len() - 1)
                }
                Body::MacSpace(s) => {
                    planner.spaces.push((record, s));
                    Ref::Space(planner.spaces.len() - 1)
                }
                Body::MacTab(t) => {
                    planner.tabs.push((record, t));
                    Ref::Tab(planner.tabs.len() - 1)
                }
                Body::MacUrlRule(r) => {
                    planner.rules.push((record, r));
                    Ref::Other
                }
                Body::MacDataSettings(s) => {
                    planner.settings.push((record, s));
                    Ref::Other
                }
                Body::Default(value) => {
                    if value.domain == DefaultsDomain::Account {
                        planner
                            .defaults
                            .push((record, value.key.as_str(), value.value.as_slice()));
                    } else {
                        planner.agent_marks.read(value.key.as_str(), &value.value);
                    }
                    Ref::Other
                }
                // The `sync/` files are the sync state's (M6-4).
                Body::FilePart(_) => Ref::Other,
            };
            planner.handles.insert(&record.handle, reference);
        }
        planner
    }

    /// Refuses `record` by `reason`: once per record and class for the
    /// class counts, and once per record and reason for the detail.
    fn refuse(&mut self, reason: RefusalReason, record: &'a Record) {
        self.faults.insert((reason.class(), &record.handle));
        self.detail
            .insert((reason, &record.handle), RefusedRecordKind::of(record));
    }

    fn extend(&mut self, record: &Record, field: &str, kind: i64, value: Vec<u8>) {
        self.extensions.push(ExtensionRow {
            source: SOURCE_RECORD,
            record_id: record.handle.clone(),
            field: field.to_owned(),
            value_kind: kind,
            raw_value: Some(value),
        });
    }

    /// The record extensions of the export, kept as they came.
    fn record_extensions(&mut self, record: &Record) {
        for extension in &record.extensions {
            let kind = match extension.class {
                ExtensionClass::LocalOnly => value_kind::LOCAL_ONLY,
                ExtensionClass::Unclassified => value_kind::UNCLASSIFIED,
            };
            self.extend(record, &extension.field, kind, extension.value.clone());
        }
    }

    /// A date of the source, refused when the core cannot store it.
    fn date(&mut self, record: &'a Record, bits: u64) -> LocalTimestamp {
        if self.windows_dates {
            return LocalTimestamp::from_unix_milliseconds(bits as i64);
        }
        date(bits).unwrap_or_else(|| {
            self.refuse(RefusalReason::DateUnrepresentable, record);
            LocalTimestamp::from_unix_milliseconds(0)
        })
    }
    fn optional_date(&mut self, record: &'a Record, bits: Option<u64>) -> Option<LocalTimestamp> {
        bits.map(|bits| self.date(record, bits))
    }

    /// A non-empty identity or a refusal by `empty`.
    fn identity(
        &mut self,
        record: &'a Record,
        value: &Option<String>,
        empty: RefusalReason,
    ) -> Option<String> {
        if value.as_deref() == Some("") {
            self.refuse(empty, record);
        }
        value.clone()
    }

    /// The record that `handle` names, or a refusal by `dangling`.
    fn resolve(
        &mut self,
        record: &'a Record,
        handle: &[u8],
        dangling: RefusalReason,
    ) -> Option<Ref> {
        match self.handles.get(handle).copied() {
            Some(found) => Some(found),
            None => {
                self.refuse(dangling, record);
                None
            }
        }
    }
    /// The Tab that `handle` names; a refusal by the link's reason when it
    /// names no record or a record that is not a Tab.
    fn resolve_tab(&mut self, record: &'a Record, handle: &[u8], link: Link) -> Option<usize> {
        let (dangling, not_tab) = link.reasons();
        match self.resolve(record, handle, dangling)? {
            Ref::Tab(index) => Some(index),
            _ => {
                self.refuse(not_tab, record);
                None
            }
        }
    }

    fn run(mut self) -> Result<Plan, (Refusals, Faults)> {
        let profile_index = self.unique_profiles();
        let space_index = self.unique_spaces(&profile_index);
        let tab_index = self.unique_tabs();
        let pin_scope = self.pin_scope();
        let profiles = self.profiles_rows(&profile_index);
        let spaces = self.space_rows();
        let (mut tabs, assets) = self.tab_rows(&profile_index, &space_index, &tab_index, pin_scope);
        let roots = self.roots(&tabs);
        self.forest(&mut tabs, &roots);
        self.pins(&tabs, &tab_index);
        self.splits(&mut tabs, &tab_index);
        let mut rules = self.rule_rows(&space_index);
        let preferences = self.preferences(&space_index);
        let files = self.files.clone();
        let legacy = self.legacy_sync_state().unwrap_or_default();
        let mut sync = self.sync_plan(&legacy, &profiles, &spaces, &tabs, &rules);
        if let Some(plan) = &sync {
            for row in tabs.iter_mut().flatten() {
                // A store that synced: its unpublished bookmarks are creates
                // that the legacy client would publish, never adopt (R5).
                row.adoption_mark = false;
                // Form A keeps the identities as M5's cleanup leaves them:
                // bookmarks lose theirs, Pins and rules keep theirs.
                if matches!(plan.form, sync::Form::NotActive { .. })
                    && matches!(row.row_kind, 1 | 2)
                {
                    row.sync_uuid = None;
                }
            }
        }
        self.deleted_rules_of_missing_spaces(&mut rules, sync.as_ref());
        self.unpublished(&mut rules, sync.as_ref().map(|s| &s.published));
        let mut state =
            self.import_state(&files, &tabs, &roots, &spaces, &preferences, sync.as_ref());
        if let Some(plan) = sync.as_mut()
            && matches!(plan.form, sync::Form::Active { .. })
        {
            let now = self.now;
            let published = self.published_state(
                plan, &legacy, &profiles, &tabs, &rules, &spaces, &roots, now, 0,
            );
            for (id, value) in &published.unpublished_ranks {
                if let Some(tab) = state.tabs.get_mut(id) {
                    tab.rank = Some(value.clone());
                }
            }
            plan.state = published;
        }
        let active = sync
            .as_ref()
            .is_some_and(|s| matches!(s.form, sync::Form::Active { .. }));
        let settings = self.settings_plan(active, self.now);
        if let (Some(plan), Some((id, version, last))) = (sync.as_mut(), &settings.cursor) {
            plan.cursors.push(sync::CursorRow {
                kind: sync::KIND_SETTINGS,
                identity: b"phi-settings".to_vec(),
                server_id: Some(id.clone()),
                server_version: *version,
                server_payload: Some(crate::legacy_sync::envelope(1, last)),
                reconciled_payload: Some(crate::legacy_sync::envelope(1, last)),
                ..sync::CursorRow::default()
            });
            plan.cursors
                .sort_by(|a, b| (a.kind, &a.identity).cmp(&(b.kind, &b.identity)));
        }
        if !self.faults.is_empty() {
            let mut counts = BTreeMap::new();
            for (class, _) in &self.faults {
                *counts.entry(*class).or_insert(0) += 1;
            }
            let mut detail: BTreeMap<(i64, i64, i64), RefusalDetail> = BTreeMap::new();
            for ((reason, _), record) in &self.detail {
                detail
                    .entry((reason.class().code(), reason.code(), record.code()))
                    .or_insert(RefusalDetail {
                        reason: *reason,
                        record: *record,
                        count: 0,
                    })
                    .count += 1;
            }
            let faults = Faults {
                records: self
                    .detail
                    .keys()
                    .map(|(reason, handle)| (*reason, handle.to_vec()))
                    .collect(),
                entries: self.entries,
            };
            return Err((
                Refusals {
                    classes: counts,
                    detail: detail.into_values().collect(),
                },
                faults,
            ));
        }
        let mut tabs: Vec<TabRow> = tabs.into_iter().flatten().collect();
        tabs.sort_by(|a, b| a.local_id.cmp(&b.local_id));
        let mut extensions = self.extensions;
        extensions.sort();
        Ok(Plan {
            source_schema: self.schema,
            profiles,
            spaces,
            tabs,
            assets,
            roots: roots.into_values().collect(),
            rules,
            pin_scope,
            preferences,
            extensions,
            state,
            declared: sync.as_ref().map_or(0, |s| s.state.declared) + settings.declared,
            sync,
            settings,
        })
    }

    /// Profiles by `profileId`; duplicate IDs, GUIDs and sync IDs refuse.
    fn unique_profiles(&mut self) -> BTreeMap<&'a str, usize> {
        let mut by_id: BTreeMap<&'a str, usize> = BTreeMap::new();
        let mut guids: BTreeMap<&'a str, usize> = BTreeMap::new();
        let mut sync: BTreeMap<&'a str, usize> = BTreeMap::new();
        let profiles = self.profiles.clone();
        for (index, (record, profile)) in profiles.iter().enumerate() {
            if profile.profile_id.is_empty() {
                self.refuse(RefusalReason::ProfileIdEmpty, record);
            }
            for (map, key, reason) in [
                (
                    &mut by_id,
                    Some(profile.profile_id.as_str()),
                    RefusalReason::ProfileIdDuplicate,
                ),
                (
                    &mut guids,
                    Some(profile.guid.as_str()),
                    RefusalReason::ProfileGuidDuplicate,
                ),
                (
                    &mut sync,
                    profile.sync_id.as_deref(),
                    RefusalReason::ProfileSyncIdDuplicate,
                ),
            ] {
                let Some(key) = key else { continue };
                if let Some(other) = map.insert(key, index) {
                    self.refuse(reason, profiles[other].0);
                    self.refuse(reason, record);
                }
            }
        }
        by_id
    }

    fn unique_spaces(&mut self, profiles: &BTreeMap<&'a str, usize>) -> BTreeMap<&'a str, usize> {
        let mut by_id: BTreeMap<&'a str, usize> = BTreeMap::new();
        let spaces = self.spaces.clone();
        for (index, (record, space)) in spaces.iter().enumerate() {
            if space.space_id.is_empty() {
                self.refuse(RefusalReason::SpaceIdEmpty, record);
            }
            if !profiles.contains_key(space.profile_id.as_str()) {
                self.refuse(RefusalReason::SpaceProfileMissing, record);
            }
            if let Some(other) = by_id.insert(&space.space_id, index) {
                self.refuse(RefusalReason::SpaceIdDuplicate, spaces[other].0);
                self.refuse(RefusalReason::SpaceIdDuplicate, record);
            }
        }
        by_id
    }

    fn unique_tabs(&mut self) -> BTreeMap<&'a str, usize> {
        let mut by_guid: BTreeMap<&'a str, usize> = BTreeMap::new();
        let mut bookmark_sync: BTreeMap<&'a str, usize> = BTreeMap::new();
        let tabs = self.tabs.clone();
        for (index, (record, tab)) in tabs.iter().enumerate() {
            if tab.guid.is_empty() {
                self.refuse(RefusalReason::TabGuidEmpty, record);
            }
            if let Some(other) = by_guid.insert(&tab.guid, index) {
                self.refuse(RefusalReason::TabGuidDuplicate, tabs[other].0);
                self.refuse(RefusalReason::TabGuidDuplicate, record);
            }
            if let (2 | 3, Some(sync)) = (tab.kind, tab.sync_id.as_deref())
                && let Some(other) = bookmark_sync.insert(sync, index)
            {
                self.refuse(RefusalReason::BookmarkSyncIdDuplicate, tabs[other].0);
                self.refuse(RefusalReason::BookmarkSyncIdDuplicate, record);
            }
        }
        by_guid
    }

    /// The Pin scope state: the one settings record's scope, or the legacy
    /// client's own default (`profile`) when there is none.
    fn pin_scope(&mut self) -> i64 {
        let settings = self.settings.clone();
        if settings.len() > 1 {
            for (record, _) in &settings {
                self.refuse(RefusalReason::SettingsRecordDuplicate, record);
            }
        }
        let mut scope = 1;
        for (record, value) in &settings {
            self.record_extensions(record);
            if value.id != SETTINGS_ID {
                self.extend(record, "id", value_kind::TEXT, value.id.as_bytes().to_vec());
            }
            match crate::settings::pin_scope::parse(&value.pinned_tab_scope) {
                Some(crate::pins::Scope::App) => scope = 0,
                Some(crate::pins::Scope::Profile) => scope = 1,
                Some(crate::pins::Scope::Space) => scope = 2,
                None => self.refuse(RefusalReason::PinScopeUnknown, record),
            }
        }
        scope
    }

    fn profiles_rows(&mut self, by_id: &BTreeMap<&'a str, usize>) -> Vec<ProfileRow> {
        let mut rows = Vec::new();
        let profiles = self.profiles.clone();
        let tabs = self.tabs.clone();
        for (index, (record, profile)) in profiles.iter().enumerate() {
            self.record_extensions(record);
            let sync_uuid = self.identity(record, &profile.sync_id, RefusalReason::SyncIdEmpty);
            let created_at = self.optional_date(record, profile.created_date);
            // `tabs` is derived: the Tabs whose `profile` is this Profile.
            let mut listed = BTreeSet::new();
            for handle in &profile.tabs {
                if let Some(tab) = self.resolve_tab(record, handle, Link::ProfileTabs)
                    && !listed.insert(tab)
                {
                    self.refuse(RefusalReason::ProfileTabsEntryRepeated, record);
                }
            }
            let owned: BTreeSet<usize> = tabs
                .iter()
                .enumerate()
                .filter(|(_, (_, t))| t.profile.as_deref() == Some(record.handle.as_slice()))
                .map(|(i, _)| i)
                .collect();
            if listed != owned {
                self.refuse(RefusalReason::ProfileTabsMismatch, record);
            }
            if by_id.get(profile.profile_id.as_str()) == Some(&index) {
                // The Mac's rule reads the native display name, which the
                // legacy store keeps; `Default` is never kept on the device.
                let device_only = profile.profile_id != "Default"
                    && self.agent_marks.agent(
                        &profile.profile_id,
                        profile.display_name.as_deref().unwrap_or(""),
                    );
                rows.push(ProfileRow {
                    local_id: profile.profile_id.clone(),
                    guid: profile.guid.clone(),
                    display_name: profile.display_name.clone(),
                    sync_uuid,
                    created_at,
                    device_only,
                });
            }
        }
        rows.sort_by(|a, b| a.local_id.cmp(&b.local_id));
        rows
    }

    /// Spaces, with `display_order` the index in the native strip order of
    /// `getAllSpaces` (sort order, Profile ID, created date), then the Space
    /// ID (the implementer's tie-break).
    fn space_rows(&mut self) -> Vec<SpaceRow> {
        let mut rows = Vec::new();
        let spaces = self.spaces.clone();
        for (record, space) in &spaces {
            self.record_extensions(record);
            let created_at = self.date(record, space.created_date);
            let updated_at = self.date(record, space.updated_date);
            rows.push((
                space.created_date,
                SpaceRow {
                    local_id: space.space_id.clone(),
                    profile_id: space.profile_id.clone(),
                    name: space.name.clone(),
                    color_hex: space.color_hex.clone(),
                    icon_name: space.icon_name.clone(),
                    sort_order: space.sort_order,
                    display_order: 0,
                    created_at,
                    updated_at,
                },
            ));
        }
        rows.sort_by(|(a_created, a), (b_created, b)| {
            a.sort_order
                .cmp(&b.sort_order)
                .then_with(|| a.profile_id.cmp(&b.profile_id))
                .then_with(|| {
                    if self.windows_dates {
                        (*a_created as i64).cmp(&(*b_created as i64))
                    } else {
                        f64::from_bits(*a_created).total_cmp(&f64::from_bits(*b_created))
                    }
                })
                .then_with(|| a.local_id.cmp(&b.local_id))
        });
        let mut rows: Vec<SpaceRow> = rows
            .into_iter()
            .enumerate()
            .map(|(order, (_, mut row))| {
                row.display_order = order as i64;
                row
            })
            .collect();
        rows.sort_by(|a, b| a.local_id.cmp(&b.local_id));
        rows
    }

    /// One row per Tab (`None` for none, never, but kept positional), with
    /// the checks of each Tab's own fields and references.
    fn tab_rows(
        &mut self,
        profiles: &BTreeMap<&'a str, usize>,
        spaces: &BTreeMap<&'a str, usize>,
        guids: &BTreeMap<&'a str, usize>,
        scope: i64,
    ) -> (Vec<Option<TabRow>>, Vec<AssetRow>) {
        let tabs = self.tabs.clone();
        let mut rows = Vec::new();
        let mut assets = Vec::new();
        let none = BTreeSet::new();
        let mut owned: BTreeMap<&[u8], BTreeSet<usize>> = BTreeMap::new();
        for (index, (_, t)) in tabs.iter().enumerate() {
            if let Some(parent) = t.parent.as_deref() {
                owned.entry(parent).or_default().insert(index);
            }
        }
        for (index, (record, tab)) in tabs.iter().enumerate() {
            self.record_extensions(record);
            let row_kind = match tab.kind {
                2 => 1,
                3 => 2,
                1 => 3,
                0 => 4,
                _ => 5,
            };
            let created_at = self.date(record, tab.created_date);
            let updated_at = self.date(record, tab.updated_date);
            let last_seen = self.optional_date(record, tab.last_seen);
            let content_edited_at = self.optional_date(record, tab.content_updated_date);
            let location_edited_at = self.optional_date(record, tab.location_updated_date);
            // The relationship and the denormalized Profile ID agree.
            let profile_of_handle = match &tab.profile {
                None => None,
                Some(handle) => {
                    match self.resolve(record, handle, RefusalReason::TabProfileDangling) {
                        Some(Ref::Profile(index)) => {
                            let profile: &'a MacProfile = self.profiles[index].1;
                            Some(profile.profile_id.as_str())
                        }
                        Some(_) => {
                            self.refuse(RefusalReason::TabProfileNotProfile, record);
                            None
                        }
                        None => None,
                    }
                }
            };
            if profile_of_handle != tab.profile_id.as_deref() {
                self.refuse(RefusalReason::TabProfileIdDisagrees, record);
            }
            if let Some(profile) = &tab.profile_id
                && !profiles.contains_key(profile.as_str())
            {
                self.refuse(RefusalReason::TabProfileIdMissing, record);
            }
            let space = match tab.space_id.as_deref() {
                None => None,
                Some(DEFAULT_SPACE) => Some(SpaceRef::Default),
                Some(id) => {
                    if !spaces.contains_key(id) {
                        self.refuse(RefusalReason::TabSpaceIdMissing, record);
                    }
                    Some(SpaceRef::Space(id.to_owned()))
                }
            };
            let parent = tab
                .parent
                .as_ref()
                .and_then(|handle| self.resolve_tab(record, handle, Link::TabParent));
            if tab.parent.is_some() && parent.is_none() {
                self.broken.insert(index);
            }
            // `children` is derived from the children's `parent`.
            let mut listed = BTreeSet::new();
            for handle in &tab.children {
                if let Some(child) = self.resolve_tab(record, handle, Link::TabChild)
                    && !listed.insert(child)
                {
                    self.refuse(RefusalReason::TabChildrenEntryRepeated, record);
                }
            }
            let owned = owned.get(record.handle.as_slice()).unwrap_or(&none);
            if &listed != owned {
                self.refuse(RefusalReason::TabChildrenMismatch, record);
            }
            let sync_id = self.identity(record, &tab.sync_id, RefusalReason::SyncIdEmpty);
            let pin_lineage =
                self.identity(record, &tab.pin_lineage_id, RefusalReason::PinLineageEmpty);
            let sync_uuid = match (row_kind, sync_id) {
                (1 | 2, Some(id)) => {
                    if !pin_identity::accepts_owned_id(&id) {
                        self.refuse(RefusalReason::BookmarkSyncIdInvalid, record);
                    }
                    Some(id)
                }
                (_, Some(id)) => {
                    self.extend(record, "syncId", value_kind::TEXT, id.into_bytes());
                    None
                }
                (_, None) => None,
            };
            let split_partner = match &tab.split_partner_guid {
                None => None,
                Some(guid) => match guids.get(guid.as_str()) {
                    None => {
                        self.refuse(RefusalReason::SplitPartnerMissing, record);
                        None
                    }
                    Some(&partner) => {
                        if (self.tabs[partner].1.kind == 1) != (tab.kind == 1) {
                            self.refuse(RefusalReason::SplitPartnerKindMismatch, record);
                        }
                        Some(guid.clone())
                    }
                },
            };
            if let Some(favicon) = &tab.favicon {
                assets.push(AssetRow {
                    tab_id: tab.guid.clone(),
                    pane: 0,
                    format: 0,
                    width: None,
                    height: None,
                    bytes: favicon.clone(),
                });
            }
            let mut row = TabRow {
                local_id: tab.guid.clone(),
                row_kind,
                source_type: tab.kind,
                title: tab.title.clone(),
                url: tab.url.clone(),
                override_title: tab.override_title.clone(),
                local_index: tab.index,
                created_at,
                updated_at,
                source: tab.source,
                icon: tab.icon.clone(),
                is_opened: tab.is_openned,
                created_by_chromium: tab.is_created_by_chromium,
                needs_metadata: tab.need_update_meta_data,
                profile_id: tab.profile_id.clone(),
                space,
                secondary_url: tab.secondary_url.clone(),
                secondary_title: tab.secondary_title.clone(),
                layout: tab.layout.clone(),
                split_partner,
                last_seen,
                pin_lineage,
                pin_dormant: tab.is_pinned_tab_dormant,
                sync_uuid,
                content_edited_at,
                location_edited_at,
                parent_id: parent.map(|p| self.tabs[p].1.guid.clone()),
                pin_owner: None,
                adoption_mark: false,
                split: None,
                pane3_url: None,
                pane3_title: None,
                pane4_url: None,
                pane4_title: None,
            };
            self.place(record, &mut row, parent, spaces, scope);
            rows.push(Some(row));
        }
        assets.sort_by(|a, b| a.tab_id.cmp(&b.tab_id));
        (rows, assets)
    }

    /// The checks of a row's place that need only the row and its parent.
    fn place(
        &mut self,
        record: &'a Record,
        row: &mut TabRow,
        parent: Option<usize>,
        spaces: &BTreeMap<&'a str, usize>,
        scope: i64,
    ) {
        let parent_kind = parent.map(|p| self.tabs[p].1.kind);
        let parent_place = parent.map(|p| {
            let t = self.tabs[p].1;
            (t.profile_id.clone(), t.space_id.clone())
        });
        let own_place = (row.profile_id.clone(), self.tabs_space_id(row));
        // The Profile of the row's ordinary Space.
        let space_owner = match &row.space {
            Some(SpaceRef::Space(id)) => spaces
                .get(id.as_str())
                .map(|&s| self.spaces[s].1.profile_id.clone()),
            _ => None,
        };
        match row.row_kind {
            1 | 2 => {
                if row.profile_id.is_none() || row.space.is_none() {
                    self.refuse(RefusalReason::BookmarkWithoutPlace, record);
                }
                if let Some(owner) = &space_owner
                    && Some(owner) != row.profile_id.as_ref()
                {
                    self.refuse(RefusalReason::BookmarkSpaceOtherProfile, record);
                }
                match parent_kind {
                    None => {}
                    // A bookmark's or folder's parent is a folder.
                    Some(3) => {
                        if parent_place != Some(own_place) {
                            self.refuse(RefusalReason::BookmarkParentOtherPlace, record);
                        }
                    }
                    Some(_) => self.refuse(RefusalReason::BookmarkParentNotFolder, record),
                }
            }
            3 => {
                if parent.is_some() {
                    self.refuse(RefusalReason::PinHasParent, record);
                }
                row.pin_owner = match (&row.profile_id, &row.space) {
                    (None, None) => Some((0, String::new())),
                    (Some(profile), None) => Some((1, profile.clone())),
                    (Some(_), Some(SpaceRef::Default)) => Some((2, DEFAULT_SPACE.to_owned())),
                    (Some(_), Some(SpaceRef::Space(id))) => Some((2, id.clone())),
                    (None, Some(_)) => None,
                };
                if row.pin_owner.is_none() {
                    self.refuse(RefusalReason::PinSpaceWithoutProfile, record);
                }
                // Under Space scope a Space owner belongs to the Pin's Profile.
                if scope == 2
                    && let Some(owner) = &space_owner
                    && Some(owner) != row.profile_id.as_ref()
                {
                    self.refuse(RefusalReason::PinSpaceOtherProfile, record);
                }
                // Dormancy: a Profile owner under Space scope only.
                if row.pin_dormant && (row.pin_owner.as_ref().map(|o| o.0) != Some(1) || scope != 2)
                {
                    self.refuse(RefusalReason::DormantPinMisplaced, record);
                }
                match &row.pin_lineage {
                    None => self.refuse(RefusalReason::PinLineageMissing, record),
                    Some(lineage) => {
                        if !pin_identity::accepts_lineage(&pin_identity::local_lineage_key(lineage))
                        {
                            self.refuse(RefusalReason::PinLineageInvalid, record);
                        }
                    }
                }
            }
            _ => {
                if row.space.is_some() && row.profile_id.is_none() {
                    self.refuse(RefusalReason::TabSpaceWithoutProfile, record);
                }
                match parent_kind {
                    None => {}
                    Some(kind) if kind != 1 && kind != 2 && kind != 3 => {
                        if parent_place != Some(own_place) {
                            self.refuse(RefusalReason::TabParentOtherPlace, record);
                        }
                    }
                    Some(_) => self.refuse(RefusalReason::TabParentWrongKind, record),
                }
            }
        }
    }

    fn tabs_space_id(&self, row: &TabRow) -> Option<String> {
        match &row.space {
            None => None,
            Some(SpaceRef::Default) => Some(DEFAULT_SPACE.to_owned()),
            Some(SpaceRef::Space(id)) => Some(id.clone()),
        }
    }

    /// The bookmark roots from the Profiles' and Spaces' pointers, by
    /// `(profile, space_ref_kind, space_ref_id)`.
    fn roots(&mut self, tabs: &[Option<TabRow>]) -> BTreeMap<(String, i64, String), RootRow> {
        let mut aliases: BTreeMap<(String, i64, String), RootRow> = BTreeMap::new();
        let mut alias = |this: &mut Self, record: &'a Record, row: &TabRow| {
            let (kind, id) = match &row.space {
                Some(SpaceRef::Default) => (0, String::new()),
                Some(SpaceRef::Space(id)) => (1, id.clone()),
                None => return,
            };
            let Some(profile) = row.profile_id.clone() else {
                return;
            };
            let key = (profile.clone(), kind, id.clone());
            match aliases.get(&key) {
                Some(existing) if existing.root_id != row.local_id => {
                    this.refuse(
                        if kind == 0 {
                            RefusalReason::DefaultSpaceRootDuplicate
                        } else {
                            RefusalReason::SpaceRootDuplicate
                        },
                        record,
                    );
                }
                Some(_) => {}
                None => {
                    aliases.insert(
                        key,
                        RootRow {
                            profile_id: profile,
                            space_ref_kind: kind,
                            space_ref_id: id,
                            root_id: row.local_id.clone(),
                        },
                    );
                }
            }
        };
        // A root is a folder without parent or sync ID, of the pointer's own
        // Profile and Space.
        let root_ok = |this: &mut Self, record: &'a Record, root: usize| -> bool {
            let tab = this.tabs[root].1;
            if tab.kind != 3 || tab.parent.is_some() {
                this.refuse(RefusalReason::RootNotTopLevelFolder, record);
                return false;
            }
            if tab.sync_id.is_some() {
                this.refuse(RefusalReason::RootHasSyncId, record);
            }
            true
        };
        let space_records = self.spaces.clone();
        let mut space_roots: BTreeMap<usize, &'a str> = BTreeMap::new();
        for (record, space) in &space_records {
            let Some(handle) = &space.bookmark_root else {
                continue;
            };
            let Some(root) = self.resolve_tab(record, handle, Link::SpaceRoot) else {
                continue;
            };
            if !root_ok(self, record, root) {
                continue;
            }
            let tab = self.tabs[root].1;
            if tab.profile_id.as_deref() != Some(space.profile_id.as_str())
                || tab.space_id.as_deref() != Some(space.space_id.as_str())
            {
                self.refuse(RefusalReason::SpaceRootOtherPlace, record);
                continue;
            }
            space_roots.insert(root, &space.space_id);
            self.named_roots.insert(tab.guid.clone());
            if let Some(row) = tabs[root].clone() {
                alias(self, record, &row);
            }
        }
        let profile_records = self.profiles.clone();
        for (record, profile) in &profile_records {
            let Some(handle) = &profile.bookmark_root else {
                continue;
            };
            let Some(root) = self.resolve_tab(record, handle, Link::ProfileRoot) else {
                continue;
            };
            if !root_ok(self, record, root) {
                continue;
            }
            let tab = self.tabs[root].1;
            if tab.profile_id.as_deref() != Some(profile.profile_id.as_str()) {
                self.refuse(RefusalReason::ProfileRootOtherProfile, record);
                continue;
            }
            match tab.space_id.as_deref() {
                Some(DEFAULT_SPACE) => {
                    self.named_roots.insert(tab.guid.clone());
                    if let Some(row) = tabs[root].clone() {
                        alias(self, record, &row);
                    }
                }
                // The root of another Space of this Profile, which that
                // Space also points to: the pointer is kept as evidence.
                Some(space) if space_roots.get(&root) == Some(&space) => {
                    self.extend(record, "bookmarkRoot", value_kind::HANDLE, handle.clone());
                }
                _ => self.refuse(RefusalReason::ProfileRootOtherSpace, record),
            }
        }
        aliases
    }

    /// Reachability of every bookmark and folder from a root, and of every
    /// temporary or unknown row up its parent chain; marks the non-root
    /// bookmarks and folders for adoption.
    fn forest(
        &mut self,
        tabs: &mut [Option<TabRow>],
        roots: &BTreeMap<(String, i64, String), RootRow>,
    ) {
        let named = self.named_roots.clone();
        let root_ids: BTreeSet<&str> = roots
            .values()
            .map(|r| r.root_id.as_str())
            .chain(named.iter().map(String::as_str))
            .collect();
        let index: BTreeMap<String, usize> = tabs
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.as_ref().map(|t| (t.local_id.clone(), i)))
            .collect();
        #[derive(Clone, Copy, PartialEq)]
        enum State {
            Rooted,
            Broken,
        }
        let mut state: BTreeMap<usize, State> = BTreeMap::new();
        let group = |kind: i64| matches!(kind, 1 | 2);
        let records = self.tabs.clone();
        for start in 0..tabs.len() {
            let Some(row) = &tabs[start] else { continue };
            if row.row_kind == 3 || state.contains_key(&start) {
                continue;
            }
            let bookmark = group(row.row_kind);
            let mut path: Vec<usize> = Vec::new();
            let mut on_path: BTreeMap<usize, usize> = BTreeMap::new();
            let mut cursor = start;
            let outcome = loop {
                if let Some(known) = state.get(&cursor) {
                    break *known;
                }
                if let Some(&at) = on_path.get(&cursor) {
                    for &member in &path[at..] {
                        self.refuse(RefusalReason::ParentCycle, records[member].0);
                        state.insert(member, State::Broken);
                    }
                    break State::Broken;
                }
                on_path.insert(cursor, path.len());
                path.push(cursor);
                let Some(current) = &tabs[cursor] else {
                    break State::Broken;
                };
                if bookmark && root_ids.contains(current.local_id.as_str()) {
                    break State::Rooted;
                }
                match current.parent_id.as_ref().and_then(|p| index.get(p)) {
                    None if current.parent_id.is_some() => break State::Broken,
                    None if bookmark => {
                        if !self.broken.contains(&cursor) {
                            self.refuse(RefusalReason::BookmarkUnrooted, records[cursor].0);
                        }
                        break State::Broken;
                    }
                    None if self.broken.contains(&cursor) => break State::Broken,
                    None => break State::Rooted,
                    Some(&next) => {
                        let next_kind = tabs[next].as_ref().map_or(0, |t| t.row_kind);
                        if group(next_kind) != bookmark || next_kind == 3 {
                            // A wrong parent kind was refused already.
                            break State::Broken;
                        }
                        cursor = next;
                    }
                }
            };
            for member in path {
                state.entry(member).or_insert(outcome);
            }
        }
        for row in tabs.iter_mut().flatten() {
            row.adoption_mark = group(row.row_kind) && !root_ids.contains(row.local_id.as_str());
        }
    }

    /// Pin identity and split pairs.
    fn pins(&mut self, tabs: &[Option<TabRow>], guids: &BTreeMap<&'a str, usize>) {
        let records = self.tabs.clone();
        let mut live: BTreeMap<(i64, String, String), usize> = BTreeMap::new();
        let mut inbound: BTreeMap<String, usize> = BTreeMap::new();
        for (index, slot) in tabs.iter().enumerate() {
            let Some(row) = slot else { continue };
            if row.row_kind != 3 {
                continue;
            }
            let record = records[index].0;
            if let (Some(owner), Some(lineage), false) =
                (&row.pin_owner, &row.pin_lineage, row.pin_dormant)
            {
                let key = (
                    owner.0,
                    owner.1.clone(),
                    pin_identity::local_lineage_key(lineage),
                );
                if let Some(other) = live.insert(key, index) {
                    self.refuse(RefusalReason::PinLineageDuplicate, records[other].0);
                    self.refuse(RefusalReason::PinLineageDuplicate, record);
                }
            }
            let Some(partner) = &row.split_partner else {
                continue;
            };
            let Some(&other) = guids.get(partner.as_str()) else {
                continue;
            };
            let Some(other_row) = &tabs[other] else {
                continue;
            };
            if other_row.row_kind != 3 {
                continue;
            }
            if other == index
                || other_row.pin_owner != row.pin_owner
                || other_row.profile_id != row.profile_id
                || other_row.space != row.space
                || other_row.pin_dormant != row.pin_dormant
                || other_row
                    .split_partner
                    .as_ref()
                    .is_some_and(|p| *p != row.local_id)
            {
                self.refuse(RefusalReason::SplitPairMismatch, record);
            }
            if let Some(first) = inbound.insert(partner.clone(), index) {
                self.refuse(RefusalReason::SplitPartnerShared, records[first].0);
                self.refuse(RefusalReason::SplitPartnerShared, record);
            }
        }
    }

    /// The V14 split columns: the extra panes of split bookmarks and the
    /// normalization of the member lists of pinned splits
    /// (`docs/migration-design.md`, the first-release repair table).
    fn splits(&mut self, tabs: &mut [Option<TabRow>], guids: &BTreeMap<&'a str, usize>) {
        let records = self.tabs.clone();
        // Extra panes.
        for (index, (record, tab)) in records.iter().enumerate() {
            let Some(raw) = &tab.split_extra_panes else {
                continue;
            };
            let Some(row) = tabs[index].as_mut() else {
                continue;
            };
            let panes = decode_extra_panes(raw);
            let fits = row.row_kind == 1
                && row.secondary_url.is_some()
                && panes.as_ref().is_some_and(|p| {
                    (1..=2).contains(&p.len())
                        && p.iter()
                            .all(|(url, title)| !url.is_empty() && title.as_deref() != Some(""))
                });
            let mut kept = true;
            if fits && let Some(panes) = &panes {
                row.pane3_url = Some(panes[0].0.clone());
                row.pane3_title = panes[0].1.clone();
                if let Some((url, title)) = panes.get(1) {
                    row.pane4_url = Some(url.clone());
                    row.pane4_title = title.clone();
                }
                kept = encode_extra_panes(panes) != *raw;
            }
            if kept {
                self.extend(
                    record,
                    "splitExtraPanes",
                    value_kind::TEXT,
                    raw.as_bytes().to_vec(),
                );
            }
        }
        // Member lists of pinned splits. A Pin with a partner link, or named
        // by one, keeps the link and leaves every list.
        let linked: BTreeSet<usize> = tabs
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.as_ref().map(|t| (i, t)))
            .filter(|(_, t)| t.row_kind == 3)
            .flat_map(|(i, t)| {
                let partner = t
                    .split_partner
                    .as_ref()
                    .and_then(|p| guids.get(p.as_str()).copied());
                [partner.map(|_| i), partner].into_iter().flatten()
            })
            .collect();
        fn pin(tabs: &[Option<TabRow>], i: usize) -> Option<&TabRow> {
            tabs[i].as_ref().filter(|t| t.row_kind == 3)
        }
        let owner = |t: &TabRow| {
            (
                t.pin_owner.clone(),
                t.profile_id.clone(),
                t.space.clone(),
                t.pin_dormant,
            )
        };
        let mut holders: BTreeMap<Vec<usize>, Vec<usize>> = BTreeMap::new();
        for (index, (_, tab)) in records.iter().enumerate() {
            let Some(raw) = &tab.split_pane_guids else {
                continue;
            };
            let Some(row) = pin(tabs, index) else {
                continue;
            };
            if linked.contains(&index) {
                continue;
            }
            let Some(list) = decode_pane_guids(raw).filter(|l| !l.is_empty()) else {
                continue;
            };
            let reduced: Vec<usize> = list
                .iter()
                .filter_map(|guid| guids.get(guid.as_str()).copied())
                .filter(|&m| {
                    !linked.contains(&m) && pin(tabs, m).is_some_and(|t| owner(t) == owner(row))
                })
                .collect();
            holders.entry(reduced).or_default().push(index);
        }
        let mut units: BTreeMap<usize, (usize, i64)> = BTreeMap::new();
        let mut dissolved: BTreeSet<usize> = BTreeSet::new();
        for (list, rows) in &holders {
            let named: BTreeSet<usize> = list.iter().copied().collect();
            let set: BTreeSet<usize> = rows.iter().copied().collect();
            if named == set && named.len() == list.len() && (3..=4).contains(&list.len()) {
                for (slot, &member) in list.iter().enumerate() {
                    units.insert(member, (list[0], slot as i64));
                }
            } else {
                dissolved.extend(rows);
            }
        }
        for (index, (record, tab)) in records.iter().enumerate() {
            let Some(raw) = &tab.split_pane_guids else {
                continue;
            };
            let anchor_guid = units
                .get(&index)
                .map(|(anchor, slot)| (records[*anchor].1.guid.clone(), *slot));
            let reproduced = units.get(&index).is_some_and(|(anchor, _)| {
                let members: Vec<String> = units
                    .iter()
                    .filter(|(_, (a, _))| a == anchor)
                    .map(|(m, (_, slot))| (*slot, records[*m].1.guid.clone()))
                    .collect::<BTreeMap<_, _>>()
                    .into_values()
                    .collect();
                encode_pane_guids(&members) == *raw
            });
            let Some(row) = tabs[index].as_mut() else {
                continue;
            };
            if let Some(unit) = anchor_guid {
                row.split = Some(unit);
            }
            if !reproduced {
                self.extend(
                    record,
                    "splitPaneGuids",
                    value_kind::TEXT,
                    raw.as_bytes().to_vec(),
                );
            }
            if dissolved.contains(&index)
                && let Some(layout) = row.layout.take()
            {
                self.extend(record, "layout", value_kind::TEXT, layout.into_bytes());
            }
        }
    }

    fn rule_rows(&mut self, spaces: &BTreeMap<&'a str, usize>) -> Vec<RuleRow> {
        let rules = self.rules.clone();
        let mut ids: BTreeMap<&'a str, &'a Record> = BTreeMap::new();
        let mut identities: Vec<(&'a str, &'a Record)> = Vec::new();
        let mut rows = Vec::new();
        for (record, rule) in &rules {
            self.record_extensions(record);
            if rule.id.is_empty() {
                self.refuse(RefusalReason::RuleIdEmpty, record);
            }
            if let Some(other) = ids.insert(&rule.id, record) {
                self.refuse(RefusalReason::RuleIdDuplicate, other);
                self.refuse(RefusalReason::RuleIdDuplicate, record);
            }
            let (target_kind, space_id) = match rule.space_id.as_str() {
                DEFAULT_SPACE => (0, None),
                KIOSK => (2, None),
                INCOGNITO => (3, None),
                other if other.starts_with(INCOGNITO) => {
                    self.refuse(RefusalReason::RuleTargetIncognitoVariant, record);
                    (3, None)
                }
                other => {
                    if !spaces.contains_key(other) {
                        if rule.deleted_date.is_some() {
                            // Decided after the sync plan: see
                            // `deleted_rules_of_missing_spaces`.
                            self.orphan_rules.insert(rule.id.clone(), record);
                        } else {
                            self.refuse(RefusalReason::RuleSpaceMissing, record);
                        }
                    }
                    (1, Some(other.to_owned()))
                }
            };
            // A deleted rule of a missing Space is never written, so only a
            // rule whose row would be written is refused here.
            if rule.deleted_date.is_some()
                && rule.sync_id.is_none()
                && !self.orphan_rules.contains_key(&rule.id)
            {
                self.refuse(RefusalReason::RuleDeletedWithoutIdentity, record);
            }
            let sync_uuid = self.identity(record, &rule.sync_id, RefusalReason::SyncIdEmpty);
            let partner = self.identity(
                record,
                &rule.merge_partner_sync_id,
                RefusalReason::MergePartnerEmpty,
            );
            if let Some(id) = &rule.sync_id {
                if !pin_identity::accepts_owned_id(id) {
                    self.refuse(RefusalReason::RuleSyncIdInvalid, record);
                }
                identities.push((id, record));
            }
            if let Some(p) = &rule.merge_partner_sync_id {
                match &rule.sync_id {
                    Some(id)
                        if pin_identity::accepts_owned_id(p) && !text::content_equal(id, p) => {}
                    _ => self.refuse(RefusalReason::RuleMergePartnerInvalid, record),
                }
                identities.push((p, record));
            }
            let created_at = self.date(record, rule.created_date);
            let content_edited_at = self.optional_date(record, rule.content_updated_date);
            let target_edited_at = self.optional_date(record, rule.target_updated_date);
            let deleted_at = self.optional_date(record, rule.deleted_date);
            rows.push(RuleRow {
                local_id: rule.id.clone(),
                host: rule.host.clone(),
                path_prefix: rule.path_prefix.clone(),
                target_kind,
                space_id,
                ask: rule.ask_before_routing,
                sort_order: rule.sort_order,
                created_at,
                sync_uuid,
                content_edited_at,
                target_edited_at,
                deleted_at,
                pending_local_edit: rule.pending_local_edit,
                merge_partner_uuid: partner,
                unpublished: None,
            });
        }
        // Sync identities and merge partners: no two spell one identity
        // (exactly or canonically), as the mount's partner check requires;
        // a rule's own partner may name another rule's identity.
        let mut owners: BTreeMap<String, Vec<(&'a str, &'a Record)>> = BTreeMap::new();
        for (id, record) in &identities {
            use unicode_normalization::UnicodeNormalization;
            owners
                .entry(id.nfd().collect())
                .or_default()
                .push((id, record));
        }
        for spellings in owners.values() {
            let distinct: BTreeSet<&str> = spellings.iter().map(|(s, _)| *s).collect();
            if distinct.len() > 1 {
                for (_, record) in spellings {
                    self.refuse(RefusalReason::RuleIdentitySpellings, record);
                }
            }
        }
        let mut sync: BTreeMap<&'a str, &'a Record> = BTreeMap::new();
        for (record, rule) in &rules {
            if let Some(id) = rule.sync_id.as_deref()
                && let Some(other) = sync.insert(id, record)
            {
                self.refuse(RefusalReason::RuleSyncIdDuplicate, other);
                self.refuse(RefusalReason::RuleSyncIdDuplicate, record);
            }
        }
        rows.sort_by(|a, b| a.local_id.cmp(&b.local_id));
        rows
    }

    /// A deleted URL rule whose Space the export does not hold (the legacy
    /// client soft-deletes a Space's rules when the user deletes the Space
    /// and keeps them until their tombstones are published, or for good on a
    /// store that never syncs). The target cannot hold the row: `url_rules`
    /// references its Space. When the sync plan carries the rule's pending
    /// deletion (`SyncPlan::deleted_rules`), the account still awaits the
    /// tombstone, which the Store publishes only from the soft row or from
    /// its own proof of a parent Space's removal; the export is refused
    /// (`RuleTombstoneSpaceMissing`). Otherwise nothing is owed to the
    /// account (never published, or its deletion is final or not carried):
    /// the row is not imported, as the Store's cascade removes the rules of
    /// a Space it purges. The record stays in the retained sealed export, and
    /// its export extensions are kept as for every record.
    fn deleted_rules_of_missing_spaces(
        &mut self,
        rules: &mut Vec<RuleRow>,
        sync: Option<&sync::SyncPlan>,
    ) {
        let orphans = std::mem::take(&mut self.orphan_rules);
        for (id, record) in &orphans {
            if sync.is_some_and(|s| s.deleted_rules.contains_key(id)) {
                self.refuse(RefusalReason::RuleTombstoneSpaceMissing, record);
            }
        }
        rules.retain(|row| {
            orphans
                .get(&row.local_id)
                .is_none_or(|_| sync.is_some_and(|s| s.deleted_rules.contains_key(&row.local_id)))
        });
    }

    /// M6-4a: in an export without `urlrules-cursors.json` and without any
    /// merge partner (which only the legacy engine writes), every rule with a
    /// sync identity is a never-published create; see [`Unpublished`]. Any
    /// other export keeps its rules as they were planned (the sync state of
    /// published rules is M6-4).
    ///
    /// With legacy sync state (`published` is `Some`), per rule (ruling R5):
    /// every rule with a sync identity that no carried cursor claims.
    fn unpublished(&mut self, rows: &mut [RuleRow], published: Option<&BTreeSet<String>>) {
        let rules = self.rules.clone();
        if published.is_none()
            && (!self.rules_unsynced
                || rules.iter().any(|(_, r)| r.merge_partner_sync_id.is_some()))
        {
            return;
        }
        type Members = Vec<(i64, String)>;
        let mut buckets: BTreeMap<(i64, Option<String>), Members> = BTreeMap::new();
        for row in rows.iter_mut() {
            if row.sync_uuid.is_none() || published.is_some_and(|p| p.contains(&row.local_id)) {
                continue;
            }
            let record = rules
                .iter()
                .find(|(_, r)| r.id == row.local_id)
                .map(|(record, _)| *record)
                .expect("a row of every rule");
            let content = first_publication_stamp(row.content_edited_at.unwrap_or(row.created_at));
            let target = first_publication_stamp(row.target_edited_at.unwrap_or(row.created_at));
            let deleted = row.deleted_at.map(first_publication_stamp);
            let (Some(content_stamp), Some(target_stamp), None | Some(Some(_))) =
                (content, target, deleted)
            else {
                self.refuse(RefusalReason::RuleStampUnrepresentable, record);
                continue;
            };
            if deleted.is_none() {
                buckets
                    .entry((row.target_kind, row.space_id.clone()))
                    .or_default()
                    .push((row.sort_order, row.local_id.clone()));
            }
            row.pending_local_edit = true;
            row.unpublished = Some(Unpublished {
                content_stamp,
                target_stamp,
                rank: None,
                deleted_ms: deleted.flatten(),
            });
        }
        for members in buckets.values_mut() {
            members.sort();
            let order: Vec<rank::RankedItem> = members
                .iter()
                .map(|(_, id)| rank::RankedItem {
                    uuid: id.clone(),
                    rank: None,
                })
                .collect();
            let Ok(ranks) = rank::assign(&order) else {
                continue;
            };
            for row in rows.iter_mut() {
                if let (Some(state), Some(value)) =
                    (row.unpublished.as_mut(), ranks.get(&row.local_id))
                    && row.deleted_at.is_none()
                {
                    state.rank = Some(value.clone());
                }
            }
        }
    }

    /// The Space preferences of the account's defaults.
    fn preferences(&mut self, spaces: &BTreeMap<&'a str, usize>) -> Vec<PreferenceRow> {
        let mut rows: BTreeMap<(String, String), PreferenceValue> = BTreeMap::new();
        let defaults = self.defaults.clone();
        let known = |space: &str| space == DEFAULT_SPACE || spaces.contains_key(space);
        for (record, key, bytes) in defaults {
            let value = plist::decode(bytes);
            let mut place = |this: &mut Self, space: &str, key: String, value: PreferenceValue| {
                if known(space) {
                    rows.insert((space.to_owned(), key), value);
                } else {
                    let (kind, raw) = match &value {
                        PreferenceValue::Text(text) => (value_kind::TEXT, text.as_bytes().to_vec()),
                        PreferenceValue::Number(number) => {
                            (value_kind::RAW_NUMBER, number.encode())
                        }
                    };
                    this.extensions.push(ExtensionRow {
                        source: SOURCE_PREFERENCES,
                        record_id: space.as_bytes().to_vec(),
                        field: key,
                        value_kind: kind,
                        raw_value: Some(raw),
                    });
                }
            };
            let keep_whole = |this: &mut Self| {
                this.extensions.push(ExtensionRow {
                    source: SOURCE_DEFAULTS,
                    record_id: key.as_bytes().to_vec(),
                    field: String::new(),
                    value_kind: value_kind::PLIST,
                    raw_value: Some(bytes.to_vec()),
                });
            };
            match key {
                "defaultSpaceId" => match value {
                    Ok(plist::Value::String(space)) => {
                        if !spaces.contains_key(space.as_str()) {
                            self.refuse(RefusalReason::DefaultSpaceIdMissing, record);
                        }
                    }
                    _ => self.refuse(RefusalReason::DefaultSpaceIdNotText, record),
                },
                "spaceThemeIds" => match text_map(&value) {
                    Some(map) => {
                        for (space, theme) in map {
                            place(self, &space, "theme".into(), PreferenceValue::Text(theme));
                        }
                    }
                    None => keep_whole(self),
                },
                "spacePureThemeSliderValues" => match number_map(&value) {
                    Some(map) => {
                        for (space, number) in map {
                            place(
                                self,
                                &space,
                                "pureTheme.slider".into(),
                                PreferenceValue::Number(number),
                            );
                        }
                    }
                    None => keep_whole(self),
                },
                "spaceThemeSaturations" | "spaceOverlayOpacities" => {
                    let prefix = if key == "spaceThemeSaturations" {
                        "saturation."
                    } else {
                        "opacity."
                    };
                    match nested_number_map(&value) {
                        Some(map) => {
                            for (space, members) in map {
                                for (member, number) in members {
                                    place(
                                        self,
                                        &space,
                                        format!("{prefix}{member}"),
                                        PreferenceValue::Number(number),
                                    );
                                }
                            }
                        }
                        None => keep_whole(self),
                    }
                }
                "spaceThemePalettes" => {
                    let palettes = match &value {
                        Ok(plist::Value::Data(json)) => decode_palettes(json),
                        _ => None,
                    };
                    let mut canonical = palettes.is_some();
                    for (space, palette) in palettes.into_iter().flatten() {
                        if !known(&space) || space.starts_with(INCOGNITO) {
                            canonical = false;
                            continue;
                        }
                        canonical &= palette.canonical;
                        for (member, value) in [
                            (
                                "palette.hue",
                                PreferenceValue::Number(RawNumber::Binary64(palette.hue.to_bits())),
                            ),
                            (
                                "palette.saturation",
                                PreferenceValue::Number(RawNumber::Binary64(
                                    palette.saturation.to_bits(),
                                )),
                            ),
                            (
                                "palette.brightness",
                                PreferenceValue::Number(RawNumber::Binary64(
                                    palette.brightness.to_bits(),
                                )),
                            ),
                            (
                                "palette.harmony",
                                PreferenceValue::Text(palette.harmony.as_str().to_owned()),
                            ),
                        ] {
                            place(self, &space, member.to_owned(), value);
                        }
                    }
                    if !canonical {
                        keep_whole(self);
                    }
                }
                // The other keys are the sync state's (M6-4).
                _ => {}
            }
        }
        rows.into_iter()
            .map(|((space_id, key), value)| PreferenceRow {
                space_id,
                key,
                value,
            })
            .collect()
    }
}

/// A plist number as the Mac's `as? Double` reads it, keeping its type.
fn number(value: &plist::Value) -> Option<RawNumber> {
    match value {
        plist::Value::Integer(v) => Some(RawNumber::Integer(*v)),
        plist::Value::Real64(bits) => Some(RawNumber::Binary64(*bits)),
        plist::Value::Real32(bits) => Some(RawNumber::Binary32(*bits)),
        _ => None,
    }
}

/// `[String: String]`, or `None` when the value is not that (the Mac reads
/// such a value as empty).
fn text_map(value: &Result<plist::Value, plist::Error>) -> Option<Vec<(String, String)>> {
    let Ok(plist::Value::Dict(entries)) = value else {
        return None;
    };
    entries
        .iter()
        .map(|(k, v)| match v {
            plist::Value::String(text) => Some((k.clone(), text.clone())),
            _ => None,
        })
        .collect()
}
/// `[String: Double]`.
fn number_map(value: &Result<plist::Value, plist::Error>) -> Option<Vec<(String, RawNumber)>> {
    let Ok(plist::Value::Dict(entries)) = value else {
        return None;
    };
    entries
        .iter()
        .map(|(k, v)| number(v).map(|n| (k.clone(), n)))
        .collect()
}
/// `[String: [String: Double]]`.
#[allow(clippy::type_complexity)]
fn nested_number_map(
    value: &Result<plist::Value, plist::Error>,
) -> Option<Vec<(String, Vec<(String, RawNumber)>)>> {
    let Ok(plist::Value::Dict(entries)) = value else {
        return None;
    };
    entries
        .iter()
        .map(|(k, v)| {
            let plist::Value::Dict(members) = v else {
                return None;
            };
            members
                .iter()
                .map(|(m, n)| number(n).map(|n| (m.clone(), n)))
                .collect::<Option<Vec<_>>>()
                .map(|members| (k.clone(), members))
        })
        .collect()
}

/// A palette entry as the reviewed native decoder reads it
/// (`docs/metadata-state.md`, linked theme palettes), and whether the entry
/// is exactly what the native encoder writes for it (`version` 3, the
/// harmony's `colorCount`, the members already normalized, nothing else), so
/// that the stored rows reproduce it.
#[derive(Clone, Debug, PartialEq)]
pub struct Palette {
    pub hue: f64,
    pub saturation: f64,
    pub brightness: f64,
    pub harmony: PaletteHarmony,
    pub canonical: bool,
}

fn color_count(harmony: PaletteHarmony) -> i64 {
    match harmony {
        PaletteHarmony::Single => 1,
        PaletteHarmony::Analogous | PaletteHarmony::Complementary => 2,
        PaletteHarmony::SplitComplementary => 3,
    }
}

/// The native map of `spaceThemePalettes`; `None` when the native decoder
/// reads it as empty (a missing or mistyped member, or not a map of maps).
pub fn decode_palettes(json: &[u8]) -> Option<Vec<(String, Palette)>> {
    let serde_json::Value::Object(map) = serde_json::from_slice(json).ok()? else {
        return None;
    };
    let mut out = Vec::new();
    for (space, entry) in &map {
        let serde_json::Value::Object(members) = entry else {
            return None;
        };
        let version = match members.get("version") {
            None => 1,
            Some(v) => v.as_i64()?,
        };
        let count = members.get("colorCount")?.as_i64()?;
        let named = match members.get("harmony") {
            None => None,
            Some(v) => Some(v.as_str()?),
        };
        let harmony = named
            .and_then(PaletteHarmony::parse)
            .unwrap_or_else(|| PaletteHarmony::from_mac_color_count(count));
        let raw_hue = members.get("hue")?.as_f64()?;
        let raw_saturation = members.get("saturation")?.as_f64()?;
        let raw_brightness = if version < 2 {
            None
        } else {
            Some(members.get("brightness")?.as_f64()?)
        };
        let hue = palette_hue(raw_hue);
        let saturation = palette_unit(raw_saturation);
        let brightness = palette_unit(raw_brightness.unwrap_or(1.0));
        let canonical = version == 3
            && members.len() == 6
            && named == Some(harmony.as_str())
            && count == color_count(harmony)
            && raw_hue.to_bits() == hue.to_bits()
            && raw_saturation.to_bits() == saturation.to_bits()
            && raw_brightness.map(f64::to_bits) == Some(brightness.to_bits());
        out.push((
            space.clone(),
            Palette {
                hue,
                saturation,
                brightness,
                harmony,
                canonical,
            },
        ));
    }
    Some(out)
}

/// The Mac's `JSONDecoder` of `[SplitBookmarkExtraPane]` (`url`, optional
/// `title`; unknown keys ignored); `None` for text that does not decode.
pub fn decode_extra_panes(raw: &str) -> Option<Vec<(String, Option<String>)>> {
    use split_wire::json::{Value, parse};
    let Value::Array(items) = parse(raw)? else {
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(members) = item else {
            return None;
        };
        let mut url = None;
        let mut title = None;
        for (key, member) in members {
            match (key.as_str(), member) {
                ("url", Value::String(text)) => url = Some(text),
                ("url", _) => return None,
                ("title", Value::String(text)) => title = Some(text),
                ("title", Value::Null) => {}
                ("title", _) => return None,
                _ => {}
            }
        }
        out.push((url?, title));
    }
    Some(out)
}

/// The Mac's `JSONDecoder` of `[String]`; `None` for text that does not
/// decode.
pub fn decode_pane_guids(raw: &str) -> Option<Vec<String>> {
    use split_wire::json::{Value, parse};
    let Value::Array(items) = parse(raw)? else {
        return None;
    };
    items
        .into_iter()
        .map(|item| match item {
            Value::String(text) => Some(text),
            _ => None,
        })
        .collect()
}

/// A JSON string as the Mac's `JSONEncoder()` with its default options
/// writes it in a split column (`SplitPaneColumnCoding`): the wire form with
/// `/` escaped.
fn column_string(out: &mut String, text: &str) {
    let mut quoted = String::new();
    split_wire::json::string(&mut quoted, text);
    out.push_str(&quoted.replace('/', "\\/"));
}

/// The Mac's column text of extra panes: keys in declaration order (`url`,
/// then `title` when present).
pub fn encode_extra_panes(panes: &[(String, Option<String>)]) -> String {
    let mut out = String::from("[");
    for (index, (url, title)) in panes.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str("{\"url\":");
        column_string(&mut out, url);
        if let Some(title) = title {
            out.push_str(",\"title\":");
            column_string(&mut out, title);
        }
        out.push('}');
    }
    out.push(']');
    out
}

/// The Mac's column text of a member list.
pub fn encode_pane_guids(guids: &[String]) -> String {
    let mut out = String::from("[");
    for (index, guid) in guids.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        column_string(&mut out, guid);
    }
    out.push(']');
    out
}
