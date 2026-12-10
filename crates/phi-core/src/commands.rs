//! Typed local intent and stable receipt encoding. Execution belongs to the store.
use crate::bookmarks::{
    creation::{
        CreateBookmark, CreateFolder, CreateFolderWithBookmarks, ExtraPane, LocalAsset, UrlInput,
    },
    deletion::DeleteRequest,
    editing::{EditBookmark, Patch},
    movement::{MoveRequest, Parent},
};
use crate::ids::*;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SpaceRef {
    Default,
    Space(LocalSpaceId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmptyTitle {
    UseUrl,
    Preserve,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenameBookmark {
    pub id: LocalTabId,
    pub profile: LocalProfileId,
    pub space: SpaceRef,
    pub title: String,
    pub empty_title: EmptyTitle,
}

/// A validated local row projection. The store supplies it from the same owner
/// snapshot used to commit the plan; it is never an authorization capability.
pub struct RenameTarget<'a> {
    pub profile: &'a LocalProfileId,
    pub space: &'a SpaceRef,
    pub title: &'a str,
    pub url: &'a str,
    pub protected_root: bool,
}

impl RenameBookmark {
    pub fn plan(&self, target: RenameTarget<'_>) -> Result<Option<String>, Rejection> {
        if &self.profile != target.profile || &self.space != target.space {
            return Err(Rejection::WrongOwner);
        }
        if target.protected_root {
            return Err(Rejection::ProtectedRoot);
        }
        let title = if self.title.is_empty() && self.empty_title == EmptyTitle::UseUrl {
            target.url
        } else {
            &self.title
        };
        Ok((!crate::text::content_equal(title, target.title)).then(|| title.to_owned()))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateSpace {
    pub profile: LocalProfileId,
    pub name: String,
    pub color_hex: String,
    pub icon_name: String,
    /// Localized presentation text from the host; the root remains Core-owned.
    pub root_title: String,
    /// Native UI creation places the new Space directly after this one.
    /// `None`, or an anchor that cannot take part in the placement, appends.
    pub after: Option<LocalSpaceId>,
}

/// One native Profile of the host's enumeration: its local ID, display name
/// and whether the host keeps it on this device only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeProfileName {
    pub id: LocalProfileId,
    pub name: String,
    /// The host keeps this Profile on this device: it belongs to the device's
    /// agents rather than to the user, and neither it nor anything it owns
    /// enters the account (`docs/sync-design.md`, "Device-only Profiles").
    pub device_only: bool,
}

/// The first rows of a store that empty-account activation built: one Profile
/// row per listed native Profile, the owner's default bookmark root and the
/// default Space. The host supplies no GUID, date or stamp.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitializeAccount {
    /// The host's complete, successful enumeration of user-assignable native
    /// Profiles. A failed enumeration is never an empty list.
    pub profiles: Vec<NativeProfileName>,
    /// The Profile that owns the default Space.
    pub owner: LocalProfileId,
    /// Localized presentation text from the host; the root remains Core-owned.
    pub root_title: String,
    /// The host's current values of the ten ordinary preferences. They become
    /// the account's setting registers as derived seeds at stamp zero.
    pub preferences: crate::settings::CapturedPreferences,
}

impl InitializeAccount {
    /// Native constants of the first-launch default Space (Mac
    /// `LocalStore+Space.swift`; reference `compatibility/store/mac-first-launch.json`).
    pub const SPACE_ID: &'static str = "default-space";
    pub const SPACE_NAME: &'static str = "Default";
    pub const SPACE_COLOR_HEX: &'static str = "#3A6FF8";
    pub const SPACE_ICON_NAME: &'static str = "phi:phi-icon-view-grid-add";
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpaceTheme {
    FollowGlobal,
    /// The host resolves catalog/appearance color; Core owns the atomic write.
    Pinned {
        theme: String,
        resolved_color_hex: String,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetSpaceTheme {
    pub id: LocalSpaceId,
    pub theme: SpaceTheme,
    /// The host sets the theme by itself, not for a theme that the user
    /// chose: the Space's local linked palette is kept. When false, the
    /// command removes the palette, as a chosen theme replaces it.
    pub keep_palette: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditSpaceOpacity {
    pub id: LocalSpaceId,
    pub light: Patch<crate::numeric::FiniteReal>,
    pub dark: Patch<crate::numeric::FiniteReal>,
}

/// Local-only appearance overrides. Dark saturation writes both native roles.
/// While a linked palette exists, slider and saturation inputs edit the palette.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SpacePresentation {
    PureThemeSlider(crate::numeric::FiniteReal),
    OverlayLightSaturation(crate::numeric::FiniteReal),
    OverlayDarkSaturation(crate::numeric::FiniteReal),
    ThemePalette(ThemePalette),
    MacPalette(ThemePalette, String),
}

/// Mac `ThemePalette.Harmony`. The declaration order is the digest byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaletteHarmony {
    Single,
    Analogous,
    Complementary,
    SplitComplementary,
}

impl PaletteHarmony {
    pub const ALL: [Self; 4] = [
        Self::Single,
        Self::Analogous,
        Self::Complementary,
        Self::SplitComplementary,
    ];

    /// The native raw value, also the stored `palette.harmony` text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Analogous => "analogous",
            Self::Complementary => "complementary",
            Self::SplitComplementary => "splitComplementary",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|h| h.as_str() == value)
    }

    /// Native `Harmony(colorCount:)`, the decode fallback when the stored
    /// harmony is absent or unknown: clamp to 1...3; two means complementary.
    pub fn from_mac_color_count(count: i64) -> Self {
        match count.clamp(1, 3) {
            1 => Self::Single,
            2 => Self::Complementary,
            _ => Self::SplitComplementary,
        }
    }

    fn byte(self) -> u8 {
        self as u8
    }
}

/// A linked theme palette as requested. Planning normalizes it exactly like
/// native `ThemePalette.init`: see [`palette_hue`] and [`palette_unit`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThemePalette {
    pub hue: crate::numeric::FiniteReal,
    pub saturation: crate::numeric::FiniteReal,
    pub brightness: crate::numeric::FiniteReal,
    pub harmony: PaletteHarmony,
}

/// Native `ThemePalette.wrappedHue`: `v - floor(v)`, nonfinite becomes zero.
pub fn palette_hue(value: f64) -> f64 {
    if value.is_finite() {
        value - value.floor()
    } else {
        0.0
    }
}

/// Native `ThemePalette.unit`: clamp to 0...1 with positive zero, nonfinite
/// becomes zero.
pub fn palette_unit(value: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        value.min(1.0)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetSpacePresentation {
    pub id: LocalSpaceId,
    pub value: SpacePresentation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RebindSpace {
    pub id: LocalSpaceId,
    pub profile: LocalProfileId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EditSpace {
    pub id: LocalSpaceId,
    /// None preserves the existing field; an empty string is an explicit edit.
    pub name: Option<String>,
    pub color_hex: Option<String>,
    pub icon_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    RenameBookmark(RenameBookmark),
    MoveBookmarks(MoveRequest),
    MoveBookmarkSelection(crate::bookmarks::selection::Request),
    DeleteBookmarks(DeleteRequest),
    CreateFolder(CreateFolder),
    CreateBookmark(CreateBookmark),
    /// A folder and its bookmarks in one transaction (M5, 2026-11-17).
    CreateFolderWithBookmarks(CreateFolderWithBookmarks),
    /// Bookmarks become Pins in one transaction (M5, 2026-11-17).
    ConvertBookmarksToPins(crate::pins::conversion::BookmarksToPins),
    /// A Pin unit becomes a bookmark in one transaction (M5, 2026-11-17).
    ConvertPinToBookmark(crate::pins::conversion::PinToBookmark),
    /// A copy of bookmark rows in one transaction (M5, 2026-11-17).
    CloneBookmarks(crate::bookmarks::cloning::CloneBookmarks),
    /// A chunk of a browser's imported bookmarks in one transaction (M5,
    /// 2026-11-17).
    ImportBookmarks(crate::bookmarks::import::ImportBookmarks),
    /// Another browser's pinned entries, one copy for each listed owner, in
    /// one transaction (M5, 2026-11-17).
    ImportPins(crate::pins::import::ImportPins),
    EditBookmark(EditBookmark),
    EditRules(crate::rules::Request),
    EditSetting {
        key: crate::settings::Key,
        value: crate::wire::Scalar,
    },
    EditPin(crate::pins::Edit),
    CreatePins(crate::pins::Create),
    DeletePin(crate::pins::Delete),
    TransferPin(crate::pins::TransferRequest),
    SetPinSplit(crate::pins::SetPinSplit),
    ChangePinScope(crate::pins::scope::ChangeScope),
    CancelPinScope(crate::pins::scope::CancelScope),
    ApplyPinScope(crate::pins::scope::ApplyScope),
    RecordPinRepairDecision(crate::pin_identity::resolution::Decision),
    ApplyPinRepair(crate::pin_identity::resolution::Apply),
    SetDefaultSpace(LocalSpaceId),
    EditSpace(EditSpace),
    CreateSpace(CreateSpace),
    RebindSpace(RebindSpace),
    /// Complete visible persistent strip, excluding runtime Incognito.
    ReorderSpaces(Vec<LocalSpaceId>),
    SetSpaceTheme(SetSpaceTheme),
    EditSpaceOpacity(EditSpaceOpacity),
    SetSpacePresentation(SetSpacePresentation),
    InitializeAccount(InitializeAccount),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub operation: OperationId,
    pub store: StoreId,
    pub expected_revision: Option<StoreRevision>,
    pub command: Command,
}

impl Request {
    /// Operation UUID is the lookup key, not part of its content digest. Runtime
    /// nonce, queue ticket, clock and generated effects are deliberately absent.
    pub fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"phi-command-v1\0");
        hash.update(self.store.as_bytes());
        hash.update(
            match self.command {
                Command::RenameBookmark(_) => 1_u32,
                Command::MoveBookmarks(_) => 2_u32,
                Command::DeleteBookmarks(_) => 3_u32,
                Command::CreateFolder(_) => 4_u32,
                Command::CreateBookmark(_) => 5_u32,
                Command::EditBookmark(_) => 6_u32,
                Command::EditRules(_) => 7_u32,
                Command::EditSetting { .. } => 8_u32,
                Command::EditPin(_) => 9_u32,
                Command::CreatePins(_) => 10_u32,
                Command::DeletePin(_) => 11_u32,
                Command::TransferPin(_) => 12_u32,
                Command::SetPinSplit(_) => 13_u32,
                Command::RecordPinRepairDecision(_) => 14_u32,
                Command::ApplyPinRepair(_) => 15_u32,
                Command::SetDefaultSpace(_) => 16_u32,
                Command::EditSpace(_) => 17_u32,
                Command::CreateSpace(_) => 18_u32,
                Command::RebindSpace(_) => 19_u32,
                Command::ReorderSpaces(_) => 20_u32,
                Command::SetSpaceTheme(_) => 21_u32,
                Command::EditSpaceOpacity(_) => 22_u32,
                Command::SetSpacePresentation(_) => 23_u32,
                Command::MoveBookmarkSelection(_) => 24_u32,
                Command::ChangePinScope(_) => 25_u32,
                Command::CancelPinScope(_) => 26_u32,
                Command::ApplyPinScope(_) => 27_u32,
                Command::InitializeAccount(_) => 28_u32,
                Command::CreateFolderWithBookmarks(_) => 29_u32,
                Command::ConvertBookmarksToPins(_) => 30_u32,
                Command::ConvertPinToBookmark(_) => 31_u32,
                Command::CloneBookmarks(_) => 32_u32,
                Command::ImportBookmarks(_) => 33_u32,
                Command::ImportPins(_) => 34_u32,
            }
            .to_be_bytes(),
        );
        match self.expected_revision {
            Some(revision) => {
                hash.update([1]);
                hash.update(revision.get().to_be_bytes());
            }
            None => hash.update([0]),
        }
        fn string(hash: &mut Sha256, value: &str) {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value.as_bytes());
        }
        fn scalar(hash: &mut Sha256, value: &crate::wire::Scalar) {
            match value {
                crate::wire::Scalar::Bool(value) => hash.update([0, u8::from(*value)]),
                crate::wire::Scalar::Int(value) => {
                    hash.update([1]);
                    hash.update(value.to_be_bytes());
                }
                crate::wire::Scalar::String(value) => {
                    hash.update([2]);
                    string(hash, value);
                }
            }
        }
        fn space(hash: &mut Sha256, space: &SpaceRef) {
            match space {
                SpaceRef::Default => hash.update([0]),
                SpaceRef::Space(id) => {
                    hash.update([1]);
                    string(hash, id.as_str());
                }
            }
        }
        fn optional_string(hash: &mut Sha256, value: Option<&str>) {
            hash.update([u8::from(value.is_some())]);
            if let Some(value) = value {
                string(hash, value);
            }
        }
        fn pin_owner(hash: &mut Sha256, owner: &crate::pins::Owner) {
            match owner {
                crate::pins::Owner::App => hash.update([0]),
                crate::pins::Owner::Profile(profile) => {
                    hash.update([1]);
                    string(hash, profile.as_str());
                }
                crate::pins::Owner::Space {
                    profile,
                    space: target,
                } => {
                    hash.update([2]);
                    string(hash, profile.as_str());
                    space(hash, target);
                }
            }
        }
        fn url(hash: &mut Sha256, value: &UrlInput) {
            let (tag, raw) = match value {
                UrlInput::UserText(raw) => (0, raw),
                UrlInput::Serialized(raw) => (1, raw),
            };
            hash.update([tag]);
            string(hash, raw);
        }
        fn extra_panes(hash: &mut Sha256, panes: &[ExtraPane]) {
            hash.update((panes.len() as u64).to_be_bytes());
            for pane in panes {
                url(hash, &pane.url);
                optional_string(hash, pane.title.as_deref());
            }
        }
        fn encode_asset(hash: &mut Sha256, asset: &LocalAsset) {
            let bytes = match asset {
                LocalAsset::Encoded(bytes) => {
                    hash.update([0]);
                    bytes
                }
                LocalAsset::Bgra {
                    bytes,
                    width,
                    height,
                } => {
                    hash.update([1]);
                    hash.update(width.to_be_bytes());
                    hash.update(height.to_be_bytes());
                    bytes
                }
            };
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        }
        fn patch<T>(hash: &mut Sha256, value: &Patch<T>, encode: impl FnOnce(&mut Sha256, &T)) {
            match value {
                Patch::Keep => hash.update([0]),
                Patch::Clear => hash.update([1]),
                Patch::Set(value) => {
                    hash.update([2]);
                    encode(hash, value);
                }
            }
        }
        match &self.command {
            Command::ChangePinScope(c) => {
                hash.update([
                    crate::pins::scope::scope_number(c.source),
                    crate::pins::scope::scope_number(c.target),
                ]);
                hash.update(c.generation.get().to_be_bytes());
                for preferred in [
                    c.preferred_profile.as_ref().map(LocalProfileId::as_str),
                    c.preferred_space.as_ref().map(LocalSpaceId::as_str),
                ] {
                    hash.update([u8::from(preferred.is_some())]);
                    if let Some(value) = preferred {
                        string(&mut hash, value);
                    }
                }
            }
            Command::ApplyPinScope(c) => {
                hash.update(c.transition.as_bytes());
                hash.update(c.desired_revision.get().to_be_bytes());
            }
            Command::CancelPinScope(c) => {
                hash.update(c.transition.as_bytes());
                hash.update(c.desired_revision.get().to_be_bytes());
            }
            Command::SetSpacePresentation(c) => {
                string(&mut hash, c.id.as_str());
                let (tag, values, harmony) = match c.value {
                    SpacePresentation::PureThemeSlider(value) => (0, vec![value], None),
                    SpacePresentation::OverlayLightSaturation(value) => (1, vec![value], None),
                    SpacePresentation::OverlayDarkSaturation(value) => (2, vec![value], None),
                    SpacePresentation::ThemePalette(p) => (
                        3,
                        vec![p.hue, p.saturation, p.brightness],
                        Some(p.harmony.byte()),
                    ),
                    SpacePresentation::MacPalette(p, _) => (
                        4,
                        vec![p.hue, p.saturation, p.brightness],
                        Some(p.harmony.byte()),
                    ),
                };
                hash.update([tag]);
                for value in values {
                    hash.update(value.get().to_bits().to_be_bytes());
                }
                if let Some(harmony) = harmony {
                    hash.update([harmony]);
                }
                if let SpacePresentation::MacPalette(_, json) = &c.value {
                    string(&mut hash, json);
                }
            }
            Command::EditSpaceOpacity(c) => {
                string(&mut hash, c.id.as_str());
                for value in [&c.light, &c.dark] {
                    patch(&mut hash, value, |hash, value| {
                        hash.update(value.get().to_bits().to_be_bytes())
                    });
                }
            }
            Command::SetSpaceTheme(c) => {
                string(&mut hash, c.id.as_str());
                match &c.theme {
                    SpaceTheme::FollowGlobal => hash.update([0]),
                    SpaceTheme::Pinned {
                        theme,
                        resolved_color_hex,
                    } => {
                        hash.update([1]);
                        string(&mut hash, theme);
                        string(&mut hash, resolved_color_hex);
                    }
                }
                // ABI 1.66: the flag is a trailing extension, hashed only
                // when set, so the digests of commands without it are unchanged.
                if c.keep_palette {
                    hash.update([1]);
                }
            }
            Command::ReorderSpaces(ids) => {
                hash.update((ids.len() as u64).to_be_bytes());
                for id in ids {
                    string(&mut hash, id.as_str());
                }
            }
            Command::RebindSpace(command) => {
                string(&mut hash, command.id.as_str());
                string(&mut hash, command.profile.as_str());
            }
            Command::InitializeAccount(command) => {
                hash.update((command.profiles.len() as u64).to_be_bytes());
                for profile in &command.profiles {
                    string(&mut hash, profile.id.as_str());
                    string(&mut hash, &profile.name);
                }
                string(&mut hash, command.owner.as_str());
                string(&mut hash, &command.root_title);
                for (key, value) in command.preferences.values() {
                    string(&mut hash, key.as_str());
                    scalar(&mut hash, value);
                }
                // Device-only marks add bytes only when a Profile has one, so
                // the digests of lists without them are unchanged.
                let marked: Vec<_> = command
                    .profiles
                    .iter()
                    .filter(|profile| profile.device_only)
                    .collect();
                if !marked.is_empty() {
                    string(&mut hash, "device-only");
                    hash.update((marked.len() as u64).to_be_bytes());
                    for profile in marked {
                        string(&mut hash, profile.id.as_str());
                    }
                }
            }
            Command::CreateSpace(command) => {
                for value in [
                    command.profile.as_str(),
                    &command.name,
                    &command.color_hex,
                    &command.icon_name,
                    &command.root_title,
                ] {
                    string(&mut hash, value);
                }
                // Absent anchors add no bytes, so pre-anchor digests are unchanged.
                if let Some(after) = &command.after {
                    hash.update([1]);
                    string(&mut hash, after.as_str());
                }
            }
            Command::EditSpace(command) => {
                string(&mut hash, command.id.as_str());
                optional_string(&mut hash, command.name.as_deref());
                optional_string(&mut hash, command.color_hex.as_deref());
                optional_string(&mut hash, command.icon_name.as_deref());
            }
            Command::ApplyPinRepair(apply) => {
                hash.update(apply.case.as_bytes());
                hash.update(apply.evidence_digest);
                hash.update(apply.decision.as_bytes());
                hash.update(apply.generation.get().to_be_bytes());
            }
            Command::RecordPinRepairDecision(decision) => {
                let bytes = decision.encode();
                hash.update((bytes.len() as u64).to_be_bytes());
                hash.update(bytes);
            }
            Command::SetPinSplit(command) => {
                string(&mut hash, command.id.as_str());
                pin_owner(&mut hash, &command.owner);
                hash.update(command.scope_generation.get().to_be_bytes());
                optional_string(&mut hash, command.partner.as_ref().map(LocalTabId::as_str));
                patch(&mut hash, &command.layout, |h, s| string(h, s));
                // Wider splits (M5): a trailing extension only when present,
                // so a solo or pair request keeps its ABI 1.33 digest.
                if !command.panes.is_empty() {
                    hash.update([1]);
                    hash.update((command.panes.len() as u64).to_be_bytes());
                    for pane in &command.panes {
                        string(&mut hash, pane.as_str());
                    }
                }
            }
            Command::TransferPin(request) => {
                let command = &request.transfer;
                string(&mut hash, command.id.as_str());
                pin_owner(&mut hash, &command.source);
                pin_owner(&mut hash, &command.target);
                hash.update(request.scope_generation.get().to_be_bytes());
                optional_string(
                    &mut hash,
                    command.partner_hint.as_ref().map(LocalTabId::as_str),
                );
                hash.update(command.index.to_be_bytes());
                hash.update([u8::from(command.index_includes_source)]);
            }
            Command::DeletePin(command) => {
                string(&mut hash, command.id.as_str());
                pin_owner(&mut hash, &command.owner);
                hash.update(command.scope_generation.get().to_be_bytes());
                // Wider splits (M5): the flag is a trailing extension, hashed
                // only when set.
                if command.only_this_pane {
                    hash.update([1]);
                }
            }
            Command::ConvertBookmarksToPins(command) => {
                hash.update((command.bookmarks.len() as u64).to_be_bytes());
                for bookmark in &command.bookmarks {
                    string(&mut hash, bookmark.id.as_str());
                    hash.update([u8::from(bookmark.split)]);
                }
                string(&mut hash, command.source.profile.as_str());
                space(&mut hash, &command.source.space);
                pin_owner(&mut hash, &command.target);
                hash.update(command.scope_generation.get().to_be_bytes());
                hash.update([u8::from(command.index.is_some())]);
                if let Some(index) = command.index {
                    hash.update(index.to_be_bytes());
                }
                // Wider splits (M5): a trailing extension with every
                // bookmark's stated panes after the second, only when one
                // states any, so other requests keep their ABI 1.33 digest.
                if command.bookmarks.iter().any(|b| b.extra_panes != 0) {
                    hash.update([1]);
                    for bookmark in &command.bookmarks {
                        hash.update([bookmark.extra_panes]);
                    }
                }
            }
            Command::CloneBookmarks(command) => {
                hash.update((command.rows.len() as u64).to_be_bytes());
                for row in &command.rows {
                    string(&mut hash, row.id.as_str());
                    hash.update([u8::from(row.whole)]);
                }
                string(&mut hash, command.source.profile.as_str());
                space(&mut hash, &command.source.space);
                string(&mut hash, command.destination.owner.profile.as_str());
                space(&mut hash, &command.destination.owner.space);
                match &command.destination.parent {
                    Parent::UseRoot => hash.update([0]),
                    Parent::Explicit(id) => {
                        hash.update([1]);
                        string(&mut hash, id.as_str());
                    }
                }
                hash.update([u8::from(command.index.is_some())]);
                if let Some(index) = command.index {
                    hash.update(index.to_be_bytes());
                }
            }
            Command::ImportBookmarks(command) => {
                use crate::bookmarks::import::ImportedMembers;
                hash.update((command.rows.len() as u64).to_be_bytes());
                for row in &command.rows {
                    match row.parent {
                        None => hash.update([0]),
                        Some(parent) => {
                            hash.update([1]);
                            hash.update(parent.to_be_bytes());
                        }
                    }
                    match &row.members {
                        ImportedMembers::Folder { title } => {
                            hash.update([0]);
                            string(&mut hash, title);
                        }
                        ImportedMembers::Bookmark(bookmark) => {
                            hash.update([1]);
                            url(&mut hash, &bookmark.url);
                            optional_string(&mut hash, bookmark.title.as_deref());
                            hash.update([match bookmark.empty_title {
                                EmptyTitle::UseUrl => 0,
                                EmptyTitle::Preserve => 1,
                            }]);
                            hash.update([u8::from(bookmark.secondary.is_some())]);
                            if let Some(secondary) = &bookmark.secondary {
                                url(&mut hash, &secondary.url);
                                optional_string(&mut hash, secondary.title.as_deref());
                                optional_string(&mut hash, secondary.layout.as_deref());
                            }
                        }
                    }
                    hash.update(row.source.to_be_bytes());
                }
                string(&mut hash, command.destination.owner.profile.as_str());
                space(&mut hash, &command.destination.owner.space);
                match &command.destination.parent {
                    Parent::UseRoot => hash.update([0]),
                    Parent::Explicit(id) => {
                        hash.update([1]);
                        string(&mut hash, id.as_str());
                    }
                }
                hash.update([u8::from(command.index.is_some())]);
                if let Some(index) = command.index {
                    hash.update(index.to_be_bytes());
                }
            }
            Command::ConvertPinToBookmark(command) => {
                string(&mut hash, command.pin.as_str());
                pin_owner(&mut hash, &command.owner);
                hash.update(command.scope_generation.get().to_be_bytes());
                string(&mut hash, command.destination.owner.profile.as_str());
                space(&mut hash, &command.destination.owner.space);
                match &command.destination.parent {
                    Parent::UseRoot => hash.update([0]),
                    Parent::Explicit(id) => {
                        hash.update([1]);
                        string(&mut hash, id.as_str());
                    }
                }
                hash.update([u8::from(command.index.is_some())]);
                if let Some(index) = command.index {
                    hash.update(index.to_be_bytes());
                }
            }
            Command::ImportPins(command) => {
                hash.update((command.entries.len() as u64).to_be_bytes());
                for entry in &command.entries {
                    string(&mut hash, &entry.title);
                    url(&mut hash, &entry.url);
                    hash.update([u8::from(entry.second.is_some())]);
                    if let Some(second) = &entry.second {
                        string(&mut hash, &second.title);
                        url(&mut hash, &second.url);
                    }
                    optional_string(&mut hash, entry.layout.as_deref());
                }
                hash.update((command.owners.len() as u64).to_be_bytes());
                for owner in &command.owners {
                    pin_owner(&mut hash, &owner.owner);
                    hash.update(owner.scope_generation.get().to_be_bytes());
                    hash.update([u8::from(owner.index.is_some())]);
                    if let Some(index) = owner.index {
                        hash.update(index.to_be_bytes());
                    }
                }
            }
            Command::CreatePins(command) => {
                pin_owner(&mut hash, &command.owner);
                hash.update(command.scope_generation.get().to_be_bytes());
                hash.update([u8::from(command.index.is_some())]);
                if let Some(index) = command.index {
                    hash.update(index.to_be_bytes());
                }
                hash.update((command.entries.len() as u64).to_be_bytes());
                for entry in &command.entries {
                    string(&mut hash, &entry.title);
                    url(&mut hash, &entry.url);
                    hash.update([u8::from(entry.partner.is_some())]);
                    if let Some(partner) = entry.partner {
                        hash.update((partner as u64).to_be_bytes());
                    }
                    optional_string(&mut hash, entry.layout.as_deref());
                }
                // Wider splits (M5): one trailing extension listing every
                // entry with panes, only when there is one.
                let wide: Vec<_> = command
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| !entry.panes.is_empty())
                    .collect();
                if !wide.is_empty() {
                    hash.update([1]);
                    hash.update((wide.len() as u64).to_be_bytes());
                    for (index, entry) in wide {
                        hash.update((index as u64).to_be_bytes());
                        hash.update((entry.panes.len() as u64).to_be_bytes());
                        for pane in &entry.panes {
                            hash.update((*pane as u64).to_be_bytes());
                        }
                    }
                }
            }
            Command::EditPin(command) => {
                string(&mut hash, command.id.as_str());
                pin_owner(&mut hash, &command.owner);
                hash.update(command.scope_generation.get().to_be_bytes());
                optional_string(&mut hash, command.title.as_deref());
                hash.update([u8::from(command.url.is_some())]);
                if let Some(value) = &command.url {
                    url(&mut hash, value);
                }
            }
            Command::SetDefaultSpace(local) => string(&mut hash, local.as_str()),
            Command::EditSetting { key, value } => {
                string(&mut hash, key.as_str());
                scalar(&mut hash, value);
            }
            Command::EditRules(command) => {
                fn target(hash: &mut Sha256, target: &crate::rules::Target) {
                    match target {
                        crate::rules::Target::Default => hash.update([0]),
                        crate::rules::Target::Space(id) => {
                            hash.update([1]);
                            string(hash, id.as_str());
                        }
                        crate::rules::Target::Kiosk => hash.update([2]),
                        crate::rules::Target::Incognito => hash.update([3]),
                    }
                }
                fn content(hash: &mut Sha256, value: &crate::rules::Content) {
                    string(hash, &value.host);
                    optional_string(hash, value.path.as_deref());
                    hash.update([u8::from(value.ask)]);
                }
                fn index(hash: &mut Sha256, value: Option<i64>) {
                    hash.update([u8::from(value.is_some())]);
                    if let Some(value) = value {
                        hash.update(value.to_be_bytes());
                    }
                }
                hash.update((command.edits.len() as u64).to_be_bytes());
                for edit in &command.edits {
                    string(&mut hash, edit.id.as_str());
                    hash.update([u8::from(edit.content.is_some())]);
                    if let Some(value) = &edit.content {
                        content(&mut hash, value);
                    }
                    hash.update([u8::from(edit.target.is_some())]);
                    if let Some(value) = &edit.target {
                        target(&mut hash, value);
                    }
                    index(&mut hash, edit.index);
                }
                hash.update((command.creates.len() as u64).to_be_bytes());
                for create in &command.creates {
                    content(&mut hash, &create.content);
                    target(&mut hash, &create.target);
                    index(&mut hash, create.index);
                }
                hash.update((command.deletes.len() as u64).to_be_bytes());
                for id in &command.deletes {
                    string(&mut hash, id.as_str());
                }
            }
            Command::EditBookmark(command) => {
                string(&mut hash, command.id.as_str());
                string(&mut hash, command.owner.profile.as_str());
                space(&mut hash, &command.owner.space);
                optional_string(&mut hash, command.title.as_deref());
                hash.update([u8::from(command.url.is_some())]);
                if let Some(value) = &command.url {
                    url(&mut hash, value);
                }
                hash.update([match command.empty_title {
                    EmptyTitle::UseUrl => 0,
                    EmptyTitle::Preserve => 1,
                }]);
                patch(&mut hash, &command.secondary_url, url);
                patch(&mut hash, &command.secondary_title, |h, s| string(h, s));
                patch(&mut hash, &command.layout, |h, s| string(h, s));
                optional_string(&mut hash, command.icon.as_deref());
                for value in &command.assets {
                    patch(&mut hash, value, encode_asset);
                }
                // Wider splits (M5): the panes 3 and 4 patch is a trailing
                // extension, hashed only when it is not `Keep`.
                if !matches!(command.extra_panes, Patch::Keep) {
                    hash.update([1]);
                    patch(&mut hash, &command.extra_panes, |h, panes| {
                        extra_panes(h, panes)
                    });
                }
            }
            Command::CreateBookmark(command) => {
                url(&mut hash, &command.url);
                optional_string(&mut hash, command.title.as_deref());
                hash.update([match command.empty_title {
                    EmptyTitle::UseUrl => 0,
                    EmptyTitle::Preserve => 1,
                }]);
                hash.update([u8::from(command.secondary.is_some())]);
                if let Some(secondary) = &command.secondary {
                    url(&mut hash, &secondary.url);
                    optional_string(&mut hash, secondary.title.as_deref());
                    optional_string(&mut hash, secondary.layout.as_deref());
                }
                for asset in &command.assets {
                    hash.update([u8::from(asset.is_some())]);
                    if let Some(value) = asset {
                        encode_asset(&mut hash, value);
                    }
                }
                string(&mut hash, command.destination.owner.profile.as_str());
                space(&mut hash, &command.destination.owner.space);
                match &command.destination.parent {
                    Parent::UseRoot => hash.update([0]),
                    Parent::Explicit(id) => {
                        hash.update([1]);
                        string(&mut hash, id.as_str());
                    }
                }
                match command.index {
                    None => hash.update([0]),
                    Some(index) => {
                        hash.update([1]);
                        hash.update(index.to_be_bytes());
                    }
                }
                // Wider splits (M5): panes 3 and 4 are a trailing extension,
                // hashed only when there are any.
                if !command.extra_panes.is_empty() {
                    hash.update([1]);
                    extra_panes(&mut hash, &command.extra_panes);
                }
            }
            Command::RenameBookmark(command) => {
                string(&mut hash, command.id.as_str());
                string(&mut hash, command.profile.as_str());
                space(&mut hash, &command.space);
                string(&mut hash, &command.title);
                hash.update([match command.empty_title {
                    EmptyTitle::UseUrl => 0,
                    EmptyTitle::Preserve => 1,
                }]);
            }
            Command::CreateFolderWithBookmarks(command) => {
                let folder = &command.folder;
                string(&mut hash, &folder.title);
                string(&mut hash, folder.destination.owner.profile.as_str());
                space(&mut hash, &folder.destination.owner.space);
                match &folder.destination.parent {
                    Parent::UseRoot => hash.update([0]),
                    Parent::Explicit(id) => {
                        hash.update([1]);
                        string(&mut hash, id.as_str());
                    }
                }
                match folder.index {
                    None => hash.update([0]),
                    Some(index) => {
                        hash.update([1]);
                        hash.update(index.to_be_bytes());
                    }
                }
                hash.update((command.bookmarks.len() as u64).to_be_bytes());
                for bookmark in &command.bookmarks {
                    url(&mut hash, &bookmark.url);
                    optional_string(&mut hash, bookmark.title.as_deref());
                    hash.update([match bookmark.empty_title {
                        EmptyTitle::UseUrl => 0,
                        EmptyTitle::Preserve => 1,
                    }]);
                    hash.update([u8::from(bookmark.secondary.is_some())]);
                    if let Some(secondary) = &bookmark.secondary {
                        url(&mut hash, &secondary.url);
                        optional_string(&mut hash, secondary.title.as_deref());
                        optional_string(&mut hash, secondary.layout.as_deref());
                    }
                    for asset in &bookmark.assets {
                        hash.update([u8::from(asset.is_some())]);
                        if let Some(value) = asset {
                            encode_asset(&mut hash, value);
                        }
                    }
                }
                // Wider splits (M5): one trailing extension listing every
                // bookmark with panes 3 and 4 (its position, then its panes),
                // only when there is one.
                let wide: Vec<_> = command
                    .bookmarks
                    .iter()
                    .enumerate()
                    .filter(|(_, bookmark)| !bookmark.extra_panes.is_empty())
                    .collect();
                if !wide.is_empty() {
                    hash.update([1]);
                    hash.update((wide.len() as u64).to_be_bytes());
                    for (index, bookmark) in wide {
                        hash.update((index as u64).to_be_bytes());
                        extra_panes(&mut hash, &bookmark.extra_panes);
                    }
                }
            }
            Command::CreateFolder(command) => {
                string(&mut hash, &command.title);
                string(&mut hash, command.destination.owner.profile.as_str());
                space(&mut hash, &command.destination.owner.space);
                match &command.destination.parent {
                    Parent::UseRoot => hash.update([0]),
                    Parent::Explicit(id) => {
                        hash.update([1]);
                        string(&mut hash, id.as_str());
                    }
                }
                match command.index {
                    None => hash.update([0]),
                    Some(index) => {
                        hash.update([1]);
                        hash.update(index.to_be_bytes());
                    }
                }
            }
            Command::DeleteBookmarks(command) => {
                hash.update((command.selection.items().len() as u64).to_be_bytes());
                for id in command.selection.items() {
                    string(&mut hash, id.as_str());
                }
                string(&mut hash, command.owner.profile.as_str());
                space(&mut hash, &command.owner.space);
            }
            Command::MoveBookmarkSelection(command) => {
                hash.update([match command.gesture {
                    crate::bookmarks::selection::Gesture::Selection => 0,
                    crate::bookmarks::selection::Gesture::SpaceBatch => 1,
                }]);
                hash.update((command.selection.len() as u64).to_be_bytes());
                for id in &command.selection {
                    string(&mut hash, id.as_str());
                }
                string(&mut hash, command.source_profile.as_str());
                match &command.source_space {
                    None => hash.update([0]),
                    Some(value) => {
                        hash.update([1]);
                        space(&mut hash, value);
                    }
                }
                string(&mut hash, command.destination.owner.profile.as_str());
                space(&mut hash, &command.destination.owner.space);
                match &command.destination.parent {
                    Parent::UseRoot => hash.update([0]),
                    Parent::Explicit(id) => {
                        hash.update([1]);
                        string(&mut hash, id.as_str());
                    }
                }
                match command.index {
                    None => hash.update([0]),
                    Some(index) => {
                        hash.update([1]);
                        hash.update(index.to_be_bytes());
                    }
                }
            }
            Command::MoveBookmarks(command) => {
                hash.update((command.selection.items().len() as u64).to_be_bytes());
                for id in command.selection.items() {
                    string(&mut hash, id.as_str());
                }
                for owner in [&command.source, &command.destination.owner] {
                    string(&mut hash, owner.profile.as_str());
                    space(&mut hash, &owner.space);
                }
                match &command.destination.parent {
                    Parent::UseRoot => hash.update([0]),
                    Parent::Explicit(id) => {
                        hash.update([1]);
                        string(&mut hash, id.as_str());
                    }
                }
                match command.index {
                    None => hash.update([0]),
                    Some(index) => {
                        hash.update([1]);
                        hash.update(index.to_be_bytes());
                    }
                }
            }
        }
        hash.finalize().into()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Rejection {
    StaleRevision = 1,
    NotFound = 2,
    WrongOwner = 3,
    ProtectedRoot = 4,
    InvalidState = 5,
    InvalidParent = 6,
    InvalidTree = 7,
    WouldCycle = 8,
    InvalidRank = 9,
    UnavailableOwner = 10,
    InvalidUrl = 11,
    InvalidAsset = 12,
    InvalidSetting = 13,
    StaleScope = 14,
    PinIdentityRepairRequired(OperationId) = 15,
    StaleRepairEvidence = 16,
    InvalidRepairDecision = 17,
    RepairDecisionAlreadyRecorded = 18,
    RepairDecisionRequired = 19,
    RepairApplicationBlocked = 20,
    RepairAlreadyResolved = 21,
    ScopeApplicationBlocked = 22,
}

impl Rejection {
    fn code(self) -> u16 {
        match self {
            Self::StaleRevision => 1,
            Self::NotFound => 2,
            Self::WrongOwner => 3,
            Self::ProtectedRoot => 4,
            Self::InvalidState => 5,
            Self::InvalidParent => 6,
            Self::InvalidTree => 7,
            Self::WouldCycle => 8,
            Self::InvalidRank => 9,
            Self::UnavailableOwner => 10,
            Self::InvalidUrl => 11,
            Self::InvalidAsset => 12,
            Self::InvalidSetting => 13,
            Self::StaleScope => 14,
            Self::PinIdentityRepairRequired(_) => 15,
            Self::StaleRepairEvidence => 16,
            Self::InvalidRepairDecision => 17,
            Self::RepairDecisionAlreadyRecorded => 18,
            Self::RepairDecisionRequired => 19,
            Self::RepairApplicationBlocked => 20,
            Self::RepairAlreadyResolved => 21,
            Self::ScopeApplicationBlocked => 22,
        }
    }
}

/// The local IDs that an accepted request creates, where the request alone
/// fixes them. Each ID is derived from the store, the operation and a position
/// (`crate::ids`). The Store commits exactly these IDs or rejects the command,
/// so a host can name the new objects before the answer arrives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlannedIds {
    /// Nothing is created, the answer does not name what is created (the
    /// first rows of an account), or what is created depends on the store (a
    /// Pin transfer to another owner).
    None,
    /// `CreateSpace`: the Space and its bookmark root. A contract since ABI
    /// 1.33: both are a function of the request's store and operation only,
    /// whatever the command's other members and the expected revision, so a
    /// host may plan them before it knows the content. The command's digest
    /// still covers the content, so a repeat of the operation with other
    /// content is refused and one operation creates at most one Space.
    Space { id: LocalSpaceId, root: LocalTabId },
    /// `CreateFolder`, `CreateBookmark` and `CreatePins`: one row for each
    /// created object, in the command's order. `CreateFolderWithBookmarks`:
    /// the folder, then each bookmark in the command's order.
    /// `ConvertBookmarksToPins`: the Pins in the bookmarks' order, each
    /// bookmark's panes in pane order (primary, second, then panes 3 and 4 as
    /// stated). `ConvertPinToBookmark`: the bookmark.
    /// `CloneBookmarks`: one copy for each listed row, in the list's order.
    /// `ImportBookmarks`: one row for each listed row, in the list's order,
    /// also for a bookmark that the chunk skips (its ID is never used).
    /// `ImportPins`: for each entry, for each owner, the first page and, when
    /// the entry has one, the second, also for a skipped entry and a dropped
    /// page (their IDs are never used).
    Rows(Vec<LocalTabId>),
    /// `EditRules` with creations: one rule for each, in the command's order.
    Rules(Vec<LocalRuleId>),
}

impl Request {
    /// What `Outcome::SpaceCreated`, `Created` or `RulesCreated` names when
    /// the Store accepts this request. Every command is listed, so a new
    /// command needs a decision here.
    pub fn planned_ids(&self) -> PlannedIds {
        let row = |ordinal: u64| generate_local_tab_id(self.store, self.operation, ordinal);
        match &self.command {
            Command::CreateSpace(_) => PlannedIds::Space {
                id: generate_local_space_id(self.store, self.operation, 0),
                root: row(0),
            },
            Command::CreateFolder(_) | Command::CreateBookmark(_) => {
                PlannedIds::Rows(vec![row(0)])
            }
            Command::CreatePins(command) => {
                PlannedIds::Rows((0..command.entries.len() as u64).map(row).collect())
            }
            Command::CreateFolderWithBookmarks(command) => {
                PlannedIds::Rows((0..=command.bookmarks.len() as u64).map(row).collect())
            }
            Command::ConvertBookmarksToPins(command) => {
                PlannedIds::Rows((0..command.pin_count() as u64).map(row).collect())
            }
            Command::ConvertPinToBookmark(_) => PlannedIds::Rows(vec![row(0)]),
            Command::CloneBookmarks(command) => {
                PlannedIds::Rows((0..command.rows.len() as u64).map(row).collect())
            }
            Command::ImportBookmarks(command) => {
                PlannedIds::Rows((0..command.rows.len() as u64).map(row).collect())
            }
            Command::ImportPins(command) => {
                PlannedIds::Rows(command.planned(self.store, self.operation))
            }
            Command::EditRules(command) if !command.creates.is_empty() => PlannedIds::Rules(
                (0..command.creates.len() as u64)
                    .map(|ordinal| generate_rule_ids(self.store, self.operation, ordinal).0)
                    .collect(),
            ),
            Command::EditRules(_)
            // The rows of a transfer to another owner follow the unit that
            // the store finds: the Pin alone, the Pin with its partner, or
            // every member of its split of three or four panes. `Created`
            // names the copies in the source unit's grid order (index, then
            // local ID).
            | Command::TransferPin(_)
            // The answer is `Changed`; a host reads the rows from the families.
            | Command::InitializeAccount(_)
            | Command::RenameBookmark(_)
            | Command::MoveBookmarks(_)
            | Command::MoveBookmarkSelection(_)
            | Command::DeleteBookmarks(_)
            | Command::EditBookmark(_)
            | Command::EditSetting { .. }
            | Command::EditPin(_)
            | Command::DeletePin(_)
            | Command::SetPinSplit(_)
            | Command::ChangePinScope(_)
            | Command::CancelPinScope(_)
            | Command::ApplyPinScope(_)
            | Command::RecordPinRepairDecision(_)
            | Command::ApplyPinRepair(_)
            | Command::SetDefaultSpace(_)
            | Command::EditSpace(_)
            | Command::RebindSpace(_)
            | Command::ReorderSpaces(_)
            | Command::SetSpaceTheme(_)
            | Command::EditSpaceOpacity(_)
            | Command::SetSpacePresentation(_) => PlannedIds::None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The desired choice is durable; actual row conversion is still pending.
    PinScopeRequested {
        revision: StoreRevision,
        intent: crate::pins::scope::ChangeScope,
    },
    SpaceCreated {
        revision: StoreRevision,
        id: LocalSpaceId,
        root: LocalTabId,
    },
    PinRepairResolved {
        revision: StoreRevision,
        case: OperationId,
    },
    PinRepairDecisionRecorded {
        revision: StoreRevision,
        case: OperationId,
    },
    RulesCreated {
        revision: StoreRevision,
        ids: Vec<LocalRuleId>,
    },
    Created {
        revision: StoreRevision,
        ids: Vec<LocalTabId>,
    },
    Changed(StoreRevision),
    Unchanged(StoreRevision),
    Rejected {
        revision: StoreRevision,
        reason: Rejection,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidOutcome;

impl Outcome {
    pub fn revision(&self) -> StoreRevision {
        match self {
            Self::PinScopeRequested { revision, .. } => *revision,
            Self::Changed(revision)
            | Self::Unchanged(revision)
            | Self::Rejected { revision, .. }
            | Self::Created { revision, .. }
            | Self::RulesCreated { revision, .. } => *revision,
            Self::SpaceCreated { revision, .. } => *revision,
            Self::PinRepairDecisionRecorded { revision, .. }
            | Self::PinRepairResolved { revision, .. } => *revision,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![
            1,
            match self {
                Self::Changed(_) => 0,
                Self::Unchanged(_) => 1,
                Self::Rejected { .. } => 2,
                Self::Created { .. } => 3,
                Self::RulesCreated { .. } => 4,
                Self::PinRepairDecisionRecorded { .. } => 5,
                Self::PinRepairResolved { .. } => 6,
                Self::SpaceCreated { .. } => 7,
                Self::PinScopeRequested { .. } => 8,
            },
        ];
        bytes.extend_from_slice(&self.revision().get().to_be_bytes());
        if let Self::Rejected { reason, .. } = self {
            bytes.extend_from_slice(&reason.code().to_be_bytes());
            if let Rejection::PinIdentityRepairRequired(case) = reason {
                bytes.extend_from_slice(case.as_bytes());
            }
        }
        fn ids<'a>(bytes: &mut Vec<u8>, values: impl ExactSizeIterator<Item = &'a str>) {
            bytes.extend_from_slice(&(values.len() as u64).to_be_bytes());
            for id in values {
                bytes.extend_from_slice(&(id.len() as u64).to_be_bytes());
                bytes.extend_from_slice(id.as_bytes());
            }
        }
        match self {
            Self::PinScopeRequested { intent, .. } => {
                bytes.extend([
                    crate::pins::scope::scope_number(intent.source),
                    crate::pins::scope::scope_number(intent.target),
                ]);
                bytes.extend(intent.generation.get().to_be_bytes());
                for preferred in [
                    intent
                        .preferred_profile
                        .as_ref()
                        .map(LocalProfileId::as_str),
                    intent.preferred_space.as_ref().map(LocalSpaceId::as_str),
                ] {
                    bytes.push(u8::from(preferred.is_some()));
                    if let Some(value) = preferred {
                        bytes.extend((value.len() as u64).to_be_bytes());
                        bytes.extend(value.as_bytes());
                    }
                }
            }
            Self::SpaceCreated { id, root, .. } => {
                for value in [id.as_str(), root.as_str()] {
                    bytes.extend((value.len() as u64).to_be_bytes());
                    bytes.extend(value.as_bytes());
                }
            }
            Self::PinRepairDecisionRecorded { case, .. } | Self::PinRepairResolved { case, .. } => {
                bytes.extend_from_slice(case.as_bytes())
            }
            Self::Created { ids: values, .. } => {
                ids(&mut bytes, values.iter().map(LocalTabId::as_str))
            }
            Self::RulesCreated { ids: values, .. } => {
                ids(&mut bytes, values.iter().map(LocalRuleId::as_str))
            }
            _ => {}
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidOutcome> {
        if bytes.len() < 10 || bytes[0] != 1 {
            return Err(InvalidOutcome);
        }
        let revision = StoreRevision::new(i64::from_be_bytes(
            bytes[2..10].try_into().map_err(|_| InvalidOutcome)?,
        ))
        .map_err(|_| InvalidOutcome)?;
        match (bytes[1], bytes.len()) {
            (8, size) if (22..=crate::wire::MAX_MESSAGE_BYTES).contains(&size) => {
                let source =
                    crate::pins::scope::scope_from_number(bytes[10]).ok_or(InvalidOutcome)?;
                let target =
                    crate::pins::scope::scope_from_number(bytes[11]).ok_or(InvalidOutcome)?;
                let generation = Generation::new(i64::from_be_bytes(
                    bytes[12..20].try_into().map_err(|_| InvalidOutcome)?,
                ))
                .map_err(|_| InvalidOutcome)?;
                let mut rest = &bytes[20..];
                fn preferred(rest: &mut &[u8]) -> Result<Option<String>, InvalidOutcome> {
                    let (&tag, tail) = rest.split_first().ok_or(InvalidOutcome)?;
                    *rest = tail;
                    match tag {
                        0 => Ok(None),
                        1 => {
                            let head = rest.get(..8).ok_or(InvalidOutcome)?;
                            let n = usize::try_from(u64::from_be_bytes(
                                head.try_into().map_err(|_| InvalidOutcome)?,
                            ))
                            .map_err(|_| InvalidOutcome)?;
                            *rest = &rest[8..];
                            let text = std::str::from_utf8(rest.get(..n).ok_or(InvalidOutcome)?)
                                .map_err(|_| InvalidOutcome)?
                                .to_owned();
                            *rest = &rest[n..];
                            Ok(Some(text))
                        }
                        _ => Err(InvalidOutcome),
                    }
                }
                let preferred_profile = preferred(&mut rest)?
                    .map(LocalProfileId::new)
                    .transpose()
                    .map_err(|_| InvalidOutcome)?;
                let preferred_space = preferred(&mut rest)?
                    .map(LocalSpaceId::new)
                    .transpose()
                    .map_err(|_| InvalidOutcome)?;
                if source == target || !rest.is_empty() {
                    return Err(InvalidOutcome);
                }
                Ok(Self::PinScopeRequested {
                    revision,
                    intent: crate::pins::scope::ChangeScope {
                        source,
                        target,
                        generation,
                        preferred_profile,
                        preferred_space,
                    },
                })
            }
            (7, _) => {
                let mut rest = &bytes[10..];
                fn id(rest: &mut &[u8]) -> Result<String, InvalidOutcome> {
                    let head = rest.get(..8).ok_or(InvalidOutcome)?;
                    let n = usize::try_from(u64::from_be_bytes(
                        head.try_into().map_err(|_| InvalidOutcome)?,
                    ))
                    .map_err(|_| InvalidOutcome)?;
                    *rest = &rest[8..];
                    let raw = rest.get(..n).ok_or(InvalidOutcome)?;
                    let text = std::str::from_utf8(raw)
                        .map_err(|_| InvalidOutcome)?
                        .to_owned();
                    *rest = &rest[n..];
                    Ok(text)
                }
                let local = LocalSpaceId::new(id(&mut rest)?).map_err(|_| InvalidOutcome)?;
                let root = LocalTabId::new(id(&mut rest)?).map_err(|_| InvalidOutcome)?;
                if !rest.is_empty() {
                    return Err(InvalidOutcome);
                }
                Ok(Self::SpaceCreated {
                    revision,
                    id: local,
                    root,
                })
            }
            (0, 10) => Ok(Self::Changed(revision)),
            (1, 10) => Ok(Self::Unchanged(revision)),
            (3 | 4, _) => {
                let mut rest = &bytes[10..];
                fn length(rest: &mut &[u8]) -> Result<usize, InvalidOutcome> {
                    let head = rest.get(..8).ok_or(InvalidOutcome)?;
                    let n = usize::try_from(u64::from_be_bytes(
                        head.try_into().map_err(|_| InvalidOutcome)?,
                    ))
                    .map_err(|_| InvalidOutcome)?;
                    *rest = &rest[8..];
                    Ok(n)
                }
                let count = length(&mut rest)?;
                if count == 0 || count > rest.len() / 9 {
                    return Err(InvalidOutcome);
                }
                let mut ids = Vec::new();
                let mut unique = std::collections::BTreeSet::new();
                for _ in 0..count {
                    let n = length(&mut rest)?;
                    let raw = rest.get(..n).ok_or(InvalidOutcome)?;
                    let id = std::str::from_utf8(raw)
                        .map_err(|_| InvalidOutcome)?
                        .to_owned();
                    if id.is_empty() {
                        return Err(InvalidOutcome);
                    }
                    if !unique.insert(id.clone()) {
                        return Err(InvalidOutcome);
                    }
                    ids.push(id);
                    rest = &rest[n..];
                }
                if !rest.is_empty() {
                    return Err(InvalidOutcome);
                }
                if bytes[1] == 3 {
                    Ok(Self::Created {
                        revision,
                        ids: ids
                            .into_iter()
                            .map(LocalTabId::new)
                            .collect::<Result<_, _>>()
                            .map_err(|_| InvalidOutcome)?,
                    })
                } else {
                    Ok(Self::RulesCreated {
                        revision,
                        ids: ids
                            .into_iter()
                            .map(LocalRuleId::new)
                            .collect::<Result<_, _>>()
                            .map_err(|_| InvalidOutcome)?,
                    })
                }
            }
            (5, 26) => Ok(Self::PinRepairDecisionRecorded {
                revision,
                case: OperationId::from_bytes(bytes[10..].try_into().map_err(|_| InvalidOutcome)?),
            }),
            (6, 26) => Ok(Self::PinRepairResolved {
                revision,
                case: OperationId::from_bytes(bytes[10..].try_into().map_err(|_| InvalidOutcome)?),
            }),
            (2, 28) if bytes[10..12] == 15u16.to_be_bytes() => Ok(Self::Rejected {
                revision,
                reason: Rejection::PinIdentityRepairRequired(OperationId::from_bytes(
                    bytes[12..].try_into().map_err(|_| InvalidOutcome)?,
                )),
            }),
            (2, 12) => {
                let reason = match u16::from_be_bytes([bytes[10], bytes[11]]) {
                    1 => Rejection::StaleRevision,
                    2 => Rejection::NotFound,
                    3 => Rejection::WrongOwner,
                    4 => Rejection::ProtectedRoot,
                    5 => Rejection::InvalidState,
                    6 => Rejection::InvalidParent,
                    7 => Rejection::InvalidTree,
                    8 => Rejection::WouldCycle,
                    9 => Rejection::InvalidRank,
                    10 => Rejection::UnavailableOwner,
                    11 => Rejection::InvalidUrl,
                    12 => Rejection::InvalidAsset,
                    13 => Rejection::InvalidSetting,
                    14 => Rejection::StaleScope,
                    16 => Rejection::StaleRepairEvidence,
                    17 => Rejection::InvalidRepairDecision,
                    18 => Rejection::RepairDecisionAlreadyRecorded,
                    19 => Rejection::RepairDecisionRequired,
                    20 => Rejection::RepairApplicationBlocked,
                    21 => Rejection::RepairAlreadyResolved,
                    22 => Rejection::ScopeApplicationBlocked,
                    _ => return Err(InvalidOutcome),
                };
                Ok(Self::Rejected { revision, reason })
            }
            _ => Err(InvalidOutcome),
        }
    }
}
