//! Account setting keys and typed initialization. No global preference access.
//!
//! The two owner registers require domain operations, not ordinary preferences.
//! Unknown account values must be retained even when `accepts` returns false.
//! This module does not authorize a replay, command, import or account adoption.
use crate::wire::{Scalar, SettingValue};
use std::collections::BTreeMap;

pub mod default_space;
pub mod legacy;
pub mod pin_scope;
pub mod presentation;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    OpenNewTabPageOnCmdT,
    AlwaysShowURLPath,
    AlwaysShowBookmarkBar,
    ShowBookmarkBarOnNewTabPage,
    SuppressCloseIncognitoSpaceWarning,
    LayoutMode,
    AutoPictureInPictureMode,
    PinScope,
    DefaultSpaceRole,
    Appearance,
    Theme,
    SelectionTint,
    /// The eleventh synced setting (Mac `5590a1d1`; owner's decision of
    /// 2026-11-22): ordinary new tabs at the top of the sidebar list. Declared
    /// last so that the order of the other keys (captures, digests, reads) is
    /// unchanged; the registry order below follows the Mac.
    NewTabsAtTop,
}

/// Registry order of the reviewed Mac revision (`461fd42d`), also used by the
/// legacy notification signature.
pub const ALL: [Key; 13] = [
    Key::OpenNewTabPageOnCmdT,
    Key::NewTabsAtTop,
    Key::AlwaysShowURLPath,
    Key::AlwaysShowBookmarkBar,
    Key::ShowBookmarkBarOnNewTabPage,
    Key::SuppressCloseIncognitoSpaceWarning,
    Key::LayoutMode,
    Key::AutoPictureInPictureMode,
    Key::PinScope,
    Key::DefaultSpaceRole,
    Key::Appearance,
    Key::Theme,
    Key::SelectionTint,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ownership {
    Preference,
    PinScope,
    DefaultSpaceRole,
}

impl Key {
    pub fn from_wire(key: &str) -> Option<Self> {
        ALL.into_iter().find(|candidate| candidate.as_str() == key)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenNewTabPageOnCmdT => "openNewTabPageOnCmdT",
            Self::NewTabsAtTop => "newTabsAtTop",
            Self::AlwaysShowURLPath => "alwaysShowURLPath",
            Self::AlwaysShowBookmarkBar => "alwaysShowBookmarkBar",
            Self::ShowBookmarkBarOnNewTabPage => "showBookmarkBarOnNewTabPage",
            Self::SuppressCloseIncognitoSpaceWarning => "suppressCloseIncognitoSpaceWarning",
            Self::LayoutMode => "layoutMode",
            Self::AutoPictureInPictureMode => "autoPictureInPictureMode",
            Self::PinScope => "PhiPinnedTabScope",
            Self::DefaultSpaceRole => "PhiDefaultSpaceUuid",
            Self::Appearance => "PhiUserAppearanceChoice",
            Self::Theme => "PhiCurrentThemeId",
            Self::SelectionTint => "PhiSelectionTintEnabled",
        }
    }

    /// A key added after stores already held first rows (the eleventh setting,
    /// 2026-11-22): such a store has no register for it, shows its default and
    /// creates the register at the first edit or arrival. Every other ordinary
    /// key has a register since the first rows, and a missing one stays
    /// `NotFound`.
    pub const fn postdates_first_rows(self) -> bool {
        matches!(self, Self::NewTabsAtTop)
    }

    pub const fn ownership(self) -> Ownership {
        match self {
            Self::PinScope => Ownership::PinScope,
            Self::DefaultSpaceRole => Ownership::DefaultSpaceRole,
            _ => Ownership::Preference,
        }
    }

    /// Checks the known value only. Unknown protobuf fields are never discarded.
    /// A default-Space register may name a not-yet-mapped identity.
    pub fn accepts(self, value: &Scalar) -> bool {
        match (self, value) {
            (Self::LayoutMode, Scalar::String(value)) => {
                matches!(value.as_str(), "balanced" | "performance" | "comfortable")
            }
            (Self::AutoPictureInPictureMode, Scalar::String(value)) => {
                matches!(value.as_str(), "off" | "normal" | "parked")
            }
            (Self::PinScope, Scalar::String(value)) => {
                matches!(value.as_str(), "space" | "profile" | "app")
            }
            (Self::DefaultSpaceRole | Self::Theme, Scalar::String(value)) => !value.is_empty(),
            (Self::Appearance, Scalar::Int(value)) => (0..=2).contains(value),
            (
                Self::OpenNewTabPageOnCmdT
                | Self::NewTabsAtTop
                | Self::AlwaysShowURLPath
                | Self::AlwaysShowBookmarkBar
                | Self::ShowBookmarkBarOnNewTabPage
                | Self::SuppressCloseIncognitoSpaceWarning
                | Self::SelectionTint,
                Scalar::Bool(_),
            ) => true,
            _ => false,
        }
    }

    /// UI initialization defaults, never evidence of an account's absent history.
    pub fn default_value(self) -> Option<Scalar> {
        Some(match self {
            Self::PinScope | Self::DefaultSpaceRole => return None,
            Self::LayoutMode => Scalar::String("balanced".into()),
            Self::AutoPictureInPictureMode => Scalar::String("normal".into()),
            Self::Appearance => Scalar::Int(0),
            Self::Theme => Scalar::String("default".into()),
            Self::OpenNewTabPageOnCmdT
            | Self::ShowBookmarkBarOnNewTabPage
            | Self::SelectionTint => Scalar::Bool(true),
            _ => Scalar::Bool(false),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureError {
    OwnerRegister(Key),
    InvalidValue(Key),
    Duplicate(Key),
    Missing(Key),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditError {
    OwnerRegister,
    InvalidValue,
}

/// An explicit user intent compares against the account value, never its UI
/// stand-in. This plan does not mint a stamp or strip retained unknown fields.
pub fn plan_edit(
    key: Key,
    account: &SettingValue,
    requested: Scalar,
) -> Result<Option<Scalar>, EditError> {
    if key.ownership() != Ownership::Preference {
        return Err(EditError::OwnerRegister);
    }
    if !key.accepts(&requested) {
        return Err(EditError::InvalidValue);
    }
    Ok((account.value.as_ref() != Some(&requested)).then_some(requested))
}

/// An explicit complete capture of the ten ordinary preferences. It contains no
/// account identity, sidecar, timestamp or owner register. The caller still must
/// establish genuinely absent history or a durable archive-and-adopt decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedPreferences(BTreeMap<Key, Scalar>);

impl CapturedPreferences {
    pub fn new(values: impl IntoIterator<Item = (Key, Scalar)>) -> Result<Self, CaptureError> {
        let mut captured = BTreeMap::new();
        for (key, value) in values {
            if key.ownership() != Ownership::Preference {
                return Err(CaptureError::OwnerRegister(key));
            }
            if !key.accepts(&value) {
                return Err(CaptureError::InvalidValue(key));
            }
            if captured.insert(key, value).is_some() {
                return Err(CaptureError::Duplicate(key));
            }
        }
        for key in ALL {
            if key.ownership() == Ownership::Preference && !captured.contains_key(&key) {
                return Err(CaptureError::Missing(key));
            }
        }
        Ok(Self(captured))
    }

    /// The captured values in key order.
    pub fn values(&self) -> impl Iterator<Item = (Key, &Scalar)> {
        self.0.iter().map(|(&key, value)| (key, value))
    }

    /// Derived seeds have stamp zero and no inherited unknown bytes or intent.
    pub fn seeds(&self) -> BTreeMap<Key, SettingValue> {
        self.0
            .iter()
            .map(|(&key, value)| {
                (
                    key,
                    SettingValue {
                        value: Some(value.clone()),
                        ..SettingValue::default()
                    },
                )
            })
            .collect()
    }
}
