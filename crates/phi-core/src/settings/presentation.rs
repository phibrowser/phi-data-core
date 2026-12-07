//! Platform projection never changes the account register or creates edit intent.
use super::{Key, Ownership};
use crate::wire::{Scalar, SettingValue};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applicability {
    Direct,
    StandIn,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presentation {
    pub value: Scalar,
    pub applicability: Applicability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    OwnerRegister,
    InvalidFallback,
    MissingPureTheme,
}

/// Windows' frozen layout/theme policy. The host supplies the available theme
/// IDs and the account's previous valid display value, not another account's
/// global preference. Unknown/future account data stays untouched at the caller.
/// Lifecycle/version checks and applying the returned view are host-effect work.
pub fn windows(
    key: Key,
    account: &SettingValue,
    fallback: &Scalar,
    themes: &BTreeSet<String>,
) -> Result<Presentation, Error> {
    if key.ownership() != Ownership::Preference {
        return Err(Error::OwnerRegister);
    }
    if !key.accepts(fallback)
        || (key == Key::LayoutMode && fallback == &Scalar::String("performance".into()))
        || (key == Key::Theme
            && !matches!(fallback, Scalar::String(value) if themes.contains(value)))
    {
        return Err(Error::InvalidFallback);
    }
    let Some(value) = account.value.as_ref().filter(|value| key.accepts(value)) else {
        return Ok(Presentation {
            value: fallback.clone(),
            applicability: Applicability::Unavailable,
        });
    };
    let (value, applicability) = match (key, value) {
        (Key::LayoutMode, Scalar::String(value)) if value == "performance" => {
            (Scalar::String("balanced".into()), Applicability::StandIn)
        }
        (Key::Theme, Scalar::String(value)) if value == "default" => {
            if !themes.contains("pure") {
                return Err(Error::MissingPureTheme);
            }
            (Scalar::String("pure".into()), Applicability::StandIn)
        }
        (Key::Theme, Scalar::String(value)) if !themes.contains(value) => {
            (fallback.clone(), Applicability::StandIn)
        }
        _ => (value.clone(), Applicability::Direct),
    };
    Ok(Presentation {
        value,
        applicability,
    })
}
