//! Attributable legacy preference reconstruction, not the new publication loop.
//! Inputs are typed captured evidence. CFPreferences coercion, native storage,
//! account attribution and activation are outside this pure component.
use super::{ALL, Key};
use crate::{
    clock, merge,
    wire::{Scalar, SettingEntity, SettingValue},
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedPreferenceType;

/// Only native typed preferences are accepted. The importer must retain and
/// refuse unsupported source types rather than silently substitute a default.
pub fn read(
    preferences: &BTreeMap<String, Scalar>,
) -> Result<BTreeMap<Key, SettingValue>, UnsupportedPreferenceType> {
    let mut output = BTreeMap::new();
    for key in ALL {
        let raw = preferences.get(key.as_str());
        let value = match key {
            Key::LayoutMode => {
                let explicit = string(raw)?;
                let value = if explicit.is_some_and(|v| key.accepts(&Scalar::String(v.into()))) {
                    explicit.unwrap()
                } else if boolean(preferences.get("traditionalLayout"), false)? {
                    "comfortable"
                } else if boolean(preferences.get("navigationAtTop"), true)? {
                    "balanced"
                } else {
                    "performance"
                };
                Scalar::String(value.into())
            }
            Key::AutoPictureInPictureMode => {
                let raw = string(raw)?.unwrap_or("normal");
                Scalar::String(if matches!(raw, "off" | "normal" | "parked") {
                    raw.into()
                } else {
                    "normal".into()
                })
            }
            Key::PinScope | Key::DefaultSpaceRole => {
                let Some(raw) = string(raw)? else { continue };
                let value = Scalar::String(raw.into());
                if !key.accepts(&value) {
                    continue;
                }
                value
            }
            Key::Theme => Scalar::String(string(raw)?.unwrap_or("default").into()),
            Key::Appearance => match raw {
                Some(Scalar::Int(value)) => Scalar::Int(*value),
                None => Scalar::Int(0),
                _ => return Err(UnsupportedPreferenceType),
            },
            _ => {
                let Some(Scalar::Bool(default)) = key.default_value() else {
                    unreachable!("remaining keys are boolean preferences")
                };
                Scalar::Bool(boolean(raw, default)?)
            }
        };
        output.insert(
            key,
            SettingValue {
                value: Some(value),
                ..SettingValue::default()
            },
        );
    }
    Ok(output)
}

fn string(value: Option<&Scalar>) -> Result<Option<&str>, UnsupportedPreferenceType> {
    match value {
        None => Ok(None),
        Some(Scalar::String(value)) => Ok(Some(value)),
        _ => Err(UnsupportedPreferenceType),
    }
}
fn boolean(value: Option<&Scalar>, default: bool) -> Result<bool, UnsupportedPreferenceType> {
    match value {
        None => Ok(default),
        Some(Scalar::Bool(value)) => Ok(*value),
        _ => Err(UnsupportedPreferenceType),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sidecar {
    pub stamp: Option<i64>,
    pub signature: Option<Vec<u8>>,
}

/// Windows legacy held-string sidecars. Used only to reconstruct attributable
/// source reads. New core commands compare explicit intent to the account value;
/// a display refresh must not call this to decide whether the user edited it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldValue {
    pub value: Option<String>,
    pub stand_in: Option<String>,
}

impl HeldValue {
    pub fn read(&mut self, local: &str) -> String {
        if let Some(value) = &self.value {
            if self.stand_in.as_deref() == Some(local) {
                return value.clone();
            }
            self.value = None;
            self.stand_in = None;
        }
        local.into()
    }
}

/// Reconstructs the old snapshot's output and sidecar changes. `now` is the
/// attributable legacy reconstruction context, never a fresh publish timestamp.
pub fn snapshot(
    reads: &BTreeMap<Key, SettingValue>,
    sidecars: &BTreeMap<Key, Sidecar>,
    now: i64,
) -> (SettingEntity, BTreeMap<Key, Sidecar>) {
    let mut entity = SettingEntity::default();
    let mut updated = sidecars.clone();
    for (&key, read) in reads {
        let signature = merge::value_signature(read);
        let stored = sidecars.get(&key);
        let timestamp = stored.and_then(|s| s.stamp);
        let stamp = match timestamp {
            Some(stamp) if stored.and_then(|s| s.signature.as_ref()) == Some(&signature) => stamp,
            _ => {
                let stamp = clock::edit_stamp(now, timestamp.unwrap_or(0));
                updated.insert(
                    key,
                    Sidecar {
                        stamp: Some(stamp),
                        signature: Some(signature),
                    },
                );
                stamp
            }
        };
        let mut value = read.clone();
        value.updated_at_ms = stamp;
        entity.values.insert(key.as_str().into(), value);
    }
    (entity, updated)
}

/// The old notification dedupe signature includes names of absent owner keys.
pub fn value_signature(reads: &BTreeMap<Key, SettingValue>) -> Vec<u8> {
    let mut output = Vec::new();
    for key in ALL {
        output.extend_from_slice(key.as_str().as_bytes());
        output.push(0);
        if let Some(value) = reads.get(&key) {
            output.extend_from_slice(&merge::value_signature(value));
        }
        output.push(0);
    }
    output
}
