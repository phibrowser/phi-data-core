//! The legacy settings of the device's defaults in the target (M6-4; the
//! coordinator's rulings R6 and R9 of 2026-12-02; the choices inside are the
//! implementer's).
//!
//! The Mac kept the synced settings, their sidecars (`<key>.phiSyncTs`, the
//! stamp, and `<key>.phiSyncVal`, the stamped value) and the settings
//! engine's state (`phi.sync.entityId`, `version`, `lastEntity`,
//! `hasAdopted`, `hlcMax`) in the device's defaults, one copy for the whole
//! device; `phi.sync.cursorAccount` names the account they belong to.
//!
//! - Proven (`cursorAccount` is the account being imported): each preference
//!   becomes its register by the legacy snapshot rule
//!   (`SyncableSettings.snapshot`, `crate::settings::legacy`): with
//!   `hasAdopted` false the account's entity is adopted wholesale, so every
//!   register is a seed (adoption 0, stamp 0); otherwise a value whose
//!   sidecar holds its signature keeps the sidecar's stamp and is
//!   established (adoption 2) when the settings baseline holds that stamp and
//!   value, a stamped unpublished edit (adoption 3) when not; a value without
//!   a sidecar or with another one is restamped as the legacy client's next
//!   snapshot would, at `editStamp(t, sidecar stamp)` with the declared `t`
//!   (adoption 3). A preference without a persistent value (the client's
//!   registered default) becomes the default as a derived seed, so that
//!   every key has a register. The settings cursor carries `lastEntity` wrapped
//!   (provenance 1) in the active form; form A keeps no cursor, as M5's
//!   cleanup leaves none. `hlcMax` raises the control's high water.
//! - Not proven (`cursorAccount` absent or another account; every
//!   never-synced store and the guest's store): the owner's decision of
//!   2026-12-03 on question 2 (values that cannot be attributed are set on
//!   every account of the device; the old values are not lost), read by the
//!   coordinator as first values without a stamp. Each ordinary preference
//!   becomes a derived seed of the device's value (`first_values`), which
//!   never competes with an account value and is never published; no
//!   cursor, no stamp, no high water. Every listed device entry is also kept
//!   as typed evidence (`legacy_extensions`, source `mac-device-defaults`,
//!   the property list as exported).
//!
//! The Pin scope and the default-Space role registers are not taken from
//! the device's mirrors in either case: the core seeds them from the
//! account's rows at the first admitted inventory (stamp 0). The mirrors are
//! copies of whichever account was mounted last, a role names one account's
//! Space, and an owner-register seed competes at stamp zero, so a seed from
//! a mirror could be published to another account.
use super::*;
use crate::{
    clock, merge,
    settings::Ownership,
    wire::{Message, Scalar, SettingEntity, SettingValue},
};

/// Whether the settings cursor carries the baseline `lastEntity` beside the
/// registers `(key, value, stamp, adoption)` that the import writes. The
/// core holds a settings baseline only beside a register of each of its keys
/// that is no seed, and an established register only equal to it
/// (`data_settings_sync::validate`). A real device's `lastEntity` holds every
/// key of the account's entity, also the owner keys (the Pin scope and the
/// default-Space role, which the import leaves to the core's seed) and the
/// keys whose values are the client's registered defaults, which the
/// persistent domain does not hold. Then no cursor is carried: the full
/// replay lands the account's settings over the registers by the core's own
/// rules, so that an unpublished edit still wins by its stamp (the
/// implementer's design).
pub fn baseline_carried(
    registers: &[(String, Option<Scalar>, i64, i64)],
    baseline: &SettingEntity,
) -> bool {
    baseline.values.iter().all(|(key, value)| {
        registers.iter().any(|(name, scalar, stamp, adoption)| {
            name == key
                && *adoption != 0
                && (*adoption != 2
                    || (scalar.as_ref() == value.value.as_ref() && *stamp == value.updated_at_ms))
        })
    }) && registers
        .iter()
        .all(|(name, _, _, adoption)| *adoption != 2 || baseline.values.contains_key(name))
}

/// The evidence source of the device's defaults entries.
pub const SOURCE_DEVICE_DEFAULTS: &str = "mac-device-defaults";

/// One `setting_values` row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettingRow {
    pub key: String,
    /// The register's value and stamp.
    pub value: SettingValue,
    /// 0 seed, 2 established, 3 explicit edit (then `pending_intent` is the
    /// value).
    pub adoption: i64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SettingsPlan {
    pub rows: Vec<SettingRow>,
    /// `(entityId, version, lastEntity)` of the settings cursor.
    pub cursor: Option<(String, i64, Vec<u8>)>,
    /// `hlcMax` of a proven account.
    pub high_water: Option<i64>,
    /// How many registers took the declared stamp.
    pub declared: u64,
}

fn device<'r>(records: &'r [Record], key: &str) -> Option<&'r [u8]> {
    records.iter().find_map(|r| match &r.body {
        Body::Default(d) if d.domain == DefaultsDomain::Device && d.key == key => {
            Some(d.value.as_slice())
        }
        _ => None,
    })
}

fn decoded(records: &[Record], key: &str) -> Option<plist::Value> {
    plist::decode(device(records, key)?).ok()
}

fn scalar(value: plist::Value) -> Option<Scalar> {
    match value {
        plist::Value::Bool(b) => Some(Scalar::Bool(b)),
        plist::Value::Integer(i) => Some(Scalar::Int(i)),
        plist::Value::String(s) => Some(Scalar::String(s)),
        _ => None,
    }
}

/// The device's values as the store's first values when they cannot be
/// attributed to the account (the owner's decision of 2026-12-03 on question
/// 2; the coordinator's reading): one derived seed per ordinary preference,
/// as a fresh store's first rows hold its captured values
/// (`CapturedPreferences::seeds`): the device's persistent value when the key
/// accepts it, else the key's default, which is the legacy client's read of a
/// preference that the persistent domain does not hold; stamp 0, adoption 0,
/// no intent. A seed never competes with an account value and is never
/// published, so a value that the account holds wins at the replay and the
/// device's value stays where the account has none. Nothing is refused here:
/// a value that the key does not accept takes the default, and its bytes stay
/// in the evidence.
fn first_values(records: &[Record]) -> Vec<SettingRow> {
    crate::settings::ALL
        .into_iter()
        .filter(|key| key.ownership() == Ownership::Preference)
        .filter_map(|key| {
            let value = decoded(records, key.as_str())
                .and_then(scalar)
                .filter(|s| key.accepts(s))
                .or_else(|| key.default_value())?;
            Some(SettingRow {
                key: key.as_str().to_owned(),
                value: SettingValue {
                    value: Some(value),
                    ..SettingValue::default()
                },
                adoption: 0,
            })
        })
        .collect()
}

impl<'a> Planner<'a> {
    /// The settings of the export; `active` is the form of a store with sync
    /// state. Refusals of unreadable proven values count as
    /// `UnsupportedValue` (reason `DeviceSettingValueInvalid`) on their
    /// defaults entry.
    pub(super) fn settings_plan(&mut self, active: bool, now: i64) -> SettingsPlan {
        let records = self.all;
        let account = decoded(records, "phi.sync.cursorAccount").and_then(|v| match v {
            plist::Value::String(s) => Some(s),
            _ => None,
        });
        let proven = account.is_some() && account.as_deref() == self.account.as_deref();
        let mut out = SettingsPlan::default();
        if !proven {
            // Windows keeps the clock in the account directory even when
            // device-wide preferences have no provable account attribution.
            if self.windows_dates
                && let Some(plist::Value::Integer(high)) = decoded(records, "phi.sync.hlcMax")
            {
                out.high_water = Some(high);
            }
            for record in records {
                if let Body::Default(d) = &record.body
                    && d.domain == DefaultsDomain::Device
                {
                    self.extensions.push(ExtensionRow {
                        source: if self.windows_dates {
                            "windows-device-defaults"
                        } else {
                            SOURCE_DEVICE_DEFAULTS
                        },
                        record_id: d.key.as_bytes().to_vec(),
                        field: "value".to_owned(),
                        value_kind: value_kind::PLIST,
                        raw_value: Some(d.value.clone()),
                    });
                }
            }
            out.rows = first_values(records);
            return out;
        }
        let integer = |key: &str| match decoded(records, key) {
            Some(plist::Value::Integer(i)) => Some(i),
            _ => None,
        };
        let adopted = matches!(
            decoded(records, "phi.sync.hasAdopted"),
            Some(plist::Value::Bool(true))
        );
        out.high_water = integer("phi.sync.hlcMax");
        let entity_id = match decoded(records, "phi.sync.entityId") {
            Some(plist::Value::String(s)) if !s.is_empty() => Some(s),
            _ => None,
        };
        let last = match decoded(records, "phi.sync.lastEntity") {
            Some(plist::Value::Data(bytes)) => Some(bytes),
            _ => None,
        };
        let baseline = last
            .as_ref()
            .and_then(|b| SettingEntity::decode(b).ok())
            .unwrap_or_default();
        if active && let (Some(id), Some(bytes)) = (&entity_id, &last) {
            out.cursor = Some((
                id.clone(),
                integer("phi.sync.version").unwrap_or(0),
                bytes.clone(),
            ));
        }
        for key in crate::settings::ALL {
            if key.ownership() != Ownership::Preference {
                continue;
            }
            let name = key.as_str();
            let Some(value) = decoded(records, name) else {
                // No persistent value: the legacy client read the key's
                // default. Its register is that default as a derived seed,
                // so that every key has one (the coordinator's ruling of
                // 2026-12-03); a seed changes no attributed value, stamp or
                // cursor decision (`baseline_carried` never counts it).
                if let Some(value) = key.default_value() {
                    out.rows.push(SettingRow {
                        key: name.to_owned(),
                        value: SettingValue {
                            value: Some(value),
                            ..SettingValue::default()
                        },
                        adoption: 0,
                    });
                }
                continue;
            };
            let Some(scalar) = scalar(value).filter(|s| key.accepts(s)) else {
                self.refuse_device(RefusalReason::DeviceSettingValueInvalid, name);
                continue;
            };
            let mut current = SettingValue {
                value: Some(scalar),
                ..SettingValue::default()
            };
            if !adopted {
                out.rows.push(SettingRow {
                    key: name.to_owned(),
                    value: current,
                    adoption: 0,
                });
                continue;
            }
            let stamp = integer(&format!("{name}.phiSyncTs"));
            let signature = match decoded(records, &format!("{name}.phiSyncVal")) {
                Some(plist::Value::Data(bytes)) => SettingValue::decode(&bytes)
                    .ok()
                    .map(|v| merge::value_signature(&v)),
                _ => None,
            };
            let same = signature.as_ref() == Some(&merge::value_signature(&current));
            let (stamp, adoption) = match (stamp.filter(|t| *t > 0), same) {
                (Some(ts), true) => {
                    let established = baseline.values.get(name).is_some_and(|b| {
                        b.updated_at_ms == ts
                            && merge::value_signature(b) == merge::value_signature(&current)
                    });
                    (ts, if established { 2 } else { 3 })
                }
                (ts, _) => {
                    out.declared += 1;
                    (clock::edit_stamp(now, ts.unwrap_or(0)), 3)
                }
            };
            current.updated_at_ms = stamp;
            out.rows.push(SettingRow {
                key: name.to_owned(),
                value: current,
                adoption,
            });
        }
        let registers: Vec<_> = out
            .rows
            .iter()
            .map(|r| {
                (
                    r.key.clone(),
                    r.value.value.clone(),
                    r.value.updated_at_ms,
                    r.adoption,
                )
            })
            .collect();
        if !baseline_carried(&registers, &baseline) {
            out.cursor = None;
        }
        out
    }

    fn refuse_device(&mut self, reason: RefusalReason, key: &str) {
        if let Some(record) = self.all.iter().find(|r| {
            matches!(&r.body, Body::Default(d) if d.domain == DefaultsDomain::Device && d.key == key)
        }) {
            self.refuse(reason, record);
        }
    }
}
