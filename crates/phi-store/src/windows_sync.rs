//! Strict conversion of the Windows engine's string-backed state.
//! No keys/tokens and no network access. This is not a sync-cutover grant.
use phi_core::legacy_import::plist::Value;
use std::collections::BTreeMap;
#[derive(Debug, PartialEq)]
pub enum Error {
    FutureSpaceFormat,
    UnknownKey,
    Malformed,
}
/// Input is the captured per-account engine-state dictionary. The account is
/// supplied from authenticated host discovery, never guessed from the sanitized
/// folder name. Missing keys remain absent; malformed present values fail.
pub fn engine_state(
    account: &str,
    input: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Value>, Error> {
    if account.is_empty() {
        return Err(Error::Malformed);
    }
    let mut out = BTreeMap::new();
    for (key, value) in input {
        let typed = match key.as_str() {
            "phi.sync.entityId" => Value::String(value.clone()),
            "phi.sync.version"
            | "phi.sync.hlcMax"
            | "phi.sync.tombstoneRounds"
            | "phi.sync.wallClockOffsetMs" => {
                let n = value.parse::<i64>().map_err(|_| Error::Malformed)?;
                if n.to_string() != *value {
                    return Err(Error::Malformed);
                }
                Value::Integer(n)
            }
            // The Windows engine stores adoption by presence (writes "1").
            "phi.sync.hasAdopted" if value == "1" => Value::Bool(true),
            "phi.sync.hasAdopted" => return Err(Error::Malformed),
            // Windows lastEntity is HEX, unlike sidecars (base64).
            "phi.sync.lastEntity" => {
                if value.len() % 2 != 0 {
                    return Err(Error::Malformed);
                }
                let bytes = value
                    .as_bytes()
                    .chunks_exact(2)
                    .map(|p| {
                        let a = (p[0] as char).to_digit(16).ok_or(Error::Malformed)?;
                        let b = (p[1] as char).to_digit(16).ok_or(Error::Malformed)?;
                        Ok((a * 16 + b) as u8)
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                Value::Data(bytes)
            }
            // Unreadable settings include a Windows-specific triplet and need
            // explicit disposition; do not erase the warning or pretend sync
            // is healthy. Unknown future state is likewise not discarded.
            "phi.sync.unreadableSettings" => return Err(Error::Malformed),
            _ => return Err(Error::UnknownKey),
        };
        out.insert(key.clone(), typed);
    }
    // The account-specific engine file cannot attribute device-wide defaults.
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_recorded_windows_settings_and_cursor_fields() {
        use phi_core::legacy_export::Body;
        let files: BTreeMap<String, serde_json::Value> = serde_json::from_str(include_str!(
            "../tests/fixtures/windows-v13-settings-sync.json"
        ))
        .unwrap();
        let mut records = Vec::new();
        let mut dropped = Vec::new();
        for (path, value) in files {
            append(
                &path,
                "synthetic|user",
                serde_json::to_vec(&value).unwrap(),
                &mut records,
                &mut dropped,
            )
            .unwrap();
        }
        assert!(dropped.is_empty());
        let state = phi_core::legacy_sync::read(&records).unwrap();
        assert!(state.enrollment.unwrap().paired());
        assert_eq!(state.spaces.unwrap().cursors["test-id"].version, 18);
        assert_eq!(state.owned[1].as_ref().unwrap()["test-id"].version, 402);
        let values: BTreeMap<_, _> = records
            .iter()
            .filter_map(|r| {
                if let Body::Default(d) = &r.body {
                    Some((
                        d.key.as_str(),
                        phi_core::legacy_import::plist::decode(&d.value).unwrap(),
                    ))
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(values["PhiCurrentThemeId"], Value::String("pure".into()));
        assert_eq!(
            values["alwaysShowURLPath.phiSyncVal"],
            Value::Data(vec![16, 1])
        );
        assert_eq!(values["phi.sync.hlcMax"], Value::Integer(1798245610986));
        assert!(!values.contains_key("phi.sync.cursorAccount"));
    }

    #[test]
    fn preserves_clock_and_baseline_without_inventing_attribution() {
        let input = [
            ("phi.sync.hlcMax".into(), i64::MAX.to_string()),
            ("phi.sync.lastEntity".into(), "00ffA1".into()),
            ("phi.sync.hasAdopted".into(), "1".into()),
        ]
        .into();
        let out = engine_state("raw|account", &input).unwrap();
        assert_eq!(out["phi.sync.hlcMax"], Value::Integer(i64::MAX));
        assert_eq!(out["phi.sync.lastEntity"], Value::Data(vec![0, 255, 161]));
        assert!(!out.contains_key("phi.sync.cursorAccount"));
        assert!(!out.contains_key("phi.sync.version"));
    }
    #[test]
    fn key_state_never_discards_pending_or_ambiguous_enrollment() {
        for value in [
            br#"{"phi.sync.pendingDeviceRegistration.id":"opaque"}"#.as_slice(),
            br#"{"sync.pairingEnrollment":{},"sync.pairingEnrollment":{}}"#.as_slice(),
        ] {
            assert!(key_state_records(value).is_err());
        }
        assert!(
            engine_json_records("a", br#"{"phi.sync.version":"1","phi.sync.version":"2"}"#)
                .is_err()
        );
    }
    #[test]
    fn malformed_or_unknown_state_is_never_defaulted() {
        for (key, value) in [
            ("phi.sync.hlcMax", "9223372036854775808"),
            ("phi.sync.lastEntity", "xyz"),
            ("phi.sync.hasAdopted", "0"),
            ("phi.sync.future", "x"),
            ("phi.sync.pendingDeviceRegistration.id", "secret"),
        ] {
            assert!(engine_state("account", &[(key.into(), value.into())].into()).is_err());
        }
    }
}

/// Windows-only replay coverage is retained as local evidence. The v1
/// import result does not expose it or authorize sync cutover.
#[derive(Debug)]
pub struct ConvertedFiles {
    pub records: Vec<phi_core::legacy_export::Record>,
    pub discarded: u64,
    pub replayed_kinds: Option<std::collections::BTreeSet<String>>,
}

// One scalar bplist object; the strict shared decoder independently checks it.
// No dictionary/array encoder is needed: JSON account values are Data objects.
fn scalar_plist(value: &Value) -> Result<Vec<u8>, Error> {
    let mut out = b"bplist00".to_vec();
    fn size(out: &mut Vec<u8>, tag: u8, n: usize) {
        if n < 15 {
            out.push(tag | n as u8)
        } else {
            out.extend_from_slice(&[tag | 15, 0x13]);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match value {
        Value::Integer(n) => {
            out.push(0x13);
            out.extend_from_slice(&n.to_be_bytes());
        }
        Value::Bool(v) => out.push(if *v { 9 } else { 8 }),
        Value::Data(v) => {
            size(&mut out, 0x40, v.len());
            out.extend_from_slice(v)
        }
        Value::String(v) => {
            let units: Vec<u16> = v.encode_utf16().collect();
            size(&mut out, 0x60, units.len());
            for unit in units {
                out.extend_from_slice(&unit.to_be_bytes())
            }
        }
        _ => return Err(Error::Malformed),
    }
    let table = out.len() as u64;
    out.extend_from_slice(&8u64.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 8, 1]);
    out.extend_from_slice(&1u64.to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&table.to_be_bytes());
    if phi_core::legacy_import::plist::decode(&out).map_err(|_| Error::Malformed)? != *value {
        return Err(Error::Malformed);
    }
    Ok(out)
}

pub fn engine_records(
    account: &str,
    input: &BTreeMap<String, String>,
) -> Result<Vec<phi_core::legacy_export::Record>, Error> {
    use phi_core::legacy_export::*;
    engine_state(account, input)?
        .into_iter()
        .map(|(key, value)| {
            Ok(Record {
                handle: format!("engine:{key}").into_bytes(),
                extensions: vec![],
                body: Body::Default(DefaultValue {
                    domain: DefaultsDomain::Device,
                    key,
                    value: scalar_plist(&value)?,
                }),
            })
        })
        .collect()
}

// A newer table may hide Spaces that must never be published as new.
// Reject it before any repair, pruning or fallback to an empty table.
fn check_space_format(table: &serde_json::Value) -> Result<(), Error> {
    if table
        .get("formatVersion")
        .and_then(serde_json::Value::as_f64)
        .is_some_and(|version| version > phi_core::legacy_sync::SPACE_TABLE_FORMAT as f64)
    {
        return Err(Error::FutureSpaceFormat);
    }
    Ok(())
}

/// Key-state objects are inline JSON on Windows, not account-defaults data.
/// The caller isolates and counts unrecognized entries. This decoder never
/// infers a completed enrollment from pending registration.
pub fn key_state_records(bytes: &[u8]) -> Result<Vec<phi_core::legacy_export::Record>, Error> {
    use phi_core::legacy_export::*;
    if phi_core::legacy_sync::repeats_a_key(bytes) {
        return Err(Error::Malformed);
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
    let object = value.as_object().ok_or(Error::Malformed)?;
    let mut records = vec![];
    for (key, value) in object {
        if !phi_core::legacy_sync::ACCOUNT_KEYS.contains(&key.as_str()) {
            return Err(Error::UnknownKey);
        }
        if key == phi_core::legacy_sync::SPACE_TABLE_KEY {
            check_space_format(value)?;
        }
        let mut value = value.clone();
        if key == phi_core::legacy_sync::LOCAL_RESET_KEY
            && let Some(v) = value.get_mut("startedAtMs")
            && v.is_string()
        {
            number(v)?;
        }
        let bytes = serde_json::to_vec(&value).map_err(|_| Error::Malformed)?;
        records.push(Record {
            handle: format!("key-state:{key}").into_bytes(),
            extensions: vec![],
            body: Body::Default(DefaultValue {
                domain: DefaultsDomain::Account,
                key: key.clone(),
                value: scalar_plist(&Value::Data(bytes))?,
            }),
        });
    }
    // Keep unknown fields for shared, counted normalization.
    Ok(records)
}

pub fn engine_json_records(
    account: &str,
    bytes: &[u8],
) -> Result<Vec<phi_core::legacy_export::Record>, Error> {
    if phi_core::legacy_sync::repeats_a_key(bytes) {
        return Err(Error::Malformed);
    }
    let values: BTreeMap<String, String> =
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
    engine_records(account, &values)
}

fn number(v: &mut serde_json::Value) -> Result<(), Error> {
    let text = v.as_str().ok_or(Error::Malformed)?;
    let n = text.parse::<i64>().map_err(|_| Error::Malformed)?;
    if n.to_string() != text {
        return Err(Error::Malformed);
    }
    *v = serde_json::Value::from(n);
    Ok(())
}

/// Read the reviewed Windows JSON files without truncating 64-bit numbers,
/// accepting duplicate keys, dropping future fields, or mutating source bytes.
/// `spaces.json` uses a file on Windows and one account defaults value on Mac.
/// Missing files remain absent. This is conversion, not a cutover permission.
pub fn convert_files(input: &BTreeMap<String, Vec<u8>>) -> Result<ConvertedFiles, Error> {
    use phi_core::{legacy_export::*, legacy_sync};
    use serde_json::Value as J;
    let mut out = ConvertedFiles {
        records: vec![],
        discarded: 0,
        replayed_kinds: None,
    };
    for (name, bytes) in input {
        if ![
            "marker.json",
            "spaces.json",
            "bookmarks-cursors.json",
            "pins-cursors.json",
            "urlrules-cursors.json",
        ]
        .contains(&name.as_str())
        {
            return Err(Error::UnknownKey);
        }
        let mut value: J = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        if name == "spaces.json" {
            check_space_format(&value)?;
        }
        if legacy_sync::repeats_a_key(bytes) {
            return Err(Error::Malformed);
        }
        let object = value.as_object_mut().ok_or(Error::Malformed)?;
        let mut extensions = vec![];
        if name != "marker.json" {
            object
                .entry("cursors")
                .or_insert_with(|| serde_json::json!({}));
        }
        if name == "spaces.json" {
            // PhiSpaceTableFile::Load treats absent flags as false and absent
            // hashes as empty. The shared format requires explicit values.
            for flag in [
                "drainInProgress",
                "hasDrainedFullReplay",
                "hadRecords",
                "spaceSectionEnabled",
                "markerMovedWhileGateShut",
                "didReplayForEmptyTable",
            ] {
                object.entry(flag).or_insert(J::Bool(false));
            }
            let hashes = object
                .entry("unreadableTagHashes")
                .or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
                .ok_or(Error::Malformed)?;
            hashes.retain(|_, v| {
                if v.is_i64() || number(v).is_ok() {
                    true
                } else {
                    out.discarded += 1;
                    false
                }
            });
            if let Some(entries) = object
                .get_mut("unmatchedTombstones")
                .and_then(J::as_array_mut)
            {
                for entry in entries {
                    if let Some(v) = entry.get_mut("version")
                        && v.is_string()
                    {
                        // Leave invalid entries for the shared normalizer.
                        let _ = number(v);
                    }
                }
            }
            if let Some(kinds) = object.remove("replayedKinds") {
                let mut set = std::collections::BTreeSet::new();
                for kind in kinds.as_array().ok_or(Error::Malformed)? {
                    let k = kind.as_str().ok_or(Error::Malformed)?;
                    if k.is_empty() || !set.insert(k.to_owned()) {
                        return Err(Error::Malformed);
                    }
                }
                extensions.push(Extension {
                    field: "windows.replayedKinds".into(),
                    class: ExtensionClass::LocalOnly,
                    value: serde_json::to_vec(&kinds).map_err(|_| Error::Malformed)?,
                });
                out.replayed_kinds = Some(set);
            }
        }
        let part = if name == "spaces.json" {
            legacy_sync::SPACE_TABLE_KEY
        } else {
            name
        };
        if legacy_sync::prune(part, &mut value) {
            out.discarded += 1;
        }
        for field in ["cursors", "profileCursors"] {
            let Some(cursors) = value.get_mut(field).and_then(J::as_object_mut) else {
                continue;
            };
            let before = cursors.len();
            cursors.retain(|_, raw| {
                let Some(cursor) = raw.as_object_mut() else {
                    return false;
                };
                let keys: &[&str] = match (name.as_str(), field) {
                    (_, "profileCursors") => {
                        &["version", "firstDeferredAtMs", "deletedAtMs", "purgedAtMs"]
                    }
                    ("spaces.json", _) => &["version", "deletedAtMs", "refusedAtMs", "purgedAtMs"],
                    _ => &["version", "deleteDecidedAtMs", "deletedAtMs"],
                };
                for key in keys {
                    if let Some(v) = cursor.get_mut(*key)
                        && v.is_string()
                        && number(v).is_err()
                    {
                        return false;
                    }
                }
                // A damaged cursor never invalidates its siblings.
                match (name.as_str(), field) {
                    (_, "profileCursors") => {
                        serde_json::from_value::<legacy_sync::ProfileCursor>(raw.clone()).is_ok()
                    }
                    ("spaces.json", _) => {
                        serde_json::from_value::<legacy_sync::SpaceCursor>(raw.clone()).is_ok()
                    }
                    _ => serde_json::from_value::<legacy_sync::OwnedCursor>(raw.clone()).is_ok(),
                }
            });
            out.discarded += (before - cursors.len()) as u64;
        }
        let normalized = serde_json::to_vec(&value).map_err(|_| Error::Malformed)?;
        let body = if name == "spaces.json" {
            Body::Default(DefaultValue {
                domain: DefaultsDomain::Account,
                key: legacy_sync::SPACE_TABLE_KEY.into(),
                value: scalar_plist(&Value::Data(normalized))?,
            })
        } else {
            // Internal normalized container only. This is never exposed as a
            // Mac source manifest or passed through the Windows-source guard.
            Body::FilePart(FilePart {
                kind: FileKind::MacSync,
                name: name.clone(),
                offset: 0,
                content: normalized,
            })
        };
        out.records.push(Record {
            handle: format!("sync:{name}").into_bytes(),
            body,
            extensions,
        });
    }
    legacy_sync::read(&out.records).map_err(|_| Error::Malformed)?;
    Ok(out)
}

#[cfg(test)]
mod file_tests {
    use super::*;
    #[test]
    fn converts_owned_baselines_without_rounding_or_dropping_pending_deletion() {
        let bytes=br#"{"formatVersion":1,"cursors":{"id":{"entityId":"e","version":"9223372036854775807","reconciled":"AP8=","pendingDelete":true,"pendingTombstone":false,"deleteDecidedAtMs":"9007199254740993","deleteRejectRounds":2,"deletedAtMs":"-1"}}}"#;
        let input = [("bookmarks-cursors.json".into(), bytes.to_vec())].into();
        let converted = convert_files(&input).unwrap();
        let state = phi_core::legacy_sync::read(&converted.records).unwrap();
        let c = &state.owned[0].as_ref().unwrap()["id"];
        assert_eq!(c.version, i64::MAX);
        assert_eq!(c.delete_decided_at_ms, 9007199254740993);
        assert_eq!(c.reconciled, Some(vec![0, 255]));
        assert!(c.pending_delete);
        assert_eq!(c.deleted_at_ms, Some(-1));
        assert_eq!(input["bookmarks-cursors.json"], bytes);
        let bad = String::from_utf8(bytes.to_vec())
            .unwrap()
            .replace("\"version\":", "\"version\":\"1\",\"version\":");
        assert!(
            convert_files(&[("bookmarks-cursors.json".into(), bad.into_bytes())].into()).is_err()
        );
    }
    #[test]
    fn absent_windows_flags_and_one_bad_cursor_keep_other_entries() {
        let bytes=br#"{"formatVersion":2,"cursors":{"ok":{"version":"7","pendingDelete":false,"pendingTombstone":false,"hidden":false,"deleteRejectRounds":0,"future":true},"bad":{"version":"invalid"}}}"#;
        let out = convert_files(&[("spaces.json".into(), bytes.to_vec())].into()).unwrap();
        let state = phi_core::legacy_sync::read(&out.records).unwrap();
        let table = state.spaces.unwrap();
        assert_eq!(table.cursors.len(), 1);
        assert_eq!(table.cursors["ok"].version, 7);
        assert_eq!(out.discarded, 2);
    }
    #[test]
    fn string_versions_preserve_tombstones_and_account_journals() {
        let bytes = br#"{"formatVersion":2,"unmatchedTombstones":[{"version":"9007199254740993","entityId":"id","clientTagHash":"tag"}]}"#;
        let mut records = convert_files(&[("spaces.json".into(), bytes.to_vec())].into())
            .unwrap()
            .records;
        records.extend(key_state_records(br#"{"sync.pairingLocalReset":{"v":1,"deviceKeyID":"AAAAAAAAAAAAAAAAAAAAAA","deleteProfileIds":[],"startedAtMs":"123"},"sync.profileDeletionIntents":{"uuid":"local"}}"#).unwrap());
        let state = phi_core::legacy_sync::read(&records).unwrap();
        assert_eq!(
            state.spaces.unwrap().unmatched_tombstones[0].version,
            9007199254740993
        );
        assert_eq!(state.local_reset.unwrap().started_at_ms, 123);
        assert_eq!(state.deletion_intents.unwrap()["uuid"], "local");
    }
    #[test]
    fn converts_spaces_and_preserves_windows_replay_coverage() {
        let bytes=br#"{"formatVersion":2,"cursors":{},"drainInProgress":false,"hasDrainedFullReplay":true,"hadRecords":true,"spaceSectionEnabled":true,"markerMovedWhileGateShut":false,"didReplayForEmptyTable":true,"unreadableTagHashes":{"tag":"9007199254740993"},"replayedKinds":["bookmarks","pins"],"inboundAcceptanceVersion":1}"#;
        let out = convert_files(&[("spaces.json".into(), bytes.to_vec())].into()).unwrap();
        let state = phi_core::legacy_sync::read(&out.records).unwrap();
        assert_eq!(
            state.spaces.unwrap().unreadable_tag_hashes["tag"],
            9007199254740993
        );
        assert_eq!(
            out.replayed_kinds.unwrap(),
            ["bookmarks".into(), "pins".into()].into()
        );
        assert_eq!(out.records[0].extensions[0].field, "windows.replayedKinds");
    }
    #[test]
    fn serializes_engine_values_for_the_shared_strict_decoder() {
        let records = engine_records(
            "account|中",
            &[
                ("phi.sync.hlcMax".into(), i64::MAX.to_string()),
                ("phi.sync.lastEntity".into(), "00ff".into()),
            ]
            .into(),
        )
        .unwrap();
        for r in records {
            let phi_core::legacy_export::Body::Default(d) = r.body else {
                panic!()
            };
            assert!(phi_core::legacy_import::plist::decode(&d.value).is_ok());
        }
    }
}

/// Convert the reviewed synced settings. Device-only preferences remain in the
/// host backup; they are not invented core settings.
pub fn settings_records(
    preferences: &[u8],
    sidecars: &[u8],
) -> Result<Vec<phi_core::legacy_export::Record>, Error> {
    use base64::Engine;
    use phi_core::{
        legacy_export::*,
        settings,
        wire::{Message, SettingValue},
    };
    use serde_json::Value as J;
    fn object(bytes: &[u8]) -> Result<serde_json::Map<String, J>, Error> {
        if phi_core::legacy_sync::repeats_a_key(bytes) {
            return Err(Error::Malformed);
        }
        let J::Object(value) = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)? else {
            return Err(Error::Malformed);
        };
        Ok(value)
    }
    let preferences = object(preferences)?;
    let sidecars = object(sidecars)?;
    // The default-space mirror is a device cache, not a stamped setting.
    if sidecars.contains_key("PhiDefaultSpaceUuid.mirror") {
        return Ok(vec![]);
    }
    for key in sidecars.keys() {
        let (name, suffix) = key.rsplit_once('.').ok_or(Error::UnknownKey)?;
        if settings::Key::from_wire(name).is_none()
            || !["phiSyncTs", "phiSyncVal", "phiSyncHeld", "phiSyncHeldLocal"].contains(&suffix)
        {
            return Err(Error::UnknownKey);
        }
    }
    let mut values = BTreeMap::new();
    for key in settings::ALL {
        let name = key.as_str();
        // A held peer value is not the local setting displayed by Windows.
        let value = preferences.get(name).cloned();
        if let Some(value) = value {
            let scalar = match value {
                J::Bool(v) => phi_core::wire::Scalar::Bool(v),
                J::String(v) => phi_core::wire::Scalar::String(v),
                J::Number(v) => phi_core::wire::Scalar::Int(v.as_i64().ok_or(Error::Malformed)?),
                _ => return Err(Error::Malformed),
            };
            if !key.accepts(&scalar) {
                return Err(Error::Malformed);
            }
            values.insert(
                name.to_owned(),
                match scalar {
                    phi_core::wire::Scalar::Bool(v) => Value::Bool(v),
                    phi_core::wire::Scalar::String(v) => Value::String(v),
                    phi_core::wire::Scalar::Int(v) => Value::Integer(v),
                },
            );
        }
        if let Some(value) = sidecars.get(&format!("{name}.phiSyncTs")) {
            let text = value.as_str().ok_or(Error::Malformed)?;
            let n: i64 = text.parse().map_err(|_| Error::Malformed)?;
            if n.to_string() != text {
                return Err(Error::Malformed);
            }
            values.insert(format!("{name}.phiSyncTs"), Value::Integer(n));
        }
        if let Some(value) = sidecars.get(&format!("{name}.phiSyncVal")) {
            let text = value.as_str().ok_or(Error::Malformed)?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|_| Error::Malformed)?;
            SettingValue::decode(&bytes).map_err(|_| Error::Malformed)?;
            values.insert(format!("{name}.phiSyncVal"), Value::Data(bytes));
        }
    }
    values
        .into_iter()
        .map(|(key, value)| {
            Ok(Record {
                handle: format!("windows-setting:{key}").into_bytes(),
                extensions: vec![],
                body: Body::Default(DefaultValue {
                    domain: DefaultsDomain::Device,
                    key,
                    value: scalar_plist(&value)?,
                }),
            })
        })
        .collect()
}

#[cfg(test)]
mod settings_tests {
    use super::*;
    #[test]
    fn damaged_setting_does_not_discard_siblings_or_saturations() {
        let mut rows = Vec::new();
        let mut dropped = Vec::new();
        append(
            "PhiPreferences.json",
            "account",
            br#"{"layoutMode":"balanced","layoutMode":"comfortable","alwaysShowURLPath":true}"#
                .to_vec(),
            &mut rows,
            &mut dropped,
        )
        .unwrap();
        append(
            "defaults/account_defaults.json",
            "account",
            br#"{"spaceThemeSaturations":false,"winSpaceSaturations":{"work":75}}"#.to_vec(),
            &mut rows,
            &mut dropped,
        )
        .unwrap();
        let keys: Vec<_> = rows
            .iter()
            .filter_map(|r| match &r.body {
                phi_core::legacy_export::Body::Default(d) => Some(d.key.as_str()),
                _ => None,
            })
            .collect();
        assert!(keys.contains(&"alwaysShowURLPath"));
        assert!(keys.contains(&"spaceThemeSaturations"));
        assert_eq!(dropped.iter().map(|d| d.count).sum::<u64>(), 2);
    }
    #[test]
    fn keeps_displayed_value_and_full_width_sidecars() {
        use phi_core::legacy_export::Body;
        let rows = settings_records(br#"{"layoutMode":"balanced","alwaysShowURLPath":true,"deviceOnly":{"x":1}}"#,
            br#"{"layoutMode.phiSyncHeld":"comfortable","layoutMode.phiSyncHeldLocal":"balanced","alwaysShowURLPath.phiSyncTs":"9007199254740993"}"#).unwrap();
        let values: BTreeMap<_, _> = rows
            .iter()
            .map(|r| {
                let Body::Default(d) = &r.body else { panic!() };
                (
                    d.key.clone(),
                    phi_core::legacy_import::plist::decode(&d.value).unwrap(),
                )
            })
            .collect();
        assert_eq!(values["layoutMode"], Value::String("balanced".into()));
        assert_eq!(
            values["alwaysShowURLPath.phiSyncTs"],
            Value::Integer(9007199254740993)
        );
        for bytes in [
            br#"{"alwaysShowURLPath.phiSyncTs":"01"}"#.as_slice(),
            br#"{"alwaysShowURLPath.phiSyncVal":"not-base64"}"#.as_slice(),
            br#"{"future.phiSyncTs":"1"}"#.as_slice(),
        ] {
            assert!(settings_records(b"{}", bytes).is_err());
        }
        assert!(
            settings_records(
                br#"{"alwaysShowURLPath":true,"alwaysShowURLPath":false}"#,
                b"{}"
            )
            .is_err()
        );
    }
}

/// Account defaults use inline JSON on Windows. Preserve unknown local keys as
/// typed defaults evidence; refuse unknown sync keys rather than invent truth.
pub fn account_defaults_records(
    bytes: &[u8],
) -> Result<Vec<phi_core::legacy_export::Record>, Error> {
    use phi_core::legacy_export::*;
    fn convert(j: &serde_json::Value, depth: usize, nodes: &mut usize) -> Result<Value, Error> {
        *nodes += 1;
        if depth > 32 || *nodes > 65536 {
            return Err(Error::Malformed);
        }
        Ok(match j {
            serde_json::Value::Bool(v) => Value::Bool(*v),
            serde_json::Value::String(v) => Value::String(v.clone()),
            serde_json::Value::Number(v) => {
                if let Some(i) = v.as_i64() {
                    Value::Integer(i)
                } else {
                    if v.is_u64() {
                        return Err(Error::Malformed);
                    }
                    Value::Real64(
                        v.as_f64()
                            .filter(|f| f.is_finite())
                            .ok_or(Error::Malformed)?
                            .to_bits(),
                    )
                }
            }
            serde_json::Value::Array(v) => Value::Array(
                v.iter()
                    .map(|j| convert(j, depth + 1, nodes))
                    .collect::<Result<_, _>>()?,
            ),
            serde_json::Value::Object(v) => Value::Dict(
                v.iter()
                    .map(|(k, j)| Ok((k.clone(), convert(j, depth + 1, nodes)?)))
                    .collect::<Result<_, Error>>()?,
            ),
            _ => return Err(Error::Malformed),
        })
    }
    fn plist(value: &Value) -> Result<Vec<u8>, Error> {
        fn length(out: &mut Vec<u8>, tag: u8, n: usize) {
            if n < 15 {
                out.push(tag | n as u8)
            } else {
                out.extend([tag | 15, 0x13]);
                out.extend((n as u64).to_be_bytes());
            }
        }
        fn add(v: &Value, objects: &mut Vec<Vec<u8>>) -> u64 {
            let mut out = vec![];
            match v {
                Value::Bool(v) => out.push(if *v { 9 } else { 8 }),
                Value::Integer(v) => {
                    out.push(0x13);
                    out.extend(v.to_be_bytes());
                }
                Value::Real64(v) => {
                    out.push(0x23);
                    out.extend(v.to_be_bytes());
                }
                Value::String(v) => {
                    let u: Vec<_> = v.encode_utf16().collect();
                    length(&mut out, 0x60, u.len());
                    for c in u {
                        out.extend(c.to_be_bytes());
                    }
                }
                Value::Data(v) => {
                    length(&mut out, 0x40, v.len());
                    out.extend(v);
                }
                Value::Array(v) => {
                    length(&mut out, 0xa0, v.len());
                    for c in v {
                        out.extend(add(c, objects).to_be_bytes());
                    }
                }
                Value::Dict(v) => {
                    length(&mut out, 0xd0, v.len());
                    for (k, _) in v {
                        out.extend(add(&Value::String(k.clone()), objects).to_be_bytes());
                    }
                    for (_, c) in v {
                        out.extend(add(c, objects).to_be_bytes());
                    }
                }
                Value::Real32(_) => unreachable!(),
            }
            let id = objects.len() as u64;
            objects.push(out);
            id
        }
        let mut objects = vec![];
        let top = add(value, &mut objects);
        let mut out = b"bplist00".to_vec();
        let mut offsets = vec![];
        for object in &objects {
            offsets.push(out.len() as u64);
            out.extend(object);
        }
        let table = out.len() as u64;
        for offset in offsets {
            out.extend(offset.to_be_bytes());
        }
        out.extend([0, 0, 0, 0, 0, 0, 8, 8]);
        out.extend((objects.len() as u64).to_be_bytes());
        out.extend(top.to_be_bytes());
        out.extend(table.to_be_bytes());
        if phi_core::legacy_import::plist::decode(&out).map_err(|_| Error::Malformed)? != *value {
            return Err(Error::Malformed);
        }
        Ok(out)
    }
    if phi_core::legacy_sync::repeats_a_key(bytes) {
        return Err(Error::Malformed);
    }
    let json: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
    let object = json.as_object().ok_or(Error::Malformed)?;
    let mut nodes = 0;
    object
        .iter()
        .map(|(key, j)| {
            if key.starts_with("sync.") || key.starts_with("phi.sync.") {
                return Err(Error::UnknownKey);
            }
            let value = if key == "spaceThemePalettes" {
                Value::Data(serde_json::to_vec(j).map_err(|_| Error::Malformed)?)
            } else {
                convert(j, 0, &mut nodes)?
            };
            Ok(Record {
                handle: format!("windows-default:{key}").into_bytes(),
                extensions: vec![],
                body: Body::Default(DefaultValue {
                    domain: DefaultsDomain::Account,
                    key: key.clone(),
                    value: plist(&value)?,
                }),
            })
        })
        .collect()
}

/// A bad optional field is local to its key. Never treat it as a reason to
/// discard a sibling preference, another cursor table or the whole account.
pub(crate) fn append(
    relative: &str,
    account: &str,
    bytes: Vec<u8>,
    records: &mut Vec<phi_core::legacy_export::Record>,
    dropped: &mut Vec<phi_core::legacy_normalize::Disposition>,
) -> Result<(), Error> {
    use phi_core::{
        legacy_import::{RefusalReason as R, RefusedRecordKind as K},
        legacy_normalize::{Action, Disposition},
    };
    use serde_json::Value as J;
    // Pass even a damaged marker through the shared repair path: it
    // preserves removal and reconfiguration flags before dropping the rest.
    if relative == "sync/marker.json" {
        use phi_core::legacy_export::{Body, FileKind, FilePart, Record};
        records.push(Record {
            handle: b"sync:marker.json".to_vec(),
            extensions: vec![],
            body: Body::FilePart(FilePart {
                kind: FileKind::MacSync,
                name: "marker.json".into(),
                offset: 0,
                content: bytes,
            }),
        });
        return Ok(());
    }
    let mut count = |record, reason, action, n| {
        if let Some(d) = dropped
            .iter_mut()
            .find(|d| d.record == record && d.reason == reason && d.action == action)
        {
            d.count += n;
        } else {
            dropped.push(Disposition {
                record,
                reason,
                action,
                count: n,
            });
        }
    };
    if let Some(name) = relative.strip_prefix("sync/")
        && name != "key_state.json"
    {
        match convert_files(&[(name.to_owned(), bytes)].into()) {
            Ok(files) => {
                if files.discarded > 0 {
                    count(
                        K::FilePart,
                        R::SyncPartMalformed,
                        Action::BookkeepingDropped,
                        files.discarded,
                    );
                }
                records.extend(files.records);
            }
            Err(Error::FutureSpaceFormat) => return Err(Error::FutureSpaceFormat),
            Err(_) => count(
                K::FilePart,
                R::SyncPartMalformed,
                Action::BookkeepingDropped,
                1,
            ),
        }
        return Ok(());
    }
    let defaults = relative.starts_with("defaults/") || relative == "PhiPreferences.json";
    let mut invalid = || {
        if defaults {
            count(
                K::Default,
                R::DeviceSettingValueInvalid,
                Action::DroppedNotShown,
                1,
            )
        } else {
            count(
                K::Default,
                R::SyncPartMalformed,
                Action::BookkeepingDropped,
                1,
            )
        }
    };
    if phi_core::legacy_sync::repeats_a_key(&bytes) {
        invalid();
        if !defaults {
            return Ok(());
        }
    }
    let Some(J::Object(mut object)) = phi_core::legacy_sync::first_of_repeated(&bytes) else {
        invalid();
        return Ok(());
    };
    if relative.starts_with("defaults/")
        && let Some(J::Object(values)) = object.remove("winSpaceSaturations")
    {
        // Windows uses one 0..100 override for both appearances. A negative
        // value inherits the global slider. The core stores fractions by role.
        let nested = object
            .entry("spaceThemeSaturations")
            .or_insert_with(|| serde_json::json!({}));
        if !nested.is_object() {
            invalid();
            *nested = serde_json::json!({});
        }
        if let Some(map) = nested.as_object_mut() {
            for (id, value) in values {
                let Some(n) = value.as_i64() else {
                    invalid();
                    continue;
                };
                if n < 0 {
                    continue;
                }
                let fraction = n.min(100) as f64 / 100.;
                map.insert(id,serde_json::json!({"overlayLight":fraction,"overlayDark":fraction,"windowBackgroundDark":fraction}));
            }
        }
    }
    for (key, value) in object {
        let Ok(one) = serde_json::to_vec(&serde_json::json!({(key):value})) else {
            invalid();
            continue;
        };
        let converted = match relative {
            "PhiPreferences.json" => settings_records(&one, b"{}"),
            "PhiSyncSidecars.json" => settings_records(b"{}", &one),
            "sync/key_state.json" => key_state_records(&one),
            "defaults/account_defaults.json" => account_defaults_records(&one),
            _ => engine_json_records(account, &one),
        };
        match converted {
            Ok(rows) => records.extend(rows),
            Err(Error::FutureSpaceFormat) => return Err(Error::FutureSpaceFormat),
            Err(_) => invalid(),
        }
    }
    Ok(())
}
