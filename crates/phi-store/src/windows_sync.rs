//! Strict conversion of the Windows engine's string-backed state.
//! No keys/tokens and no network access. This is not a sync-cutover grant.
use phi_core::legacy_import::plist::Value;
use std::collections::BTreeMap;
#[derive(Debug, PartialEq)]
pub enum Error {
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
    out.insert(
        "phi.sync.cursorAccount".into(),
        Value::String(account.into()),
    );
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_full_width_clock_hex_baseline_and_attribution() {
        let input = [
            ("phi.sync.hlcMax".into(), i64::MAX.to_string()),
            ("phi.sync.lastEntity".into(), "00ffA1".into()),
            ("phi.sync.hasAdopted".into(), "1".into()),
        ]
        .into();
        let out = engine_state("raw|account", &input).unwrap();
        assert_eq!(out["phi.sync.hlcMax"], Value::Integer(i64::MAX));
        assert_eq!(out["phi.sync.lastEntity"], Value::Data(vec![0, 255, 161]));
        assert_eq!(
            out["phi.sync.cursorAccount"],
            Value::String("raw|account".into())
        );
        assert!(!out.contains_key("phi.sync.version"));
    }
    #[test]
    fn key_state_never_discards_pending_or_ambiguous_enrollment() {
        for value in [
            br#"{"phi.sync.pendingDeviceRegistration.id":"opaque"}"#.as_slice(),
            br#"{"sync.pairingEnrollment":{},"sync.pairingEnrollment":{}}"#.as_slice(),
            br#"{"sync.profileGlobalUuids":{"p":false}}"#.as_slice(),
            br#"{"sync.pairingEnrollment":{"version":1,"deviceKeyID":"id","paired":true,"future":true}}"#.as_slice(),
        ] { assert!(key_state_records(value).is_err()); }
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

/// Converted sync records plus Windows-only replay coverage. The host must
/// compare that coverage with the new runtime's registered kinds before any
/// writer is allowed; it must not infer that a shared marker covers new kinds.
#[derive(Debug)]
pub struct ConvertedFiles {
    pub records: Vec<phi_core::legacy_export::Record>,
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

/// Key-state objects are inline JSON on Windows, not account-defaults data.
/// Unknown state (especially pending registration) blocks rather than inventing
/// a completed enrollment. The shared reader validates each reviewed body.
pub fn key_state_records(bytes: &[u8]) -> Result<Vec<phi_core::legacy_export::Record>, Error> {
    use phi_core::legacy_export::*;
    if phi_core::legacy_sync::repeats_a_key(bytes) {
        return Err(Error::Malformed);
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
    let object = value.as_object().ok_or(Error::Malformed)?;
    let mut records = vec![];
    for (key, value) in object {
        if ![
            "sync.profileGlobalUuids",
            "sync.spaceGlobalUuids",
            "sync.pairingEnrollment",
        ]
        .contains(&key.as_str())
        {
            return Err(Error::UnknownKey);
        }
        let bytes = serde_json::to_vec(value).map_err(|_| Error::Malformed)?;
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
    phi_core::legacy_sync::read(&records).map_err(|_| Error::Malformed)?;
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

/// Read the reviewed Windows JSON files without truncating 64-bit numbers,
/// accepting duplicate keys, dropping future fields, or mutating source bytes.
/// `spaces.json` uses a file on Windows and one account defaults value on Mac.
/// Missing files remain absent. This is conversion, not a cutover permission.
pub fn convert_files(input: &BTreeMap<String, Vec<u8>>) -> Result<ConvertedFiles, Error> {
    use phi_core::{legacy_export::*, legacy_sync};
    use serde_json::Value as J;
    fn number(v: &mut J) -> Result<(), Error> {
        let text = v.as_str().ok_or(Error::Malformed)?;
        let n = text.parse::<i64>().map_err(|_| Error::Malformed)?;
        if n.to_string() != text {
            return Err(Error::Malformed);
        }
        *v = J::from(n);
        Ok(())
    }
    let mut out = ConvertedFiles {
        records: vec![],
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
        if legacy_sync::repeats_a_key(bytes) {
            return Err(Error::Malformed);
        }
        let mut value: J = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        let object = value.as_object_mut().ok_or(Error::Malformed)?;
        let mut extensions = vec![];
        if name != "marker.json" {
            let cursors = object
                .get_mut("cursors")
                .and_then(J::as_object_mut)
                .ok_or(Error::Malformed)?;
            for cursor in cursors.values_mut() {
                let cursor = cursor.as_object_mut().ok_or(Error::Malformed)?;
                let keys: &[&str] = if name == "spaces.json" {
                    &["version", "deletedAtMs", "refusedAtMs", "purgedAtMs"]
                } else {
                    &["version", "deleteDecidedAtMs", "deletedAtMs"]
                };
                for key in keys {
                    if let Some(v) = cursor.get_mut(*key) {
                        number(v)?;
                    }
                }
            }
        }
        if name == "spaces.json" {
            if let Some(hashes) = object.get_mut("unreadableTagHashes") {
                for v in hashes.as_object_mut().ok_or(Error::Malformed)?.values_mut() {
                    number(v)?;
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
        for bad in [
            String::from_utf8(bytes.to_vec())
                .unwrap()
                .replace("\"version\":", "\"version\":\"1\",\"version\":"),
            String::from_utf8(bytes.to_vec())
                .unwrap()
                .replace("\"entityId\":", "\"future\":true,\"entityId\":"),
        ] {
            assert!(
                convert_files(&[("bookmarks-cursors.json".into(), bad.into_bytes())].into())
                    .is_err()
            );
        }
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
/// account-wide seal for the Windows host; they are not invented core settings.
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
    // Refuse unreviewed sidecar semantics (including a future held-value form).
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
        let mut value = preferences.get(name).cloned();
        let held = sidecars.get(&format!("{name}.phiSyncHeld"));
        let stand_in = sidecars.get(&format!("{name}.phiSyncHeldLocal"));
        if held.is_some() || stand_in.is_some() {
            if !matches!(name, "layoutMode" | "PhiCurrentThemeId") {
                return Err(Error::UnknownKey);
            }
            let (Some(J::String(peer)), Some(J::String(local))) = (held, stand_in) else {
                return Err(Error::Malformed);
            };
            // With no persistent local truth, do not guess its registered default.
            let Some(J::String(current)) = &value else {
                return Err(Error::Malformed);
            };
            if current == local {
                value = Some(J::String(peer.clone()));
            }
        }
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
    fn held_values_and_full_width_sidecars_are_preserved() {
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
        assert_eq!(values["layoutMode"], Value::String("comfortable".into()));
        assert_eq!(
            values["alwaysShowURLPath.phiSyncTs"],
            Value::Integer(9007199254740993)
        );
        for bytes in [
            br#"{"alwaysShowURLPath.phiSyncTs":"01"}"#.as_slice(),
            br#"{"alwaysShowURLPath.phiSyncVal":"not-base64"}"#.as_slice(),
            br#"{"layoutMode.phiSyncHeld":"comfortable"}"#.as_slice(),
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
