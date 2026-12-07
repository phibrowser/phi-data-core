use phi_core::{
    settings::{ALL, CaptureError, CapturedPreferences, Key, Ownership, legacy},
    wire::{Message, Scalar, SettingValue},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn fixture() -> Value {
    let bytes = include_bytes!("fixtures/settings.json");
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        // Re-recorded at the reviewed Mac revision 461fd42d (the eleventh
        // setting `newTabsAtTop`); the frozen copy at the original pin is
        // `5a03c2a4…d806`, and `check_repin_identity.py --removed-setting
        // newTabsAtTop` shows that nothing else changed.
        "984ef53bab42edde0eca9a0714f1a9dcb71c3f1534cc4c075dcf24e2f8de432b"
    );
    serde_json::from_slice(bytes).unwrap()
}
fn hex(value: &Value) -> Vec<u8> {
    value
        .as_str()
        .unwrap()
        .as_bytes()
        .chunks_exact(2)
        .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect()
}
fn values(value: &Value) -> BTreeMap<Key, SettingValue> {
    value
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, value)| {
            (
                Key::from_wire(key).unwrap(),
                SettingValue::decode(&hex(value)).unwrap(),
            )
        })
        .collect()
}
fn sidecars(value: &Value) -> BTreeMap<Key, legacy::Sidecar> {
    value
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, value)| {
            (
                Key::from_wire(key).unwrap(),
                legacy::Sidecar {
                    stamp: value["stamp"].as_str().map(|s| s.parse().unwrap()),
                    signature: value["signature"]
                        .as_str()
                        .map(|_| hex(&value["signature"])),
                },
            )
        })
        .collect()
}
fn scalar(value: &Value) -> Scalar {
    if let Some(flag) = value.as_bool() {
        Scalar::Bool(flag)
    } else if let Some(number) = value.as_i64() {
        Scalar::Int(number)
    } else {
        Scalar::String(value.as_str().unwrap().into())
    }
}

#[test]
fn frozen_registry_defaults_and_17_typed_legacy_reads_match_mac() {
    let fixture = fixture();
    let keys: Vec<_> = ALL.iter().map(|key| key.as_str()).collect();
    assert_eq!(serde_json::to_value(keys).unwrap(), fixture["registry"]);
    assert_eq!(fixture["reads"].as_array().unwrap().len(), 17);
    for case in fixture["reads"].as_array().unwrap() {
        let preferences = case["initial"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), scalar(value)))
            .collect();
        let reads = legacy::read(&preferences).unwrap();
        assert_eq!(reads, values(&case["values"]), "{case}");
        assert_eq!(
            legacy::value_signature(&reads),
            hex(&case["value_signature"])
        );
    }
    let fresh = legacy::read(&BTreeMap::new()).unwrap();
    for key in ALL {
        assert_eq!(
            fresh.get(&key).and_then(|v| v.value.clone()),
            key.default_value()
        );
    }
}

#[test]
fn all_750_apply_cases_match_the_allowlist_and_record_unknown_field_readback_loss() {
    let fixture = fixture();
    let cases = fixture["applies"].as_array().unwrap();
    assert_eq!(cases.len(), 750);
    let mut written_without_sidecars = 0;
    for case in cases {
        let key = Key::from_wire(case["key"].as_str().unwrap());
        let incoming = SettingValue::decode(&hex(&case["value"])).unwrap();
        let accepted =
            key.is_some_and(|key| incoming.value.as_ref().is_some_and(|v| key.accepts(v)));
        let before = values(&case["before"]);
        let after = values(&case["after"]);
        assert_eq!(
            case["landed"].as_bool().unwrap(),
            accepted && incoming.unknown.is_empty(),
            "{case}"
        );
        let mut expected = before.clone();
        if accepted {
            expected.insert(
                key.unwrap(),
                SettingValue {
                    value: incoming.value.clone(),
                    ..SettingValue::default()
                },
            );
        }
        assert_eq!(after, expected, "{case}");
        if !incoming.unknown.is_empty() && before != after {
            written_without_sidecars += 1;
            assert_eq!(case["changed"], 0);
            assert!(sidecars(&case["sidecars"]).is_empty());
        }
    }
    assert!(written_without_sidecars > 0);
}

#[test]
fn all_80_legacy_snapshot_and_sidecar_cases_match_without_repeat_restamping() {
    let fixture = fixture();
    assert_eq!(fixture["snapshots"].as_array().unwrap().len(), 80);
    for case in fixture["snapshots"].as_array().unwrap() {
        let reads = values(&case["values"]);
        let before = sidecars(&case["before"]);
        let now = case["now"].as_str().unwrap().parse().unwrap();
        let (output, updated) = legacy::snapshot(&reads, &before, now);
        let expected = values(&case["snapshot"])
            .into_iter()
            .map(|(key, value)| (key.as_str().to_owned(), value))
            .collect();
        assert_eq!(output.values, expected, "{case}");
        assert_eq!(updated, sidecars(&case["after"]), "{case}");
        assert_eq!(
            legacy::snapshot(&reads, &updated, i64::MAX),
            (output, updated)
        );
    }
}

#[test]
fn capture_requires_all_ordinary_values_and_never_accepts_owner_registers() {
    let ordinary: Vec<_> = ALL
        .into_iter()
        .filter_map(|key| key.default_value().map(|value| (key, value)))
        .collect();
    let captured = CapturedPreferences::new(ordinary.clone()).unwrap();
    let seeds = captured.seeds();
    assert_eq!(seeds.len(), 11);
    assert!(
        seeds
            .values()
            .all(|v| v.updated_at_ms == 0 && v.unknown.is_empty())
    );
    for key in ALL {
        let mut input = ordinary.clone();
        if key.ownership() != Ownership::Preference {
            input.push((key, Scalar::String("profile".into())));
            assert_eq!(
                CapturedPreferences::new(input),
                Err(CaptureError::OwnerRegister(key))
            );
        } else {
            input.retain(|(k, _)| *k != key);
            assert_eq!(
                CapturedPreferences::new(input.clone()),
                Err(CaptureError::Missing(key))
            );
            input.push((key, Scalar::String(String::new())));
            assert_eq!(
                CapturedPreferences::new(input),
                Err(CaptureError::InvalidValue(key))
            );
            let mut duplicate = ordinary.clone();
            duplicate.push((key, key.default_value().unwrap()));
            assert_eq!(
                CapturedPreferences::new(duplicate),
                Err(CaptureError::Duplicate(key))
            );
        }
    }
    assert_eq!(Key::from_wire("LAYOUTMODE"), None);
    assert_eq!(Key::from_wire("PhiThemeSnapshots"), None);
}

#[test]
fn unsupported_preference_types_are_refused_and_unknown_source_keys_are_not_imported() {
    for key in ALL {
        let wrong = match key.default_value() {
            Some(Scalar::Bool(_)) => Scalar::Int(0),
            Some(Scalar::Int(_)) => Scalar::Bool(false),
            _ => Scalar::Bool(false),
        };
        let input = BTreeMap::from([(key.as_str().into(), wrong)]);
        assert_eq!(legacy::read(&input), Err(legacy::UnsupportedPreferenceType));
    }
    let with_future =
        legacy::read(&BTreeMap::from([("futureKey".into(), Scalar::Int(42))])).unwrap();
    assert_eq!(with_future, legacy::read(&BTreeMap::new()).unwrap());
}

#[test]
fn legacy_sidecars_preserve_absent_owner_evidence_and_compare_exact_value_bytes() {
    let reads = legacy::read(&BTreeMap::new()).unwrap();
    let owner = legacy::Sidecar {
        stamp: Some(999),
        signature: Some(vec![0xff]),
    };
    let sidecar = BTreeMap::from([(Key::PinScope, owner.clone())]);
    let (first, mut updated) = legacy::snapshot(&reads, &sidecar, 10);
    assert!(!first.values.contains_key(Key::PinScope.as_str()));
    assert_eq!(updated[&Key::PinScope], owner);
    let mut reads = reads;
    reads.insert(Key::Theme, SettingValue::string("é", 0));
    updated.insert(
        Key::Theme,
        legacy::Sidecar {
            stamp: Some(20),
            signature: Some(SettingValue::string("e\u{301}", 0).encode()),
        },
    );
    let (output, _) = legacy::snapshot(&reads, &updated, 10);
    assert_eq!(output.values[Key::Theme.as_str()].updated_at_ms, 21);
}

#[test]
fn default_role_reseed_matches_all_15_frozen_native_outcomes_and_zero_sidecars() {
    use phi_core::settings::default_space::{Reseed, reseed};
    let f = fixture();
    let cases = f["reseeds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == "default_space")
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 15);
    for c in cases {
        let mut mirrors = BTreeMap::new();
        if let Some(value) = c["mirror"].as_str() {
            mirrors.insert("PhiDefaultSpaceUuid".into(), Scalar::String(value.into()));
        }
        let mut expected_sidecars = BTreeMap::new();
        let outcome = reseed(c["row"].as_str(), c["mirror"].as_str());
        let label = match outcome {
            Reseed::Seed(id) => {
                let value = SettingValue::string(id, 0);
                mirrors.insert("PhiDefaultSpaceUuid".into(), Scalar::String(id.into()));
                expected_sidecars.insert(
                    Key::DefaultSpaceRole,
                    legacy::Sidecar {
                        stamp: Some(0),
                        signature: Some(phi_core::merge::value_signature(&value)),
                    },
                );
                "seeded".to_owned()
            }
            Reseed::Noop => "noop".into(),
            Reseed::ApplyRegister(id) => format!("applyRegister(uuid: {id:?})"),
        };
        assert_eq!(label, c["result"].as_str().unwrap(), "{c}");
        assert_eq!(expected_sidecars, sidecars(&c["sidecars"]), "{c}");
        let (snapshot, _) =
            legacy::snapshot(&legacy::read(&mirrors).unwrap(), &expected_sidecars, 123);
        assert_eq!(
            snapshot.values,
            values(&c["snapshot"])
                .into_iter()
                .map(|(k, v)| (k.as_str().into(), v))
                .collect(),
            "{c}"
        );
    }
}

#[test]
fn pin_scope_reseed_matches_all_20_frozen_native_outcomes_and_zero_sidecars() {
    use phi_core::settings::pin_scope::{Reseed, name, parse, reseed};
    let f = fixture();
    let cases = f["reseeds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == "pin")
        .collect::<Vec<_>>();
    assert_eq!(cases.len(), 20);
    for c in cases {
        let mut mirrors = BTreeMap::new();
        if let Some(value) = c["mirror"].as_str() {
            mirrors.insert(Key::PinScope.as_str().into(), Scalar::String(value.into()));
        }
        let mut expected_sidecars = BTreeMap::new();
        let outcome = reseed(c["row"].as_str().and_then(parse), c["mirror"].as_str());
        let label = match outcome {
            Reseed::Seed(scope) => {
                let value = SettingValue::string(name(scope), 0);
                mirrors.insert(
                    Key::PinScope.as_str().into(),
                    Scalar::String(name(scope).into()),
                );
                expected_sidecars.insert(
                    Key::PinScope,
                    legacy::Sidecar {
                        stamp: Some(0),
                        signature: Some(phi_core::merge::value_signature(&value)),
                    },
                );
                "seeded".to_owned()
            }
            Reseed::Noop => "noop".into(),
            Reseed::Unavailable => "rowUnavailable".into(),
            Reseed::Follow(scope) => format!(
                "runLocalMigration(to: Reference.PinnedTabScope.{})",
                name(scope)
            ),
        };
        assert_eq!(label, c["result"].as_str().unwrap(), "{c}");
        assert_eq!(expected_sidecars, sidecars(&c["sidecars"]), "{c}");
        let (snapshot, _) =
            legacy::snapshot(&legacy::read(&mirrors).unwrap(), &expected_sidecars, 123);
        assert_eq!(
            snapshot.values,
            values(&c["snapshot"])
                .into_iter()
                .map(|(k, v)| (k.as_str().into(), v))
                .collect(),
            "{c}"
        );
    }
}
