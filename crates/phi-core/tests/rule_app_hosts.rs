//! App rule hosts (`app:<bundle id>`, Mac 48d4c4a6, provenance re-recorded at the
//! reviewed 094e85c8 and 574c20c4 with byte-identical cases) against the native reviewed
//! refusal, normalization and grammar outputs in `fixtures/rule_app_hosts.json`
//! (recorded by `scripts/check_rule_app_host_reference.py`, never from Rust).
use phi_core::{
    ids::{RuleUuid, SpaceUuid},
    normalize,
    rules::{
        Target, is_source_app_host,
        landing::{self, Action, Arrival, Input, Owner, Refusal},
    },
    wire::{EntityKind, Message, PhiEntity, SettingValue, UrlRuleEntity, value},
};
use serde_json::Value;
use std::collections::BTreeMap;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/rule_app_hosts.json")).unwrap()
}
fn wire(host: &str) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::UrlRule(UrlRuleEntity {
            rule_uuid: "r8a".into(),
            host: Some(SettingValue::string(host, 10)),
            path_prefix: Some(SettingValue::string("", 10)),
            target_space_uuid: Some(SettingValue::string("account", 10)),
            rank: Some(SettingValue::string("V", 0)),
            ..Default::default()
        })),
        // Unknown envelope bytes must survive landing unchanged.
        unknown: vec![0xa0, 6, 72],
    }
    .encode()
}
fn input(raw: Vec<u8>) -> Input {
    Input {
        arrivals: vec![Arrival {
            payload: raw,
            server_id: "server-r8a".into(),
            version: 1,
        }],
        owners: BTreeMap::from([(
            SpaceUuid::new("account".into()).unwrap(),
            Owner {
                target: Target::Default,
                eligible: true,
            },
        )]),
        ..Default::default()
    }
}
fn native(name: &Value) -> Option<Refusal> {
    match name.as_str() {
        None => None,
        Some("emptyHost") => Some(Refusal::EmptyHost),
        Some("degenerateHost") => Some(Refusal::DegenerateHost),
        Some("malformedHost") => Some(Refusal::MalformedHost),
        Some(other) => panic!("unexpected native refusal {other}"),
    }
}
/// The Rust planner's refusal for one arrival; an accepted arrival must create
/// the rule with the exact arrival bytes.
fn refusal(host: &str) -> Option<Refusal> {
    let raw = wire(host);
    let plan = landing::plan(&input(raw.clone())).unwrap();
    match plan.refused.as_slice() {
        [] => {
            let [step] = plan.steps.as_slice() else {
                panic!("accepted {host:?} must produce one step: {:?}", plan.steps)
            };
            assert_eq!(step.identity, RuleUuid::new("r8a".into()).unwrap());
            let Action::Create { payload, .. } = &step.action else {
                panic!("accepted {host:?} must create: {:?}", step.action)
            };
            assert_eq!(payload, &raw, "accepted {host:?} must keep its bytes");
            None
        }
        [refused] => {
            assert!(plan.steps.is_empty());
            assert_eq!(refused.payload, raw);
            Some(refused.reason)
        }
        many => panic!("one arrival refused twice: {many:?}"),
    }
}

#[test]
fn fixture_is_native_reviewed_provenance() {
    let f = fixture();
    assert_eq!(f["format"], 1);
    assert_eq!(
        f["source_revision"],
        "461fd42daf4496597c0fad5d9dc03ecda4678685"
    );
    assert_eq!(f["cases"].as_array().unwrap().len(), 44);
}

#[test]
fn landing_accepts_and_refuses_exactly_the_native_app_hosts() {
    for case in fixture()["cases"].as_array().unwrap() {
        let host = case["host"].as_str().unwrap();
        assert_eq!(refusal(host), native(&case["refusal"]), "host {host:?}");
        let normalized = case["normalized"].as_str().unwrap();
        assert_eq!(normalize::host(host), normalized, "normalize {host:?}");
        assert_eq!(
            refusal(normalized),
            native(&case["normalized_refusal"]),
            "normalized host {normalized:?}"
        );
        assert_eq!(
            is_source_app_host(host),
            case["app_host"].as_bool().unwrap(),
            "grammar {host:?}"
        );
    }
}

#[test]
fn an_app_rule_round_trips_bytes_and_fields_unchanged() {
    for host in ["app:com.tinyspeck.slackmacgap", "APP:com.example.app"] {
        let raw = wire(host);
        let plan = landing::plan(&input(raw.clone())).unwrap();
        let [step] = plan.steps.as_slice() else {
            panic!()
        };
        let Action::Create { payload, .. } = &step.action else {
            panic!()
        };
        let decoded = PhiEntity::decode(payload).unwrap();
        assert_eq!(decoded.encode(), raw);
        let Some(EntityKind::UrlRule(rule)) = decoded.kind else {
            panic!()
        };
        // The wire host is preserved as sent, including its case; local
        // normalization lowercases it like any host.
        assert_eq!(value(&rule.host).str(), host);
        assert_eq!(decoded.unknown, vec![0xa0, 6, 72]);
    }
}
