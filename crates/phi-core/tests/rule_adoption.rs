use phi_core::{
    ids::{LocalRuleId, RuleUuid, SpaceUuid},
    legacy_stamp::{self, Clock, OwnedDates},
    rules::{
        Content,
        adoption::{self, History, Local, Remote, Requests},
    },
    timestamp::LocalTimestamp,
    wire::{EntityKind, Message, PhiEntity, value},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn identity(s: &str) -> RuleUuid {
    RuleUuid::new(s.into()).unwrap()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn date(v: &Value) -> Option<LocalTimestamp> {
    v.as_i64().map(LocalTimestamp::from_unix_milliseconds)
}
fn content(r: &Value) -> Content {
    Content {
        host: r["host"].as_str().unwrap().into(),
        path: r["path"].as_str().map(str::to_owned),
        ask: r["ask"].as_bool().unwrap(),
    }
}
fn owner(raw: Option<&str>, input: &Value) -> Option<SpaceUuid> {
    raw.filter(|s| {
        !s.is_empty()
            && !input["ineligible"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(s))
    })
    .map(|s| SpaceUuid::new(s.into()).unwrap())
}
fn remote(bytes: &[u8], input: &Value) -> Option<Remote> {
    let Some(EntityKind::UrlRule(r)) = PhiEntity::decode(bytes).ok()?.kind else {
        return None;
    };
    Some(Remote {
        identity: identity(&r.rule_uuid),
        content: Content {
            host: value(&r.host).str().into(),
            path: (!value(&r.path_prefix).str().is_empty())
                .then(|| value(&r.path_prefix).str().into()),
            ask: value(&r.ask).flag(),
        },
        owner: owner(Some(value(&r.target_space_uuid).str()), input),
    })
}
#[test]
fn actual_native_claim_prepass_pairing_and_full_merge_bytes() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/rule_adoption.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 768);
    let mut merges = 0;
    for (i, c) in fixture["cases"].as_array().unwrap().iter().enumerate() {
        let input = &c["input"];
        let expected = &c["output"];
        let mut locals: Vec<_> = input["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let cursor = r["identity"]
                    .as_str()
                    .and_then(|id| input["cursors"].get(id));
                let raw_owner = if r["space"] == "private-target" {
                    Some("incognito-space")
                } else {
                    input["owners"]
                        .get(r["space"].as_str().unwrap())
                        .and_then(Value::as_str)
                };
                Local {
                    id: LocalRuleId::new(r["id"].as_str().unwrap().into()).unwrap(),
                    identity: r["identity"].as_str().map(identity),
                    content: content(r),
                    owner: owner(raw_owner, input),
                    deleted: r["deleted"].as_bool().unwrap(),
                    history: cursor.map(|v| History {
                        server_identity: !v["entity_id"].as_str().unwrap().is_empty(),
                        server: v["server"].as_bool().unwrap(),
                        reconciled: v["reconciled"].as_bool().unwrap(),
                    }),
                    requests: Requests::None,
                }
            })
            .collect();
        let parked: Vec<_> = expected["parked"]
            .as_object()
            .unwrap()
            .values()
            .filter_map(|v| remote(&unhex(v.as_str().unwrap()), input))
            .collect();
        let mut arrivals: Vec<_> = expected["arrivals"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| remote(&unhex(v.as_str().unwrap()), input))
            .collect();
        let pairs = adoption::pair(&locals, &parked, &arrivals).unwrap();
        let got: BTreeMap<_, _> = pairs
            .iter()
            .map(|p| (p.identity.as_str(), p.local.as_str()))
            .collect();
        assert_eq!(json!(got), expected["pairs"], "case {i}");
        // Input order is not an identity election input.
        locals.reverse();
        arrivals.reverse();
        assert_eq!(pairs, adoption::pair(&locals, &parked, &arrivals).unwrap());
        for p in pairs {
            assert_eq!(
                p.previous.as_str(),
                expected["retired"][p.identity.as_str()].as_str().unwrap()
            );
            let r = input["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"].as_str() == Some(p.local.as_str()))
                .unwrap();
            let mut local = PhiEntity::decode(&unhex(
                expected["projections"][p.local.as_str()].as_str().unwrap(),
            ))
            .unwrap();
            let mut candidates = expected["parked"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), unhex(v.as_str().unwrap())))
                .collect::<BTreeMap<_, _>>();
            for v in expected["arrivals"].as_array().unwrap() {
                let raw = unhex(v.as_str().unwrap());
                let Some(EntityKind::UrlRule(e)) = PhiEntity::decode(&raw).unwrap().kind else {
                    panic!()
                };
                candidates.insert(e.rule_uuid, raw);
            }
            let raw = &candidates[p.identity.as_str()];
            let Some(EntityKind::UrlRule(remote)) = PhiEntity::decode(raw).unwrap().kind else {
                panic!()
            };
            let Some(EntityKind::UrlRule(projected)) = &mut local.kind else {
                panic!()
            };
            *projected = legacy_stamp::rule(
                projected,
                None,
                OwnedDates {
                    created: date(&r["created"]).unwrap(),
                    content: date(&r["content"]),
                },
                date(&r["target"]),
                value(&remote.rank).str(),
                Clock {
                    now: 9000,
                    high_water: 0,
                    wall_offset: input["offset"].as_i64().unwrap(),
                },
            )
            .unwrap();
            let merged = adoption::merge_claim(&p, &local.encode(), raw).unwrap();
            assert_eq!(
                hex(&merged.bytes),
                expected["merges"][p.identity.as_str()].as_str().unwrap(),
                "case {i}"
            );
            assert_eq!(
                merged.field_writes,
                expected["field_writes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some(p.identity.as_str()))
            );
            assert_eq!(
                merged.must_republish,
                expected["republish"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some(p.identity.as_str()))
            );
            merges += 1;
        }
    }
    assert!(
        merges > 30,
        "oracle must exercise actual claims, got {merges}"
    );
}
fn local(id: &str) -> Local {
    Local {
        id: LocalRuleId::new(format!("row-{id}")).unwrap(),
        identity: Some(identity(id)),
        content: Content {
            host: "example.test".into(),
            path: None,
            ask: false,
        },
        owner: Some(SpaceUuid::new("account".into()).unwrap()),
        deleted: false,
        history: None,
        requests: Requests::None,
    }
}
fn arrival(id: &str) -> Remote {
    let r = local(id);
    Remote {
        identity: r.identity.unwrap(),
        content: r.content,
        owner: r.owner,
    }
}
#[test]
fn uncertain_old_identity_is_never_rekeyed_and_unsent_retirement_is_explicit() {
    let mut a = local("a");
    let b = local("b");
    let remotes = [arrival("remote-1"), arrival("remote-2")];
    a.requests = Requests::Uncertain;
    let result = adoption::pair(&[a.clone(), b.clone()], &[], &remotes).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].previous, identity("b"));
    a.requests = Requests::ProvablyUnsent;
    let result = adoption::pair(&[b, a], &[], &remotes).unwrap();
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].previous, identity("a"));
    assert!(result[0].retire_prepared);
    assert!(!result[1].retire_prepared);
}
#[test]
fn aliases_duplicate_rows_and_unbounded_evidence_refuse_the_whole_plan() {
    assert!(adoption::pair(&[local("a"), local("a")], &[], &[arrival("r")]).is_err());
    assert!(adoption::pair(&[local("é")], &[], &[arrival("e\u{301}")]).is_err());
    let mut a = local("a");
    a.content.host = "x".repeat(16 * 1024 * 1024);
    assert!(adoption::pair(&[a], &[], &[]).is_err());
    let remote = arrival("r");
    assert!(adoption::pair(&[], &[], &vec![remote; 200001]).is_err());
}

#[test]
fn persisted_command_stamps_rank_and_remote_unknown_carrier_survive_rekey() {
    use phi_core::wire::{SettingValue, UrlRuleEntity};
    let pair = adoption::pair(&[local("old")], &[], &[arrival("new")])
        .unwrap()
        .remove(0);
    let mut l = UrlRuleEntity {
        rule_uuid: "old".into(),
        host: Some(SettingValue::string("example.test", 500)),
        path_prefix: Some(SettingValue::string("", 500)),
        ask: Some(SettingValue {
            value: Some(phi_core::wire::Scalar::Bool(true)),
            updated_at_ms: 500,
            ..Default::default()
        }),
        target_space_uuid: Some(SettingValue::string("account", 600)),
        rank: Some(SettingValue::string("authored-rank", 700)),
        created_at_ms: 10,
        ..Default::default()
    };
    let mut r = l.clone();
    r.rule_uuid = "new".into();
    r.host.as_mut().unwrap().updated_at_ms = 400;
    r.path_prefix.as_mut().unwrap().updated_at_ms = 400;
    r.ask = Some(SettingValue {
        value: Some(phi_core::wire::Scalar::Bool(false)),
        updated_at_ms: 400,
        ..Default::default()
    });
    r.rank = Some(SettingValue::string("inbound-rank", 20));
    r.unknown = vec![0xa0, 6, 1];
    let remote = PhiEntity {
        kind: Some(EntityKind::UrlRule(r)),
        unknown: vec![0xa8, 6, 2],
    }
    .encode();
    let wrap = |l| {
        PhiEntity {
            kind: Some(EntityKind::UrlRule(l)),
            ..Default::default()
        }
        .encode()
    };
    let result = adoption::merge_claim(&pair, &wrap(l.clone()), &remote).unwrap();
    assert!(result.must_republish && result.field_writes);
    assert_eq!(
        result,
        adoption::merge_claim(&pair, &wrap(l.clone()), &remote).unwrap()
    );
    let merged = PhiEntity::decode(&result.bytes).unwrap();
    assert_eq!(merged.unknown, vec![0xa8, 6, 2]);
    let Some(EntityKind::UrlRule(e)) = merged.kind else {
        panic!()
    };
    assert_eq!(e.rule_uuid, "new");
    assert_eq!(value(&e.host).updated_at_ms, 500);
    assert!(value(&e.ask).flag());
    assert_eq!(value(&e.target_space_uuid).updated_at_ms, 600);
    assert_eq!(value(&e.rank).updated_at_ms, 700);
    assert_eq!(value(&e.rank).str(), "authored-rank");
    assert_eq!(e.unknown, vec![0xa0, 6, 1]);
    l.rule_uuid = "wrong".into();
    assert!(adoption::merge_claim(&pair, &wrap(l.clone()), &remote).is_err());
    l.rule_uuid = "old".into();
    l.host = Some(SettingValue::string("unrelated", 500));
    assert!(adoption::merge_claim(&pair, &wrap(l), &remote).is_err());
    assert!(adoption::merge_claim(&pair, &[0xff], &remote).is_err());
    assert!(adoption::merge_claim(&pair, &vec![0; 16 * 1024 * 1024], &remote).is_err());
}
#[test]
fn arrival_override_deleted_identity_and_ineligible_addressing_prevent_redundant_claims() {
    let a = local("a");
    let mut b = local("b");
    b.deleted = true;
    let mut same_id = arrival("a");
    same_id.owner = None;
    // An inbound identity addresses its local row even when it cannot yet land.
    assert!(
        adoption::pair(&[a.clone(), b], &[], &[arrival("b"), same_id, arrival("c")])
            .unwrap()
            .is_empty()
    );
    let parked = arrival("c");
    let mut fresh = parked.clone();
    fresh.content.host = "different".into();
    assert!(
        adoption::pair(&[a], &[parked], &[fresh])
            .unwrap()
            .is_empty()
    );
    let pairs = adoption::pair(
        &[local("z"), local("a")],
        &[],
        &[arrival("4"), arrival("3"), arrival("2"), arrival("1")],
    )
    .unwrap();
    assert_eq!(
        pairs
            .iter()
            .map(|p| (p.previous.as_str(), p.identity.as_str()))
            .collect::<Vec<_>>(),
        vec![("a", "1"), ("z", "2")]
    );
}
