use phi_core::{
    ids::{LocalRuleId, LocalSpaceId, RuleUuid, SpaceUuid},
    rules::{
        Target,
        convergence::{MAX_INPUT_BYTES, MAX_ROWS},
        landing::{
            self, Action, Arrival, Cursor, Error, Input, Owner, Parked, Signature, TransferReason,
        },
    },
    wire::{EntityKind, Message, PhiEntity, SettingValue, UrlRuleEntity, value},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn id(s: &str) -> RuleUuid {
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
fn bytes_map(v: &Value) -> BTreeMap<RuleUuid, Vec<u8>> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (id(k), unhex(v.as_str().unwrap())))
        .collect()
}
fn ids(v: &Value) -> BTreeSet<RuleUuid> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|v| id(v.as_str().unwrap()))
        .collect()
}
fn input(c: &Value) -> Input {
    let i = &c["input"];
    let o = &c["output"];
    let baseline = bytes_map(&o["baseline"]);
    Input {
        arrivals: i["arrivals"]
            .as_array()
            .unwrap()
            .iter()
            .zip(o["arrivals"].as_array().unwrap())
            .map(|(a, raw)| Arrival {
                payload: unhex(raw.as_str().unwrap()),
                server_id: a["server"].as_str().unwrap().into(),
                version: a["version"].as_i64().unwrap(),
            })
            .collect(),
        parked: i["parked"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                (
                    id(k),
                    Parked {
                        payload: unhex(o["input_parked"][k].as_str().unwrap()),
                        owner: v["pending"].as_str().map(str::to_owned),
                    },
                )
            })
            .collect(),
        cursors: i["cursors"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                (
                    id(k),
                    Cursor {
                        baseline: baseline.get(&id(k)).cloned(),
                        pending_delete: v["pending"].as_bool().unwrap(),
                        delete_decided_at: v["decided"].as_i64().unwrap(),
                    },
                )
            })
            .collect(),
        local: bytes_map(&o["local"]),
        pairs: i["pairs"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (id(k), LocalRuleId::new(v.as_str().unwrap().into()).unwrap()))
            .collect(),
        adopted: bytes_map(&o["adopted"]),
        adopted_field_writes: ids(&i["writes"]),
        tombstones: ids(&i["tombstones"]),
        edits: ids(&i["edits"]),
        unpublished: ids(&i["unpublished"]),
        partners: i["partners"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (id(k), id(v.as_str().unwrap())))
            .collect(),
        busy: ids(&i["busy"]),
        owners: i["owners"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                (
                    SpaceUuid::new(k.clone()).unwrap(),
                    Owner {
                        target: if k == "incognito-space" {
                            Target::Incognito
                        } else {
                            Target::Space(LocalSpaceId::new(v.as_str().unwrap().into()).unwrap())
                        },
                        eligible: !i["ineligible"].as_array().unwrap().contains(&json!(k)),
                    },
                )
            })
            .collect(),
        signatures: i["local"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                (
                    id(k),
                    Signature {
                        host: v["host"].as_str().unwrap().into(),
                        path: v["path"].as_str().map(str::to_owned),
                        owner: SpaceUuid::new(v["owner"].as_str().unwrap().into()).unwrap(),
                    },
                )
            })
            .collect(),
    }
}
fn date_bits(stamp: i64) -> Value {
    if stamp == 0 {
        Value::Null
    } else {
        json!(format!(
            "{:016x}",
            ((stamp as f64 / 1000.0) - 978_307_200.0).to_bits()
        ))
    }
}
fn snapshot(p: &landing::Plan) -> Value {
    let steps: Vec<_> = p.steps.iter().map(|s| {
        let mut v = json!({"id":s.identity.as_str(),"kind":"", "parent":null,"owner":null,
                          "rank":null,"payload":null,"transfer":null});
        let (name, payload, rank) = match &s.action {
            Action::Claim { payload, rank, .. } => ("claim",Some(payload),Some(rank)),
            Action::Create { payload, rank } => ("create",Some(payload),Some(rank)),
            Action::Move { payload, rank, owner } => {
                v["owner"] = json!(owner);
                ("move",Some(payload),Some(rank))
            }
            Action::Update { payload } => ("update",Some(payload),None),
            Action::Delete => ("delete",None,None),
            Action::Transfer { to, source, .. } => {
                let local_target = match &source.target {
                    Some(Target::Space(id)) => Some(id.as_str()),
                    Some(Target::Incognito) => Some("space.incognito"),
                    None => None,
                    _ => panic!("unused synthetic destination"),
                };
                v["transfer"] = json!({"to":to.as_str(),"host":source.content.host,"path":source.content.path,
                    "ask":source.content.ask,"owner":source.owner,"local_target":local_target,
                    "content_date":date_bits(source.content_stamp),"target_date":date_bits(source.target_stamp)});
                ("transfer",None,None)
            }
        };
        v["kind"] = json!(name);
        v["payload"] = json!(payload.map(|b| hex(b)));
        v["rank"] = json!(rank);
        v
    }).collect();
    let set = |v: &BTreeSet<RuleUuid>| {
        v.iter()
            .map(|id| id.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    json!({"steps":steps,
        "parked":p.parked.iter().map(|(id,v)| (id.as_str(),json!({"payload":hex(&v.payload),"owner":v.owner.as_deref()}))).collect::<BTreeMap<_,_>>(),
        "refused":p.refused.len(),"lifted":0,"cycles":0,"cycle_stamp":0,
        "superseded":p.superseded_by_delete.len(),"cancelled":set(&p.cancelled_deletes),
        "harvest":p.harvest.iter().map(|(id,v)| (id.as_str(),json!({"server":v.server_id,"version":v.version}))).collect::<BTreeMap<_,_>>(),
        "republish":set(&p.must_republish),"parked_tombstones":set(&p.parked_tombstones),"yielded":set(&p.yielded_tombstones),
        "rebaselined":p.rebaselined.iter().map(|(id,v)| (id.as_str(),hex(v))).collect::<BTreeMap<_,_>>(),
        "before":p.before.iter().map(|(id,v)| (id.as_str(),json!({"host":v.host,"path":v.path,"owner":v.owner.as_str()}))).collect::<BTreeMap<_,_>>()})
}

#[test]
fn whole_native_page_plans_preserve_bytes_order_and_all_outcomes() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/rule_landing.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 1024);
    let mut counts = BTreeMap::<String, usize>::new();
    for (n, case) in fixture["cases"].as_array().unwrap().iter().enumerate() {
        let actual = snapshot(&landing::plan(&input(case)).unwrap());
        for (key, value) in actual.as_object().unwrap() {
            assert_eq!(value, &case["output"][key], "case {n}, {key}");
        }
        for step in actual["steps"].as_array().unwrap() {
            *counts
                .entry(step["kind"].as_str().unwrap().into())
                .or_default() += 1;
        }
    }
    assert_eq!(
        json!(counts),
        json!({"delete":541,"transfer":89,"create":70,"update":65,"move":53,"claim":41})
    );
}

#[test]
fn native_unicode_boundaries_and_explicit_identity_safety_dispositions() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/rule_landing_edges.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 32);
    let mut exact = 0;
    for (n, c) in fixture["cases"].as_array().unwrap().iter().enumerate() {
        let result = landing::plan(&input(c));
        match c["disposition"].as_str().unwrap() {
            "namespace" => assert_eq!(result, Err(Error::AmbiguousOwnerIdentity), "case {n}"),
            "server_conflict" => assert_eq!(result, Err(Error::ConflictingServerIdentity)),
            "alias" => assert_eq!(result, Err(Error::CanonicalIdentityAlias)),
            "native" => {
                let actual = snapshot(&result.unwrap());
                for (key, value) in actual.as_object().unwrap() {
                    assert_eq!(value, &c["output"][key], "case {n}, {key}");
                }
                exact += 1;
            }
            _ => panic!(),
        }
    }
    assert_eq!(exact, 27);
    // The retained native observations exhibit a rule-as-parent, lifting to
    // a root and two discarded cyclic rules. None can authorize rule mutation.
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases[26]["output"]["steps"][1]["parent"], "b");
    assert_eq!(cases[27]["output"]["steps"][0]["parent"], "");
    assert_eq!(cases[28]["output"]["refused"], 2);
}

fn wire(identity: &str, owner: &str, content: i64, target: i64, ask: bool) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::UrlRule(UrlRuleEntity {
            rule_uuid: identity.into(),
            host: Some(SettingValue::string("example.test", content)),
            path_prefix: Some(SettingValue::string("", content)),
            ask: Some(SettingValue {
                value: Some(phi_core::wire::Scalar::Bool(ask)),
                updated_at_ms: content,
                ..Default::default()
            }),
            target_space_uuid: Some(SettingValue::string(owner, target)),
            rank: Some(SettingValue::string("V", 0)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn arrival(raw: Vec<u8>, server: &str, version: i64) -> Arrival {
    Arrival {
        payload: raw,
        server_id: server.into(),
        version,
    }
}
fn ordinary() -> Input {
    Input {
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
fn payload(action: &Action) -> &[u8] {
    match action {
        Action::Create { payload, .. }
        | Action::Update { payload }
        | Action::Move { payload, .. }
        | Action::Claim { payload, .. } => payload,
        _ => panic!(),
    }
}
fn rule(raw: &[u8]) -> UrlRuleEntity {
    let Some(EntityKind::UrlRule(r)) = PhiEntity::decode(raw).unwrap().kind else {
        panic!()
    };
    r
}

#[test]
fn parked_slots_arrival_order_latest_payload_maximum_version_and_refusals() {
    let mut i = ordinary();
    for key in ["b", "a"] {
        i.parked.insert(
            id(key),
            Parked {
                payload: wire(key, "account", 1, 1, false),
                owner: None,
            },
        );
    }
    // Replacing a parked value keeps its old slot. Repeated arrivals keep the
    // first slot and last payload, even when the last version is smaller.
    i.arrivals = vec![
        arrival(wire("z", "account", 1, 1, false), "sz", 7),
        arrival(wire("b", "account", 2, 1, true), "sb", 2),
        arrival(wire("c", "account", 1, 1, false), "sc", 1),
        arrival(wire("z", "account", 3, 1, true), "", 2),
        arrival(wire("", "account", 1, 1, false), "bad", 1),
        arrival(wire("UPPER", "account", 1, 1, false), "su", 3),
    ];
    let p = landing::plan(&i).unwrap();
    assert_eq!(
        p.steps
            .iter()
            .map(|s| s.identity.as_str())
            .collect::<Vec<_>>(),
        ["a", "b", "z", "c"]
    );
    assert!(value(&rule(payload(&p.steps[2].action)).ask).flag());
    assert_eq!(p.harvest[&id("z")].version, 7);
    assert_eq!(p.harvest[&id("z")].server_id, "sz");
    assert_eq!(p.harvest[&id("UPPER")].version, 3);
    assert_eq!(p.refused.len(), 2);
    assert!(
        p.refused
            .iter()
            .all(|r| r.reason == landing::Refusal::InvalidIdentity)
    );
    assert!(p.parked.is_empty());
}

#[test]
fn transfer_uses_the_correct_frozen_source_and_keeps_exact_extreme_stamps_and_carrier() {
    let mut i = ordinary();
    let alpha = id("alpha");
    let beta = id("beta");
    i.tombstones.insert(alpha.clone());
    i.edits.insert(alpha.clone());
    let mut raw = wire("alpha", "incognito-space", i64::MAX, i64::MIN, true);
    raw.extend([0xa0, 6, 9]); // outer unknown, retained in the core source envelope
    i.local.insert(alpha.clone(), raw.clone());
    i.partners = BTreeMap::from([(alpha.clone(), id("winner")), (beta.clone(), id("winner"))]);
    let old = wire("beta", "account", 1, 1, false);
    i.cursors.insert(
        beta.clone(),
        Cursor {
            baseline: Some(old.clone()),
            pending_delete: true,
            delete_decided_at: 100,
        },
    );
    i.local.insert(beta.clone(), old);
    i.arrivals
        .push(arrival(wire("beta", "account", 200, 300, true), "sb", 5));
    let p = landing::plan(&i).unwrap();
    assert_eq!(
        p.steps
            .iter()
            .map(|s| s.identity.as_str())
            .collect::<Vec<_>>(),
        ["beta", "alpha", "alpha"]
    );
    let Action::Transfer { source, reason, .. } = &p.steps[0].action else {
        panic!()
    };
    assert_eq!(*reason, TransferReason::PendingLocalDeletion);
    assert!(source.content.ask);
    assert_eq!((source.content_stamp, source.target_stamp), (200, 300));
    let Action::Transfer { source, reason, .. } = &p.steps[1].action else {
        panic!()
    };
    assert_eq!(*reason, TransferReason::RemoteDeletion);
    assert_eq!(source.target, Some(Target::Incognito));
    assert_eq!(
        (source.content_stamp, source.target_stamp),
        (i64::MAX, i64::MIN)
    );
    assert_eq!(source.payload, raw);
    assert_eq!(p.steps[2].action, Action::Delete);
    assert!(p.cancelled_deletes.is_empty());
    assert!(p.rebaselined.is_empty());
}

#[test]
fn timestamp_only_rebaseline_and_current_local_merge_do_not_erase_newer_edits() {
    let mut i = ordinary();
    let old = wire("a", "account", 100, 100, false);
    i.cursors.insert(
        id("a"),
        Cursor {
            baseline: Some(old),
            ..Default::default()
        },
    );
    i.arrivals
        .push(arrival(wire("a", "account", 300, 100, false), "sa", 3));
    let p = landing::plan(&i).unwrap();
    assert!(p.steps.is_empty());
    assert_eq!(
        value(&rule(&p.rebaselined[&id("a")]).host).updated_at_ms,
        300
    );
    i.cursors.get_mut(&id("a")).unwrap().baseline = Some(p.rebaselined[&id("a")].clone());
    i.arrivals[0].payload = wire("a", "account", 200, 100, true);
    let p = landing::plan(&i).unwrap();
    assert!(p.steps.is_empty());
    assert!(p.rebaselined.is_empty());
    i.local
        .insert(id("a"), wire("a", "account", 400, 100, true));
    i.arrivals[0].payload = wire("a", "account", 350, 100, false);
    let p = landing::plan(&i).unwrap();
    assert_eq!(p.steps.len(), 1);
    assert!(matches!(p.steps[0].action, Action::Update { .. }));
    assert!(value(&rule(payload(&p.steps[0].action)).ask).flag());
    assert_eq!(
        value(&rule(payload(&p.steps[0].action)).host).updated_at_ms,
        400
    );
    assert_eq!(p.must_republish, BTreeSet::from([id("a")]));
}

#[test]
fn damaged_evidence_cannot_turn_into_missing_baselines_or_silent_remote_adoption() {
    let mut i = ordinary();
    i.arrivals
        .push(arrival(wire("a", "account", 1, 1, false), "sa", 1));
    for raw in [vec![0xff], wire("wrong", "account", 1, 1, false)] {
        i.cursors.insert(
            id("a"),
            Cursor {
                baseline: Some(raw),
                ..Default::default()
            },
        );
        let before = i.clone();
        assert_eq!(landing::plan(&i), Err(Error::InvalidProjection));
        assert_eq!(i, before);
    }
    i.cursors.clear();
    i.local.insert(id("a"), vec![0xff]);
    assert_eq!(landing::plan(&i), Err(Error::InvalidProjection));
    i.arrivals.clear();
    i.tombstones.insert(id("a"));
    i.edits.insert(id("a"));
    i.partners.insert(id("a"), id("winner"));
    let p = landing::plan(&i).unwrap();
    assert_eq!(p.yielded_tombstones, BTreeSet::from([id("a")]));
    assert!(p.steps.is_empty()); // alpha keeps the edit, with no pending-tombstone deadlock
    i.local.clear();
    i.tombstones.clear();
    i.parked.insert(
        id("a"),
        Parked {
            payload: vec![0xff],
            owner: Some("unmapped".into()),
        },
    );
    assert_eq!(landing::plan(&i).unwrap().parked, i.parked);
    i.parked.get_mut(&id("a")).unwrap().payload = wire("wrong", "account", 1, 1, false);
    assert_eq!(landing::plan(&i), Err(Error::InvalidProjection));
}

#[test]
fn conflicting_bindings_namespaces_canonical_aliases_and_claim_proofs_are_rejected() {
    let mut i = ordinary();
    i.arrivals = vec![
        arrival(wire("a", "account", 1, 1, false), "first", 1),
        arrival(wire("a", "account", 2, 1, true), "second", 2),
    ];
    assert_eq!(landing::plan(&i), Err(Error::ConflictingServerIdentity));
    i.arrivals.truncate(1);
    i.owners.insert(
        SpaceUuid::new("a".into()).unwrap(),
        Owner {
            target: Target::Kiosk,
            eligible: true,
        },
    );
    assert_eq!(landing::plan(&i), Err(Error::AmbiguousOwnerIdentity));
    i.owners.remove(&SpaceUuid::new("a".into()).unwrap());
    i.arrivals = vec![
        arrival(wire("é", "account", 1, 1, false), "one", 1),
        arrival(wire("e\u{301}", "account", 1, 1, false), "two", 1),
    ];
    assert_eq!(landing::plan(&i), Err(Error::CanonicalIdentityAlias));
    i.arrivals.clear();
    i.pairs
        .insert(id("a"), LocalRuleId::new("local-a".into()).unwrap());
    assert_eq!(landing::plan(&i), Err(Error::InvalidContext));
    i.adopted.insert(id("a"), wire("a", "account", 1, 1, false));
    i.partners.insert(id("a"), id("a"));
    assert_eq!(landing::plan(&i), Err(Error::InvalidContext));
}

#[test]
fn aggregate_and_collection_limits_fail_before_any_effects() {
    let mut i = ordinary();
    i.arrivals = vec![arrival(Vec::new(), "", 0); MAX_ROWS + 1];
    assert_eq!(landing::plan(&i), Err(Error::Limit));
    i.arrivals.clear();
    for key in ["a", "b"] {
        i.parked.insert(
            id(key),
            Parked {
                payload: vec![0xff; MAX_INPUT_BYTES / 2],
                owner: None,
            },
        );
    }
    assert_eq!(landing::plan(&i), Err(Error::Limit));
}
