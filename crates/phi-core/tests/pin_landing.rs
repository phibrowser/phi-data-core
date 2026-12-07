//! Expected policy observations come from the pinned native planner, not Rust.
use phi_core::{
    pin_identity::Key,
    pins::{
        Scope,
        landing::{self, Action, Arrival, Cursor, Error, Input, Owner, Parked},
    },
    wire::{EntityKind, Message, PhiEntity, PinOwner},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn name(k: &Key) -> String {
    format!("{}:{}", k.lineage(), k.owner_key())
}
fn scope(v: &Value) -> Option<Scope> {
    match v.as_str() {
        None => None,
        Some("app") => Some(Scope::App),
        Some("profile") => Some(Scope::Profile),
        Some("space") => Some(Scope::Space),
        _ => panic!(),
    }
}
fn input(c: &Value) -> Input {
    let i = &c["input"];
    let o = &c["output"];
    let mut known = BTreeMap::new();
    for raw in o["arrivals"]
        .as_array()
        .unwrap()
        .iter()
        .chain(o["baseline"].as_object().unwrap().values())
        .chain(o["local"].as_object().unwrap().values())
        .chain(o["input_parked"].as_object().unwrap().values())
    {
        if let Ok(e) = PhiEntity::decode(&unhex(raw.as_str().unwrap()))
            && let Some(EntityKind::PinTab(p)) = &e.kind
            && let Ok(k) = Key::from_entity(p)
        {
            known.entry(name(&k)).or_insert(k);
        }
    }
    let key = |s: &str| {
        known.get(s).cloned().unwrap_or_else(|| {
            let (lineage, owner) = s.split_once(':').unwrap();
            Key::new(lineage.into(), PinOwner::Space(owner.into())).unwrap()
        })
    };
    let set = |v: &Value| {
        v.as_array()
            .unwrap()
            .iter()
            .map(|v| key(v.as_str().unwrap()))
            .collect::<BTreeSet<_>>()
    };
    let mut owners = Vec::new();
    let dead = |s: &str| i["dead_owners"].as_array().unwrap().contains(&json!(s));
    let eligible = |s: &str| !i["ineligible"].as_array().unwrap().contains(&json!(s));
    for s in i["owners"].as_object().unwrap().keys() {
        if s == "app" {
            owners.push(Owner {
                identity: PinOwner::App,
                eligible: eligible(s),
                permanently_deleted: false,
            });
        }
        owners.push(Owner {
            identity: PinOwner::Space(s.clone()),
            eligible: eligible(s) && !dead(s),
            permanently_deleted: dead(s),
        });
    }
    for s in i["profiles"].as_object().unwrap().keys() {
        owners.push(Owner {
            identity: PinOwner::Profile(s.clone()),
            eligible: true,
            permanently_deleted: false,
        });
    }
    for s in i["dead_owners"].as_array().unwrap() {
        let s = s.as_str().unwrap();
        if !owners
            .iter()
            .any(|o| o.identity == PinOwner::Space(s.into()))
        {
            owners.push(Owner {
                identity: PinOwner::Space(s.into()),
                eligible: false,
                permanently_deleted: true,
            });
        }
    }
    let edits = set(&i["edits"]);
    let unpublished = set(&i["unpublished"]);
    let mut live_identities = set(&i["live_identities"]);
    live_identities.extend(edits.iter().chain(&unpublished).cloned());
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
            .map(|(k, p)| {
                (
                    key(k),
                    Parked {
                        payload: unhex(o["input_parked"][k].as_str().unwrap()),
                        owner: p["pending"].as_str().map(str::to_owned),
                    },
                )
            })
            .collect(),
        cursors: i["cursors"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, c)| {
                (
                    key(k),
                    Cursor {
                        baseline: o["baseline"][k].as_str().map(unhex),
                        pending_delete: c["pending"].as_bool().unwrap(),
                        delete_decided_at: c["decided"].as_i64().unwrap(),
                    },
                )
            })
            .collect(),
        local: o["local"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (key(k), unhex(v.as_str().unwrap())))
            .collect(),
        tombstones: set(&i["tombstones"]),
        deleted_subtree: set(&i["deleted_subtree"]),
        edits,
        unpublished,
        live_identities,
        owners,
        local_scope: scope(&i["local_scope"]),
        account_scope: scope(&i["account_scope"]),
        scope_moved: i["scope_changed"].as_bool().unwrap(),
    }
}
fn snapshot(p: &landing::Plan) -> Value {
    let steps:Vec<_>=p.steps.iter().map(|s|{let(kind,raw,rank)=match &s.action{Action::Create{payload,rank}=>("create",Some(payload),Some(rank)),Action::Move{payload,rank}=>("move",Some(payload),Some(rank)),Action::Update{payload}=>("update",Some(payload),None),Action::Delete=>("delete",None,None)};json!({"id":name(&s.key),"kind":kind,"payload":raw.map(|p|hex(p)),"rank":rank,"parent":null,"owner":null})}).collect();
    let set = |keys: &BTreeSet<Key>| {
        let mut v: Vec<_> = keys.iter().map(name).collect();
        v.sort();
        v
    };
    let owner = |o: &PinOwner| {
        match o {
            PinOwner::App => "app",
            PinOwner::Space(s) | PinOwner::Profile(s) => s.as_str(),
        }
        .to_owned()
    };
    json!({"steps":steps,"refused":p.refused.len(),"lifted":0,"cycles":0,"cycle_stamp":0,
 "parked":p.parked.iter().map(|(k,v)|(name(k),json!({"payload":hex(&v.payload),"owner":v.owner}))).collect::<BTreeMap<_,_>>(),
 "superseded":p.superseded_by_delete.len(),"cancelled":set(&p.cancelled_deletes),"discarded":p.discarded_for_dead_owner.iter().map(|(k,o)|(name(k),owner(o))).collect::<BTreeMap<_,_>>(),
 "harvest":p.harvest.iter().map(|(k,h)|(name(k),json!({"server":h.server_id,"version":h.version}))).collect::<BTreeMap<_,_>>(),
 "republish":set(&p.must_republish),"parked_tombstones":set(&p.parked_tombstones),"yielded":set(&p.yielded_tombstones),
 "rebaselined":p.rebaselined.iter().map(|(k,v)|(name(k),hex(v))).collect::<BTreeMap<_,_>>()})
}
#[test]
fn native_pin_plans_preserve_stable_scope_field_deletion_and_retained_input_semantics() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_landing.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 482);
    let mut seen = BTreeMap::<String, usize>::new();
    for c in cases {
        let input = input(c);
        let before = input.clone();
        let result = landing::plan(&input);
        assert_eq!(input, before);
        let d = c["disposition"].as_str().unwrap();
        *seen.entry(d.into()).or_default() += 1;
        match d {
            "owner-kind-alias" => assert_eq!(result, Err(Error::ClientTagAlias), "{}", c["label"]),
            "server-conflict" => assert_eq!(
                result,
                Err(Error::ConflictingServerIdentity),
                "{}",
                c["label"]
            ),
            "owner-namespace" => {
                let p = result.unwrap();
                assert_eq!(p.steps.len(), 2);
                assert!(
                    p.steps
                        .iter()
                        .all(|s| matches!(s.action, Action::Create { .. }))
                );
                assert!(p.parked.is_empty());
                assert!(p.discarded_for_dead_owner.is_empty());
            }
            "owner-kind-death" => {
                let p = result.unwrap();
                assert!(p.discarded_for_dead_owner.is_empty());
                assert!(p.parked.is_empty());
                assert!(p.cancelled_deletes.is_empty());
                assert_eq!(p.harvest.len(), 1);
                let label = c["label"].as_str().unwrap();
                if label.ends_with("dead-new") {
                    assert_eq!(p.steps.len(), 1);
                    assert!(matches!(p.steps[0].action, Action::Create { .. }));
                } else {
                    assert!(p.steps.is_empty());
                }
                assert_eq!(
                    p.superseded_by_delete.len(),
                    usize::from(label.ends_with("dead-pending"))
                );
            }
            "native" | "outer-retention" => {
                let p = result.unwrap_or_else(|e| panic!("{}: {e:?}", c["label"]));
                let mut actual = snapshot(&p);
                if d == "outer-retention" {
                    let mut kept = 0;
                    for s in actual["steps"].as_array_mut().unwrap() {
                        if let Some(raw) = s["payload"].as_str() {
                            let mut e = PhiEntity::decode(&unhex(raw)).unwrap();
                            assert_eq!(e.unknown, vec![0xa0, 6, 2]);
                            e.unknown.clear();
                            s["payload"] = json!(hex(&e.encode()));
                            kept += 1;
                        }
                    }
                    assert!(kept > 0);
                }
                for (k, v) in actual.as_object().unwrap() {
                    assert_eq!(v, &c["output"][k], "{}: {k}", c["label"]);
                }
            }
            _ => panic!("unknown disposition {d}"),
        }
    }
    assert_eq!(
        seen.keys().cloned().collect::<Vec<_>>(),
        [
            "native",
            "outer-retention",
            "owner-kind-alias",
            "owner-kind-death",
            "owner-namespace",
            "server-conflict"
        ]
    );
}

#[test]
fn confirmed_profile_death_uses_the_native_policy_without_borrowing_a_space_death() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_landing.json")).unwrap();
    let mut checked = 0;
    for c in fixture["cases"].as_array().unwrap().iter().filter(|c| {
        c["label"]
            .as_str()
            .unwrap()
            .starts_with("owner-profile-dead-")
    }) {
        let mut i = input(c);
        // These immutable native cases use an untyped dead-owner name. The
        // first comparison deliberately grants it only Space authority. Here
        // the caller separately proves that this exact Profile was deleted.
        let owner = i
            .owners
            .iter_mut()
            .find(|o| o.identity == PinOwner::Profile("profile".into()))
            .unwrap();
        owner.eligible = false;
        owner.permanently_deleted = true;
        let p = landing::plan(&i).unwrap();
        for (key, value) in snapshot(&p).as_object().unwrap() {
            assert_eq!(value, &c["output"][key], "{}: {key}", c["label"]);
        }
        assert!(
            p.discarded_for_dead_owner
                .values()
                .all(|o| matches!(o, PinOwner::Profile(_)))
        );
        checked += 1;
    }
    assert_eq!(checked, 4);
}
