use phi_core::{
    bookmarks::landing::{self, Action, Arrival, Cursor, Error, Input, Owner, Parked},
    ids::{BookmarkUuid, LocalSpaceId, LocalTabId, SpaceUuid},
    wire::{Message, PhiEntity},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn id(s: &str) -> BookmarkUuid {
    BookmarkUuid::new(s.into()).unwrap()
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
fn bytes_map(v: &Value) -> BTreeMap<BookmarkUuid, Vec<u8>> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (id(k), unhex(v.as_str().unwrap())))
        .collect()
}
fn ids(v: &Value) -> BTreeSet<BookmarkUuid> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|v| id(v.as_str().unwrap()))
        .collect()
}
fn input(c: &Value) -> Input {
    let i = &c["input"];
    let o = &c["output"];
    let baselines = bytes_map(&o["baseline"]);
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
                        baseline: baselines.get(&id(k)).cloned(),
                        pending_delete: v["pending"].as_bool().unwrap(),
                        delete_decided_at: v["decided"].as_i64().unwrap(),
                        deleted_at: v["deleted"].as_i64(),
                        owner: v["owner"]
                            .as_str()
                            .map(|s| SpaceUuid::new(s.into()).unwrap()),
                    },
                )
            })
            .collect(),
        local: bytes_map(&o["local"]),
        adopted: bytes_map(&o["adopted"]),
        pairs: i["pairs"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (id(k), LocalTabId::new(v.as_str().unwrap().into()).unwrap()))
            .collect(),
        adopted_field_writes: ids(&i["writes"]),
        tombstones: ids(&i["tombstones"]),
        edits: ids(&i["edits"]),
        unpublished: ids(&i["unpublished"]),
        live_parents: ids(&i["live_parents"]),
        live_identities: ids(&i["live_identities"]),
        deleted_subtree: ids(&i["deleted_subtree"]),
        dead_owners: i["dead_owners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| SpaceUuid::new(v.as_str().unwrap().into()).unwrap())
            .collect(),
        owners: i["owners"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                (
                    SpaceUuid::new(k.clone()).unwrap(),
                    Owner {
                        local: LocalSpaceId::new(v.as_str().unwrap().into()).unwrap(),
                        eligible: !i["ineligible"].as_array().unwrap().contains(&json!(k)),
                    },
                )
            })
            .collect(),
    }
}
fn snapshot(p: &landing::Plan) -> Value {
    let steps:Vec<_>=p.steps.iter().map(|s| {
        let (name,payload,rank,parent)=match &s.action {
            Action::Claim{payload,rank,parent,..}=>("claim",Some(payload),Some(rank),parent.as_deref()),
            Action::Create{payload,rank,parent}=>("create",Some(payload),Some(rank),parent.as_deref()),
            Action::Move{payload,rank,parent}=>("move",Some(payload),Some(rank),parent.as_deref()),
            Action::Update{payload}=>("update",Some(payload),None,None),
            Action::Delete=>("delete",None,None,None),
        };
        json!({"id":s.identity.as_str(),"kind":name,"payload":payload.map(|p|hex(p)),"rank":rank,"parent":parent,"owner":null})
    }).collect();
    let set = |v: &BTreeSet<BookmarkUuid>| {
        v.iter()
            .map(|id| id.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    json!({"steps":steps,
        "parked":p.parked.iter().map(|(id,v)|(id.as_str(),json!({"payload":hex(&v.payload),"owner":v.owner}))).collect::<BTreeMap<_,_>>(),
        "refused":p.refused.len(),"lifted":p.lifted.len(),"cycles":p.cycles_broken.len(),"cycle_stamp":p.cycle_stamp,
        "superseded":p.superseded_by_delete.len(),"cancelled":set(&p.cancelled_deletes),
        "discarded":p.discarded_for_dead_owner.iter().map(|(id,v)|(id.as_str(),v.as_str())).collect::<BTreeMap<_,_>>(),
        "harvest":p.harvest.iter().map(|(id,v)|(id.as_str(),json!({"server":v.server_id,"version":v.version}))).collect::<BTreeMap<_,_>>(),
        "republish":set(&p.must_republish),"parked_tombstones":[],"yielded":set(&p.yielded_tombstones),
        "rebaselined":p.rebaselined.iter().map(|(id,v)|(id.as_str(),hex(v))).collect::<BTreeMap<_,_>>()})
}

#[test]
fn independent_native_bookmark_plans_preserve_bytes_order_and_every_disposition() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/bookmark_landing.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 829);
    let mut counts = BTreeMap::<String, usize>::new();
    for c in cases {
        let result = landing::plan(&input(c));
        match c["disposition"].as_str().unwrap() {
            "server-conflict" => assert_eq!(result, Err(Error::ConflictingServerIdentity)),
            "alias" => assert_eq!(result, Err(Error::CanonicalIdentityAlias)),
            "namespace" => assert_eq!(result, Err(Error::AmbiguousOwnerIdentity)),
            "outer-retention" => {
                let p = result.unwrap();
                let mut actual = snapshot(&p);
                let mut retained = 0;
                for step in actual["steps"].as_array_mut().unwrap() {
                    if let Some(raw) = step["payload"].as_str() {
                        let mut entity = PhiEntity::decode(&unhex(raw)).unwrap();
                        if step["id"] == "a" {
                            assert_eq!(hex(&entity.unknown), "a00607");
                            retained += 1;
                        }
                        entity.unknown.clear();
                        step["payload"] = json!(hex(&entity.encode()));
                    }
                }
                assert!(retained > 0);
                for (key, value) in actual.as_object().unwrap() {
                    assert_eq!(value, &c["output"][key], "{}: {key}", c["label"]);
                }
            }
            "native" => {
                let actual = snapshot(&result.unwrap_or_else(|e| panic!("{}: {e:?}", c["label"])));
                for (key, value) in actual.as_object().unwrap() {
                    assert_eq!(value, &c["output"][key], "{}: {key}", c["label"]);
                }
                for step in actual["steps"].as_array().unwrap() {
                    *counts
                        .entry(step["kind"].as_str().unwrap().into())
                        .or_default() += 1;
                }
            }
            _ => panic!("unknown disposition"),
        }
    }
    assert_eq!(
        json!(counts),
        json!({"create":423,"delete":160,"move":328,"update":141,"claim":1})
    );
}

fn wire(name: &str, parent: &str) -> Vec<u8> {
    use phi_core::wire::{BookmarkEntity, EntityKind, SettingValue};
    PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            bookmark_uuid: name.into(),
            is_folder: true,
            space_uuid: Some(SettingValue::string("account", 10)),
            parent_uuid: Some(SettingValue::string(parent, 10)),
            rank: Some(SettingValue::string("V", 0)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn rooted() -> Input {
    Input {
        owners: BTreeMap::from([(
            SpaceUuid::new("account".into()).unwrap(),
            Owner {
                local: LocalSpaceId::new("local-account".into()).unwrap(),
                eligible: true,
            },
        )]),
        ..Default::default()
    }
}
fn incoming(name: &str, parent: &str) -> Arrival {
    Arrival {
        payload: wire(name, parent),
        server_id: format!("server-{name}"),
        version: 1,
    }
}

#[test]
fn corrupt_or_inconsistent_captured_context_returns_no_partial_plan() {
    let mut good = rooted();
    good.arrivals.push(incoming("a", ""));
    assert!(landing::plan(&good).is_ok());
    let mut cases = Vec::new();
    let mut i = good.clone();
    i.local.insert(id("a"), vec![0xff]);
    cases.push((i, Error::InvalidProjection));
    let mut i = good.clone();
    i.local.insert(id("a"), wire("other", ""));
    cases.push((i, Error::InvalidProjection));
    let mut i = good.clone();
    i.cursors.insert(
        id("a"),
        Cursor {
            baseline: Some(vec![0xff]),
            ..Default::default()
        },
    );
    cases.push((i, Error::InvalidProjection));
    let mut i = good.clone();
    i.pairs
        .insert(id("a"), LocalTabId::new("row".into()).unwrap());
    cases.push((i, Error::InvalidContext));
    let mut i = good.clone();
    i.adopted.insert(id("a"), wire("a", ""));
    cases.push((i, Error::InvalidContext));
    let mut i = good.clone();
    i.adopted_field_writes.insert(id("a"));
    cases.push((i, Error::InvalidContext));
    let mut i = good.clone();
    for name in ["a", "b"] {
        i.pairs
            .insert(id(name), LocalTabId::new("same-row".into()).unwrap());
        i.adopted.insert(id(name), wire(name, ""));
    }
    cases.push((i, Error::InvalidContext));
    let mut i = good.clone();
    i.arrivals[0].version = -1;
    cases.push((i, Error::InvalidContext));
    let mut i = good.clone();
    i.arrivals[0].payload = vec![0xff];
    cases.push((i, Error::InvalidProjection));
    let mut i = good.clone();
    i.parked.insert(
        id("a"),
        Parked {
            payload: wire("b", ""),
            owner: None,
        },
    );
    cases.push((i, Error::InvalidProjection));
    let mut i = good.clone();
    i.owners.insert(
        SpaceUuid::new("é".into()).unwrap(),
        Owner {
            local: LocalSpaceId::new("e".into()).unwrap(),
            eligible: true,
        },
    );
    i.arrivals[0].payload = {
        let mut v = PhiEntity::decode(&wire("a", "")).unwrap();
        let Some(phi_core::wire::EntityKind::Bookmark(e)) = &mut v.kind else {
            panic!()
        };
        e.space_uuid = Some(phi_core::wire::SettingValue::string("e\u{301}", 10));
        v.encode()
    };
    cases.push((i, Error::CanonicalIdentityAlias));
    for (n, (i, error)) in cases.into_iter().enumerate() {
        let before = i.clone();
        assert_eq!(landing::plan(&i), Err(error), "case {n}");
        assert_eq!(i, before);
    }
}

#[test]
fn reverse_page_chain_creates_parent_first_and_deletes_child_first_at_scale() {
    let size = 12_000;
    let mut i = rooted();
    for n in (0..size).rev() {
        let name = format!("node-{n:05}");
        let parent = if n == 0 {
            String::new()
        } else {
            format!("node-{:05}", n - 1)
        };
        i.arrivals.push(incoming(&name, &parent));
    }
    let p = landing::plan(&i).unwrap();
    assert_eq!(p.steps.len(), size);
    assert!(p.refused.is_empty());
    assert!(p.parked.is_empty());
    for (n, s) in p.steps.iter().enumerate() {
        assert_eq!(s.identity.as_str(), format!("node-{n:05}"));
        assert!(matches!(s.action, Action::Create { .. }));
    }
    i.tombstones = i
        .arrivals
        .iter()
        .map(|a| {
            let e = PhiEntity::decode(&a.payload).unwrap();
            let Some(phi_core::wire::EntityKind::Bookmark(b)) = e.kind else {
                panic!()
            };
            id(&b.bookmark_uuid)
        })
        .collect();
    let p = landing::plan(&i).unwrap();
    assert_eq!(p.steps.len(), size);
    assert!(p.refused.is_empty());
    assert!(p.parked.is_empty());
    for (n, s) in p.steps.iter().enumerate() {
        assert_eq!(s.identity.as_str(), format!("node-{:05}", size - 1 - n));
        assert_eq!(s.action, Action::Delete);
    }
}

#[test]
fn limits_bound_rows_bytes_and_adversarial_cycle_work_without_mutating_input() {
    let mut i = rooted();
    i.arrivals = vec![incoming("a", ""); landing::MAX_ROWS + 1];
    assert_eq!(landing::plan(&i), Err(Error::Limit));
    drop(i);
    let mut i = rooted();
    i.parked.insert(
        id("held"),
        Parked {
            payload: vec![0xff; landing::MAX_INPUT_BYTES],
            owner: None,
        },
    );
    assert_eq!(landing::plan(&i), Err(Error::Limit));
    drop(i);
    let mut i = rooted();
    for n in 0..1_200 {
        let a = format!("a-{n:04}");
        let b = format!("b-{n:04}");
        i.arrivals.extend([incoming(&a, &b), incoming(&b, &a)]);
    }
    let before = i.clone();
    assert_eq!(landing::plan(&i), Err(Error::Limit));
    assert_eq!(i, before);
}

#[test]
fn tombstone_cycle_depth_is_bounded_and_keeps_native_identity_tie_order() {
    let mut i = rooted();
    for (name, parent) in [("a", "b"), ("b", "a"), ("c", "a"), ("d", "")] {
        i.arrivals.push(incoming(name, parent));
        i.tombstones.insert(id(name));
    }
    let p = landing::plan(&i).unwrap();
    assert_eq!(
        p.steps
            .iter()
            .map(|s| s.identity.as_str())
            .collect::<Vec<_>>(),
        ["a", "b", "c", "d"]
    );
    assert!(p.steps.iter().all(|s| s.action == Action::Delete));
}

#[test]
fn same_identity_repeated_transport_harvests_maximum_version_without_erasing_known_server_id() {
    let mut i = rooted();
    i.arrivals.push(incoming("a", ""));
    let mut newer = incoming("a", "");
    newer.version = 9;
    i.arrivals.push(newer);
    let mut last = incoming("a", "");
    last.version = 2;
    last.server_id.clear();
    i.arrivals.push(last);
    let p = landing::plan(&i).unwrap();
    assert_eq!(p.steps.len(), 1);
    assert_eq!(p.harvest[&id("a")].version, 9);
    assert_eq!(p.harvest[&id("a")].server_id, "server-a");
}
