//! Physical-tree comparisons use independently executed SwiftData results.
//! Content fields and durable cursor writes are separate application gates.
use phi_core::{
    bookmarks::{
        landing::{Action, Step},
        materialization::{self, Input, Row},
        movement::{Owner, TreeRoot, TreeRow},
    },
    commands::SpaceRef,
    ids::{BookmarkUuid, LocalProfileId, LocalSpaceId, LocalTabId, SpaceUuid},
    wire::{BookmarkEntity, EntityKind, Message, PhiEntity, SettingValue},
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
fn local(s: &str) -> LocalTabId {
    LocalTabId::new(s.into()).unwrap()
}
fn id(s: &str) -> BookmarkUuid {
    BookmarkUuid::new(s.into()).unwrap()
}
fn owner(space: &str, profile: &str) -> Owner {
    Owner {
        space: SpaceRef::Space(LocalSpaceId::new(space.into()).unwrap()),
        profile: LocalProfileId::new(profile.into()).unwrap(),
    }
}
fn payload(v: &Value) -> Vec<u8> {
    // Only constructs input. All expected physical results came from SwiftData.
    let field = |name: &str, stamp: &str| {
        Some(SettingValue::string(
            v[name].as_str().unwrap(),
            v[stamp].as_i64().unwrap(),
        ))
    };
    PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            bookmark_uuid: v["identity"].as_str().unwrap().into(),
            is_folder: v["folder"].as_bool().unwrap(),
            space_uuid: field("owner", "owner_stamp"),
            parent_uuid: field("parent", "parent_stamp"),
            rank: field("rank", "rank_stamp"),
            title: field("title", "title_stamp"),
            url: field("url", "url_stamp"),
            secondary_url: field("secondary_url", "secondary_url_stamp"),
            secondary_title: field("secondary_title", "secondary_title_stamp"),
            source: v["source"].as_i64().unwrap() as i32,
            created_at_ms: v["created"].as_i64().unwrap(),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn input(v: &Value) -> Input {
    let mut i = Input::default();
    for (space, profile) in v["profiles"].as_object().unwrap() {
        let root = local(&format!("root:{space}"));
        let owner = owner(space, profile.as_str().unwrap());
        i.roots.push(TreeRoot {
            id: root.clone(),
            owner: owner.clone(),
        });
        i.rows.push(Row {
            tree: TreeRow {
                id: root,
                parent: None,
                folder: true,
                owner,
                index: 0,
                rank: None,
            },
            identity: None,
        });
    }
    for r in v["rows"].as_array().unwrap() {
        let space = r["space"].as_str().unwrap();
        i.rows.push(Row {
            identity: r["identity"].as_str().map(id),
            tree: TreeRow {
                id: local(r["guid"].as_str().unwrap()),
                parent: Some(
                    r["parent"]
                        .as_str()
                        .map(local)
                        .unwrap_or_else(|| local(&format!("root:{space}"))),
                ),
                folder: r["folder"].as_bool().unwrap(),
                owner: owner(space, r["profile"].as_str().unwrap()),
                index: r["index"].as_i64().unwrap(),
                rank: None,
            },
        });
    }
    i.owners = v["owners"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(account, space)| {
            let space = space.as_str().unwrap();
            (
                SpaceUuid::new(account.clone()).unwrap(),
                owner(space, v["profiles"][space].as_str().unwrap()),
            )
        })
        .collect();
    i.baselines = v["baseline"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (id(k), payload(v)))
        .collect();
    i.pending_delete = v["pending"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| id(v.as_str().unwrap()))
        .collect();
    i.yielded = v["yielded"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| id(v.as_str().unwrap()))
        .collect();
    for s in v["steps"].as_array().unwrap() {
        let identity = id(s["identity"].as_str().unwrap());
        let raw = (!s["payload"].is_null()).then(|| payload(&s["payload"]));
        let rank = s["rank"].as_str().unwrap_or("V").to_owned();
        let parent = s["parent"].as_str().map(str::to_owned);
        let action = match s["kind"].as_str().unwrap() {
            "create" => Action::Create {
                payload: raw.unwrap(),
                rank,
                parent,
            },
            "claim" => Action::Claim {
                local: local(v["pairs"][identity.as_str()].as_str().unwrap()),
                payload: raw.unwrap(),
                rank,
                parent,
            },
            "move" => Action::Move {
                payload: raw.unwrap(),
                rank,
                parent,
            },
            "update" => Action::Update {
                payload: raw.unwrap(),
            },
            "delete" => Action::Delete,
            _ => panic!(),
        };
        i.reserved.insert(
            identity.clone(),
            local(&format!("new:{}", identity.as_str())),
        );
        i.steps.push(Step { identity, action });
    }
    i
}
#[test]
fn final_forests_match_actual_native_writes_and_lifts_only_author_the_proven_repairs() {
    let f: Value =
        serde_json::from_str(include_str!("fixtures/bookmark_application.json")).unwrap();
    let edges: Value = serde_json::from_str(include_str!(
        "fixtures/bookmark_application_deletion_edges.json"
    ))
    .unwrap();
    let existing: Value = serde_json::from_str(include_str!(
        "fixtures/bookmark_application_existing_edges.json"
    ))
    .unwrap();
    let mut checked = 0;
    for c in f["cases"]
        .as_array()
        .unwrap()
        .iter()
        .chain(edges["cases"].as_array().unwrap())
        .chain(existing["cases"].as_array().unwrap())
    {
        if c["input"]["mode"] != "apply" {
            continue;
        } // Explicit native access error ports.
        let i = input(&c["input"]);
        let before = i.clone();
        let result = materialization::plan(&i);
        assert_eq!(i, before, "planner changed its input");
        if matches!(
            c["label"].as_str().unwrap(),
            "actual-conflicting-claim" | "actual-nonempty-folder-defense"
        ) || c["label"].as_str().unwrap().starts_with("existing-")
            && !c["output"]["refused"].as_array().unwrap().is_empty()
        {
            assert!(result.is_err(), "{}", c["label"]);
            checked += 1;
            continue;
        }
        let p = result.unwrap_or_else(|e| panic!("{}: {e:?}", c["label"]));
        let roots: BTreeSet<_> = i.roots.iter().map(|r| r.id.clone()).collect();
        let actual: BTreeMap<_, _> = p
            .rows
            .iter()
            .filter(|r| !roots.contains(&r.tree.id))
            .map(|r| {
                let SpaceRef::Space(space) = &r.tree.owner.space else {
                    panic!()
                };
                (
                    r.tree.id.as_str().to_owned(),
                    (
                        r.identity.as_ref().map(|id| id.as_str().to_owned()),
                        r.tree
                            .parent
                            .as_ref()
                            .filter(|id| !roots.contains(*id))
                            .map(|id| id.as_str().to_owned()),
                        space.as_str().to_owned(),
                        r.tree.owner.profile.as_str().to_owned(),
                        r.tree.folder,
                        r.tree.index,
                    ),
                )
            })
            .collect();
        let expected: BTreeMap<_, _> = c["output"]["persisted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["guid"].as_str().unwrap().to_owned(),
                    (
                        r["identity"].as_str().map(str::to_owned),
                        r["parent"].as_str().map(str::to_owned),
                        r["space"].as_str().unwrap().to_owned(),
                        r["profile"].as_str().unwrap().to_owned(),
                        r["folder"].as_bool().unwrap(),
                        r["index"].as_i64().unwrap(),
                    ),
                )
            })
            .collect();
        assert_eq!(actual, expected, "{}", c["label"]);
        let repairs: BTreeSet<_> = c["output"]["persisted"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["location"].is_object())
            .map(|r| local(r["guid"].as_str().unwrap()))
            .collect();
        assert_eq!(p.location_repairs, repairs, "{}", c["label"]);
        let ids = |v: &Value| {
            v.as_array()
                .unwrap()
                .iter()
                .map(|v| id(v.as_str().unwrap()))
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(p.applied, ids(&c["output"]["landed"]), "{}", c["label"]);
        assert_eq!(p.parked, ids(&c["output"]["parked"]), "{}", c["label"]);
        assert_eq!(p.refused, ids(&c["output"]["refused"]), "{}", c["label"]);
        assert_eq!(p.deleted, ids(&c["output"]["deleted"]), "{}", c["label"]);
        checked += 1;
    }
    assert_eq!(checked, 53);
}

fn case(label: &str) -> Input {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/bookmark_application.json")).unwrap();
    input(
        &fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["label"] == label)
            .unwrap()["input"],
    )
}
fn wire(identity: &str, folder: bool, parent: &str) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            bookmark_uuid: identity.into(),
            is_folder: folder,
            space_uuid: Some(SettingValue::string("account", 9)),
            parent_uuid: Some(SettingValue::string(parent, 10)),
            rank: Some(SettingValue::string("V", 11)),
            title: Some(SettingValue::string("title", 12)),
            url: Some(SettingValue::string("https://example.test", 13)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn empty() -> Input {
    let root = local("root");
    let o = owner("space", "profile");
    Input {
        roots: vec![TreeRoot {
            id: root.clone(),
            owner: o.clone(),
        }],
        rows: vec![Row {
            identity: None,
            tree: TreeRow {
                id: root,
                parent: None,
                folder: true,
                owner: o.clone(),
                index: 0,
                rank: None,
            },
        }],
        owners: [(SpaceUuid::new("account".into()).unwrap(), o)].into(),
        ..Default::default()
    }
}
#[test]
fn create_and_update_one_identity_is_one_row_and_replay_does_not_consume_a_new_id() {
    let mut i = empty();
    let raw = wire("a", false, "");
    i.reserved.insert(id("a"), local("new-a"));
    i.steps = vec![
        Step {
            identity: id("a"),
            action: Action::Create {
                payload: raw.clone(),
                rank: "V".into(),
                parent: None,
            },
        },
        Step {
            identity: id("a"),
            action: Action::Update { payload: raw },
        },
    ];
    let p = materialization::plan(&i).unwrap();
    assert_eq!(p.rows.len(), 2);
    assert_eq!(p.applied, [id("a")].into());
    i.rows = p.rows.clone();
    i.reserved.clear();
    let replay = materialization::plan(&i).unwrap();
    assert_eq!(replay, p);
}
#[test]
fn a_parked_move_cannot_advance_the_identity_via_its_following_content_update() {
    let mut i = empty();
    i.rows.push(Row {
        identity: Some(id("a")),
        tree: TreeRow {
            id: local("a"),
            parent: Some(local("root")),
            folder: false,
            owner: owner("space", "profile"),
            index: 7,
            rank: None,
        },
    });
    let raw = wire("a", false, "missing");
    i.steps = vec![
        Step {
            identity: id("a"),
            action: Action::Move {
                payload: raw.clone(),
                rank: "V".into(),
                parent: None,
            },
        },
        Step {
            identity: id("a"),
            action: Action::Update { payload: raw },
        },
    ];
    let p = materialization::plan(&i).unwrap();
    assert_eq!(p.parked, [id("a")].into());
    assert!(p.applied.is_empty());
    let actual: BTreeMap<_, _> = p.rows.into_iter().map(|r| (r.tree.id.clone(), r)).collect();
    let before: BTreeMap<_, _> = i.rows.into_iter().map(|r| (r.tree.id.clone(), r)).collect();
    assert_eq!(actual, before);
}
#[test]
fn malformed_contexts_fail_atomically_instead_of_returning_a_partial_forest() {
    use materialization::Error;
    let mut cases: Vec<(Input, Error)> = vec![];
    let mut i = empty();
    i.rows.push(i.rows[0].clone());
    cases.push((i, Error::InvalidTree));
    let mut i = empty();
    i.rows[0].identity = Some(id("root-wire"));
    cases.push((i, Error::ConflictingClaim));
    let mut i = empty();
    i.rows[0].tree.folder = false;
    cases.push((i, Error::InvalidTree));
    let mut i = empty();
    i.roots[0].owner = owner("elsewhere", "profile");
    cases.push((i, Error::InvalidTree));
    let mut i = empty();
    i.reserved.insert(id("a"), local("root"));
    cases.push((i, Error::ConflictingClaim));
    let mut i = empty();
    i.reserved.insert(id("a"), local("new"));
    i.reserved.insert(id("b"), local("new"));
    cases.push((i, Error::ConflictingClaim));
    let mut i = empty();
    i.pending_delete = [id("é"), id("e\u{301}")].into();
    cases.push((i, Error::IdentityAlias));
    let mut i = empty();
    i.owners.insert(
        SpaceUuid::new("another".into()).unwrap(),
        owner("space", "profile"),
    );
    cases.push((i, Error::InvalidContext));
    let mut i = empty();
    i.baselines.insert(id("a"), wire("b", true, ""));
    cases.push((i, Error::InvalidPayload));
    let mut i = empty();
    i.steps.push(Step {
        identity: id("a"),
        action: Action::Create {
            payload: wire("a", false, ""),
            rank: "0".into(),
            parent: None,
        },
    });
    cases.push((i, Error::InvalidPayload));
    let mut i = empty();
    i.steps = vec![
        Step {
            identity: id("a"),
            action: Action::Delete
        };
        2
    ];
    cases.push((i, Error::InvalidContext));
    let mut i = empty();
    i.steps.push(Step {
        identity: id("a"),
        action: Action::Update { payload: vec![255] },
    });
    cases.push((i, Error::InvalidPayload));
    let mut i = empty();
    i.steps.push(Step {
        identity: id("a"),
        action: Action::Update {
            payload: wire("a", false, ""),
        },
    });
    cases.push((i, Error::InvalidContext));
    let mut i = empty();
    i.steps = vec![
        Step {
            identity: id("a"),
            action: Action::Create {
                payload: wire("a", true, ""),
                rank: "V".into(),
                parent: None,
            },
        },
        Step {
            identity: id("a"),
            action: Action::Update {
                payload: wire("a", false, ""),
            },
        },
    ];
    cases.push((i, Error::InvalidPayload));
    let mut i = empty();
    i.steps = vec![
        Step {
            identity: id("a"),
            action: Action::Update {
                payload: wire("a", false, ""),
            },
        },
        Step {
            identity: id("a"),
            action: Action::Move {
                payload: wire("a", false, ""),
                rank: "V".into(),
                parent: None,
            },
        },
    ];
    cases.push((i, Error::InvalidContext));
    for (n, (i, error)) in cases.iter().enumerate() {
        let saved = i.clone();
        assert_eq!(materialization::plan(i), Err(*error), "case {n}");
        assert_eq!(*i, saved);
    }
}
#[test]
fn physical_cycles_leaf_parents_and_double_claims_are_rejected() {
    use materialization::Error;
    let mut i = empty();
    for name in ["a", "b"] {
        i.rows.push(Row {
            identity: Some(id(name)),
            tree: TreeRow {
                id: local(name),
                parent: Some(local("root")),
                folder: true,
                owner: owner("space", "profile"),
                index: 0,
                rank: None,
            },
        });
    }
    i.steps = vec![
        Step {
            identity: id("a"),
            action: Action::Move {
                payload: wire("a", true, "b"),
                rank: "V".into(),
                parent: None,
            },
        },
        Step {
            identity: id("b"),
            action: Action::Move {
                payload: wire("b", true, "a"),
                rank: "V".into(),
                parent: None,
            },
        },
    ];
    assert_eq!(materialization::plan(&i), Err(Error::InvalidTree));
    i.steps.pop();
    i.rows[2].tree.folder = false;
    assert_eq!(materialization::plan(&i), Err(Error::InvalidTree));
    i.steps.clear();
    i.rows[1].identity = None;
    for name in ["c", "d"] {
        i.steps.push(Step {
            identity: id(name),
            action: Action::Claim {
                local: local("a"),
                payload: wire(name, true, ""),
                rank: "V".into(),
                parent: None,
            },
        });
    }
    assert_eq!(materialization::plan(&i), Err(Error::ConflictingClaim));
}
#[test]
fn complete_subtrees_lift_iteratively_and_preserve_every_unpublished_descendant() {
    const COUNT: usize = 12_000;
    let mut i = empty();
    for n in 0..COUNT {
        i.rows.push(Row {
            identity: (n % 2 == 0).then(|| id(&format!("wire-{n}"))),
            tree: TreeRow {
                id: local(&format!("row-{n}")),
                parent: Some(if n == 0 {
                    local("root")
                } else {
                    local(&format!("row-{}", n - 1))
                }),
                folder: true,
                owner: owner("space", "profile"),
                index: 97,
                rank: None,
            },
        });
    }
    i.steps.push(Step {
        identity: id("wire-0"),
        action: Action::Delete,
    });
    i.yielded = [id("wire-2"), id("wire-4")].into();
    let p = materialization::plan(&i).unwrap();
    assert_eq!(p.rows.len(), COUNT);
    assert_eq!(p.deleted, [id("wire-0")].into());
    assert_eq!(p.location_repairs, [local("row-2"), local("row-4")].into());
    let mut indexes = BTreeSet::new();
    for r in &p.rows {
        if r.tree.id == local("root") {
            continue;
        }
        assert_eq!(r.tree.parent, Some(local("root")));
        indexes.insert(r.tree.index);
    }
    assert_eq!(indexes, (0..(COUNT as i64 - 1)).collect());
    i.rows.reverse();
    assert_eq!(materialization::plan(&i).unwrap(), p);
}
#[test]
fn claims_scale_without_repeated_full_identity_scans_and_leave_unrelated_groups_exact() {
    let mut i = empty();
    for n in 0..12_000 {
        let name = format!("row-{n:05}");
        i.rows.push(Row {
            identity: None,
            tree: TreeRow {
                id: local(&name),
                parent: Some(local("root")),
                folder: false,
                owner: owner("space", "profile"),
                index: n,
                rank: None,
            },
        });
        i.steps.push(Step {
            identity: id(&name),
            action: Action::Claim {
                local: local(&name),
                payload: wire(&name, false, ""),
                rank: "V".into(),
                parent: None,
            },
        });
    }
    let p = materialization::plan(&i).unwrap();
    assert_eq!(p.applied.len(), 12_000);
    assert_eq!(p.rows.len(), 12_001);
    assert!(
        p.rows
            .iter()
            .filter(|r| r.tree.id != local("root"))
            .all(|r| r.identity.as_ref().map(BookmarkUuid::as_str) == Some(r.tree.id.as_str()))
    );
    let unchanged = case("write-apply");
    let result = materialization::plan(&unchanged).unwrap();
    let original: BTreeMap<_, _> = unchanged.rows.iter().map(|r| (&r.tree.id, r)).collect();
    for r in &result.rows {
        assert_eq!(original[&r.tree.id], r);
    }
}
#[test]
fn size_limits_reject_without_allocation_of_a_partial_application() {
    use materialization::Error;
    use phi_core::bookmarks::landing;
    let mut i = empty();
    i.steps = vec![
        Step {
            identity: id("a"),
            action: Action::Delete
        };
        landing::MAX_ROWS + 1
    ];
    assert_eq!(materialization::plan(&i), Err(Error::Limit));
    i.steps.clear();
    i.baselines
        .insert(id("a"), vec![0; landing::MAX_INPUT_BYTES + 1]);
    assert_eq!(materialization::plan(&i), Err(Error::Limit));
}

#[test]
fn a_parked_claim_does_not_authorize_children_under_an_unsigned_row() {
    let mut i = empty();
    i.rows.push(Row {
        identity: None,
        tree: TreeRow {
            id: local("unsigned"),
            parent: Some(local("root")),
            folder: true,
            owner: owner("space", "profile"),
            index: 0,
            rank: None,
        },
    });
    i.steps = vec![
        Step {
            identity: id("parent"),
            action: Action::Claim {
                local: local("unsigned"),
                payload: wire("parent", true, "missing"),
                rank: "V".into(),
                parent: None,
            },
        },
        Step {
            identity: id("child"),
            action: Action::Create {
                payload: wire("child", false, "parent"),
                rank: "V".into(),
                parent: None,
            },
        },
    ];
    i.reserved.insert(id("child"), local("new-child"));
    let p = materialization::plan(&i).unwrap();
    assert_eq!(p.parked, [id("parent"), id("child")].into());
    assert!(p.applied.is_empty());
    assert_eq!(p.rows.len(), 2);
    assert!(p.rows.iter().all(|r| r.identity.is_none()));
}

// Append to bookmark_materialization.rs after the current Store regression.
fn ranked_row(i: &mut Input, name: &str, identity: Option<&str>, rank: Option<&str>) {
    i.rows.push(Row {
        identity: identity.map(id),
        tree: TreeRow {
            id: local(name),
            parent: Some(local("root")),
            folder: false,
            owner: owner("space", "profile"),
            index: i.rows.len() as i64,
            rank: rank.map(|r| phi_core::rank::StoredRank::new(r.into(), 80).unwrap()),
        },
    });
}
fn baseline_rank(i: &mut Input, identity: &str, rank: &str) {
    let mut p = PhiEntity::decode(&wire(identity, false, "")).unwrap();
    let Some(EntityKind::Bookmark(b)) = &mut p.kind else {
        panic!()
    };
    b.rank = Some(SettingValue::string(rank, 20));
    i.baselines.insert(id(identity), p.encode());
}
fn ordered(p: &materialization::Plan) -> Vec<String> {
    let mut rows: Vec<_> = p
        .rows
        .iter()
        .filter(|r| r.tree.parent == Some(local("root")))
        .collect();
    rows.sort_by_key(|r| r.tree.index);
    rows.into_iter()
        .map(|r| r.tree.id.as_str().into())
        .collect()
}
fn create_rank(i: &mut Input, identity: &str, rank: &str) {
    i.reserved.insert(id(identity), local(identity));
    i.steps.push(Step {
        identity: id(identity),
        action: Action::Create {
            payload: wire(identity, false, ""),
            rank: rank.into(),
            parent: None,
        },
    });
}
#[test]
fn physical_sort_uses_saved_signed_and_unsigned_ranks_before_historical_baselines() {
    let mut i = empty();
    ranked_row(&mut i, "edited", Some("edited"), Some("Z"));
    ranked_row(&mut i, "unsigned", None, Some("M"));
    ranked_row(&mut i, "historical", Some("historical"), None);
    baseline_rank(&mut i, "edited", "B");
    baseline_rank(&mut i, "historical", "Y");
    create_rank(&mut i, "incoming", "T");
    let p = materialization::plan(&i).unwrap();
    assert_eq!(
        ordered(&p),
        ["unsigned", "incoming", "historical", "edited"]
    );
    for original in &i.rows {
        let after = p
            .rows
            .iter()
            .find(|r| r.tree.id == original.tree.id)
            .unwrap();
        assert_eq!(after.tree.rank, original.tree.rank);
    }
    i.rows.reverse();
    assert_eq!(materialization::plan(&i).unwrap(), p);
    // A successfully merged explicit rank wins over that row's old local intent.
    i.steps.push(Step {
        identity: id("edited"),
        action: Action::Move {
            payload: wire("edited", false, ""),
            rank: "A".into(),
            parent: None,
        },
    });
    let p = materialization::plan(&i).unwrap();
    assert_eq!(
        ordered(&p),
        ["edited", "unsigned", "incoming", "historical"]
    );
    assert_eq!(
        p.rows
            .iter()
            .find(|r| r.tree.id == local("edited"))
            .unwrap()
            .tree
            .rank
            .as_ref()
            .unwrap()
            .stamp(),
        80
    );
}
#[test]
fn parked_rank_does_not_reorder_its_old_siblings_when_another_arrival_lands() {
    let mut i = empty();
    ranked_row(&mut i, "held", Some("held"), Some("C"));
    ranked_row(&mut i, "tail", Some("tail"), None);
    baseline_rank(&mut i, "held", "B");
    baseline_rank(&mut i, "tail", "Y");
    i.steps.push(Step {
        identity: id("held"),
        action: Action::Move {
            payload: wire("held", false, "absent-parent"),
            rank: "z".into(),
            parent: None,
        },
    });
    create_rank(&mut i, "incoming", "D");
    let p = materialization::plan(&i).unwrap();
    assert_eq!(p.parked, [id("held")].into());
    assert_eq!(p.applied, [id("incoming")].into());
    assert_eq!(ordered(&p), ["held", "incoming", "tail"]);
}
#[test]
fn unsupported_saved_rank_is_preserved_untouched_but_cannot_silently_sort_as_missing() {
    let mut i = empty();
    ranked_row(&mut i, "unsupported", None, None);
    let invalid = phi_core::rank::StoredRank::from_wire(SettingValue::string("bad rank", 80));
    i.rows.last_mut().unwrap().tree.rank = Some(invalid.clone());
    assert_eq!(
        materialization::plan(&i)
            .unwrap()
            .rows
            .iter()
            .find(|r| r.tree.id == local("unsupported"))
            .unwrap()
            .tree
            .rank,
        Some(invalid)
    );
    create_rank(&mut i, "incoming", "D");
    assert_eq!(
        materialization::plan(&i),
        Err(materialization::Error::InvalidContext)
    );
}
