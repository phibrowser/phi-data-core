use phi_core::{
    commands::Rejection,
    ids::{LocalRuleId, LocalSpaceId},
    rank::{StoredRank, is_legal},
    rules::{self, Content, Create, Edit, Request, Row, State, Target},
};
use serde_json::Value;

fn id(value: &str) -> LocalRuleId {
    LocalRuleId::new(value.into()).unwrap()
}
fn target(value: &str) -> Target {
    match value {
        "default-space" => Target::Default,
        "__phi_kiosk__" => Target::Kiosk,
        _ => Target::Space(LocalSpaceId::new(value.into()).unwrap()),
    }
}
fn content(value: &Value) -> Content {
    Content {
        host: value["host"].as_str().unwrap().into(),
        path: value["path"].as_str().map(str::to_owned),
        ask: value["ask"].as_bool().unwrap(),
    }
}
fn row(value: &Value) -> Row {
    Row {
        id: id(value["id"].as_str().unwrap()),
        state: State {
            content: content(value),
            target: target(value["target"].as_str().unwrap()),
            order: value["order"].as_i64().unwrap(),
            deleted: value["deleted"].as_bool().unwrap(),
            pending: value["pending"].as_bool().unwrap(),
        },
        rank: None,
    }
}

#[test]
fn independent_swiftdata_rule_batches_match_units_geometry_and_pending_flags() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/rule_edits.json")).unwrap();
    let mut checked = 0;
    for (i, case) in fixture["cases"].as_array().unwrap().iter().enumerate() {
        // Legacy identity-claim/fallback operations are intentionally absent from
        // a new public command. Import and landing get their own capabilities.
        if !case["error"].is_null() {
            continue;
        }
        let input = &case["input"];
        let rows: Vec<_> = input["rows"].as_array().unwrap().iter().map(row).collect();
        let mut request = Request::default();
        let mut allocated = Vec::new();
        for draft in input["upserts"].as_array().unwrap() {
            let key = id(draft["id"].as_str().unwrap());
            let value = draft.get("content").map(content);
            let destination = draft["target"].as_str().map(target);
            let index = draft["order"].as_i64();
            if rows.iter().any(|row| row.id == key) {
                request.edits.push(Edit {
                    id: key,
                    content: value,
                    target: destination,
                    index,
                });
            } else {
                allocated.push(key);
                request.creates.push(Create {
                    content: value.unwrap(),
                    target: destination.unwrap(),
                    index,
                });
            }
        }
        request.deletes = input["deletes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| id(v.as_str().unwrap()))
            .collect();
        let changes = rules::plan(&rows, &request, &allocated).unwrap();
        let mut after: std::collections::BTreeMap<_, _> = rows
            .iter()
            .map(|r| (r.id.clone(), r.state.clone()))
            .collect();
        for change in &changes {
            after.insert(change.id.clone(), change.next.clone());
        }
        assert_eq!(after.len(), case["after"].as_array().unwrap().len());
        for expected in case["after"].as_array().unwrap() {
            let expected_row = row(expected);
            assert_eq!(
                after[&expected_row.id], expected_row.state,
                "case {i}, {:?}",
                expected_row.id
            );
            let change = changes.iter().find(|c| c.id == expected_row.id);
            if !change.is_some_and(|c| c.inserted) {
                assert_eq!(
                    change.is_some_and(|c| c.content_changed),
                    expected["content_changed"].as_bool().unwrap(),
                    "content {i}"
                );
                assert_eq!(
                    change.is_some_and(|c| c.target_changed),
                    expected["target_changed"].as_bool().unwrap(),
                    "target {i}"
                );
            }
            assert_eq!(
                change.is_some_and(|c| c.newly_deleted),
                expected["newly_deleted"].as_bool().unwrap(),
                "delete {i}"
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 162);
}

fn rows() -> Vec<Row> {
    ["a", "b", "c"]
        .into_iter()
        .enumerate()
        .map(|(index, name)| Row {
            id: id(name),
            state: State {
                content: Content {
                    host: "é.test".into(),
                    path: None,
                    ask: false,
                },
                target: Target::Default,
                order: index as i64,
                deleted: false,
                pending: false,
            },
            rank: Some(StoredRank::new(["F", "V", "k"][index].into(), 10 + index as i64).unwrap()),
        })
        .collect()
}

#[test]
fn noops_and_mechanical_reindex_do_not_repair_or_restamp_ranks() {
    let mut rows = rows();
    rows[0].rank = Some(StoredRank::from_wire(phi_core::wire::SettingValue::string(
        "future?", 99,
    )));
    let mut request = Request {
        edits: vec![Edit {
            id: id("a"),
            content: Some(Content {
                host: "E\u{301}.TEST. ".into(),
                path: None,
                ask: false,
            }),
            target: None,
            index: Some(0),
        }],
        ..Default::default()
    };
    assert!(rules::plan(&rows, &request, &[]).unwrap().is_empty());
    request.edits.clear();
    request.deletes.push(id("b"));
    let changes = rules::plan(&rows, &request, &[]).unwrap();
    assert!(changes.iter().all(|c| c.rank.is_none()));
    let c = changes.iter().find(|c| c.id == id("c")).unwrap();
    assert_eq!(c.next.order, 1);
    assert!(!c.next.pending);
}

#[test]
fn reorder_and_retarget_create_rank_intent_without_changing_content() {
    let rows = rows();
    let mut request = Request {
        edits: vec![Edit {
            id: id("c"),
            content: None,
            target: None,
            index: Some(0),
        }],
        ..Default::default()
    };
    let changes = rules::plan(&rows, &request, &[]).unwrap();
    assert!(
        changes
            .iter()
            .all(|c| !c.content_changed && !c.target_changed)
    );
    let c = changes.iter().find(|c| c.id == id("c")).unwrap();
    assert!(c.next.pending && is_legal(&c.rank.as_ref().unwrap().value));
    assert!(!c.rank.as_ref().unwrap().derived);
    request.edits[0].target = Some(Target::Kiosk);
    let changes = rules::plan(&rows, &request, &[]).unwrap();
    let c = changes.iter().find(|c| c.id == id("c")).unwrap();
    assert!(c.target_changed && c.rank.is_some() && !c.content_changed);
    assert!(
        changes
            .iter()
            .filter(|c| c.id != id("c"))
            .all(|c| c.rank.is_none())
    );
}

#[test]
fn strict_public_rule_ids_refuse_ambiguous_edits_and_revival() {
    let mut rows = rows();
    let edit = Edit {
        id: id("a"),
        content: None,
        target: None,
        index: Some(1),
    };
    let mut request = Request {
        edits: vec![edit.clone(), edit.clone()],
        ..Default::default()
    };
    assert_eq!(
        rules::plan(&rows, &request, &[]),
        Err(Rejection::InvalidState)
    );
    request.edits.pop();
    rows[0].state.deleted = true;
    assert_eq!(
        rules::plan(&rows, &request, &[]),
        Err(Rejection::InvalidState)
    );
    request.edits[0].id = id("missing");
    assert_eq!(rules::plan(&rows, &request, &[]), Err(Rejection::NotFound));
    request.edits.clear();
    request.creates.push(Create {
        content: rows[0].state.content.clone(),
        target: Target::Default,
        index: None,
    });
    assert_eq!(
        rules::plan(&rows, &request, &[id("a")]),
        Err(Rejection::InvalidState)
    );
    assert_eq!(
        rules::plan(&rows, &request, &[]),
        Err(Rejection::InvalidState)
    );
    assert!(
        rules::plan(&rows, &request, &[id("new")])
            .unwrap()
            .iter()
            .any(|c| c.inserted)
    );
}

#[test]
fn requested_order_is_strict_even_with_equal_imported_ranks_and_unstamped_neighbors() {
    let mut rows = rows();
    rows[1].rank = rows[0].rank.clone();
    let mut request = Request {
        edits: vec![Edit {
            id: id("c"),
            content: None,
            target: None,
            index: Some(0),
        }],
        ..Default::default()
    };
    let changes = rules::plan(&rows, &request, &[]).unwrap();
    let ranks: Vec<_> = ["c", "a", "b"]
        .into_iter()
        .map(|name| {
            changes
                .iter()
                .find(|c| c.id == id(name))
                .and_then(|c| c.rank.as_ref())
                .map(|r| r.value.as_str())
                .or_else(|| {
                    rows.iter()
                        .find(|r| r.id == id(name))
                        .unwrap()
                        .rank
                        .as_ref()
                        .and_then(StoredRank::legal_value)
                })
                .unwrap()
        })
        .collect();
    assert!(ranks.windows(2).all(|pair| pair[0] < pair[1]));
    rows.iter_mut().for_each(|row| row.rank = None);
    let changes = rules::plan(&rows, &request, &[]).unwrap();
    assert!(
        changes
            .iter()
            .all(|c| c.rank.as_ref().unwrap().derived == (c.id != id("c")))
    );
    // A future rank is preservation evidence until an explicit repair path;
    // ordering cannot discard it as if it were a missing rank.
    rows[1].rank = Some(StoredRank::from_wire(phi_core::wire::SettingValue::string(
        "future?", 90,
    )));
    assert_eq!(
        rules::plan(&rows, &request, &[]),
        Err(Rejection::InvalidRank)
    );
    request.edits[0].content = Some(Content {
        host: "changed.test".into(),
        path: None,
        ask: false,
    });
    let original = rows.clone();
    assert_eq!(
        rules::plan(&rows, &request, &[]),
        Err(Rejection::InvalidRank)
    );
    assert_eq!(rows, original);
}
