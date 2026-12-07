use phi_core::{
    ids::{LocalSpaceId, RuleUuid, SpaceUuid},
    rules::{
        Content,
        convergence::Row,
        partners::Signature,
        stamps::{self, Landed},
        tail::{self, Input, Op, State},
    },
    timestamp::{LocalTimestamp, Parts},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn id(raw: &str) -> RuleUuid {
    RuleUuid::new(raw.into()).unwrap()
}
fn ids(value: &Value) -> BTreeSet<RuleUuid> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| id(v.as_str().unwrap()))
        .collect()
}
fn unhex(value: &Value) -> Vec<u8> {
    let s = value.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn content(value: &Value, path_key: &str, ask_key: &str) -> Content {
    Content {
        host: value["host"].as_str().unwrap().into(),
        path: value[path_key].as_str().map(str::to_owned),
        ask: value[ask_key].as_bool().unwrap_or(false),
    }
}
fn state(identity: &str, host: &str) -> State {
    State {
        row: Row {
            identity: Some(id(identity)),
            bucket: LocalSpaceId::new("local".into()).unwrap(),
            owner: Some(SpaceUuid::new("owner".into()).unwrap()),
            content: Content {
                host: host.into(),
                path: None,
                ask: false,
            },
            merge_partner: None,
        },
        pending_local_edit: false,
        deleted: false,
    }
}
fn op_json(op: &Op) -> Value {
    match op {
        Op::Content(write) => {
            let Parts::AppleReferenceSecondsBits(bits) = write.date.parts() else {
                panic!("native date")
            };
            json!({"kind":"content","id":write.identity.as_str(),"host":write.content.host,
                "path":write.content.path,"ask":write.content.ask,"date":format!("{bits:016x}")})
        }
        Op::Delete(d) => {
            json!({"kind":"delete","id":d.identity.as_str(),"partner":d.partner.as_str()})
        }
        Op::Partner { identity, partner } => {
            json!({"kind":"partner","id":identity.as_str(),"partner":partner.as_ref().map(|p|p.as_str())})
        }
    }
}

#[test]
fn actual_native_merge_tail_composition_matches_in_both_gate_states() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/rule_tail.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2048);
    for (index, case) in cases.iter().enumerate() {
        let input = &case["input"];
        let expected = &case["output"];
        let mut rows: Vec<_> = input["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| State {
                row: Row {
                    identity: r["syncId"].as_str().map(id),
                    bucket: LocalSpaceId::new(r["spaceId"].as_str().unwrap().into()).unwrap(),
                    owner: r["owner"]
                        .as_str()
                        .map(|v| SpaceUuid::new(v.into()).unwrap()),
                    content: content(r, "pathPrefix", "askBeforeRouting"),
                    merge_partner: r["mergePartnerSyncId"].as_str().map(id),
                },
                pending_local_edit: r["pending"].as_bool().unwrap(),
                deleted: r["deleted"].as_bool().unwrap(),
            })
            .collect();
        let rest = ids(&input["rest"]);
        let landed = ids(&input["landed"]);
        let published = ids(&input["published"]);
        let before = input["before"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    id(v["identity"].as_str().unwrap()),
                    Signature::new(
                        &content(v, "path", "ask"),
                        &SpaceUuid::new(v["owner"].as_str().unwrap().into()).unwrap(),
                    )
                    .unwrap(),
                )
            })
            .collect();
        let keys: BTreeSet<_> = input["cursor"]
            .as_object()
            .unwrap()
            .keys()
            .chain(input["rebased"].as_object().unwrap().keys())
            .chain(input["landed_stamps"].as_object().unwrap().keys())
            .collect();
        let account_stamps = keys
            .into_iter()
            .map(|key| {
                let l = &input["landed_stamps"][key];
                let l = (!l.is_null()).then(|| Landed {
                    content: LocalTimestamp::from_unix_milliseconds(l["content"].as_i64().unwrap()),
                    target: LocalTimestamp::from_unix_milliseconds(l["target"].as_i64().unwrap()),
                });
                let re = expected["rebased"].get(key).map(unhex);
                let cursor = expected["cursor"].get(key).map(unhex);
                (
                    id(key),
                    stamps::effective(l.as_ref(), re.as_deref(), cursor.as_deref()),
                )
            })
            .collect();
        let run = |rows: &[State]| {
            tail::plan(Input {
                rows,
                captured_at_rest: &rest,
                landed: &landed,
                published: &published,
                before: &before,
                account_stamps: &account_stamps,
                converge_allowed: input["allowed"].as_bool().unwrap(),
            })
            .unwrap()
        };
        let result = run(&rows);
        assert_eq!(
            result.ops.iter().map(op_json).collect::<Vec<_>>(),
            *expected["ops"].as_array().unwrap(),
            "case {index}"
        );
        assert_eq!(
            result.collapsed,
            expected["collapsed"].as_u64().unwrap() as usize
        );
        assert_eq!(
            result.changed_routing,
            expected["changed"].as_bool().unwrap()
        );
        assert_eq!(
            json!(
                result
                    .buckets
                    .iter()
                    .map(|v| v.as_str())
                    .collect::<Vec<_>>()
            ),
            expected["buckets"]
        );
        rows.reverse();
        assert_eq!(run(&rows), result, "reversed {index}");
    }
}

#[test]
fn captured_candidates_only_shrink_and_gate_controls_only_collapse() {
    let mut rows = vec![state("a", "one"), state("b", "one"), state("c", "one")];
    let rest = [id("a"), id("b")].into_iter().collect();
    let published = [id("a"), id("b"), id("c")].into_iter().collect();
    let empty = BTreeSet::new();
    let before = BTreeMap::new();
    let account_stamps = BTreeMap::new();
    rows[1].pending_local_edit = true;
    let run = |rows: &[State], allowed| {
        tail::plan(Input {
            rows,
            captured_at_rest: &rest,
            landed: &empty,
            published: &published,
            before: &before,
            account_stamps: &account_stamps,
            converge_allowed: allowed,
        })
        .unwrap()
    };
    let result = run(&rows, true);
    assert_eq!(result.collapsed, 0);
    assert!(!result.changed_routing);
    assert_eq!(result.ops.len(), 2);
    assert!(result.ops.iter().all(|op| matches!(op, Op::Partner { .. })));
    rows[1].pending_local_edit = false;
    assert_eq!(run(&rows, true).collapsed, 1);
    let gated = run(&rows, false);
    assert_eq!(gated.collapsed, 0);
    assert!(!gated.changed_routing);
    assert_eq!(gated.ops.len(), 2);
}

#[test]
fn singleton_clear_precedes_old_signature_assignment_without_routing_refresh() {
    let mut rows = vec![state("a", "one"), state("b", "two")];
    rows[1].row.merge_partner = Some(id("gone"));
    let rest = [id("b")].into_iter().collect();
    let published = [id("a"), id("b")].into_iter().collect();
    let signature =
        Signature::new(&rows[0].row.content, rows[0].row.owner.as_ref().unwrap()).unwrap();
    let before = [(id("a"), signature.clone()), (id("b"), signature)]
        .into_iter()
        .collect();
    let plan = tail::plan(Input {
        rows: &rows,
        captured_at_rest: &rest,
        landed: &BTreeSet::new(),
        published: &published,
        before: &before,
        account_stamps: &BTreeMap::new(),
        converge_allowed: true,
    })
    .unwrap();
    assert_eq!(
        plan.ops,
        vec![
            Op::Partner {
                identity: id("b"),
                partner: None
            },
            Op::Partner {
                identity: id("b"),
                partner: Some(id("a"))
            }
        ]
    );
    assert!(!plan.changed_routing);
}

#[test]
fn closed_gate_still_refuses_hidden_duplicate_rows_and_oversized_evidence() {
    use phi_core::rules::convergence::{Error, MAX_INPUT_BYTES};
    let rest = BTreeSet::new();
    let before = BTreeMap::new();
    let stamps = BTreeMap::new();
    let run = |rows: &[State]| {
        tail::plan(Input {
            rows,
            captured_at_rest: &rest,
            landed: &rest,
            published: &rest,
            before: &before,
            account_stamps: &stamps,
            converge_allowed: false,
        })
    };
    let mut rows = vec![state("a", "one"), state("a", "two")];
    rows[1].deleted = true;
    assert_eq!(run(&rows), Err(Error::DuplicateIdentity));
    rows.pop();
    rows[0].row.content.host = "x".repeat(MAX_INPUT_BYTES);
    assert_eq!(run(&rows), Err(Error::Limit));
}
