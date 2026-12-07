use phi_core::sync::owned_queue::{self, Graph, Refusal};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn input(v: &Value) -> (Graph, Graph, BTreeMap<String, u32>) {
    let live: Vec<String> = serde_json::from_value(v["liveCandidates"].clone()).unwrap();
    let deleted: Vec<String> = serde_json::from_value(v["deleteCandidates"].clone()).unwrap();
    let live_set: BTreeSet<_> = live.iter().map(String::as_str).collect();
    let cursors = v["cursors"].as_object().unwrap();
    let deleted_set: BTreeSet<_> = deleted.iter().map(String::as_str).collect();
    // This adapter only extracts the original caller's first matching reference.
    // It does not order/slice candidates or generate an expected result.
    let live_parents = live
        .iter()
        .filter_map(|id| {
            v["live"][id]
                .as_array()
                .and_then(|refs| {
                    refs.iter()
                        .filter_map(Value::as_str)
                        .find(|p| live_set.contains(p))
                })
                .map(|p| (id.clone(), p.into()))
        })
        .collect();
    let deleted_parents = deleted
        .iter()
        .filter_map(|id| {
            cursors[id]["owners"]
                .as_array()
                .and_then(|refs| {
                    refs.iter()
                        .filter_map(Value::as_str)
                        .find(|p| deleted_set.contains(p) || cursors.contains_key(*p))
                })
                .map(|p| (id.clone(), p.into()))
        })
        .collect();
    let rejects = deleted
        .iter()
        .map(|id| {
            (
                id.clone(),
                u32::try_from(cursors[id]["rejects"].as_u64().unwrap()).unwrap(),
            )
        })
        .collect();
    (
        Graph {
            candidates: live,
            parents: live_parents,
        },
        Graph {
            candidates: deleted,
            parents: deleted_parents,
        },
        rejects,
    )
}

#[test]
fn all_233_original_native_queue_outputs_match_without_input_order_assumptions() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/owned_queue.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 233);
    for c in fixture["cases"].as_array().unwrap() {
        let label = c["input"]["label"].as_str().unwrap();
        let (mut live, mut deleted, rejects) = input(&c["input"]);
        let budget = usize::try_from(c["input"]["budget"].as_u64().unwrap()).unwrap();
        let plan = owned_queue::select(&live, &deleted, &rejects, budget)
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(
            serde_json::json!({"deleted":plan.tombstones,"live":plan.live,"remaining":plan.remaining}),
            c["output"],
            "{label}"
        );
        live.candidates.reverse();
        deleted.candidates.reverse();
        assert_eq!(
            owned_queue::select(&live, &deleted, &rejects, budget).unwrap(),
            plan,
            "{label}: input permutation"
        );
    }
}
fn graph(ids: &[&str], parents: &[(&str, &str)]) -> Graph {
    Graph {
        candidates: ids.iter().map(|s| (*s).into()).collect(),
        parents: parents
            .iter()
            .map(|(a, b)| ((*a).into(), (*b).into()))
            .collect(),
    }
}
fn rejects(graph: &Graph, count: u32) -> BTreeMap<String, u32> {
    graph
        .candidates
        .iter()
        .map(|id| (id.clone(), count))
        .collect()
}

#[test]
fn deep_forests_and_all_given_up_ancestors_are_linear_traversals_without_recursion() {
    let ids: Vec<_> = (0..20_000).map(|i| format!("n-{i:05}")).collect();
    let graph = Graph {
        parents: ids
            .windows(2)
            .map(|w| (w[1].clone(), w[0].clone()))
            .collect(),
        candidates: ids.clone(),
    };
    let plan = owned_queue::select(&graph, &Graph::default(), &BTreeMap::new(), 250).unwrap();
    assert_eq!(plan.live, ids[..250]);
    assert_eq!(plan.remaining, 0);
    let plan = owned_queue::select(&Graph::default(), &graph, &rejects(&graph, 0), 250).unwrap();
    assert_eq!(plan.tombstones, ["n-19999"]);
    assert_eq!(plan.remaining, 249);
    assert!(plan.exception_descendants.is_empty());
    let plan = owned_queue::select(&Graph::default(), &graph, &rejects(&graph, 3), 250).unwrap();
    assert_eq!(
        plan.tombstones,
        ids.iter().rev().cloned().collect::<Vec<_>>()
    );
    assert_eq!(plan.exception_descendants, ids[1..]);
    assert_eq!(plan.remaining, 0);
}

#[test]
fn give_up_intermediates_do_not_hide_an_unaccepted_grandchild_and_external_roots_group() {
    let g = graph(&["a", "b", "c"], &[("b", "a"), ("c", "b")]);
    let mut counts = rejects(&g, 0);
    counts.insert("b".into(), 3);
    let plan = owned_queue::select(&Graph::default(), &g, &counts, 250).unwrap();
    assert_eq!(plan.tombstones, ["c"]);
    assert!(plan.exception_descendants.is_empty());
    counts.insert("c".into(), 3);
    let plan = owned_queue::select(&Graph::default(), &g, &counts, 250).unwrap();
    assert_eq!(plan.tombstones, ["c", "b", "a"]);
    assert_eq!(plan.exception_descendants, ["b", "c"]);
    let g = graph(&["a", "b"], &[("a", "external"), ("b", "external")]);
    let plan = owned_queue::select(&Graph::default(), &g, &rejects(&g, 0), 1).unwrap();
    assert_eq!(plan.tombstones, ["a", "b"]);
    assert_eq!(plan.remaining, 0);
}

#[test]
fn damaged_graphs_and_canonical_aliases_refuse_without_collapsing_identities() {
    let empty = Graph::default();
    for (g, expected) in [
        (graph(&["a", "a"], &[]), Refusal::DuplicateCandidate),
        (graph(&["a"], &[("a", "a")]), Refusal::Cycle),
        (
            graph(&["a", "b"], &[("a", "b"), ("b", "a")]),
            Refusal::Cycle,
        ),
        (graph(&["a"], &[("other", "a")]), Refusal::InvalidGraph),
        (graph(&["a"], &[("a", "other")]), Refusal::InvalidGraph),
        (graph(&["é", "e\u{301}"], &[]), Refusal::AmbiguousIdentity),
        (
            graph(&["a", "é"], &[("a", "e\u{301}")]),
            Refusal::AmbiguousIdentity,
        ),
        (graph(&[""], &[]), Refusal::EmptyIdentity),
    ] {
        assert_eq!(
            owned_queue::select(&g, &empty, &BTreeMap::new(), 250),
            Err(expected)
        );
    }
    let g = graph(&["a"], &[]);
    assert_eq!(
        owned_queue::select(&g, &g, &rejects(&g, 0), 250),
        Err(Refusal::OverlappingPhases)
    );
    assert_eq!(
        owned_queue::select(&empty, &g, &BTreeMap::new(), 250),
        Err(Refusal::InvalidGraph)
    );
    let g = graph(&["a", "b"], &[("a", "b"), ("b", "a")]);
    assert_eq!(
        owned_queue::select(&empty, &g, &rejects(&g, 0), 250),
        Err(Refusal::Cycle)
    );
    let g = Graph {
        candidates: vec!["x".repeat(phi_core::wire::MAX_MESSAGE_BYTES + 1)],
        parents: BTreeMap::new(),
    };
    assert_eq!(
        owned_queue::select(&g, &empty, &BTreeMap::new(), 250),
        Err(Refusal::Limit)
    );
}
