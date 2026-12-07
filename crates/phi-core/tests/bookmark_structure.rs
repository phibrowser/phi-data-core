//! Legacy snapshots are independent inputs. Generated malformed graphs establish
//! the stricter common command boundary, not equivalence to legacy corruption.
use phi_core::bookmarks::{
    BookmarkForest, ForestError, Kind, LocalBookmarkId as Id, MoveError, Node,
};
use serde_json::Value;
use std::{collections::BTreeSet, path::PathBuf};

fn folder<'a>(id: &'a str, parent: Option<&'a str>) -> Node<'a> {
    Node {
        id: Id(id),
        parent: parent.map(Id),
        kind: Kind::Folder,
    }
}

fn bookmark<'a>(id: &'a str, parent: &'a str) -> Node<'a> {
    Node {
        kind: Kind::Bookmark,
        ..folder(id, Some(parent))
    }
}

fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../compatibility/store")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn column<'a>(table: &Value, row: &'a Value, name: &str) -> &'a Value {
    let index = table["columns"]
        .as_array()
        .unwrap()
        .iter()
        .position(|column| column == name)
        .unwrap();
    &row[index]
}

fn optional_text(cell: &Value) -> Option<&str> {
    if cell.is_null() {
        None
    } else {
        Some(cell["text"].as_str().unwrap())
    }
}

fn projection(record: &Value) -> (Vec<Node<'_>>, Vec<Id<'_>>) {
    let tables = &record["snapshot"]["tables"];
    let tab = &tables["tab"];
    let nodes = tab["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| {
            let kind = match column(tab, row, "type")["integer"].as_str().unwrap() {
                "2" => Kind::Bookmark,
                "3" => Kind::Folder,
                "0" | "1" => return None, // Temporary tabs and pins are not bookmarks.
                other => panic!("unrecognized legacy tab type {other}"),
            };
            Some(Node {
                id: Id(optional_text(column(tab, row, "guid")).unwrap()),
                parent: optional_text(column(tab, row, "parentGuid")).map(Id),
                kind,
            })
        })
        .collect();
    let mut roots = Vec::new();
    for name in ["profile", "space"] {
        let table = &tables[name];
        for row in table["rows"].as_array().unwrap() {
            if let Some(id) = optional_text(column(table, row, "bookmarkRootGuid")) {
                roots.push(Id(id));
            }
        }
    }
    (nodes, roots)
}

#[test]
fn all_42_legacy_windows_snapshots_are_valid_forests() {
    let trace = fixture("windows-v13.json");
    let records = trace.as_array().unwrap();
    assert_eq!(records.len(), 42);
    for record in records {
        let (nodes, roots) = projection(record);
        let forest = BookmarkForest::new(nodes, roots.iter().copied())
            .unwrap_or_else(|error| panic!("{}: {error:?}", record["label"]));
        for root in roots {
            assert_eq!(
                forest.validate_move(root, root),
                Err(MoveError::ProtectedRoot)
            );
        }
    }
}

#[test]
fn reparent_preflight_matches_the_four_recorded_windows_commands() {
    let trace = fixture("windows-v13.json");
    let commands = fixture("commands.json");
    let records = trace.as_array().unwrap();
    let commands = commands["commands"].as_array().unwrap();
    assert_eq!(records.len(), commands.len());
    let mut checked = 0;
    for (index, (command, record)) in commands.iter().zip(records).enumerate() {
        assert_eq!(command["label"], record["label"]);
        if !matches!(
            command["op"].as_str(),
            Some("move_bookmark" | "move_to_space")
        ) {
            continue;
        }
        let before = &records[index - 1];
        let (nodes, roots) = projection(before);
        let forest = BookmarkForest::new(nodes, roots).unwrap();
        let parent = command["parent"].as_str().unwrap_or_else(|| {
            // The recorded cross-Profile move omits a parent: its destination is
            // the existing target Space root. Do not infer it from Rust output.
            let spaces = &before["snapshot"]["tables"]["space"];
            let space = spaces["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| {
                    optional_text(column(spaces, row, "spaceId")) == command["space"].as_str()
                })
                .unwrap();
            optional_text(column(spaces, space, "bookmarkRootGuid")).unwrap()
        });
        let result = forest.validate_move(Id(command["id"].as_str().unwrap()), Id(parent));
        assert_eq!(
            result.is_ok(),
            record["result"].as_bool().unwrap(),
            "{}",
            record["label"]
        );
        if record["label"] == "reject-folder-cycle" {
            assert_eq!(result, Err(MoveError::WouldCreateCycle));
            assert_eq!(record["snapshot"], before["snapshot"]);
        }
        checked += 1;
    }
    assert_eq!(checked, 4);
}

#[test]
fn invalid_commands_do_not_prevent_subsequent_valid_checks() {
    let nodes = [
        folder("root", None),
        folder("folder", Some("root")),
        folder("nested", Some("folder")),
        bookmark("leaf", "nested"),
        folder("other-root", None),
    ];
    let forest = BookmarkForest::new(nodes, [Id("root"), Id("other-root")]).unwrap();
    for (source, parent, error) in [
        ("missing", "root", MoveError::MissingNode),
        ("root", "other-root", MoveError::ProtectedRoot),
        ("folder", "missing", MoveError::MissingParent),
        ("folder", "leaf", MoveError::ParentIsBookmark),
        ("folder", "folder", MoveError::WouldCreateCycle),
        ("folder", "nested", MoveError::WouldCreateCycle),
    ] {
        assert_eq!(forest.validate_move(Id(source), Id(parent)), Err(error));
    }
    assert_eq!(forest.validate_move(Id("leaf"), Id("nested")), Ok(()));
    assert_eq!(forest.validate_move(Id("nested"), Id("root")), Ok(()));
    assert_eq!(forest.validate_move(Id("folder"), Id("other-root")), Ok(()));
}

#[test]
fn malformed_snapshots_fail_closed_without_silently_repairing_rows() {
    let root = folder("root", None);
    let cases: Vec<(Vec<Node<'_>>, ForestError<'_>)> = vec![
        (vec![root, root], ForestError::DuplicateNode(Id("root"))),
        (vec![], ForestError::MissingRoot(Id("root"))),
        (
            vec![Node {
                kind: Kind::Bookmark,
                ..root
            }],
            ForestError::RootIsBookmark(Id("root")),
        ),
        (
            vec![folder("root", Some("root"))],
            ForestError::RootHasParent(Id("root")),
        ),
        (
            vec![root, folder("orphan", None)],
            ForestError::UnrootedNode(Id("orphan")),
        ),
        (
            vec![root, folder("orphan", Some("absent"))],
            ForestError::MissingParent {
                node: Id("orphan"),
                parent: Id("absent"),
            },
        ),
        (
            vec![
                root,
                bookmark("leaf", "root"),
                folder("child", Some("leaf")),
            ],
            ForestError::ParentIsBookmark {
                node: Id("child"),
                parent: Id("leaf"),
            },
        ),
        (
            vec![root, folder("cycle", Some("cycle"))],
            ForestError::Cycle(Id("cycle")),
        ),
        (
            vec![root, folder("a", Some("b")), folder("b", Some("a"))],
            ForestError::Cycle(Id("a")),
        ),
    ];
    for (nodes, expected) in cases {
        assert_eq!(
            BookmarkForest::new(nodes, [Id("root")]).unwrap_err(),
            expected
        );
    }
    assert!(BookmarkForest::new([], []).is_ok());
    assert_eq!(
        BookmarkForest::new([root], []).unwrap_err(),
        ForestError::UnrootedNode(Id("root"))
    );
}

// Independent small-graph oracle: grow reachable nodes outward from roots.
// Production validates parent paths inward. No calls to the implementation and
// no shared traversal helper determine the expected result.
fn reachable_from_roots(nodes: &[Node<'_>], roots: &[Id<'_>]) -> bool {
    let mut reachable: BTreeSet<_> = roots.iter().copied().collect();
    loop {
        let before = reachable.len();
        for node in nodes {
            if let Some(parent) = node.parent
                && reachable.contains(&parent)
                && nodes
                    .iter()
                    .any(|candidate| candidate.id == parent && candidate.kind == Kind::Folder)
            {
                reachable.insert(node.id);
            }
        }
        if reachable.len() == before {
            return reachable.len() == nodes.len();
        }
    }
}

#[test]
fn exhaustive_small_graphs_and_moves_match_independent_reachability() {
    let ids = ["root-a", "root-b", "a", "b", "c"];
    let roots = [Id(ids[0]), Id(ids[1])];
    let mut graphs = 0;
    let mut moves = 0;
    // Every parent choice (including self, disconnected cycles and no parent),
    // every leaf/folder combination, then every reparent of each valid forest.
    for parents in 0..216_usize {
        for kinds in 0..8 {
            let mut nodes = vec![folder(ids[0], None), folder(ids[1], None)];
            let mut choices = parents;
            for i in 0..3 {
                let choice = choices % 6;
                choices /= 6;
                nodes.push(Node {
                    id: Id(ids[i + 2]),
                    parent: ids.get(choice).map(|id| Id(id)),
                    kind: if kinds & (1 << i) == 0 {
                        Kind::Bookmark
                    } else {
                        Kind::Folder
                    },
                });
            }
            let forest = BookmarkForest::new(nodes.iter().copied(), roots);
            assert_eq!(
                forest.is_ok(),
                reachable_from_roots(&nodes, &roots),
                "{nodes:?}"
            );
            graphs += 1;
            if let Ok(forest) = forest {
                for source in 0..ids.len() {
                    for target in 0..ids.len() {
                        let mut changed = nodes.clone();
                        changed[source].parent = Some(Id(ids[target]));
                        let expected = !roots.contains(&Id(ids[source]))
                            && nodes[target].kind == Kind::Folder
                            && reachable_from_roots(&changed, &roots);
                        assert_eq!(
                            forest
                                .validate_move(Id(ids[source]), Id(ids[target]))
                                .is_ok(),
                            expected,
                            "{nodes:?}: {} -> {}",
                            ids[source],
                            ids[target]
                        );
                        moves += 1;
                    }
                }
            }
        }
    }
    assert_eq!(graphs, 1728);
    assert!(
        moves > 1000,
        "generator must exercise valid forests and moves"
    );
}

#[test]
fn deep_trees_are_iterative_and_do_not_have_a_fixed_ancestry_limit() {
    let ids: Vec<_> = (0..20_000).map(|i| format!("node-{i:05}")).collect();
    let nodes = ids
        .iter()
        .enumerate()
        .map(|(i, id)| folder(id, i.checked_sub(1).map(|parent| ids[parent].as_str())));
    let forest = BookmarkForest::new(nodes, [Id(&ids[0])]).unwrap();
    let last = Id(ids.last().unwrap());
    assert_eq!(
        forest.validate_move(Id(&ids[1]), last),
        Err(MoveError::WouldCreateCycle)
    );
    assert_eq!(forest.validate_move(last, Id(&ids[0])), Ok(()));
}
