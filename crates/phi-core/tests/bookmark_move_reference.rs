//! Geometry parity against immutable production Windows transaction outputs.
//! Dates, rank stamps and legacy partial-batch behavior are separate contracts.
use phi_core::{
    bookmarks::movement::{
        self, Destination, MoveRequest, Owner, Parent, Selection, TreeRoot, TreeRow,
    },
    commands::{Rejection, SpaceRef},
    ids::{LocalProfileId, LocalSpaceId, LocalTabId},
};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../compatibility/store")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}
fn cell<'a>(table: &Value, row: &'a Value, name: &str) -> &'a Value {
    &row[table["columns"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| c == name)
        .unwrap()]
}
fn text(cell: &Value) -> Option<&str> {
    if cell.is_null() {
        None
    } else {
        Some(cell["text"].as_str().unwrap())
    }
}
fn projection(record: &Value) -> (Vec<TreeRow>, Vec<TreeRoot>) {
    let tables = &record["snapshot"]["tables"];
    let tabs = &tables["tab"];
    let mut rows = Vec::new();
    for row in tabs["rows"].as_array().unwrap() {
        let value = |name| cell(tabs, row, name);
        let kind = value("type")["integer"].as_str().unwrap();
        if !matches!(kind, "2" | "3") {
            continue;
        }
        let space = match text(value("spaceId")) {
            None | Some("default-space") => SpaceRef::Default,
            Some(id) => SpaceRef::Space(LocalSpaceId::new(id.into()).unwrap()),
        };
        rows.push(TreeRow {
            id: LocalTabId::new(text(value("guid")).unwrap().into()).unwrap(),
            parent: text(value("parentGuid")).map(|id| LocalTabId::new(id.into()).unwrap()),
            folder: kind == "3",
            owner: Owner {
                profile: LocalProfileId::new(text(value("profileId")).unwrap().into()).unwrap(),
                space,
            },
            index: value("idx")["integer"].as_str().unwrap().parse().unwrap(),
            rank: None,
        });
    }
    let mut roots = BTreeMap::new();
    for table in [&tables["profile"], &tables["space"]] {
        for row in table["rows"].as_array().unwrap() {
            if let Some(id) = text(cell(table, row, "bookmarkRootGuid")) {
                let root = rows.iter().find(|r| r.id.as_str() == id).unwrap();
                roots.insert(
                    root.id.clone(),
                    TreeRoot {
                        id: root.id.clone(),
                        owner: root.owner.clone(),
                    },
                );
            }
        }
    }
    (rows, roots.into_values().collect())
}

#[test]
fn four_recorded_single_moves_match_geometry_with_explicit_index_translation() {
    let trace = fixture("windows-v13.json");
    let commands = fixture("commands.json");
    let mut checked = 0;
    for (i, command) in commands["commands"].as_array().unwrap().iter().enumerate() {
        if !matches!(
            command["op"].as_str(),
            Some("move_bookmark" | "move_to_space")
        ) {
            continue;
        }
        let (mut rows, roots) = projection(&trace[i - 1]);
        let source = rows
            .iter()
            .find(|r| r.id.as_str() == command["id"].as_str().unwrap())
            .unwrap();
        let parent = command["parent"]
            .as_str()
            .map(|id| rows.iter().find(|r| r.id.as_str() == id).unwrap())
            .unwrap_or_else(|| {
                rows.iter()
                    .find(|r| {
                        r.parent.is_none()
                            && r.owner.profile.as_str() == command["profile"].as_str().unwrap()
                            && r.owner.space
                                == SpaceRef::Space(
                                    LocalSpaceId::new(command["space"].as_str().unwrap().into())
                                        .unwrap(),
                                )
                    })
                    .unwrap()
            });
        // Legacy single-item index is measured after removal. The new batch API
        // measures the original list, like Mac moveBookmarksBody. An adapter
        // must translate explicitly; identical integer input is not equivalent.
        let index = command["index"].as_i64().map(|index| {
            if source.parent.as_ref() == Some(&parent.id) && source.index <= index {
                index + 1
            } else {
                index
            }
        });
        let request = MoveRequest {
            selection: Selection::new(vec![source.id.clone()]).unwrap(),
            source: source.owner.clone(),
            destination: Destination {
                owner: parent.owner.clone(),
                parent: Parent::Explicit(parent.id.clone()),
            },
            index,
        };
        match movement::plan_move(&rows, &roots, &request) {
            Err(reason) => {
                assert_eq!(command["label"], "reject-folder-cycle");
                assert_eq!(reason, Rejection::WouldCycle);
                assert_eq!(trace[i]["snapshot"], trace[i - 1]["snapshot"]);
            }
            Ok(changes) => {
                assert_eq!(trace[i]["result"], true);
                for change in changes {
                    let row = rows.iter_mut().find(|r| r.id == change.id).unwrap();
                    row.parent = Some(change.parent);
                    row.owner = change.owner;
                    row.index = change.index;
                }
                assert_eq!(rows, projection(&trace[i]).0, "{}", command["label"]);
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 4);
}

#[test]
fn two_recorded_deletions_match_surviving_tree_geometry() {
    use phi_core::bookmarks::deletion::{self, DeleteRequest};
    let trace = fixture("windows-v13.json");
    let commands = fixture("commands.json");
    let mut checked = 0;
    for (i, command) in commands["commands"].as_array().unwrap().iter().enumerate() {
        if command["op"] != "delete_bookmark" {
            continue;
        }
        let (mut rows, roots) = projection(&trace[i - 1]);
        let source = rows
            .iter()
            .find(|r| r.id.as_str() == command["id"].as_str().unwrap())
            .unwrap();
        let plan = deletion::plan_delete(
            &rows,
            &roots,
            &DeleteRequest {
                selection: Selection::new(vec![source.id.clone()]).unwrap(),
                owner: source.owner.clone(),
            },
        )
        .unwrap();
        rows.retain(|r| !plan.deleted.contains(&r.id));
        for (id, index) in plan.reindexed {
            rows.iter_mut().find(|r| r.id == id).unwrap().index = index;
        }
        assert_eq!(rows, projection(&trace[i]).0, "{}", command["label"]);
        checked += 1;
    }
    assert_eq!(checked, 2);
}

#[test]
fn two_recorded_folder_creates_match_geometry_with_reference_ids() {
    use phi_core::bookmarks::creation::{self, CreateFolder};
    let trace = fixture("windows-v13.json");
    let commands = fixture("commands.json");
    let mut checked = 0;
    for (i, command) in commands["commands"].as_array().unwrap().iter().enumerate() {
        if command["op"] != "create_folder" {
            continue;
        }
        let (mut rows, roots) = projection(&trace[i - 1]);
        let parent = command["parent"].as_str().map_or(Parent::UseRoot, |id| {
            Parent::Explicit(LocalTabId::new(id.into()).unwrap())
        });
        // Use the recorded ID solely to compare geometry. Production allocates
        // its own ID and returns it in the receipt; ID allocation has a separate
        // independently calculated vector and file-backed retry tests.
        let plan = creation::plan_folder(
            &rows,
            &roots,
            &CreateFolder {
                title: command["title"].as_str().unwrap().into(),
                index: command["index"].as_i64(),
                destination: Destination {
                    owner: Owner {
                        profile: LocalProfileId::new(command["profile"].as_str().unwrap().into())
                            .unwrap(),
                        space: SpaceRef::Space(
                            LocalSpaceId::new(command["space"].as_str().unwrap().into()).unwrap(),
                        ),
                    },
                    parent,
                },
            },
            LocalTabId::new(command["id"].as_str().unwrap().into()).unwrap(),
        )
        .unwrap();
        for neighbor in plan.neighbors {
            rows.iter_mut().find(|r| r.id == neighbor.id).unwrap().index = neighbor.index;
        }
        rows.push(TreeRow {
            id: plan.id,
            parent: Some(plan.parent),
            owner: plan.owner,
            index: plan.index,
            folder: true,
            rank: None,
        });
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        let mut expected = projection(&trace[i]).0;
        expected.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(rows, expected, "{}", command["label"]);
        checked += 1;
    }
    assert_eq!(checked, 2);
}

#[test]
fn recorded_bookmark_creates_match_content_and_geometry_with_reference_ids() {
    use phi_core::{
        bookmarks::creation::{self, CreateBookmark, SecondaryBookmark, UrlInput},
        commands::EmptyTitle,
    };
    let trace = fixture("windows-v13.json");
    let commands = fixture("commands.json");
    let mut checked = 0;
    for (i, command) in commands["commands"].as_array().unwrap().iter().enumerate() {
        if command["op"] != "create_bookmark" {
            continue;
        }
        let (mut rows, roots) = projection(&trace[i - 1]);
        let plan = creation::plan_bookmark(
            &rows,
            &roots,
            &CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized(command["url"].as_str().unwrap().into()),
                title: command["title"].as_str().map(str::to_owned),
                empty_title: EmptyTitle::UseUrl,
                secondary: command["secondary_url"]
                    .as_str()
                    .map(|url| SecondaryBookmark {
                        url: UrlInput::Serialized(url.into()),
                        title: command["secondary_title"].as_str().map(str::to_owned),
                        layout: command["layout"].as_str().map(str::to_owned),
                    }),
                assets: [None, None],
                destination: Destination {
                    owner: Owner {
                        profile: LocalProfileId::new(command["profile"].as_str().unwrap().into())
                            .unwrap(),
                        space: SpaceRef::Space(
                            LocalSpaceId::new(command["space"].as_str().unwrap().into()).unwrap(),
                        ),
                    },
                    parent: Parent::Explicit(
                        LocalTabId::new(command["parent"].as_str().unwrap().into()).unwrap(),
                    ),
                },
                index: command["index"].as_i64(),
            },
            LocalTabId::new(command["id"].as_str().unwrap().into()).unwrap(),
        )
        .unwrap();
        let tab = &trace[i]["snapshot"]["tables"]["tab"];
        let saved = tab["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| text(cell(tab, r, "guid")) == Some(plan.node.id.as_str()))
            .unwrap();
        for (column, actual) in [
            ("url", Some(plan.url.as_str())),
            ("title", Some(plan.node.title.as_str())),
            ("secondaryUrl", plan.secondary_url.as_deref()),
            ("secondaryTitle", plan.secondary_title.as_deref()),
            ("layout", plan.layout.as_deref()),
        ] {
            assert_eq!(
                text(cell(tab, saved, column)),
                actual,
                "{} / {column}",
                command["label"]
            );
        }
        for neighbor in plan.node.neighbors {
            rows.iter_mut().find(|r| r.id == neighbor.id).unwrap().index = neighbor.index;
        }
        rows.push(TreeRow {
            id: plan.node.id,
            parent: Some(plan.node.parent),
            owner: plan.node.owner,
            index: plan.node.index,
            folder: false,
            rank: None,
        });
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        let mut expected = projection(&trace[i]).0;
        expected.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(rows, expected, "{}", command["label"]);
        checked += 1;
    }
    assert_eq!(checked, 2);
}
