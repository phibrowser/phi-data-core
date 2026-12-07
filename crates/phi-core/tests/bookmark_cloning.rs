//! The plan of a copy equals the plans of `CreateFolder` and `CreateBookmark`
//! for each copy against the whole tree, each planned after the rows of the
//! copies before it; and the request's list is checked as the command states.
use phi_core::{
    bookmarks::{
        cloning::{
            CloneBookmarks, CloneStep, ClonedMembers, ClonedRow, MAX_CLONED_ROWS, plan_clone,
        },
        creation::{CreateFolder, FolderBookmark, UrlInput, plan_bookmark, plan_folder},
        movement::{Destination, Owner, Parent, TreeRoot, TreeRow},
    },
    commands::{EmptyTitle, Rejection, SpaceRef},
    ids::{LocalProfileId, LocalSpaceId, LocalTabId},
    rank::StoredRank,
};
use std::collections::BTreeMap;

fn id(value: &str) -> LocalTabId {
    LocalTabId::new(value.into()).unwrap()
}
fn owner(space: Option<&str>) -> Owner {
    Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: space.map_or(SpaceRef::Default, |s| {
            SpaceRef::Space(LocalSpaceId::new(s.into()).unwrap())
        }),
    }
}
fn row(
    name: &str,
    parent: Option<&str>,
    folder: bool,
    index: i64,
    rank: Option<&str>,
    space: Option<&str>,
) -> TreeRow {
    TreeRow {
        id: id(name),
        parent: parent.map(id),
        folder,
        owner: owner(space),
        index,
        rank: rank.map(|r| StoredRank::new(r.into(), 7).unwrap()),
    }
}

/// The source tree under `root`: `a`, folder `f` with `b1`, folder `g` with
/// `g1` and `g2`, and `x`; and a Space `work` whose root holds `w1` without a
/// rank and `w2`.
fn tree() -> (Vec<TreeRow>, Vec<TreeRoot>) {
    (
        vec![
            row("root", None, true, 0, None, None),
            row("a", Some("root"), false, 0, Some("c"), None),
            row("f", Some("root"), true, 1, Some("m"), None),
            row("b1", Some("f"), false, 0, Some("m"), None),
            row("g", Some("f"), true, 1, Some("t"), None),
            row("g1", Some("g"), false, 0, Some("m"), None),
            row("g2", Some("g"), false, 1, Some("t"), None),
            row("x", Some("root"), false, 2, Some("t"), None),
            row("work-root", None, true, 0, None, Some("work")),
            row("w1", Some("work-root"), false, 0, None, Some("work")),
            row("w2", Some("work-root"), false, 1, Some("m"), Some("work")),
        ],
        vec![
            TreeRoot {
                id: id("root"),
                owner: owner(None),
            },
            TreeRoot {
                id: id("work-root"),
                owner: owner(Some("work")),
            },
        ],
    )
}
fn members(rows: &[TreeRow], listed: &[(&str, bool)]) -> Vec<ClonedMembers> {
    listed
        .iter()
        .map(|(name, _)| {
            let source = rows.iter().find(|r| r.id.as_str() == *name).unwrap();
            if source.folder {
                ClonedMembers::Folder {
                    title: format!("Folder {name}"),
                }
            } else {
                ClonedMembers::Bookmark(Box::new(FolderBookmark {
                    extra_panes: Vec::new(),
                    url: UrlInput::Serialized(format!("https://{name}.test/")),
                    title: Some(format!("Title {name}")),
                    empty_title: EmptyTitle::UseUrl,
                    secondary: None,
                    assets: [None, None],
                }))
            }
        })
        .collect()
}
fn command(
    listed: &[(&str, bool)],
    destination: Parent,
    space: Option<&str>,
    index: Option<i64>,
) -> CloneBookmarks {
    CloneBookmarks {
        rows: listed
            .iter()
            .map(|(name, whole)| ClonedRow {
                id: id(name),
                whole: *whole,
            })
            .collect(),
        source: owner(None),
        destination: Destination {
            owner: owner(space),
            parent: destination,
        },
        index,
    }
}

/// The single commands' plans, each against the whole tree after the copies
/// before it.
fn single(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    command: &CloneBookmarks,
    members: &[ClonedMembers],
    ids: &[LocalTabId],
) -> Vec<CloneStep> {
    let mut rows = rows.to_vec();
    let listed: BTreeMap<&LocalTabId, usize> = command
        .rows
        .iter()
        .enumerate()
        .map(|(n, r)| (&r.id, n))
        .collect();
    let mut steps: Vec<CloneStep> = Vec::new();
    let mut placed = 0;
    for (n, members) in members.iter().enumerate() {
        let mut ancestor = rows
            .iter()
            .find(|r| r.id == command.rows[n].id)
            .unwrap()
            .parent
            .clone();
        let mut copy_parent = None;
        while let Some(a) = ancestor {
            if let Some(&p) = listed.get(&a) {
                copy_parent = Some(steps[p].id().clone());
                break;
            }
            ancestor = rows.iter().find(|r| r.id == a).unwrap().parent.clone();
        }
        let (destination, index) = match copy_parent {
            Some(parent) => (
                Destination {
                    owner: command.destination.owner.clone(),
                    parent: Parent::Explicit(parent),
                },
                None,
            ),
            None => {
                let index = command.index.map(|i| i.max(0) + placed);
                placed += 1;
                (command.destination.clone(), index)
            }
        };
        let step = match members {
            ClonedMembers::Folder { title } => CloneStep::Folder(
                plan_folder(
                    &rows,
                    roots,
                    &CreateFolder {
                        title: title.clone(),
                        destination,
                        index,
                    },
                    ids[n].clone(),
                )
                .unwrap(),
            ),
            ClonedMembers::Bookmark(bookmark) => {
                let parent = match &destination.parent {
                    Parent::Explicit(p) => p.clone(),
                    Parent::UseRoot => roots
                        .iter()
                        .find(|r| r.owner == destination.owner)
                        .unwrap()
                        .id
                        .clone(),
                };
                let mut single = bookmark.appended_to(&destination.owner, &parent);
                single.index = index;
                single.destination = destination;
                CloneStep::Bookmark(plan_bookmark(&rows, roots, &single, ids[n].clone()).unwrap())
            }
        };
        let node = match &step {
            CloneStep::Folder(p) => p,
            CloneStep::Bookmark(p) => &p.node,
        };
        for moved in &node.neighbors {
            let r = rows.iter_mut().find(|r| r.id == moved.id).unwrap();
            r.index = moved.index;
            if let Some(rank) = &moved.rank {
                r.rank = Some(StoredRank::new(rank.clone(), 1).unwrap());
            }
        }
        rows.push(TreeRow {
            id: node.id.clone(),
            parent: Some(node.parent.clone()),
            folder: matches!(step, CloneStep::Folder(_)),
            owner: node.owner.clone(),
            index: node.index,
            rank: Some(StoredRank::new(node.rank.clone(), 0).unwrap()),
        });
        steps.push(step);
    }
    steps
}

#[test]
fn the_plan_equals_the_single_commands_planned_one_after_another() {
    let (rows, roots) = tree();
    let cases: Vec<Vec<(&str, bool)>> = vec![
        vec![
            ("f", true),
            ("b1", false),
            ("g", true),
            ("g1", false),
            ("g2", false),
        ],
        vec![("f", false), ("g1", false)],
        vec![("b1", false), ("x", false)],
        vec![
            ("a", false),
            ("f", false),
            ("g", true),
            ("g1", false),
            ("g2", false),
            ("x", false),
        ],
        vec![("g2", false)],
    ];
    for listed in &cases {
        for (destination, space, index) in [
            (Parent::UseRoot, None, None),
            (Parent::UseRoot, None, Some(0)),
            (Parent::UseRoot, None, Some(2)),
            (Parent::Explicit(id("g")), None, Some(1)),
            (Parent::UseRoot, Some("work"), Some(0)),
            (Parent::UseRoot, Some("work"), None),
        ] {
            let command = command(listed, destination.clone(), space, index);
            let members = members(&rows, listed);
            let ids: Vec<_> = (0..listed.len()).map(|n| id(&format!("new-{n}"))).collect();
            let plan = plan_clone(&rows, &roots, &command, &members, &ids)
                .unwrap_or_else(|e| panic!("{listed:?} {destination:?} {e:?}"));
            assert_eq!(
                plan,
                single(&rows, &roots, &command, &members, &ids),
                "{listed:?} {destination:?} {space:?} {index:?}"
            );
        }
    }
}

#[test]
fn a_list_that_is_not_as_the_command_states_is_refused() {
    let (rows, roots) = tree();
    let refused = |listed: &[(&str, bool)], reason: Rejection| {
        let command = command(listed, Parent::UseRoot, None, None);
        let members: Vec<ClonedMembers> = listed
            .iter()
            .map(
                |(name, _)| match rows.iter().find(|r| r.id.as_str() == *name) {
                    Some(r) if r.folder => ClonedMembers::Folder { title: "F".into() },
                    _ => members(&rows, &[("a", false)]).remove(0),
                },
            )
            .collect();
        let ids: Vec<_> = (0..listed.len()).map(|n| id(&format!("new-{n}"))).collect();
        assert_eq!(
            plan_clone(&rows, &roots, &command, &members, &ids),
            Err(reason),
            "{listed:?}"
        );
    };
    refused(&[], Rejection::InvalidState);
    refused(&[("a", false), ("a", false)], Rejection::InvalidState);
    refused(&[("x", false), ("a", false)], Rejection::InvalidState);
    refused(&[("f", true), ("b1", false)], Rejection::InvalidState);
    refused(
        &[
            ("f", true),
            ("b1", false),
            ("g", false),
            ("g1", false),
            ("g2", false),
        ],
        Rejection::InvalidState,
    );
    refused(&[("a", true)], Rejection::InvalidState);
    refused(&[("root", false)], Rejection::InvalidState);
    refused(&[("missing", false)], Rejection::NotFound);
    refused(&[("w1", false)], Rejection::WrongOwner);
    let many: Vec<(&str, bool)> = vec![("a", false); MAX_CLONED_ROWS + 1];
    refused(&many, Rejection::InvalidState);
    // A new ID that is taken.
    let command = command(&[("a", false)], Parent::UseRoot, None, None);
    assert_eq!(
        plan_clone(
            &rows,
            &roots,
            &command,
            &members(&rows, &[("a", false)]),
            &[id("x")]
        ),
        Err(Rejection::InvalidState)
    );
}
