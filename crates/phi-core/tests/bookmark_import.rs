//! The plan of an imported chunk equals the plans of `CreateFolder` and
//! `CreateBookmark` for each kept row against the whole tree, each planned
//! after the rows before it; the skipped rows and the dropped second panes
//! follow from the request alone; and the request is checked as the command
//! states.
use phi_core::{
    bookmarks::{
        creation::{
            CreateBookmark, CreateFolder, SecondaryBookmark, UrlInput, plan_bookmark, plan_folder,
        },
        import::{
            ImportBookmarks, ImportStep, ImportedBookmark, ImportedMembers, ImportedRow,
            MAX_IMPORTED_ROWS, plan_import,
        },
        movement::{Destination, Owner, Parent, TreeRoot, TreeRow},
    },
    commands::{EmptyTitle, Rejection, SpaceRef},
    ids::{LocalProfileId, LocalSpaceId, LocalTabId},
    rank::StoredRank,
};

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
/// `root` holds `a`, folder `f` with `b1`, and `x`; a Space `work` whose root
/// holds `w1` without a rank and `w2`.
fn tree() -> (Vec<TreeRow>, Vec<TreeRoot>) {
    (
        vec![
            row("root", None, true, 0, None, None),
            row("a", Some("root"), false, 0, Some("c"), None),
            row("f", Some("root"), true, 1, Some("m"), None),
            row("b1", Some("f"), false, 0, Some("m"), None),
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
fn folder(parent: Option<u32>, title: &str) -> ImportedRow {
    ImportedRow {
        parent,
        members: ImportedMembers::Folder {
            title: title.into(),
        },
        source: 1,
    }
}
fn bookmark(parent: Option<u32>, url: &str, second: Option<&str>) -> ImportedRow {
    ImportedRow {
        parent,
        members: ImportedMembers::Bookmark(ImportedBookmark {
            url: UrlInput::Serialized(url.into()),
            title: Some(format!("Title {url}")),
            empty_title: EmptyTitle::UseUrl,
            secondary: second.map(|url| SecondaryBookmark {
                url: UrlInput::Serialized(url.into()),
                title: Some("Second".into()),
                layout: Some("horizontal".into()),
            }),
        }),
        source: 2,
    }
}
const REFUSED: &str = "https://a/a b";
fn chunk() -> Vec<ImportedRow> {
    vec![
        folder(None, "Imported"),
        bookmark(Some(0), "https://one.test/", Some("https://one-b.test/")),
        folder(Some(0), "Inner"),
        bookmark(Some(2), REFUSED, None),
        bookmark(Some(2), "https://two.test/", Some(REFUSED)),
        folder(Some(2), "Deep"),
        bookmark(Some(5), "https://deep.test/", None),
        bookmark(Some(0), "https://after.test/", None),
        bookmark(None, REFUSED, None),
        bookmark(None, "https://top.test/", None),
        folder(None, "Empty"),
    ]
}
fn ids(count: usize) -> Vec<LocalTabId> {
    (0..count).map(|n| id(&format!("new-{n}"))).collect()
}

/// The single commands' plans, each against the whole tree after the rows
/// before it.
fn single(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    command: &ImportBookmarks,
    ids: &[LocalTabId],
) -> Vec<(usize, ImportStep)> {
    let mut rows = rows.to_vec();
    let fates = command.fates();
    let mut steps: Vec<(usize, ImportStep)> = Vec::new();
    let mut placed = 0;
    for (n, imported) in command.rows.iter().enumerate() {
        if fates[n].skipped {
            continue;
        }
        let (destination, index) = match imported.parent {
            Some(parent) => (
                Destination {
                    owner: command.destination.owner.clone(),
                    parent: Parent::Explicit(ids[parent as usize].clone()),
                },
                None,
            ),
            None => {
                let index = command.index.map(|i| i.max(0) + placed);
                placed += 1;
                (command.destination.clone(), index)
            }
        };
        let step = match &imported.members {
            ImportedMembers::Folder { title } => ImportStep::Folder(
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
            ImportedMembers::Bookmark(bookmark) => ImportStep::Bookmark(
                plan_bookmark(
                    &rows,
                    roots,
                    &CreateBookmark {
                        extra_panes: Vec::new(),
                        url: bookmark.url.clone(),
                        title: bookmark.title.clone(),
                        empty_title: bookmark.empty_title,
                        secondary: if fates[n].second_pane_dropped {
                            None
                        } else {
                            bookmark.secondary.clone()
                        },
                        assets: [None, None],
                        destination,
                        index,
                    },
                    ids[n].clone(),
                )
                .unwrap(),
            ),
        };
        let node = step.node();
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
            folder: matches!(step, ImportStep::Folder(_)),
            owner: node.owner.clone(),
            index: node.index,
            rank: Some(StoredRank::new(node.rank.clone(), 0).unwrap()),
        });
        steps.push((n, step));
    }
    steps
}

#[test]
fn the_plan_equals_the_single_commands_planned_one_after_another() {
    let (rows, roots) = tree();
    for (parent, space, index) in [
        (Parent::UseRoot, None, None),
        (Parent::UseRoot, None, Some(0)),
        (Parent::UseRoot, None, Some(2)),
        (Parent::Explicit(id("f")), None, Some(1)),
        (Parent::UseRoot, Some("work"), Some(0)),
        (Parent::UseRoot, Some("work"), None),
    ] {
        let command = ImportBookmarks {
            rows: chunk(),
            destination: Destination {
                owner: owner(space),
                parent,
            },
            index,
        };
        let ids = ids(command.rows.len());
        let planned = plan_import(&rows, &roots, &command, &ids).unwrap();
        assert_eq!(
            planned,
            single(&rows, &roots, &command, &ids),
            "{command:?}"
        );
        // The two refused bookmarks have no plan; the second pane of `two`
        // is dropped and the bookmark kept.
        assert_eq!(
            planned.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            [0, 1, 2, 4, 5, 6, 7, 9, 10]
        );
        let ImportStep::Bookmark(two) = &planned[3].1 else {
            panic!()
        };
        assert_eq!(
            (two.secondary_url.as_deref(), two.layout.as_deref()),
            (None, None)
        );
    }
}

#[test]
fn a_request_that_is_not_as_the_command_states_is_refused() {
    let (rows, roots) = tree();
    let base = ImportBookmarks {
        rows: chunk(),
        destination: Destination {
            owner: owner(None),
            parent: Parent::UseRoot,
        },
        index: None,
    };
    let refused = |change: &dyn Fn(&mut ImportBookmarks, &mut Vec<LocalTabId>)| {
        let mut command = base.clone();
        let mut new = ids(command.rows.len());
        change(&mut command, &mut new);
        plan_import(&rows, &roots, &command, &new).err()
    };
    let state = Some(Rejection::InvalidState);
    assert_eq!(refused(&|c, _| c.rows.clear()), state);
    assert_eq!(
        refused(&|c, n| {
            c.rows = vec![folder(None, "F"); MAX_IMPORTED_ROWS + 1];
            *n = ids(MAX_IMPORTED_ROWS + 1);
        }),
        state
    );
    assert_eq!(refused(&|c, _| c.rows[1].source = 0), state);
    assert_eq!(refused(&|c, _| c.rows[1].source = 4), state);
    assert_eq!(refused(&|c, _| c.rows[1].parent = Some(1)), state);
    assert_eq!(refused(&|c, _| c.rows[1].parent = Some(2)), state);
    assert_eq!(refused(&|c, _| c.rows[6].parent = Some(4)), state);
    assert_eq!(refused(&|c, _| c.rows[9].parent = Some(5)), state);
    assert_eq!(refused(&|_, n| n[3] = id("a")), state);
    assert_eq!(refused(&|_, n| n[4] = n[3].clone()), state);
    assert_eq!(refused(&|_, n| n.truncate(3)), state);
    assert_eq!(
        refused(&|c, _| c.destination.parent = Parent::Explicit(id("missing"))),
        Some(Rejection::InvalidParent)
    );
    assert_eq!(
        refused(&|c, _| c.destination.parent = Parent::Explicit(id("a"))),
        Some(Rejection::InvalidParent)
    );
    assert_eq!(
        refused(&|c, _| c.destination.owner = owner(Some("missing"))),
        Some(Rejection::InvalidParent)
    );
    assert_eq!(
        refused(&|c, _| {
            c.destination.owner = owner(Some("work"));
            c.destination.parent = Parent::Explicit(id("f"));
        }),
        Some(Rejection::WrongOwner)
    );
    // At the bound, with every row valid, the plan holds every row.
    let mut full = base.clone();
    full.rows = vec![folder(None, "F"); MAX_IMPORTED_ROWS];
    assert_eq!(
        plan_import(&rows, &roots, &full, &ids(MAX_IMPORTED_ROWS))
            .unwrap()
            .len(),
        MAX_IMPORTED_ROWS
    );
}
