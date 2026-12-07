//! The plan of a folder with its bookmarks equals the plans of `CreateFolder`
//! and then one `CreateBookmark` for each bookmark against the whole tree,
//! each planned after the rows of the ones before it.
use phi_core::{
    bookmarks::{
        creation::{
            BookmarkPlan, CreateFolder, CreateFolderWithBookmarks, FolderBookmark,
            MAX_FOLDER_BOOKMARKS, UrlInput, plan_bookmark, plan_folder, plan_folder_with_bookmarks,
        },
        movement::{Destination, Owner, Parent, TreeRoot, TreeRow},
    },
    commands::{EmptyTitle, Rejection, SpaceRef},
    ids::{LocalProfileId, LocalTabId},
    rank::StoredRank,
};

fn id(value: &str) -> LocalTabId {
    LocalTabId::new(value.into()).unwrap()
}
fn owner() -> Owner {
    Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    }
}
fn row(name: &str, parent: Option<&str>, folder: bool, index: i64, rank: Option<&str>) -> TreeRow {
    TreeRow {
        id: id(name),
        parent: parent.map(id),
        folder,
        owner: owner(),
        index,
        rank: rank.map(|r| StoredRank::new(r.into(), 7).unwrap()),
    }
}

/// A root with three children, one of them without a rank, and a nested folder.
fn tree() -> (Vec<TreeRow>, Vec<TreeRoot>) {
    (
        vec![
            row("root", None, true, 0, None),
            row("x", Some("root"), false, 0, Some("m")),
            row("y", Some("root"), true, 1, None),
            row("z", Some("root"), false, 2, Some("t")),
            row("y1", Some("y"), false, 0, Some("m")),
        ],
        vec![TreeRoot {
            id: id("root"),
            owner: owner(),
        }],
    )
}

fn command(parent: Parent, index: Option<i64>, count: usize) -> CreateFolderWithBookmarks {
    CreateFolderWithBookmarks {
        folder: CreateFolder {
            title: "Saved".into(),
            destination: Destination {
                owner: owner(),
                parent,
            },
            index,
        },
        bookmarks: (0..count)
            .map(|n| FolderBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::UserText(format!("site{n}.test")),
                title: (n % 2 == 0).then(|| format!("Site {n}")),
                empty_title: EmptyTitle::UseUrl,
                secondary: None,
                assets: [None, None],
            })
            .collect(),
    }
}

/// The single commands' plans, each against the whole tree as the Store
/// would read it after the commands before it.
fn single(
    rows: &[TreeRow],
    roots: &[TreeRoot],
    command: &CreateFolderWithBookmarks,
    ids: &[LocalTabId],
) -> (
    phi_core::bookmarks::creation::CreationPlan,
    Vec<BookmarkPlan>,
) {
    let mut rows = rows.to_vec();
    let folder = plan_folder(&rows, roots, &command.folder, ids[0].clone()).unwrap();
    for moved in &folder.neighbors {
        let row = rows.iter_mut().find(|r| r.id == moved.id).unwrap();
        row.index = moved.index;
        if let Some(rank) = &moved.rank {
            row.rank = Some(StoredRank::new(rank.clone(), 1).unwrap());
        }
    }
    rows.push(TreeRow {
        id: folder.id.clone(),
        parent: Some(folder.parent.clone()),
        folder: true,
        owner: folder.owner.clone(),
        index: folder.index,
        rank: Some(StoredRank::new(folder.rank.clone(), 0).unwrap()),
    });
    let mut bookmarks = Vec::new();
    for (bookmark, id) in command.bookmarks.iter().zip(&ids[1..]) {
        let plan = plan_bookmark(
            &rows,
            roots,
            &bookmark.appended_to(&command.folder.destination.owner, &folder.id),
            id.clone(),
        )
        .unwrap();
        assert!(plan.node.neighbors.is_empty());
        rows.push(TreeRow {
            id: id.clone(),
            parent: Some(folder.id.clone()),
            folder: false,
            owner: plan.node.owner.clone(),
            index: plan.node.index,
            rank: Some(StoredRank::new(plan.node.rank.clone(), 0).unwrap()),
        });
        bookmarks.push(plan);
    }
    (folder, bookmarks)
}

#[test]
fn the_plan_equals_the_single_commands_planned_one_after_another() {
    let (rows, roots) = tree();
    for (parent, index) in [
        (Parent::UseRoot, Some(0)),
        (Parent::UseRoot, Some(1)),
        (Parent::UseRoot, None),
        (Parent::Explicit(id("y")), Some(0)),
        (Parent::Explicit(id("y")), Some(-4)),
    ] {
        for count in [0, 1, 2, 3, 17, 300] {
            let command = command(parent.clone(), index, count);
            let ids: Vec<_> = (0..=count).map(|n| id(&format!("new-{n}"))).collect();
            let plan = plan_folder_with_bookmarks(&rows, &roots, &command, &ids).unwrap();
            let (folder, bookmarks) = single(&rows, &roots, &command, &ids);
            assert_eq!(plan.folder, folder, "{parent:?} {index:?} {count}");
            assert_eq!(plan.bookmarks, bookmarks, "{parent:?} {index:?} {count}");
        }
    }
}

#[test]
fn the_first_refusal_of_the_single_commands_refuses_the_plan() {
    let (rows, roots) = tree();
    let ids = |count: usize| -> Vec<LocalTabId> {
        (0..=count).map(|n| id(&format!("new-{n}"))).collect()
    };
    // The folder's own refusals.
    for (parent, reason) in [
        (Parent::Explicit(id("missing")), Rejection::InvalidParent),
        (Parent::Explicit(id("x")), Rejection::InvalidParent),
    ] {
        assert_eq!(
            plan_folder_with_bookmarks(&rows, &roots, &command(parent, None, 2), &ids(2)),
            Err(reason)
        );
    }
    // A bookmark's: the first one that fails.
    let mut broken = command(Parent::UseRoot, None, 3);
    broken.bookmarks[1].url = UrlInput::UserText(" ".into());
    broken.bookmarks[2].assets[1] =
        Some(phi_core::bookmarks::creation::LocalAsset::Encoded(vec![]));
    assert_eq!(
        plan_folder_with_bookmarks(&rows, &roots, &broken, &ids(3)),
        Err(Rejection::InvalidUrl)
    );
    // IDs: one for each, none taken, none twice.
    let three = command(Parent::UseRoot, None, 3);
    assert_eq!(
        plan_folder_with_bookmarks(&rows, &roots, &three, &ids(2)),
        Err(Rejection::InvalidState)
    );
    let mut taken = ids(3);
    taken[2] = id("z");
    assert_eq!(
        plan_folder_with_bookmarks(&rows, &roots, &three, &taken),
        Err(Rejection::InvalidState)
    );
    let mut twice = ids(3);
    twice[3] = twice[1].clone();
    assert_eq!(
        plan_folder_with_bookmarks(&rows, &roots, &three, &twice),
        Err(Rejection::InvalidState)
    );
    // The bound.
    let many = command(Parent::UseRoot, None, MAX_FOLDER_BOOKMARKS + 1);
    assert_eq!(
        plan_folder_with_bookmarks(&rows, &roots, &many, &ids(MAX_FOLDER_BOOKMARKS + 1)),
        Err(Rejection::InvalidState)
    );
}

#[test]
fn the_largest_folder_equals_the_single_commands_and_its_ranks_stay_short() {
    let (rows, roots) = tree();
    let command = command(Parent::UseRoot, Some(0), MAX_FOLDER_BOOKMARKS);
    let ids: Vec<_> = (0..=MAX_FOLDER_BOOKMARKS)
        .map(|n| id(&format!("new-{n}")))
        .collect();
    let plan = plan_folder_with_bookmarks(&rows, &roots, &command, &ids).unwrap();
    assert_eq!(plan.bookmarks.len(), MAX_FOLDER_BOOKMARKS);
    assert_eq!(
        plan.bookmarks.last().unwrap().node.index,
        MAX_FOLDER_BOOKMARKS as i64 - 1
    );
    // Ranks strictly increase in the folder's order and grow by about one
    // character every six appends.
    assert!(
        plan.bookmarks
            .windows(2)
            .all(|w| w[0].node.rank < w[1].node.rank)
    );
    let longest = plan
        .bookmarks
        .iter()
        .map(|b| b.node.rank.len())
        .max()
        .unwrap();
    assert!((150..=200).contains(&longest), "{longest}");
    let (folder, bookmarks) = single(&rows, &roots, &command, &ids);
    assert_eq!(plan.folder, folder);
    assert_eq!(plan.bookmarks, bookmarks);
}
