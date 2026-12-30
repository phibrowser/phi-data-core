//! The custom icons of folders, bookmarks and splits (ABI 1.74,
//! `data_row_icons.rs`): the write, and where the icons go with an edit, a
//! copy, a conversion and a split that comes apart.
use super::conversion::{bookmark, tab, to_bookmark, to_pins, tree_owner};
use super::*;
use crate::data::{
    pin_icon::PinIcon,
    read::{self, Content, Family},
    row_icons::{Icons, IconsSet},
};
use phi_core::{
    bookmarks::{
        creation::CreateFolder,
        editing::{EditBookmark, Patch},
        movement::{Destination, Parent},
    },
    commands::{EmptyTitle, Rejection},
    pins::SetPinSplit,
};

fn icon(value: &str) -> Option<String> {
    Some(value.into())
}
fn run(store: &mut Store<'_, '_>, operation: u8, command: Command) -> Outcome {
    let request = Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command,
    };
    store.execute_at(store.token(), &request, date()).unwrap()
}
fn made(store: &mut Store<'_, '_>, operation: u8, command: Command) -> Vec<LocalTabId> {
    match run(store, operation, command) {
        Outcome::Created { ids, .. } => ids,
        other => panic!("{other:?}"),
    }
}
fn set(store: &mut Store<'_, '_>, id: &LocalTabId, icons: Icons) -> IconsSet {
    store.set_row_icons(store.token(), id, &icons).unwrap()
}
fn refusal(set: IconsSet) -> Rejection {
    match set {
        IconsSet::Refused(_, rejection) => rejection,
        other => panic!("{other:?}"),
    }
}
fn row(store: &Store<'_, '_>, id: &LocalTabId) -> read::Bookmark {
    match store
        .read(store.token(), Family::Bookmarks)
        .unwrap()
        .content
    {
        Content::Bookmarks(rows) => rows.into_iter().find(|row| row.id == *id).unwrap(),
        other => panic!("{other:?}"),
    }
}
/// A bookmark's icons: the first page's, the other pages' and the split's.
fn shown(store: &Store<'_, '_>, id: &LocalTabId) -> (String, Vec<Option<String>>, Option<String>) {
    let row = row(store, id);
    (row.icon, row.pane_icons, row.split_icon)
}
/// A Pin's own icon and its split's.
fn pin(store: &Store<'_, '_>, id: &LocalTabId) -> (Option<String>, Option<String>) {
    match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => {
            let pin = pins.into_iter().find(|pin| pin.id == *id).unwrap();
            (pin.icon, pin.split_icon)
        }
        other => panic!("{other:?}"),
    }
}
fn split_of(id: &LocalTabId, partner: Option<&LocalTabId>) -> Command {
    Command::SetPinSplit(SetPinSplit {
        panes: Vec::new(),
        id: id.clone(),
        owner: owner(1),
        scope_generation: Generation::new(4).unwrap(),
        partner: partner.cloned(),
        layout: Patch::Keep,
    })
}
fn edit_of(id: &LocalTabId) -> EditBookmark {
    EditBookmark {
        id: id.clone(),
        owner: tree_owner(),
        title: None,
        url: None,
        empty_title: EmptyTitle::Preserve,
        secondary_url: Patch::Keep,
        secondary_title: Patch::Keep,
        layout: Patch::Keep,
        icon: None,
        assets: [Patch::Keep, Patch::Keep],
        extra_panes: Patch::Keep,
    }
}
fn two_pages() -> Command {
    bookmark(
        "A",
        "https://a.test/",
        Some(("https://b.test/", None)),
        false,
    )
}

#[test]
fn the_icons_of_a_bookmark_are_set_read_and_refused_without_a_stamp_or_a_receipt() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let mark = made(&mut store, 60, two_pages())[0].clone();
    let plain = made(
        &mut store,
        61,
        bookmark("P", "https://p.test/", None, false),
    )[0]
    .clone();
    let evidence = |store: &Store<'_, '_>| {
        let row: (Option<i64>, Option<i64>) = store
            .db
            .query_row(
                "SELECT content_stamp,location_stamp FROM tab_rows WHERE local_id=?",
                [mark.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let receipts: i64 = store
            .db
            .query_row("SELECT count(*) FROM command_receipts", [], |r| r.get(0))
            .unwrap();
        (row, receipts, store.control.state().unwrap().high_water)
    };
    let before = evidence(&store);
    let (view, sequence) = header(&store.db).unwrap();
    let icons = || Icons::Bookmark {
        panes: vec![None, icon("emoji:2")],
        split: icon("phi:split"),
    };
    assert_eq!(
        set(&mut store, &mark, icons()),
        IconsSet::Set {
            revision: StoreRevision::new(view + 1).unwrap(),
            pins: false
        }
    );
    assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    assert_eq!(
        shown(&store, &mark),
        ("default".into(), vec![icon("emoji:2")], icon("phi:split"))
    );
    assert_eq!(row(&store, &mark).revision, view + 1);
    assert!(matches!(
        set(&mut store, &mark, icons()),
        IconsSet::Unchanged(_)
    ));
    // More icons than pages, another kind, and a row that is not there.
    let three = Icons::Bookmark {
        panes: vec![None, None, icon("emoji:3")],
        split: None,
    };
    assert_eq!(
        refusal(set(&mut store, &mark, three)),
        Rejection::InvalidState
    );
    let folder = || Icons::Folder {
        icon: None,
        color: icon("#A1B2C3"),
    };
    assert_eq!(
        refusal(set(&mut store, &mark, folder())),
        Rejection::NotFound
    );
    assert_eq!(
        refusal(set(&mut store, &tab("missing"), icons())),
        Rejection::NotFound
    );
    // One page has no split.
    let split = Icons::Bookmark {
        panes: Vec::new(),
        split: icon("phi:split"),
    };
    assert_eq!(
        refusal(set(&mut store, &plain, split)),
        Rejection::InvalidState
    );
    let bad = Icons::Bookmark {
        panes: vec![icon("default")],
        split: None,
    };
    assert!(matches!(
        store.set_row_icons(store.token(), &mark, &bad),
        Err(Error::InvalidData)
    ));
    // Everything left out is removed.
    let none = Icons::Bookmark {
        panes: Vec::new(),
        split: None,
    };
    assert!(matches!(set(&mut store, &mark, none), IconsSet::Set { .. }));
    assert_eq!(shown(&store, &mark), ("default".into(), Vec::new(), None));
    assert_eq!(evidence(&store), before);
}

#[test]
fn a_folder_keeps_its_color_when_an_edit_changes_its_icon_and_in_its_copy() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let folder = made(
        &mut store,
        62,
        Command::CreateFolder(CreateFolder {
            title: "F".into(),
            destination: Destination {
                owner: tree_owner(),
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    )[0]
    .clone();
    let icons = Icons::Folder {
        icon: icon("phi:folder"),
        color: icon("#A1B2C3"),
    };
    assert!(matches!(
        set(&mut store, &folder, icons.clone()),
        IconsSet::Set { pins: false, .. }
    ));
    let mut edit = edit_of(&folder);
    edit.icon = icon("emoji:1");
    assert!(matches!(
        run(&mut store, 63, Command::EditBookmark(edit)),
        Outcome::Changed(_)
    ));
    let copy = made(
        &mut store,
        64,
        super::cloning::clone_of(
            &[("F", folder.clone())].into(),
            &[("F", true)],
            Parent::UseRoot,
            None,
        ),
    )[0]
    .clone();
    for id in [&folder, &copy] {
        let row = row(&store, id);
        assert_eq!(row.icon, "emoji:1");
        assert_eq!(row.folder_color, icon("#A1B2C3"));
    }
    let root = row(&store, &folder).parent.unwrap();
    assert_eq!(
        refusal(set(&mut store, &root, icons)),
        Rejection::ProtectedRoot
    );
}

#[test]
fn the_icons_of_a_bookmark_follow_its_pages_through_an_edit() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let mark = made(&mut store, 65, two_pages())[0].clone();
    set(
        &mut store,
        &mark,
        Icons::Bookmark {
            panes: vec![icon("emoji:a"), icon("emoji:b")],
            split: icon("phi:split"),
        },
    );
    let mut swap = edit_of(&mark);
    swap.url = Some(UrlInput::Serialized("https://b.test/".into()));
    swap.secondary_url = Patch::Set(UrlInput::Serialized("https://a.test/".into()));
    run(&mut store, 66, Command::EditBookmark(swap));
    assert_eq!(
        shown(&store, &mark),
        ("emoji:b".into(), vec![icon("emoji:a")], icon("phi:split"))
    );
    // Without its second page it is no split.
    let mut single = edit_of(&mark);
    single.secondary_url = Patch::Clear;
    run(&mut store, 67, Command::EditBookmark(single));
    assert_eq!(shown(&store, &mark), ("emoji:b".into(), Vec::new(), None));
}

#[test]
fn conversions_carry_the_icons_and_a_split_that_comes_apart_loses_its_own() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let marks = made(&mut store, 68, two_pages());
    set(
        &mut store,
        &marks[0],
        Icons::Bookmark {
            panes: vec![icon("emoji:a"), icon("emoji:b")],
            split: icon("phi:split"),
        },
    );
    let pins = made(&mut store, 69, to_pins(&marks, &[true]));
    assert_eq!(pin(&store, &pins[0]), (icon("emoji:a"), icon("phi:split")));
    assert_eq!(pin(&store, &pins[1]), (icon("emoji:b"), icon("phi:split")));
    // A Pin's own icon and the split's do not touch each other.
    assert!(matches!(
        store
            .set_pin_icon(store.token(), &pins[1], Some("emoji:c"))
            .unwrap(),
        PinIcon::Set(_)
    ));
    assert!(matches!(
        set(&mut store, &pins[1], Icons::PinSplit(icon("phi:other"))),
        IconsSet::Set { pins: true, .. }
    ));
    assert_eq!(pin(&store, &pins[0]), (icon("emoji:a"), icon("phi:other")));
    assert_eq!(pin(&store, &pins[1]), (icon("emoji:c"), icon("phi:other")));
    let mark = made(&mut store, 70, to_bookmark(&pins[1], Parent::UseRoot, None))[0].clone();
    let (first, rest, split) = shown(&store, &mark);
    assert_eq!(
        [Some(first), rest[0].clone(), split],
        [icon("emoji:a"), icon("emoji:c"), icon("phi:other")]
    );

    // Taken apart and joined again: the old split's icon does not return.
    let pins = made(&mut store, 71, to_pins(&[mark], &[true]));
    run(&mut store, 72, split_of(&pins[0], None));
    assert_eq!(
        refusal(set(&mut store, &pins[0], Icons::PinSplit(None))),
        Rejection::InvalidState
    );
    assert_eq!(pin(&store, &pins[0]), (icon("emoji:a"), None));
    run(&mut store, 73, split_of(&pins[0], Some(&pins[1])));
    assert_eq!(pin(&store, &pins[0]), (icon("emoji:a"), None));
    assert_eq!(pin(&store, &pins[1]), (icon("emoji:c"), None));
    // The same when one of the two is deleted, or gets another partner.
    set(&mut store, &pins[0], Icons::PinSplit(icon("phi:split")));
    run(&mut store, 74, split_of(&pins[0], Some(&tab("pin-a"))));
    assert_eq!(pin(&store, &pins[0]), (icon("emoji:a"), None));
    assert_eq!(pin(&store, &pins[1]), (icon("emoji:c"), None));
}
