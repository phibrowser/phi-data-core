//! The conversions between bookmarks and Pins through the runtime, on a mount
//! that has no sync: one change naming both families, the planned IDs and the
//! read models.
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, SecondaryBookmark, UrlInput},
        movement::{Destination, Owner as TreeOwner, Parent},
    },
    commands::{EmptyTitle, PlannedIds},
    ids::{Generation, LocalTabId},
    pins::{
        self,
        conversion::{BookmarksToPins, FromBookmark, PinToBookmark},
    },
};

pub(crate) fn root() -> Destination {
    Destination {
        owner: TreeOwner {
            profile: default_profile(),
            space: SpaceRef::Default,
        },
        parent: Parent::UseRoot,
    }
}
pub(crate) fn bookmark(title: &str, url: &str, second: Option<&str>) -> Command {
    Command::CreateBookmark(CreateBookmark {
        extra_panes: Vec::new(),
        url: UrlInput::Serialized(url.into()),
        title: Some(title.into()),
        empty_title: EmptyTitle::Preserve,
        secondary: second.map(|url| SecondaryBookmark {
            url: UrlInput::Serialized(url.into()),
            title: None,
            layout: Some("vertical".into()),
        }),
        assets: [None, None],
        destination: root(),
        index: None,
    })
}
pub(crate) fn to_pins(ids: &[(LocalTabId, bool)], target: pins::Owner, generation: i64) -> Command {
    Command::ConvertBookmarksToPins(BookmarksToPins {
        bookmarks: ids
            .iter()
            .map(|(id, split)| FromBookmark {
                extra_panes: 0,
                id: id.clone(),
                split: *split,
            })
            .collect(),
        source: root().owner,
        target,
        scope_generation: Generation::new(generation).unwrap(),
        index: None,
    })
}

/// Runs a request and returns its changes and its answer.
fn told(runtime: &Runtime, handle: Handle, request: Request) -> (Vec<(i64, Vec<Family>)>, Outcome) {
    let ticket = runtime
        .submit(handle, Work::Execute(Box::new(request)))
        .unwrap();
    let mut changes = Vec::new();
    loop {
        match next(runtime, handle) {
            Event::Changed { revision, families } => changes.push((revision.get(), families)),
            Event::Completed {
                ticket: answered,
                completion: Completion::Outcome(outcome),
            } if answered == ticket => return (changes, outcome),
            other => panic!("{other:?}"),
        }
    }
}
fn read(runtime: &Runtime, handle: Handle, family: Family) -> Content {
    let ticket = runtime.submit(handle, Work::Read(family)).unwrap();
    match next(runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Snapshot(snapshot),
        } if answered == ticket => snapshot.content,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_conversion_is_one_change_of_both_families_and_answers_its_planned_ids() {
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    assert!(matches!(
        run(&runtime, handle, store, 1, first_rows()),
        Outcome::Changed(_)
    ));
    let made = |byte: u8, command: Command| match run(&runtime, handle, store, byte, command) {
        Outcome::Created { ids, .. } => ids[0].clone(),
        other => panic!("{other:?}"),
    };
    let one = made(2, bookmark("One", "https://one.test/", None));
    let two = made(
        3,
        bookmark("Two", "https://two.test/", Some("https://two-b.test/")),
    );
    while polled(&runtime, handle, Duration::from_millis(100)).is_some() {}

    // Bookmarks to Pins: the planned IDs, one change of both families.
    let request = Request {
        operation: operation(4),
        store,
        expected_revision: None,
        command: to_pins(
            &[(one.clone(), false), (two.clone(), true)],
            pins::Owner::Profile(default_profile()),
            0,
        ),
    };
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    let (changes, outcome) = told(&runtime, handle, request);
    let Outcome::Created { revision, ids } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(ids, planned);
    assert_eq!(
        changes,
        [(revision.get(), vec![Family::Pins, Family::Bookmarks])]
    );
    let Content::Pins { pins: shown, .. } = read(&runtime, handle, Family::Pins) else {
        panic!()
    };
    assert_eq!(
        shown
            .iter()
            .map(|p| (p.id.clone(), p.title.clone(), p.url.clone()))
            .collect::<Vec<_>>(),
        [
            (
                planned[0].clone(),
                "One".to_owned(),
                "https://one.test/".to_owned()
            ),
            (
                planned[1].clone(),
                "Two".to_owned(),
                "https://two.test/".to_owned()
            ),
            (
                planned[2].clone(),
                "Two".to_owned(),
                "https://two-b.test/".to_owned()
            ),
        ]
    );
    assert_eq!(shown[1].partner.as_ref(), Some(&planned[2]));
    let Content::Bookmarks(rows) = read(&runtime, handle, Family::Bookmarks) else {
        panic!()
    };
    assert!(!rows.iter().any(|r| r.id == one || r.id == two));

    // The pair back to one bookmark, at the front of the root.
    let request = Request {
        operation: operation(5),
        store,
        expected_revision: None,
        command: Command::ConvertPinToBookmark(PinToBookmark {
            pin: planned[2].clone(),
            owner: pins::Owner::Profile(default_profile()),
            scope_generation: Generation::new(0).unwrap(),
            destination: root(),
            index: Some(0),
        }),
    };
    let PlannedIds::Rows(back) = request.planned_ids() else {
        panic!()
    };
    let (changes, outcome) = told(&runtime, handle, request);
    let Outcome::Created { revision, ids } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(ids, back);
    assert_eq!(
        changes,
        [(revision.get(), vec![Family::Pins, Family::Bookmarks])]
    );
    let Content::Bookmarks(rows) = read(&runtime, handle, Family::Bookmarks) else {
        panic!()
    };
    let made = rows.iter().find(|r| r.id == back[0]).unwrap();
    assert_eq!(
        (
            made.title.as_str(),
            made.url.as_str(),
            made.secondary_url.as_deref(),
            made.layout.as_deref()
        ),
        (
            "Two",
            "https://two.test/",
            Some("https://two-b.test/"),
            Some("vertical")
        )
    );
    let Content::Pins { pins: shown, .. } = read(&runtime, handle, Family::Pins) else {
        panic!()
    };
    assert_eq!(
        shown.iter().map(|p| p.id.clone()).collect::<Vec<_>>(),
        [planned[0].clone()]
    );
}
