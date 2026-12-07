//! The copy of bookmark rows through the runtime, on a mount that has no
//! sync: the planned IDs, one change and the read model.
use super::*;
use crate::tests::pin_conversion::{bookmark, root};
use phi_core::{
    bookmarks::{
        cloning::{CloneBookmarks, ClonedRow},
        creation::CreateFolder,
        movement::Parent,
    },
    commands::PlannedIds,
    ids::LocalTabId,
};

pub(crate) fn folder(title: &str) -> Command {
    Command::CreateFolder(CreateFolder {
        title: title.into(),
        destination: root(),
        index: None,
    })
}
pub(crate) fn into_folder(command: Command, parent: &LocalTabId) -> Command {
    let Command::CreateBookmark(mut command) = command else {
        panic!()
    };
    command.destination.parent = Parent::Explicit(parent.clone());
    Command::CreateBookmark(command)
}
pub(crate) fn copy(rows: &[(LocalTabId, bool)]) -> Command {
    Command::CloneBookmarks(CloneBookmarks {
        rows: rows
            .iter()
            .map(|(id, whole)| ClonedRow {
                id: id.clone(),
                whole: *whole,
            })
            .collect(),
        source: root().owner,
        destination: root(),
        index: None,
    })
}

#[test]
fn a_copy_is_one_change_of_the_bookmarks_and_answers_its_planned_ids() {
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
    let f = made(2, folder("F"));
    let b1 = made(
        3,
        into_folder(bookmark("One", "https://one.test/", None), &f),
    );
    while polled(&runtime, handle, Duration::from_millis(100)).is_some() {}
    let request = Request {
        operation: operation(4),
        store,
        expected_revision: None,
        command: copy(&[(f.clone(), true), (b1.clone(), false)]),
    };
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    let ticket = runtime
        .submit(handle, Work::Execute(Box::new(request)))
        .unwrap();
    let mut changes = Vec::new();
    let outcome = loop {
        match next(&runtime, handle) {
            Event::Changed { revision, families } => changes.push((revision.get(), families)),
            Event::Completed {
                ticket: answered,
                completion: Completion::Outcome(outcome),
            } if answered == ticket => break outcome,
            other => panic!("{other:?}"),
        }
    };
    let Outcome::Created { revision, ids } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(ids, planned);
    assert_eq!(changes, [(revision.get(), vec![Family::Bookmarks])]);
    let read = runtime
        .submit(handle, Work::Read(Family::Bookmarks))
        .unwrap();
    let Event::Completed {
        ticket,
        completion: Completion::Snapshot(snapshot),
    } = next(&runtime, handle)
    else {
        panic!()
    };
    assert_eq!(ticket, read);
    let Content::Bookmarks(rows) = snapshot.content else {
        panic!()
    };
    let copy = rows.iter().find(|r| r.id == planned[0]).unwrap();
    assert_eq!((copy.title.as_str(), copy.folder), ("F", true));
    let child = rows.iter().find(|r| r.id == planned[1]).unwrap();
    assert_eq!(child.parent.as_ref(), Some(&planned[0]));
    assert_eq!(child.url, "https://one.test/");
    // The source rows stay.
    assert!(rows.iter().any(|r| r.id == f) && rows.iter().any(|r| r.id == b1));
}
