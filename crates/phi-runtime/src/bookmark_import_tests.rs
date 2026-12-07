//! The import of a browser's bookmarks through the runtime, on a mount that
//! has no sync: the answer by ordinal, one change, the read model, and the
//! repeated chunk.
use super::*;
use crate::tests::pin_conversion::root;
use crate::{BookmarksImported, ImportedRowAnswer};
use phi_core::{
    bookmarks::{
        creation::{SecondaryBookmark, UrlInput},
        import::{ImportBookmarks, ImportedBookmark, ImportedMembers, ImportedRow, RowFate},
        movement::Parent,
    },
    commands::{EmptyTitle, PlannedIds},
    ids::LocalTabId,
};

pub(crate) fn folder_row(parent: Option<u32>, title: &str) -> ImportedRow {
    ImportedRow {
        parent,
        members: ImportedMembers::Folder {
            title: title.into(),
        },
        source: 3,
    }
}
pub(crate) fn bookmark_row(
    parent: Option<u32>,
    title: &str,
    url: &str,
    second: Option<&str>,
) -> ImportedRow {
    ImportedRow {
        parent,
        members: ImportedMembers::Bookmark(ImportedBookmark {
            url: UrlInput::Serialized(url.into()),
            title: Some(title.into()),
            empty_title: EmptyTitle::UseUrl,
            secondary: second.map(|url| SecondaryBookmark {
                url: UrlInput::Serialized(url.into()),
                title: None,
                layout: Some("vertical".into()),
            }),
        }),
        source: 3,
    }
}
pub(crate) const REFUSED: &str = "https://a/a b";
/// A landing folder with a kept bookmark, a refused one and one whose second
/// pane is refused.
pub(crate) fn chunk(parent: Parent) -> Command {
    Command::ImportBookmarks(ImportBookmarks {
        rows: vec![
            folder_row(None, "Imported From Arc"),
            bookmark_row(Some(0), "One", "https://one.test/", None),
            bookmark_row(Some(0), "Bad", REFUSED, None),
            bookmark_row(Some(0), "Split", "https://two.test/", Some(REFUSED)),
        ],
        destination: phi_core::bookmarks::movement::Destination { parent, ..root() },
        index: None,
    })
}
/// Submits `request` and gives the changes before its answer, and the answer.
pub(crate) fn imported(
    runtime: &Runtime,
    handle: Handle,
    request: Request,
) -> (Vec<(i64, Vec<Family>)>, BookmarksImported) {
    let ticket = runtime
        .submit(handle, Work::Execute(Box::new(request)))
        .unwrap();
    let mut changes = Vec::new();
    loop {
        match next(runtime, handle) {
            Event::Changed { revision, families } => changes.push((revision.get(), families)),
            Event::Completed {
                ticket: answered,
                completion: Completion::BookmarksImported(answer),
            } if answered == ticket => return (changes, answer),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn an_import_answers_each_row_by_ordinal_in_one_change_and_a_repeat_answers_the_same() {
    let account = Account::new();
    let runtime = Runtime::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    assert!(matches!(
        run(&runtime, handle, store, 1, first_rows()),
        Outcome::Changed(_)
    ));
    while polled(&runtime, handle, Duration::from_millis(100)).is_some() {}
    let request = Request {
        operation: operation(4),
        store,
        expected_revision: None,
        command: chunk(Parent::UseRoot),
    };
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    assert_eq!(planned.len(), 4);
    let (changes, answer) = imported(&runtime, handle, request.clone());
    let Outcome::Created { revision, ids } = &answer.outcome else {
        panic!("{answer:?}")
    };
    assert_eq!(
        ids,
        &[planned[0].clone(), planned[1].clone(), planned[3].clone()]
    );
    let row = |id: Option<&LocalTabId>, skipped, second_pane_dropped| ImportedRowAnswer {
        id: id.cloned(),
        fate: RowFate {
            skipped,
            second_pane_dropped,
        },
    };
    assert_eq!(
        answer.rows,
        [
            row(Some(&planned[0]), false, false),
            row(Some(&planned[1]), false, false),
            row(None, true, false),
            row(Some(&planned[3]), false, true),
        ]
    );
    assert_eq!(changes, [(revision.get(), vec![Family::Bookmarks])]);
    // The read model shows the folder with its two bookmarks.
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
    let folder = rows.iter().find(|r| r.id == planned[0]).unwrap();
    assert_eq!(
        (folder.title.as_str(), folder.folder),
        ("Imported From Arc", true)
    );
    let children: Vec<(&str, Option<&str>)> = rows
        .iter()
        .filter(|r| r.parent.as_ref() == Some(&planned[0]))
        .map(|r| (r.title.as_str(), r.secondary_url.as_deref()))
        .collect();
    assert_eq!(children, [("One", None), ("Split", None)]);
    // The same operation again: the receipt answers, the rows are the same,
    // and nothing is announced.
    let (changes, again) = imported(&runtime, handle, request);
    assert!(changes.is_empty(), "{changes:?}");
    assert_eq!(again, answer);
    // A chunk whose rows are all skipped: unchanged, every row reported, no
    // change.
    let (changes, skipped) = imported(
        &runtime,
        handle,
        Request {
            operation: operation(5),
            store,
            expected_revision: None,
            command: Command::ImportBookmarks(ImportBookmarks {
                rows: vec![bookmark_row(None, "Bad", REFUSED, None)],
                destination: root(),
                index: None,
            }),
        },
    );
    assert!(changes.is_empty(), "{changes:?}");
    assert!(matches!(skipped.outcome, Outcome::Unchanged(_)));
    assert_eq!(skipped.rows, [row(None, true, false)]);
    // A refused chunk: the rejection and no rows.
    let (_, refused) = imported(
        &runtime,
        handle,
        Request {
            operation: operation(6),
            store,
            expected_revision: None,
            command: chunk(Parent::Explicit(LocalTabId::new("missing".into()).unwrap())),
        },
    );
    assert!(matches!(refused.outcome, Outcome::Rejected { .. }));
    assert!(refused.rows.is_empty());
    // The receipt query of the first chunk answers its outcome.
    let ticket = runtime.submit(handle, Work::Receipt(operation(4))).unwrap();
    match next(&runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Receipt(Some(outcome)),
        } if answered == ticket => assert_eq!(outcome, answer.outcome),
        other => panic!("{other:?}"),
    }
}
