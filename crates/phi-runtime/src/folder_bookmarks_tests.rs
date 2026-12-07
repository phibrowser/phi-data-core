//! A folder with its bookmarks through the runtime, on a mount that has no
//! sync: the planned IDs, the answer, one change and the read model.
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateFolder, CreateFolderWithBookmarks, FolderBookmark, UrlInput},
        movement::{Destination, Owner, Parent},
    },
    commands::{EmptyTitle, PlannedIds},
    ids::StoreRevision,
};

pub(super) fn folder_with(urls: &[&str]) -> CreateFolderWithBookmarks {
    CreateFolderWithBookmarks {
        folder: CreateFolder {
            title: "Saved tabs".into(),
            destination: Destination {
                owner: Owner {
                    profile: default_profile(),
                    space: SpaceRef::Default,
                },
                parent: Parent::UseRoot,
            },
            index: None,
        },
        bookmarks: urls
            .iter()
            .map(|url| FolderBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::UserText((*url).into()),
                title: None,
                empty_title: EmptyTitle::UseUrl,
                secondary: None,
                assets: [None, None],
            })
            .collect(),
    }
}

#[test]
fn a_folder_with_its_bookmarks_is_one_change_and_answers_its_planned_ids() {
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
        operation: operation(2),
        store,
        expected_revision: None,
        command: Command::CreateFolderWithBookmarks(folder_with(&["a.test", "b.test", "c.test"])),
    };
    // The host names every row before it sends the command.
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    assert_eq!(planned.len(), 4);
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
    // One revision and one change of the Bookmarks, before the answer.
    assert_eq!(changes, [(revision.get(), vec![Family::Bookmarks])]);
    let read = runtime
        .submit(handle, Work::Read(Family::Bookmarks))
        .unwrap();
    // Nothing else was told: the next event is the read's answer.
    let rows = match next(&runtime, handle) {
        Event::Completed {
            ticket,
            completion: Completion::Snapshot(snapshot),
        } if ticket == read => {
            assert_eq!(snapshot.revision, revision);
            match snapshot.content {
                Content::Bookmarks(rows) => rows,
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    };
    let folder = rows.iter().find(|r| r.id == planned[0]).unwrap();
    assert!(folder.folder);
    assert_eq!(folder.title, "Saved tabs");
    let children: Vec<_> = rows
        .iter()
        .filter(|r| r.parent.as_ref() == Some(&planned[0]))
        .map(|r| (r.id.clone(), r.url.clone()))
        .collect();
    assert_eq!(
        children,
        planned[1..]
            .iter()
            .cloned()
            .zip(["https://a.test", "https://b.test", "https://c.test"].map(String::from))
            .collect::<Vec<_>>()
    );
    assert!(revision > StoreRevision::new(1).unwrap());
}
