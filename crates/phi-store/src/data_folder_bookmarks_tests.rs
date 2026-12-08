//! A folder and its bookmarks in one transaction (`CreateFolderWithBookmarks`).
#[path = "data_folder_bookmarks_legacy_tests.rs"]
mod legacy;
use super::*;
use phi_core::bookmarks::{
    creation::{
        CreateFolder, CreateFolderWithBookmarks, FolderBookmark, LocalAsset, MAX_FOLDER_BOOKMARKS,
        SecondaryBookmark, UrlInput,
    },
    movement::{Destination, Owner, Parent},
};

fn bookmark(url: &str) -> FolderBookmark {
    FolderBookmark {
        extra_panes: Vec::new(),
        url: UrlInput::UserText(url.into()),
        title: None,
        empty_title: EmptyTitle::UseUrl,
        secondary: None,
        assets: [None, None],
    }
}

/// A folder at the front of the default root with three bookmarks: a plain
/// one, a split one with both assets, and one with an explicit title.
pub(super) fn command() -> Request {
    Request {
        operation: OperationId::from_bytes([9; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: Some(StoreRevision::new(0).unwrap()),
        command: Command::CreateFolderWithBookmarks(CreateFolderWithBookmarks {
            folder: CreateFolder {
                title: "Saved tabs".into(),
                destination: Destination {
                    owner: Owner {
                        profile: LocalProfileId::new("Default".into()).unwrap(),
                        space: SpaceRef::Default,
                    },
                    parent: Parent::UseRoot,
                },
                index: Some(0),
            },
            bookmarks: vec![
                bookmark("first.test"),
                FolderBookmark {
                    extra_panes: Vec::new(),
                    url: UrlInput::Serialized("https://split.test/a".into()),
                    title: Some(String::new()),
                    empty_title: EmptyTitle::Preserve,
                    secondary: Some(SecondaryBookmark {
                        url: UrlInput::UserText(" second.test/a b ".into()),
                        title: Some("Second".into()),
                        layout: Some("vertical".into()),
                    }),
                    assets: [
                        Some(LocalAsset::Encoded(vec![0, 255, 0, 255])),
                        Some(LocalAsset::Bgra {
                            bytes: vec![1, 2, 3, 4],
                            width: 1,
                            height: 1,
                        }),
                    ],
                },
                FolderBookmark {
                    title: Some("Third".into()),
                    ..bookmark("https://third.test/")
                },
            ],
        }),
    }
}

fn folder_command(request: &mut Request) -> &mut CreateFolderWithBookmarks {
    let Command::CreateFolderWithBookmarks(c) = &mut request.command else {
        panic!()
    };
    c
}

type Row = (
    String,
    i64,
    String,
    String,
    Option<String>,
    i64,
    i64,
    Option<String>,
);

/// The bookmark rows in ID order: ID, kind, title, URL, parent, index,
/// content stamp and secondary URL.
fn rows(db: &Connection) -> Vec<Row> {
    db.prepare("SELECT local_id,row_kind,title,url,parent_id,local_index,content_stamp,secondary_url FROM tab_rows WHERE row_kind IN(1,2) ORDER BY local_id")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// A change of the request, or of the store before it is sent.
type Change = Box<dyn Fn(&mut Request, &Connection)>;

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn a_folder_and_its_bookmarks_commit_together_under_one_stamp_and_one_receipt() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let request = command();
    let phi_core::commands::PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    assert_eq!(planned.len(), 4);
    let receipts = count(&store.db, "SELECT count(*) FROM command_receipts");
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    // One revision, the planned IDs in order: the folder, then each bookmark.
    assert_eq!(
        outcome,
        Outcome::Created {
            revision: StoreRevision::new(1).unwrap(),
            ids: planned.clone(),
        }
    );
    assert_eq!(header(&store.db).unwrap(), (1, 2));
    assert_eq!(
        count(&store.db, "SELECT count(*) FROM command_receipts"),
        receipts + 1
    );
    // One logical stamp for the command: every new row carries it.
    let stamp = store.control.state().unwrap().high_water;
    let id = |n: usize| planned[n].as_str().to_owned();
    let root = Some("root".to_owned());
    let folder = Some(id(0));
    let mut expected: Vec<Row> = vec![
        (
            "root".into(),
            2,
            "é".into(),
            "https://example.test/".into(),
            None,
            0,
            40,
            None,
        ),
        (
            id(0),
            2,
            "Saved tabs".into(),
            "https://bookmark.phi/folder".into(),
            root.clone(),
            0,
            stamp,
            None,
        ),
        (
            "a".into(),
            1,
            "é".into(),
            "https://example.test/".into(),
            root,
            1,
            40,
            None,
        ),
        (
            id(1),
            1,
            "https://first.test".into(),
            "https://first.test".into(),
            folder.clone(),
            0,
            stamp,
            None,
        ),
        (
            id(2),
            1,
            String::new(),
            "https://split.test/a".into(),
            folder.clone(),
            1,
            stamp,
            Some("https://second.test/a%20b".into()),
        ),
        (
            id(3),
            1,
            "Third".into(),
            "https://third.test/".into(),
            folder,
            2,
            stamp,
            None,
        ),
    ];
    expected.sort();
    assert_eq!(rows(&store.db), expected);
    assert_eq!(
        count(&store.db, "SELECT count(*) FROM tab_assets"),
        2,
        "both assets of the split bookmark"
    );
    // The same request answers from its receipt, also after a new mount.
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    drop(store);
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(count(&store.db, "SELECT count(*) FROM tab_rows"), 6);
    // Other content under the same operation is a conflict.
    let mut changed = request.clone();
    folder_command(&mut changed).bookmarks.pop();
    assert_eq!(
        store.execute_at(store.token(), &changed, date()),
        Err(Error::OperationIdConflict)
    );
}

#[test]
fn a_lost_answer_is_found_again_with_the_same_ids_after_a_reopen() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let request = command();
    store.failure = Some(Failure::Commit);
    assert_eq!(
        store.execute_at(store.token(), &request, date()),
        Err(Error::CommitOutcomeUnknown)
    );
    drop(store);
    drop(control);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let phi_core::commands::PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Created { ids, .. } if ids == planned
    ));
    assert_eq!(count(&store.db, "SELECT count(*) FROM tab_rows"), 6);
}

#[test]
fn every_stage_of_the_transaction_rolls_back_the_complete_data_snapshot() {
    for point in [
        Failure::Reservation,
        Failure::Row,
        Failure::MoveRow(0),
        Failure::Asset(0),
        Failure::Asset(1),
        Failure::FolderBookmark(0),
        Failure::FolderBookmark(1),
        Failure::FolderBookmark(2),
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
    ] {
        let fixture = Fixture::new();
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let request = command();
        store.failure = Some(point);
        assert_eq!(
            store.execute_at(store.token(), &request, date()),
            Err(Error::Storage(None)),
            "{point:?}"
        );
        assert_eq!(fixture.scan().digest(), before, "{point:?}");
        store.failure = None;
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Created { ids, .. } if ids.len() == 4
        ));
    }
}

#[test]
fn whatever_one_command_would_refuse_refuses_the_whole_batch_and_writes_no_row() {
    let cases: Vec<(&str, Rejection, Change)> = vec![
        (
            "an invalid URL of the last bookmark",
            Rejection::InvalidUrl,
            Box::new(|r, _| {
                folder_command(r).bookmarks[2].url = UrlInput::UserText(" \n".into());
            }),
        ),
        (
            "an unsupported serialized URL",
            Rejection::InvalidUrl,
            Box::new(|r, _| {
                folder_command(r).bookmarks[0].url = UrlInput::Serialized("https://a/a b".into());
            }),
        ),
        (
            "an invalid secondary URL",
            Rejection::InvalidUrl,
            Box::new(|r, _| {
                folder_command(r).bookmarks[1]
                    .secondary
                    .as_mut()
                    .unwrap()
                    .url = UrlInput::UserText("".into());
            }),
        ),
        (
            "a BGRA asset of the wrong size",
            Rejection::InvalidAsset,
            Box::new(|r, _| {
                folder_command(r).bookmarks[1].assets[1] = Some(LocalAsset::Bgra {
                    bytes: vec![],
                    width: 1,
                    height: 1,
                });
            }),
        ),
        (
            "a secondary asset without a secondary pane",
            Rejection::InvalidAsset,
            Box::new(|r, _| {
                folder_command(r).bookmarks[1].secondary = None;
            }),
        ),
        (
            "a missing parent",
            Rejection::InvalidParent,
            Box::new(|r, _| {
                folder_command(r).folder.destination.parent =
                    Parent::Explicit(LocalTabId::new("missing".into()).unwrap());
            }),
        ),
        (
            "a bookmark as parent",
            Rejection::InvalidParent,
            Box::new(|r, _| {
                folder_command(r).folder.destination.parent =
                    Parent::Explicit(LocalTabId::new("a".into()).unwrap());
            }),
        ),
        (
            "a parent of another owner",
            Rejection::WrongOwner,
            Box::new(|r, db| {
                db.execute(
                    "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
                    [],
                )
                .unwrap();
                folder_command(r).folder.destination.owner.profile =
                    LocalProfileId::new("Other".into()).unwrap();
                folder_command(r).folder.destination.parent =
                    Parent::Explicit(LocalTabId::new("root".into()).unwrap());
            }),
        ),
        (
            "an owner without a root",
            Rejection::InvalidParent,
            Box::new(|r, db| {
                db.execute(
                    "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
                    [],
                )
                .unwrap();
                folder_command(r).folder.destination.owner.profile =
                    LocalProfileId::new("Other".into()).unwrap();
            }),
        ),
        (
            "an unavailable Profile",
            Rejection::UnavailableOwner,
            Box::new(|_, db| {
                db.execute(
                    "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                    [],
                )
                .unwrap();
            }),
        ),
        // The root is looked up before the owner's gates, as for `CreateFolder`.
        (
            "a missing Space",
            Rejection::InvalidParent,
            Box::new(|r, _| {
                folder_command(r).folder.destination.owner.space =
                    SpaceRef::Space(phi_core::ids::LocalSpaceId::new("absent".into()).unwrap());
            }),
        ),
        (
            "too many bookmarks",
            Rejection::InvalidState,
            Box::new(|r, _| {
                folder_command(r).bookmarks = vec![bookmark("a.test"); MAX_FOLDER_BOOKMARKS + 1];
            }),
        ),
    ];
    for (name, reason, change) in cases {
        let fixture = Fixture::new();
        let mut request = command();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        change(&mut request, &store.db);
        let rows_before = rows(&store.db);
        let assets_before = count(&store.db, "SELECT count(*) FROM tab_assets");
        let (revision, sequence) = header(&store.db).unwrap();
        let clock = store.control.state().unwrap().high_water;
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert_eq!(
            outcome,
            Outcome::Rejected {
                revision: StoreRevision::new(revision).unwrap(),
                reason,
            },
            "{name}"
        );
        // Only the rejection receipt: no row, asset, stamp or revision.
        assert_eq!(rows(&store.db), rows_before, "{name}");
        assert_eq!(
            count(&store.db, "SELECT count(*) FROM tab_assets"),
            assets_before,
            "{name}"
        );
        assert_eq!(
            header(&store.db).unwrap(),
            (revision, sequence + 1),
            "{name}"
        );
        assert_eq!(store.control.state().unwrap().high_water, clock, "{name}");
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            outcome,
            "{name}"
        );
        drop(store);
        drop(control);
        drop(lock);
        // The single commands on a store of the same state refuse with the same
        // reason: `CreateFolder`, or the first `CreateBookmark` that fails.
        if name != "too many bookmarks" {
            let fixture = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let mut request = command();
            change(&mut request, &store.db);
            assert_eq!(
                first_single_refusal(&mut store, &request),
                Some(reason),
                "{name}"
            );
        }
    }
}

/// The reason of the first single command that refuses, when the folder
/// command is sent as `CreateFolder` and then one `CreateBookmark` for each
/// bookmark.
fn first_single_refusal(store: &mut Store<'_, '_>, request: &Request) -> Option<Rejection> {
    let Command::CreateFolderWithBookmarks(c) = &request.command else {
        panic!()
    };
    let single = |n: u8, command: Command| Request {
        operation: OperationId::from_bytes([100 + n; 16]),
        store: request.store,
        expected_revision: None,
        command,
    };
    let folder = match store
        .execute_at(
            store.token(),
            &single(0, Command::CreateFolder(c.folder.clone())),
            date(),
        )
        .unwrap()
    {
        Outcome::Rejected { reason, .. } => return Some(reason),
        Outcome::Created { ids, .. } => ids[0].clone(),
        other => panic!("{other:?}"),
    };
    for (n, bookmark) in c.bookmarks.iter().enumerate() {
        let command =
            Command::CreateBookmark(bookmark.appended_to(&c.folder.destination.owner, &folder));
        if let Outcome::Rejected { reason, .. } = store
            .execute_at(store.token(), &single(n as u8 + 1, command), date())
            .unwrap()
        {
            return Some(reason);
        }
    }
    None
}

#[test]
fn an_empty_list_makes_an_empty_folder_as_the_legacy_operation_does() {
    let fixture = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let mut request = command();
    folder_command(&mut request).bookmarks.clear();
    folder_command(&mut request).folder.index = None;
    let phi_core::commands::PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    assert_eq!(planned.len(), 1);
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Created {
            revision: StoreRevision::new(1).unwrap(),
            ids: planned.clone(),
        }
    );
    let rows = rows(&store.db);
    assert_eq!(rows.len(), 3);
    let folder = rows.iter().find(|r| r.0 == planned[0].as_str()).unwrap();
    assert_eq!((folder.1, folder.5), (2, 1), "a folder appended after `a`");
    assert!(
        !rows
            .iter()
            .any(|r| r.4.as_deref() == Some(planned[0].as_str()))
    );
}

#[test]
fn the_digest_is_frozen_by_an_independent_encoding() {
    // Independent Python hashlib/struct encoding of kind 29 and this request
    // (`folder_digest.py` of the slice's scratchpad).
    let hex: String = command()
        .digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex, FOLDER_DIGEST);
    // Order, count and every member of a bookmark are part of it.
    let base = command().digest();
    for n in 0..6 {
        let mut changed = command();
        let c = folder_command(&mut changed);
        match n {
            0 => c.bookmarks.swap(0, 2),
            1 => {
                c.bookmarks.pop();
            }
            2 => c.bookmarks[0].empty_title = EmptyTitle::Preserve,
            3 => c.bookmarks[1].assets[1] = None,
            4 => c.folder.index = None,
            _ => c.bookmarks[2].title = None,
        }
        assert_ne!(changed.digest(), base, "{n}");
    }
}

const FOLDER_DIGEST: &str = "87c3127de91a73ed28ef07380ca041ae5709b079f85149496ec2e33bcdeba2a0";
