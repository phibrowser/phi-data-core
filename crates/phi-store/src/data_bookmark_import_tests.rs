//! The import of a browser's bookmarks (`ImportBookmarks`) on the Pin fixture
//! in the Profile scope: the root holds the bookmark `a`.
#[path = "data_bookmark_import_legacy_tests.rs"]
mod legacy;
pub(super) use super::cloning::{at, tab, tree_owner};
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, CreateFolder, SecondaryBookmark},
        import::{
            ImportBookmarks, ImportedBookmark, ImportedMembers, ImportedRow, MAX_IMPORTED_ROWS,
            RowFate,
        },
        movement::{Destination, Owner as TreeOwner, Parent},
    },
    commands::PlannedIds,
};
use std::collections::BTreeMap;

pub(super) fn folder(parent: Option<u32>, title: &str, source: i64) -> ImportedRow {
    ImportedRow {
        parent,
        members: ImportedMembers::Folder {
            title: title.into(),
        },
        source,
    }
}
pub(super) fn bookmark(
    parent: Option<u32>,
    title: Option<&str>,
    url: UrlInput,
    second: Option<UrlInput>,
    source: i64,
) -> ImportedRow {
    ImportedRow {
        parent,
        members: ImportedMembers::Bookmark(ImportedBookmark {
            url,
            title: title.map(str::to_owned),
            empty_title: EmptyTitle::UseUrl,
            secondary: second.map(|url| SecondaryBookmark {
                url,
                title: Some("Second".into()),
                layout: Some("vertical".into()),
            }),
        }),
        source,
    }
}
pub(super) fn serialized(url: &str) -> UrlInput {
    UrlInput::Serialized(url.into())
}
/// A URL that the creation check refuses (a space).
pub(super) const REFUSED: &str = "https://a/a b";

/// The chunk of the witnesses: Arc's landing folders with a split bookmark, a
/// refused bookmark, a bookmark whose second pane is refused, a nested folder
/// and a bookmark after it; and a Chromium bookmark at the destination.
pub(super) fn arc_chunk() -> Vec<ImportedRow> {
    vec![
        folder(None, "Imported From Arc", 3),
        folder(Some(0), "Space", 3),
        bookmark(
            Some(1),
            Some("One"),
            serialized("https://one.test/"),
            Some(serialized("https://one-b.test/")),
            3,
        ),
        bookmark(Some(1), Some("Bad"), serialized(REFUSED), None, 3),
        bookmark(
            Some(1),
            Some("Split"),
            serialized("https://two.test/"),
            Some(serialized(REFUSED)),
            3,
        ),
        folder(Some(1), "Nested", 3),
        bookmark(
            Some(5),
            None,
            UrlInput::UserText("nested.test".into()),
            None,
            3,
        ),
        bookmark(
            Some(1),
            Some("After"),
            serialized("https://after.test/"),
            None,
            3,
        ),
        bookmark(None, Some("Top"), serialized("https://top.test/"), None, 1),
    ]
}
pub(super) fn import(rows: Vec<ImportedRow>, parent: Parent, index: Option<i64>) -> Command {
    import_to(tree_owner(), rows, parent, index)
}
pub(super) fn import_to(
    owner: TreeOwner,
    rows: Vec<ImportedRow>,
    parent: Parent,
    index: Option<i64>,
) -> Command {
    Command::ImportBookmarks(ImportBookmarks {
        rows,
        destination: Destination { owner, parent },
        index,
    })
}
fn planned(request: &Request) -> Vec<LocalTabId> {
    let PlannedIds::Rows(ids) = request.planned_ids() else {
        panic!()
    };
    ids
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
type Shown = (
    (String, Option<String>, i64, i64),
    (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    ),
    (i64, i64, i64),
);
/// A row: name, parent name, index, kind; title, URL, second pane and layout;
/// source, content stamp and asset count.
fn shown(db: &Connection, id: &LocalTabId, names: &BTreeMap<String, String>) -> Shown {
    let name = |id: String| names.get(&id).cloned().unwrap_or(id);
    db.query_row(
        "SELECT local_id,parent_id,local_index,row_kind,title,url,secondary_url,secondary_title,layout,source,content_stamp,(SELECT count(*) FROM tab_assets WHERE tab_id=local_id) FROM tab_rows WHERE local_id=?",
        [id.as_str()],
        |r| {
            Ok((
                (
                    name(r.get(0)?),
                    r.get::<_, Option<String>>(1)?.map(name),
                    r.get(2)?,
                    r.get(3)?,
                ),
                (r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?),
                (r.get(9)?, r.get(10)?, r.get(11)?),
            ))
        },
    )
    .unwrap()
}
fn open(fixture: &Fixture) -> (locking::AccountLock, PathBuf) {
    (
        locking::AccountLock::acquire(&fixture.dir).unwrap(),
        fixture.path.clone(),
    )
}

#[test]
fn the_fates_follow_from_the_request_alone() {
    let Command::ImportBookmarks(command) = import(arc_chunk(), Parent::UseRoot, None) else {
        panic!()
    };
    let fates = command.fates();
    let skipped: Vec<usize> = (0..fates.len()).filter(|i| fates[*i].skipped).collect();
    let dropped: Vec<usize> = (0..fates.len())
        .filter(|i| fates[*i].second_pane_dropped)
        .collect();
    assert_eq!((skipped, dropped), (vec![3], vec![4]));
    // A bookmark that is skipped is never also reported for its second pane.
    let mut both = command.clone();
    both.rows[3] = bookmark(
        Some(1),
        None,
        serialized(REFUSED),
        Some(serialized(REFUSED)),
        3,
    );
    assert_eq!(
        both.fates()[3],
        RowFate {
            skipped: true,
            second_pane_dropped: false
        }
    );
}

#[test]
fn an_import_writes_every_kept_row_with_its_source_under_one_stamp_and_one_receipt() {
    let fixture = fixture(1);
    let (mut lock, path) = open(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let request = at(40, import(arc_chunk(), Parent::UseRoot, None));
    let ids = planned(&request);
    assert_eq!(ids.len(), 9);
    let (view, sequence) = header(&store.db).unwrap();
    let receipts = count(&store.db, "SELECT count(*) FROM command_receipts");
    let rows_before = count(&store.db, "SELECT count(*) FROM tab_rows");
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    // The written rows' IDs, in ordinal order, without the skipped one.
    let kept: Vec<LocalTabId> = ids
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 3)
        .map(|(_, id)| id.clone())
        .collect();
    assert_eq!(
        outcome,
        Outcome::Created {
            revision: StoreRevision::new(view + 1).unwrap(),
            ids: kept.clone(),
        }
    );
    assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    assert_eq!(
        count(&store.db, "SELECT count(*) FROM command_receipts"),
        receipts + 1
    );
    assert_eq!(
        count(&store.db, "SELECT count(*) FROM tab_rows"),
        rows_before + 8
    );
    assert!(
        !store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [ids[3].as_str()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    let stamp = store.control.state().unwrap().high_water;
    let names: BTreeMap<String, String> = ids
        .iter()
        .zip([
            "Arc", "Space", "One", "Bad", "Split", "Nested", "N1", "After", "Top",
        ])
        .map(|(id, n)| (id.as_str().to_owned(), n.to_owned()))
        .chain([("root".to_owned(), "root".to_owned())])
        .collect();
    let some = |s: &str| Some(s.to_owned());
    let folder_url = "https://bookmark.phi/folder";
    let plain = |title: &str, url: &str| (title.to_owned(), url.to_owned(), None, None, None);
    // Nested folders with mixed children at their indexes; the Chromium
    // bookmark after the landing folder, both after `a`.
    assert_eq!(
        kept.iter()
            .map(|id| shown(&store.db, id, &names))
            .collect::<Vec<_>>(),
        [
            (
                ("Arc".into(), some("root"), 1, 2),
                plain("Imported From Arc", folder_url),
                (3, stamp, 0)
            ),
            (
                ("Space".into(), some("Arc"), 0, 2),
                plain("Space", folder_url),
                (3, stamp, 0)
            ),
            (
                ("One".into(), some("Space"), 0, 1),
                (
                    "One".into(),
                    "https://one.test/".into(),
                    some("https://one-b.test/"),
                    some("Second"),
                    some("vertical")
                ),
                (3, stamp, 0)
            ),
            (
                ("Split".into(), some("Space"), 1, 1),
                plain("Split", "https://two.test/"),
                (3, stamp, 0)
            ),
            (
                ("Nested".into(), some("Space"), 2, 2),
                plain("Nested", folder_url),
                (3, stamp, 0)
            ),
            (
                ("N1".into(), some("Nested"), 0, 1),
                plain("https://nested.test", "https://nested.test"),
                (3, stamp, 0)
            ),
            (
                ("After".into(), some("Space"), 3, 1),
                plain("After", "https://after.test/"),
                (3, stamp, 0)
            ),
            (
                ("Top".into(), some("root"), 2, 1),
                plain("Top", "https://top.test/"),
                (1, stamp, 0)
            ),
        ]
    );
    // The receipt answers again, also after a new mount, and writes nothing.
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    drop(store);
    let mut store = Store::open(&mut control, &path).unwrap();
    let before = header(&store.db).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(header(&store.db).unwrap(), before);
}

#[test]
fn a_chunk_whose_every_bookmark_is_skipped_is_one_receipt_and_changes_nothing() {
    let fixture = fixture(1);
    let (mut lock, path) = open(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let request = at(
        41,
        import(
            vec![
                bookmark(None, Some("Bad"), serialized(REFUSED), None, 1),
                bookmark(None, None, UrlInput::UserText(String::new()), None, 2),
            ],
            Parent::UseRoot,
            Some(0),
        ),
    );
    let (view, sequence) = header(&store.db).unwrap();
    let receipts = count(&store.db, "SELECT count(*) FROM command_receipts");
    let rows = count(&store.db, "SELECT count(*) FROM tab_rows");
    let clock = store.control.state().unwrap().high_water;
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    // Nothing written but the receipt: the view does not move, so the runtime
    // announces nothing, and no edit time is reserved.
    assert_eq!(
        outcome,
        Outcome::Unchanged(StoreRevision::new(view).unwrap())
    );
    assert_eq!(header(&store.db).unwrap(), (view, sequence + 1));
    assert_eq!(
        count(&store.db, "SELECT count(*) FROM command_receipts"),
        receipts + 1
    );
    assert_eq!(count(&store.db, "SELECT count(*) FROM tab_rows"), rows);
    assert_eq!(store.control.state().unwrap().high_water, clock);
    drop(store);
    let mut store = Store::open(&mut control, &path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
}

#[test]
fn a_repeated_chunk_answers_from_its_receipt_and_the_next_chunk_goes_under_its_folder() {
    let fixture = fixture(1);
    let (mut lock, path) = open(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    // The host derives each chunk's operation from the import and the chunk
    // number; the first chunk is the landing folders.
    let first = at(
        60,
        import(
            vec![
                folder(None, "Imported From Arc", 3),
                folder(Some(0), "Space", 3),
                bookmark(
                    Some(1),
                    Some("One"),
                    serialized("https://one.test/"),
                    None,
                    3,
                ),
            ],
            Parent::UseRoot,
            None,
        ),
    );
    let space = planned(&first)[1].clone();
    let answer = store.execute_at(store.token(), &first, date()).unwrap();
    assert!(matches!(answer, Outcome::Created { .. }));
    // The host stops; after a new mount it does not know whether the chunk
    // landed and sends it again: the receipt answers and nothing is written.
    drop(store);
    let mut store = Store::open(&mut control, &path).unwrap();
    let rows = count(&store.db, "SELECT count(*) FROM tab_rows");
    let before = header(&store.db).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &first, date()).unwrap(),
        answer
    );
    assert_eq!(header(&store.db).unwrap(), before);
    assert_eq!(count(&store.db, "SELECT count(*) FROM tab_rows"), rows);
    // The next chunk goes under the planned folder of the first, after its
    // bookmark.
    let second = at(
        61,
        import(
            vec![
                bookmark(None, Some("Two"), serialized("https://two.test/"), None, 3),
                folder(None, "More", 3),
                bookmark(
                    Some(1),
                    Some("Three"),
                    serialized("https://three.test/"),
                    None,
                    3,
                ),
            ],
            Parent::Explicit(space.clone()),
            None,
        ),
    );
    let ids = planned(&second);
    assert!(matches!(
        store.execute_at(store.token(), &second, date()).unwrap(),
        Outcome::Created { .. }
    ));
    let place = |id: &LocalTabId| -> (String, i64) {
        store
            .db
            .query_row(
                "SELECT parent_id,local_index FROM tab_rows WHERE local_id=?",
                [id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    assert_eq!(place(&ids[0]), (space.as_str().to_owned(), 1));
    assert_eq!(place(&ids[1]), (space.as_str().to_owned(), 2));
    assert_eq!(place(&ids[2]), (ids[1].as_str().to_owned(), 0));
}

#[test]
fn every_stage_rolls_back_the_complete_data_snapshot() {
    use Failure::*;
    for point in [
        Reservation,
        MoveRow(0),
        ImportRow(0),
        ImportRow(7),
        ImportSources,
        Intent,
        Sequence,
        Receipt,
    ] {
        let fixture = fixture(1);
        let before = fixture.scan().digest();
        let (mut lock, path) = open(&fixture);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &path).unwrap();
        // At index 0 of the root, so that `a` moves.
        let request = at(42, import(arc_chunk(), Parent::UseRoot, Some(0)));
        store.failure = Some(point);
        assert_eq!(
            store.execute_at(store.token(), &request, date()),
            Err(Error::Storage(None)),
            "{point:?}"
        );
        drop(store);
        assert_eq!(fixture.scan().digest(), before, "{point:?}");
        let mut store = Store::open(&mut control, &path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Created { .. }
        ));
    }
}

type Change = Box<dyn Fn(&mut ImportBookmarks, &Connection)>;

#[test]
fn whatever_the_single_creation_commands_refuse_refuses_the_chunk() {
    // (name, reason, shared with the single commands, change)
    let cases: Vec<(&str, Rejection, bool, Change)> = vec![
        (
            "an empty list",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.rows.clear()),
        ),
        (
            "too many rows",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.rows = vec![folder(None, "F", 1); MAX_IMPORTED_ROWS + 1]),
        ),
        (
            "source 0",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.rows[8].source = 0),
        ),
        (
            "source 4",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.rows[2].source = 4),
        ),
        (
            "a parent after the row",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.rows[1].parent = Some(5)),
        ),
        (
            "a row as its own parent",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.rows[1].parent = Some(1)),
        ),
        (
            "a bookmark as parent ordinal",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.rows[6].parent = Some(4)),
        ),
        (
            "a skipped bookmark as parent ordinal",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.rows[6].parent = Some(3)),
        ),
        (
            "a parent whose folder is closed",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.rows[8].parent = Some(5)),
        ),
        (
            "a taken ID",
            Rejection::InvalidState,
            false,
            Box::new(|_, db| {
                let id = phi_core::ids::generate_local_tab_id(
                    StoreId::from_bytes([2; 16]),
                    OperationId::from_bytes([50; 16]),
                    3,
                );
                db.execute(
                    "INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision) SELECT ?,3,1,'taken','https://taken.test/',5,created_at,updated_at,0,'',0,0,0,CAST('taken' AS BLOB),1,1,'Default',0 FROM tab_rows WHERE local_id='pin-a'",
                    [id.as_str()],
                )
                .unwrap();
            }),
        ),
        (
            "a missing parent",
            Rejection::InvalidParent,
            true,
            Box::new(|c, _| c.destination.parent = Parent::Explicit(tab("missing"))),
        ),
        (
            "a bookmark as parent",
            Rejection::InvalidParent,
            true,
            Box::new(|c, _| c.destination.parent = Parent::Explicit(tab("a"))),
        ),
        (
            "a destination without a root",
            Rejection::InvalidParent,
            true,
            Box::new(|c, _| {
                c.destination.owner.space =
                    SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap());
            }),
        ),
        (
            "a parent of another owner",
            Rejection::WrongOwner,
            true,
            Box::new(|c, _| {
                c.destination.parent = Parent::Explicit(tab("root"));
                c.destination.owner.space =
                    SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap());
            }),
        ),
        (
            "an unavailable Profile",
            Rejection::UnavailableOwner,
            true,
            Box::new(|_, db| {
                db.execute(
                    "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                    [],
                )
                .unwrap();
            }),
        ),
    ];
    for (name, reason, shared, change) in cases {
        for single in [false, true] {
            if single && !shared {
                continue;
            }
            let fixture = fixture(1);
            let (mut lock, path) = open(&fixture);
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &path).unwrap();
            let Command::ImportBookmarks(mut command) = import(arc_chunk(), Parent::UseRoot, None)
            else {
                panic!()
            };
            change(&mut command, &store.db);
            if single {
                // The first row, a folder at the destination, as
                // `CreateFolder`.
                let outcome = store
                    .execute_at(
                        store.token(),
                        &at(
                            51,
                            Command::CreateFolder(CreateFolder {
                                title: "F".into(),
                                destination: command.destination.clone(),
                                index: command.index,
                            }),
                        ),
                        date(),
                    )
                    .unwrap();
                assert!(
                    matches!(&outcome, Outcome::Rejected { reason: r, .. } if *r == reason),
                    "{name}: {outcome:?}"
                );
                continue;
            }
            let rows_before = count(&store.db, "SELECT count(*) FROM tab_rows");
            let (view, sequence) = header(&store.db).unwrap();
            let clock = store.control.state().unwrap().high_water;
            let outcome = store
                .execute_at(
                    store.token(),
                    &at(50, Command::ImportBookmarks(command)),
                    date(),
                )
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(
                outcome,
                Outcome::Rejected {
                    revision: StoreRevision::new(view).unwrap(),
                    reason
                },
                "{name}"
            );
            assert_eq!(
                count(&store.db, "SELECT count(*) FROM tab_rows"),
                rows_before,
                "{name}"
            );
            assert_eq!(header(&store.db).unwrap(), (view, sequence + 1), "{name}");
            assert_eq!(store.control.state().unwrap().high_water, clock, "{name}");
        }
    }
}

#[test]
fn an_import_into_another_space_lands_under_its_root_at_the_index() {
    let fixture = fixture(1);
    let (mut lock, path) = open(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &path).unwrap();
    let (space, space_root) = match store
        .execute_at(
            store.token(),
            &at(
                30,
                Command::CreateSpace(phi_core::commands::CreateSpace {
                    profile: LocalProfileId::new("Default".into()).unwrap(),
                    name: "Away".into(),
                    color_hex: "#123456".into(),
                    icon_name: "phi:test".into(),
                    root_title: "Bookmarks".into(),
                    after: None,
                }),
            ),
            date(),
        )
        .unwrap()
    {
        Outcome::SpaceCreated { id, root, .. } => (id, root),
        other => panic!("{other:?}"),
    };
    let away = TreeOwner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Space(space.clone()),
    };
    let w = match store
        .execute_at(
            store.token(),
            &at(
                31,
                Command::CreateBookmark(CreateBookmark {
                    extra_panes: Vec::new(),
                    url: serialized("https://w.test/"),
                    title: Some("W".into()),
                    empty_title: EmptyTitle::Preserve,
                    secondary: None,
                    assets: [None, None],
                    destination: Destination {
                        owner: away.clone(),
                        parent: Parent::UseRoot,
                    },
                    index: None,
                }),
            ),
            date(),
        )
        .unwrap()
    {
        Outcome::Created { ids, .. } => ids[0].clone(),
        other => panic!("{other:?}"),
    };
    let request = at(
        40,
        import_to(away.clone(), arc_chunk(), Parent::UseRoot, Some(0)),
    );
    let ids = planned(&request);
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Created { .. }
    ));
    type Placed = (String, String, Option<String>, i64);
    let placed = |id: &LocalTabId| -> Placed {
        store
            .db
            .query_row(
                "SELECT parent_id,profile_id,space_id,local_index FROM tab_rows WHERE local_id=?",
                [id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
    };
    let in_space = |parent: &LocalTabId, index: i64| -> Placed {
        (
            parent.as_str().to_owned(),
            "Default".to_owned(),
            Some(space.as_str().to_owned()),
            index,
        )
    };
    // The two rows at the destination before `W`, the rest under them.
    assert_eq!(placed(&ids[0]), in_space(&space_root, 0));
    assert_eq!(placed(&ids[8]), in_space(&space_root, 1));
    assert_eq!(placed(&w), in_space(&space_root, 2));
    assert_eq!(placed(&ids[1]), in_space(&ids[0], 0));
    assert_eq!(placed(&ids[6]), in_space(&ids[5], 0));
}

#[test]
fn the_digest_is_frozen_by_an_independent_encoding() {
    // Independent Python hashlib/struct encoding of kind 33
    // (`import_digest.py` of the slice's scratchpad).
    let request = at(
        43,
        import(
            vec![
                folder(None, "F", 3),
                bookmark(
                    Some(0),
                    Some("One"),
                    serialized("https://one.test/"),
                    Some(UrlInput::UserText("two.test".into())),
                    2,
                ),
                ImportedRow {
                    parent: None,
                    members: ImportedMembers::Bookmark(ImportedBookmark {
                        url: UrlInput::UserText("top.test".into()),
                        title: None,
                        empty_title: EmptyTitle::Preserve,
                        secondary: None,
                    }),
                    source: 1,
                },
            ],
            Parent::Explicit(tab("dest")),
            Some(2),
        ),
    );
    let hex: String = request
        .digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        hex,
        "85e8114f7266f6da40db4291a8fb7a168269038f63cf914f55e6d56e6fb4779a"
    );
    let Command::ImportBookmarks(base) = &request.command else {
        panic!()
    };
    let changed = |change: &dyn Fn(&mut ImportBookmarks)| {
        let mut command = base.clone();
        change(&mut command);
        Request {
            command: Command::ImportBookmarks(command),
            ..request.clone()
        }
        .digest()
    };
    for change in [
        &(|c: &mut ImportBookmarks| c.rows[1].source = 3) as &dyn Fn(&mut ImportBookmarks),
        &|c| c.rows[1].parent = None,
        &|c| c.index = None,
    ] {
        assert_ne!(changed(change), request.digest());
    }
}
