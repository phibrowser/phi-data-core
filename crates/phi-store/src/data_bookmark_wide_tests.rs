//! Wider splits (slice 5; changed after M4 by the owner's decision of
//! 2026-11-18, the design is the implementer's): panes 3 and 4 of a split
//! bookmark in `CreateBookmark`, `CreateFolderWithBookmarks` and the
//! conversion to Pins, driven through the Store's command types (the host
//! schema names them since ABI 1.35, slice 7), and the core's creation against the
//! recorded `createBookmarkBody(... splitExtraPanes:)` of the reviewed Mac
//! (`compatibility/store/mac-bookmarks.json`, `cases`). The edit patch is in
//! `data_bookmark_wide_edit_tests.rs`; copies, conversions and their Mac
//! references are in the cloning and conversion witnesses. Slice 7 (ABI
//! 1.35) adds the bound of new Pins of a conversion and the source and dates
//! of the read rows.
use super::conversion::{to_pins, tree_owner};
use super::*;
use crate::data::read::{Content, Family};
use phi_core::{
    bookmarks::{
        creation::{
            CreateBookmark, CreateFolder, CreateFolderWithBookmarks, ExtraPane, FolderBookmark,
            LocalAsset, SecondaryBookmark, StoredPane,
        },
        movement::{Destination, Parent},
    },
    commands::PlannedIds,
};
use rusqlite::types::Value;
use serde_json::Value as Json;

fn at(operation: u8, command: Command) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command,
    }
}
fn pane(url: UrlInput, title: Option<&str>) -> ExtraPane {
    ExtraPane {
        url,
        title: title.map(str::to_owned),
    }
}
fn stored(url: &str, title: Option<&str>) -> StoredPane {
    StoredPane {
        url: url.into(),
        title: title.map(str::to_owned),
    }
}
/// A bookmark under the default root with a second pane when `second` is
/// set, and the given panes 3 and 4.
fn wide(second: bool, extra: Vec<ExtraPane>) -> Command {
    Command::CreateBookmark(CreateBookmark {
        url: UrlInput::Serialized("https://wide.test/".into()),
        title: Some("Wide".into()),
        empty_title: EmptyTitle::Preserve,
        secondary: second.then(|| SecondaryBookmark {
            url: UrlInput::Serialized("https://wide-b.test/".into()),
            title: Some("Wide B".into()),
            layout: Some("vertical".into()),
        }),
        extra_panes: extra,
        assets: [Some(LocalAsset::Encoded(vec![9, 9])), None],
        destination: Destination {
            owner: tree_owner(),
            parent: Parent::UseRoot,
        },
        index: None,
    })
}
fn panes(db: &Connection, id: &LocalTabId) -> [Option<String>; 4] {
    db.query_row(
        "SELECT pane3_url,pane3_title,pane4_url,pane4_title FROM tab_rows WHERE local_id=?",
        [id.as_str()],
        |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
    )
    .unwrap()
}
/// Every row of `table`, every column, in key order; with `blank_panes`,
/// the four pane columns of `tab_rows` read NULL.
fn dump(db: &Connection, table: &str, blank_panes: bool) -> Vec<Vec<Value>> {
    let mut statement = db
        .prepare(&format!("SELECT * FROM {table} ORDER BY 1,2"))
        .unwrap();
    let columns: Vec<String> = statement
        .column_names()
        .into_iter()
        .map(str::to_owned)
        .collect();
    statement
        .query_map([], |r| {
            (0..columns.len())
                .map(|i| {
                    if blank_panes && columns[i].starts_with("pane") {
                        Ok(Value::Null)
                    } else {
                        r.get::<_, Value>(i)
                    }
                })
                .collect()
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn bookmark_row(store: &Store<'_, '_>, id: &LocalTabId) -> crate::data::read::Bookmark {
    let Content::Bookmarks(rows) = store
        .read(store.token(), Family::Bookmarks)
        .unwrap()
        .content
    else {
        panic!()
    };
    rows.into_iter().find(|row| &row.id == id).unwrap()
}

/// `CreateBookmark` writes panes 3 and 4 to their columns (a URL resolved
/// as the second pane's, an empty title as none) and nothing else: beside a
/// twin store that creates the same bookmark without them, every other cell
/// of every row, the stamp and the clock are equal (target A: the panes are
/// local, so they take no stamp and no pending byte). The read model shows
/// them in order.
#[test]
fn creation_writes_panes_three_and_four_as_local_columns_and_nothing_else() {
    let (fa, fb) = (fixture(1), fixture(1));
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let request = at(
        20,
        wide(
            true,
            vec![
                pane(UrlInput::UserText(" c.test ".into()), Some("C")),
                pane(UrlInput::Serialized("https://d.test/".into()), Some("")),
            ],
        ),
    );
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    let outcome = a.execute_at(a.token(), &request, date()).unwrap();
    assert_eq!(
        outcome,
        Outcome::Created {
            revision: StoreRevision::new(1).unwrap(),
            ids: planned.clone()
        }
    );
    assert_eq!(
        b.execute_at(b.token(), &at(20, wide(true, Vec::new())), date())
            .unwrap(),
        outcome
    );
    let id = &planned[0];
    assert_eq!(
        panes(&a.db, id),
        [
            Some("https://c.test".into()),
            Some("C".into()),
            Some("https://d.test/".into()),
            None
        ]
    );
    assert_eq!(panes(&b.db, id), [None, None, None, None]);
    for table in ["tab_rows", "tab_assets", "entity_cursors"] {
        assert_eq!(
            dump(&a.db, table, true),
            dump(&b.db, table, true),
            "{table}"
        );
    }
    assert_eq!(
        a.control.state().unwrap().high_water,
        b.control.state().unwrap().high_water
    );
    let (row_a, row_b) = (bookmark_row(&a, id), bookmark_row(&b, id));
    assert_eq!(
        row_a.extra_panes,
        [
            stored("https://c.test", Some("C")),
            stored("https://d.test/", None)
        ]
    );
    assert!(row_b.extra_panes.is_empty());
    assert_eq!(
        crate::data::read::Bookmark {
            extra_panes: Vec::new(),
            ..row_a
        },
        row_b
    );
}

/// What a second pane's rules refuse, panes 3 and 4 refuse the same way,
/// before any stamp: panes without a second pane and more than two are
/// `InvalidState` (as a layout without a second pane is in `EditBookmark`), a
/// URL that the creation check refuses is `InvalidUrl`. One command and a
/// folder with its bookmarks each save only a rejection receipt.
#[test]
fn refused_panes_three_and_four_refuse_the_whole_command_before_any_stamp() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let c = || pane(UrlInput::Serialized("https://c.test/".into()), None);
    let folder = |bookmarks: Vec<FolderBookmark>| {
        Command::CreateFolderWithBookmarks(CreateFolderWithBookmarks {
            folder: CreateFolder {
                title: "F".into(),
                destination: Destination {
                    owner: tree_owner(),
                    parent: Parent::UseRoot,
                },
                index: None,
            },
            bookmarks,
        })
    };
    let child = |second: bool, extra: Vec<ExtraPane>| {
        let Command::CreateBookmark(c) = wide(second, extra) else {
            unreachable!()
        };
        FolderBookmark {
            url: c.url,
            title: c.title,
            empty_title: c.empty_title,
            secondary: c.secondary,
            extra_panes: c.extra_panes,
            assets: c.assets,
        }
    };
    let cases = [
        (
            "without a second pane",
            wide(false, vec![c()]),
            Rejection::InvalidState,
        ),
        (
            "three panes",
            wide(true, vec![c(), c(), c()]),
            Rejection::InvalidState,
        ),
        (
            "user text that resolves to nothing",
            wide(
                true,
                vec![c(), pane(UrlInput::UserText("   ".into()), None)],
            ),
            Rejection::InvalidUrl,
        ),
        (
            "an unserialized URL",
            wide(
                true,
                vec![pane(
                    UrlInput::Serialized("https://a/a b".into()),
                    Some("X"),
                )],
            ),
            Rejection::InvalidUrl,
        ),
        (
            "a folder child without a second pane",
            folder(vec![child(true, vec![c()]), child(false, vec![c()])]),
            Rejection::InvalidState,
        ),
        (
            "a folder child with an invalid pane URL",
            folder(vec![
                child(true, vec![c()]),
                child(true, vec![pane(UrlInput::UserText(" ".into()), None)]),
            ]),
            Rejection::InvalidUrl,
        ),
    ];
    let rows = dump(&store.db, "tab_rows", false);
    let clock = store.control.state().unwrap().high_water;
    for (n, (name, command, reason)) in cases.into_iter().enumerate() {
        assert_eq!(
            store
                .execute_at(store.token(), &at(30 + n as u8, command), date())
                .unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(0).unwrap(),
                reason
            },
            "{name}"
        );
        assert_eq!(dump(&store.db, "tab_rows", false), rows, "{name}");
        assert_eq!(store.control.state().unwrap().high_water, clock, "{name}");
    }
    // The folder's accepted form writes each child's panes.
    let request = at(
        40,
        folder(vec![
            child(
                true,
                vec![c(), pane(UrlInput::UserText(" d.test ".into()), Some(""))],
            ),
            child(false, Vec::new()),
        ]),
    );
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        panes(&store.db, &ids[1]),
        [
            Some("https://c.test/".into()),
            None,
            Some("https://d.test".into()),
            None
        ]
    );
    assert_eq!(panes(&store.db, &ids[2]), [None, None, None, None]);
}

/// The core's `CreateBookmark` against the recorded
/// `createBookmarkBody(... splitExtraPanes:)` of the reviewed Mac
/// (`mac-bookmarks.json`, `cases`). Equal where the Mac's input is one the
/// core takes (`two-panes`, `one-pane`). Different on purpose, each on its
/// case: the Mac drops panes given without a second pane
/// (`without-second-pane`; the core refuses, `InvalidState`), stores a pane
/// URL unchecked (`unvalidated-url`; `InvalidUrl`) and unnormalized
/// (`unnormalized-url`; the core resolves it as the second pane's URL), keeps
/// an empty title (`empty-title`; the core stores none) and stores a fifth
/// pane (`three-panes`; `InvalidState`).
#[test]
fn the_core_creates_panes_as_the_legacy_create_body_and_differs_only_on_purpose() {
    let reference: Json = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-bookmarks.json"
    ))
    .unwrap();
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let text = |value: &Json| value.as_str().map(str::to_owned);
    for (n, case) in cases.iter().enumerate() {
        let label = case["label"].as_str().unwrap();
        let split = case["split"].as_bool().unwrap();
        // The Mac's input as the host passes a pane: raw text, as the second
        // pane's URL is passed.
        let extra = case["input"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| ExtraPane {
                url: UrlInput::UserText(p["url"].as_str().unwrap().into()),
                title: text(&p["title"]),
            })
            .collect();
        let command = Command::CreateBookmark(CreateBookmark {
            url: UrlInput::Serialized(format!("https://example.test/wide-{label}")),
            title: Some("Title".into()),
            empty_title: EmptyTitle::UseUrl,
            secondary: split.then(|| SecondaryBookmark {
                url: UrlInput::Serialized("https://second.test/".into()),
                title: Some("Second".into()),
                layout: Some("vertical".into()),
            }),
            extra_panes: extra,
            assets: [None, None],
            destination: Destination {
                owner: tree_owner(),
                parent: Parent::UseRoot,
            },
            index: None,
        });
        let mut legacy: Vec<(String, Option<String>)> = case["extraPanes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (text(&p["url"]).unwrap(), text(&p["title"])))
            .collect();
        let outcome = store
            .execute_at(store.token(), &at(50 + n as u8, command), date())
            .unwrap();
        let reason = match &outcome {
            Outcome::Rejected { reason, .. } => Some(*reason),
            _ => None,
        };
        match label {
            "without-second-pane" => {
                assert!(legacy.is_empty() && case["extraPanesColumnIsNil"] == true);
                assert_eq!(case["secondaryUrl"], Json::Null);
                assert_eq!(reason, Some(Rejection::InvalidState));
                continue;
            }
            "three-panes" => {
                assert_eq!(legacy.len(), 3);
                assert_eq!(reason, Some(Rejection::InvalidState));
                continue;
            }
            "unvalidated-url" => {
                assert_eq!(legacy[0].0, "   ");
                assert_eq!(reason, Some(Rejection::InvalidUrl));
                continue;
            }
            "unnormalized-url" => {
                assert_eq!(legacy[0].0, " d.test ");
                legacy[0].0 = "https://d.test".into();
            }
            "empty-title" => {
                assert_eq!(legacy[0].1.as_deref(), Some(""));
                legacy[0].1 = None;
            }
            "two-panes" | "one-pane" => {}
            other => panic!("{other}"),
        }
        let Outcome::Created { ids, .. } = outcome else {
            panic!("{label}: {outcome:?}")
        };
        let row = bookmark_row(&store, &ids[0]);
        assert_eq!(
            row.extra_panes
                .into_iter()
                .map(|p| (p.url, p.title))
                .collect::<Vec<_>>(),
            legacy,
            "{label}"
        );
        assert_eq!(
            (row.secondary_url, row.secondary_title, row.layout),
            (
                text(&case["secondaryUrl"]),
                text(&case["secondaryTitle"]),
                text(&case["layout"])
            ),
            "{label}"
        );
    }
}

/// `ConvertBookmarksToPins` states each bookmark's panes beyond the second
/// so that the request alone fixes the planned IDs (`pin_count` = Σ 1 +
/// split + panes beyond the second). A bookmark whose panes are not as stated
/// is `InvalidState` before any write; a correct statement makes units of
/// four and three Pins in pane order with the bookmark's layout on each, the
/// pane's title or else the bookmark's, and the favicon on the first only.
#[test]
fn a_conversion_states_panes_three_and_four_and_refuses_a_misstatement() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let mut make = |n: u8, second: bool, extra: Vec<ExtraPane>| -> LocalTabId {
        let Outcome::Created { ids, .. } = store
            .execute_at(store.token(), &at(20 + n, wide(second, extra)), date())
            .unwrap()
        else {
            panic!()
        };
        ids[0].clone()
    };
    let four = make(
        0,
        true,
        vec![
            pane(UrlInput::Serialized("https://c.test/".into()), Some("C")),
            pane(UrlInput::Serialized("https://d.test/".into()), None),
        ],
    );
    let three = make(
        1,
        true,
        vec![pane(UrlInput::Serialized("https://e.test/".into()), None)],
    );
    let pair = make(2, true, Vec::new());
    let single = make(3, false, Vec::new());
    let stated = |rows: &[(&LocalTabId, bool, u8)]| {
        let ids: Vec<LocalTabId> = rows.iter().map(|r| r.0.clone()).collect();
        let splits: Vec<bool> = rows.iter().map(|r| r.1).collect();
        let mut command = to_pins(&ids, &splits);
        let Command::ConvertBookmarksToPins(c) = &mut command else {
            unreachable!()
        };
        for (bookmark, row) in c.bookmarks.iter_mut().zip(rows) {
            bookmark.extra_panes = row.2;
        }
        command
    };
    let revision = store.revision(store.token()).unwrap();
    let rows = dump(&store.db, "tab_rows", false);
    for (n, misstated) in [
        vec![(&four, true, 0)],
        vec![(&four, true, 1)],
        vec![(&four, true, 3)],
        vec![(&three, true, 2)],
        vec![(&pair, true, 1)],
        vec![(&single, false, 1)],
        vec![(&pair, false, 0)],
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            store
                .execute_at(store.token(), &at(30 + n as u8, stated(&misstated)), date())
                .unwrap(),
            Outcome::Rejected {
                revision,
                reason: Rejection::InvalidState
            },
            "{n}"
        );
        assert_eq!(dump(&store.db, "tab_rows", false), rows, "{n}");
    }
    let request = at(
        40,
        stated(&[(&four, true, 2), (&single, false, 0), (&three, true, 1)]),
    );
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    assert_eq!(planned.len(), 4 + 1 + 3);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(
        outcome,
        Outcome::Created {
            revision: StoreRevision::new(revision.get() + 1).unwrap(),
            ids: planned.clone()
        }
    );
    type Row = (
        String,
        String,
        Option<String>,
        Option<i64>,
        Option<String>,
        bool,
    );
    let row = |id: &LocalTabId| -> Row {
        store
            .db
            .query_row(
                "SELECT title,url,split_anchor,split_slot,layout,EXISTS(SELECT 1 FROM tab_assets WHERE tab_id=local_id) FROM tab_rows WHERE local_id=?",
                [id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .unwrap()
    };
    let p = |n: usize| Some(planned[n].as_str().to_owned());
    let v = Some("vertical".to_owned());
    assert_eq!(
        planned.iter().map(row).collect::<Vec<_>>(),
        [
            (
                "Wide".into(),
                "https://wide.test/".into(),
                p(0),
                Some(0),
                v.clone(),
                true
            ),
            (
                "Wide B".into(),
                "https://wide-b.test/".into(),
                p(0),
                Some(1),
                v.clone(),
                false
            ),
            (
                "C".into(),
                "https://c.test/".into(),
                p(0),
                Some(2),
                v.clone(),
                false
            ),
            (
                "Wide".into(),
                "https://d.test/".into(),
                p(0),
                Some(3),
                v.clone(),
                false
            ),
            (
                "Wide".into(),
                "https://wide.test/".into(),
                None,
                None,
                None,
                true
            ),
            (
                "Wide".into(),
                "https://wide.test/".into(),
                p(5),
                Some(0),
                v.clone(),
                true
            ),
            (
                "Wide B".into(),
                "https://wide-b.test/".into(),
                p(5),
                Some(1),
                v.clone(),
                false
            ),
            (
                "Wide".into(),
                "https://e.test/".into(),
                p(5),
                Some(2),
                v,
                false
            ),
        ]
    );
    // No member has a partner link; the bookmarks are gone.
    assert!(planned.iter().all(|id| {
        store
            .db
            .query_row(
                "SELECT split_partner IS NULL FROM tab_rows WHERE local_id=?",
                [id.as_str()],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
    }));
    for id in [&four, &three, &single] {
        assert!(
            !store
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                    [id.as_str()],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap()
        );
    }
    // The unit converts back to one bookmark of four panes in grid order.
    let back = at(
        41,
        super::conversion::to_bookmark(&planned[2], Parent::UseRoot, Some(0)),
    );
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &back, date()).unwrap()
    else {
        panic!()
    };
    let row = bookmark_row(&store, &ids[0]);
    assert_eq!(
        (
            row.url.as_str(),
            row.secondary_url.as_deref(),
            row.extra_panes
        ),
        (
            "https://wide.test/",
            Some("https://wide-b.test/"),
            vec![
                stored("https://c.test/", Some("C")),
                stored("https://d.test/", Some("Wide"))
            ]
        )
    );
}

/// The read rows carry `tab_rows.source`, `created_at` and `updated_at` in
/// milliseconds since 1970 (ABI 1.35): a creation writes the command's date
/// to both dates, a mark of last seen moves only `updated_at` (to the seen
/// time), and every value that the columns hold is what the rows show, for
/// a bookmark, a folder and a Pin, with neither date standing in for the
/// other.
#[test]
fn the_rows_carry_the_source_and_the_dates_of_their_columns() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let Outcome::Created { ids, .. } = store
        .execute_at(store.token(), &at(20, wide(true, Vec::new())), date())
        .unwrap()
    else {
        panic!()
    };
    let id = ids[0].clone();
    let command_ms = date()
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .unwrap();
    let row = bookmark_row(&store, &id);
    assert_eq!(
        (row.source, row.created_ms, row.updated_ms),
        (0, command_ms, command_ms)
    );
    store
        .mark_seen(store.token(), &id, 1_763_337_600_123)
        .unwrap();
    let row = bookmark_row(&store, &id);
    assert_eq!(
        (row.created_ms, row.updated_ms),
        (command_ms, 1_763_337_600_123)
    );
    // Whatever the columns hold is shown: the folder and the bookmark.
    let set = |id: &str, source: i64, created: i64, updated: i64| {
        store
            .db
            .execute(
                "UPDATE tab_rows SET source=?,created_at=?,updated_at=? WHERE local_id=?",
                rusqlite::params![
                    source,
                    TimestampValue(LocalTimestamp::from_unix_milliseconds(created)),
                    TimestampValue(LocalTimestamp::from_unix_milliseconds(updated)),
                    id
                ],
            )
            .unwrap();
    };
    set(id.as_str(), 3, 1_700_000_000_001, 1_700_000_000_002);
    let row = bookmark_row(&store, &id);
    assert_eq!(
        (row.source, row.created_ms, row.updated_ms),
        (3, 1_700_000_000_001, 1_700_000_000_002)
    );
    let root = row.parent.clone().unwrap();
    set(root.as_str(), 1, 0, 1_700_000_000_004);
    let folder = bookmark_row(&store, &root);
    assert!(folder.folder);
    assert_eq!(
        (folder.source, folder.created_ms, folder.updated_ms),
        (1, 0, 1_700_000_000_004)
    );
    let Content::Pins { pins, .. } = store.read(store.token(), Family::Pins).unwrap().content
    else {
        panic!()
    };
    let pin = pins[0].id.clone();
    set(pin.as_str(), 0, 1_700_000_000_005, 1_700_000_000_006);
    let Content::Pins { pins, .. } = store.read(store.token(), Family::Pins).unwrap().content
    else {
        panic!()
    };
    let pin = pins.into_iter().find(|row| row.id == pin).unwrap();
    assert_eq!(
        (pin.created_ms, pin.updated_ms),
        (1_700_000_000_005, 1_700_000_000_006)
    );
}

/// The bound of new Pins of one `ConvertBookmarksToPins` (ABI 1.35, the
/// coordinator's decision): at most 2,000 Pins (Σ 1 + split + panes beyond
/// the second), refused beyond with the rejection of the bookmark bound,
/// from the request alone. 500 bookmarks of four panes make exactly 2,000
/// Pins and are converted; one bookmark more is refused and writes no row;
/// with unknown IDs, 2,000 Pins pass the bound and reach the lookup
/// (`NotFound`) while 2,001 do not (`InvalidState`).
#[test]
fn a_conversion_creates_at_most_two_thousand_pins() {
    use phi_core::pins::conversion::{MAX_CONVERTED_BOOKMARKS, MAX_CONVERTED_PINS};
    assert_eq!(
        (MAX_CONVERTED_PINS, MAX_CONVERTED_BOOKMARKS),
        (2_000, 1_000)
    );
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let four = |n: usize| FolderBookmark {
        url: UrlInput::Serialized(format!("https://{n}.test/")),
        title: Some(format!("B{n}")),
        empty_title: EmptyTitle::Preserve,
        secondary: Some(SecondaryBookmark {
            url: UrlInput::Serialized(format!("https://{n}-b.test/")),
            title: None,
            layout: Some("grid".into()),
        }),
        extra_panes: vec![
            pane(UrlInput::Serialized(format!("https://{n}-c.test/")), None),
            pane(UrlInput::Serialized(format!("https://{n}-d.test/")), None),
        ],
        assets: [None, None],
    };
    let folder = store
        .execute_at(
            store.token(),
            &at(
                20,
                Command::CreateFolderWithBookmarks(CreateFolderWithBookmarks {
                    folder: CreateFolder {
                        title: "Many".into(),
                        destination: Destination {
                            owner: tree_owner(),
                            parent: Parent::UseRoot,
                        },
                        index: None,
                    },
                    bookmarks: (0..500).map(four).collect(),
                }),
            ),
            date(),
        )
        .unwrap();
    let Outcome::Created { ids, .. } = folder else {
        panic!("{folder:?}")
    };
    let bookmarks = ids[1..].to_vec();
    assert_eq!(bookmarks.len(), 500);
    let Outcome::Created { ids: single, .. } = store
        .execute_at(store.token(), &at(21, wide(false, Vec::new())), date())
        .unwrap()
    else {
        panic!()
    };
    let stated = |rows: &[(LocalTabId, bool, u8)]| {
        let ids: Vec<LocalTabId> = rows.iter().map(|r| r.0.clone()).collect();
        let splits: Vec<bool> = rows.iter().map(|r| r.1).collect();
        let mut command = to_pins(&ids, &splits);
        let Command::ConvertBookmarksToPins(c) = &mut command else {
            unreachable!()
        };
        for (bookmark, row) in c.bookmarks.iter_mut().zip(rows) {
            bookmark.extra_panes = row.2;
        }
        command
    };
    let all: Vec<(LocalTabId, bool, u8)> =
        bookmarks.iter().map(|id| (id.clone(), true, 2)).collect();
    // 2,001 Pins: every bookmark of four panes and one more.
    let mut over = all.clone();
    over.push((single[0].clone(), false, 0));
    let Command::ConvertBookmarksToPins(c) = stated(&over) else {
        unreachable!()
    };
    assert_eq!(c.pin_count(), 2_001);
    let revision = store.revision(store.token()).unwrap();
    let rows = dump(&store.db, "tab_rows", false);
    assert_eq!(
        store
            .execute_at(store.token(), &at(30, stated(&over)), date())
            .unwrap(),
        Outcome::Rejected {
            revision,
            reason: Rejection::InvalidState
        }
    );
    assert_eq!(dump(&store.db, "tab_rows", false), rows);
    // With unknown IDs the bound is still the request's alone.
    let unknown = |count: usize, extra: u8| -> Vec<(LocalTabId, bool, u8)> {
        (0..count)
            .map(|n| {
                (
                    LocalTabId::new(format!("missing-{n}")).unwrap(),
                    true,
                    extra,
                )
            })
            .collect()
    };
    let mut two_thousand_one = unknown(999, 0);
    two_thousand_one.push((LocalTabId::new("missing-x".into()).unwrap(), true, 1));
    for (n, (rows_of, reason)) in [
        (unknown(1_000, 0), Rejection::NotFound),
        (unknown(500, 2), Rejection::NotFound),
        (two_thousand_one, Rejection::InvalidState),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            store
                .execute_at(store.token(), &at(31 + n as u8, stated(&rows_of)), date())
                .unwrap(),
            Outcome::Rejected { revision, reason },
            "{n}"
        );
    }
    // Exactly 2,000 Pins are converted.
    let request = at(40, stated(&all));
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    assert_eq!(planned.len(), 2_000);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(
        outcome,
        Outcome::Created {
            revision: StoreRevision::new(revision.get() + 1).unwrap(),
            ids: planned
        }
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND split_anchor IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2_000
    );
}
