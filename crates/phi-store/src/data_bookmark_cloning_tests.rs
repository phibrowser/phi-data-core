//! The copy of bookmark rows (`CloneBookmarks`) on the Pin fixture in the
//! Profile scope.
#[path = "data_bookmark_cloning_legacy_tests.rs"]
mod legacy;
use super::*;
use phi_core::{
    bookmarks::{
        cloning::{CloneBookmarks, ClonedRow, MAX_CLONED_ROWS},
        creation::{CreateBookmark, CreateFolder, LocalAsset, SecondaryBookmark},
        movement::{Destination, Owner as TreeOwner, Parent},
    },
    commands::PlannedIds,
};
use std::collections::BTreeMap;

pub(super) fn tab(id: &str) -> LocalTabId {
    LocalTabId::new(id.into()).unwrap()
}
pub(super) fn tree_owner() -> TreeOwner {
    TreeOwner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    }
}
pub(super) fn at(operation: u8, command: Command) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command,
    }
}
fn made(store: &mut Store<'_, '_>, operation: u8, command: Command) -> LocalTabId {
    match store
        .execute_at(store.token(), &at(operation, command), date())
        .unwrap()
    {
        Outcome::Created { ids, .. } => ids[0].clone(),
        other => panic!("{other:?}"),
    }
}
fn into(parent: Parent) -> Destination {
    Destination {
        owner: tree_owner(),
        parent,
    }
}

/// The source tree: folder `F` (with the bookmark `B1`, split with both
/// assets, and folder `G` with `G1`) and bookmark `X`, after `a` under the
/// root. `B1` and `F` carry an override title, a source, an icon, and `B1` a
/// last seen. Named by role.
pub(super) fn source_tree(store: &mut Store<'_, '_>) -> BTreeMap<&'static str, LocalTabId> {
    let f = made(
        store,
        20,
        Command::CreateFolder(CreateFolder {
            title: "F".into(),
            destination: into(Parent::UseRoot),
            index: None,
        }),
    );
    let b1 = made(
        store,
        21,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::Serialized("https://one.test/".into()),
            title: Some("One".into()),
            empty_title: EmptyTitle::Preserve,
            secondary: Some(SecondaryBookmark {
                url: UrlInput::Serialized("https://one-b.test/".into()),
                title: Some("One B".into()),
                layout: Some("vertical".into()),
            }),
            assets: [
                Some(LocalAsset::Encoded(vec![7, 7])),
                Some(LocalAsset::Bgra {
                    bytes: vec![1, 2, 3, 4],
                    width: 1,
                    height: 1,
                }),
            ],
            destination: into(Parent::Explicit(f.clone())),
            index: None,
        }),
    );
    let g = made(
        store,
        22,
        Command::CreateFolder(CreateFolder {
            title: "G".into(),
            destination: into(Parent::Explicit(f.clone())),
            index: None,
        }),
    );
    let g1 = made(
        store,
        23,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::Serialized("https://g-one.test/".into()),
            title: None,
            empty_title: EmptyTitle::UseUrl,
            secondary: None,
            assets: [None, None],
            destination: into(Parent::Explicit(g.clone())),
            index: None,
        }),
    );
    let x = made(
        store,
        24,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::Serialized("https://x.test/".into()),
            title: Some("X".into()),
            empty_title: EmptyTitle::Preserve,
            secondary: None,
            assets: [None, None],
            destination: into(Parent::UseRoot),
            index: None,
        }),
    );
    store
        .db
        .execute(
            "UPDATE tab_rows SET override_title='local one',source=2,icon='phi:star',last_seen=? WHERE local_id=?",
            params![TimestampValue(LocalTimestamp::from_unix_milliseconds(4_000)), b1.as_str()],
        )
        .unwrap();
    store
        .db
        .execute(
            "UPDATE tab_rows SET override_title='local f',source=3,icon='phi:folder',last_seen=? WHERE local_id=?",
            params![TimestampValue(LocalTimestamp::from_unix_milliseconds(5_000)), f.as_str()],
        )
        .unwrap();
    [("F", f), ("B1", b1), ("G", g), ("G1", g1), ("X", x)]
        .into_iter()
        .collect()
}
pub(super) fn clone_of(
    names: &BTreeMap<&'static str, LocalTabId>,
    listed: &[(&str, bool)],
    parent: Parent,
    index: Option<i64>,
) -> Command {
    Command::CloneBookmarks(CloneBookmarks {
        rows: listed
            .iter()
            .map(|(name, whole)| ClonedRow {
                id: names.get(name).cloned().unwrap_or_else(|| tab(name)),
                whole: *whole,
            })
            .collect(),
        source: tree_owner(),
        destination: into(parent),
        index,
    })
}

type Copy = (
    (String, Option<String>, i64, i64),
    (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    ),
    (Option<String>, i64, String, Option<TimestampValue>, i64),
);
/// A row's members: name, parent name, index, kind, title, URL, second pane,
/// layout, override title, source, icon, last seen and content stamp.
fn copy_row(db: &Connection, id: &LocalTabId, names: &BTreeMap<String, String>) -> Copy {
    let name = |id: String| names.get(&id).cloned().unwrap_or(id);
    db.query_row(
        "SELECT local_id,parent_id,local_index,row_kind,title,url,secondary_url,secondary_title,layout,override_title,source,icon,last_seen,content_stamp FROM tab_rows WHERE local_id=?",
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
                (r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?),
            ))
        },
    )
    .unwrap()
}
fn assets(db: &Connection, id: &LocalTabId) -> Vec<(i64, i64, Vec<u8>)> {
    db.prepare("SELECT pane,format,bytes FROM tab_assets WHERE tab_id=? ORDER BY pane")
        .unwrap()
        .query_map([id.as_str()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn a_copy_holds_every_listed_row_with_its_members_under_one_stamp_and_one_receipt() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let names = source_tree(&mut store);
    let request = at(
        40,
        clone_of(
            &names,
            &[("F", true), ("B1", false), ("G", true), ("G1", false)],
            Parent::UseRoot,
            None,
        ),
    );
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    let before = names
        .values()
        .map(|id| copy_row(&store.db, id, &BTreeMap::new()))
        .collect::<Vec<_>>();
    let (view, sequence) = header(&store.db).unwrap();
    let receipts = count(&store.db, "SELECT count(*) FROM command_receipts");
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(
        outcome,
        Outcome::Created {
            revision: StoreRevision::new(view + 1).unwrap(),
            ids: planned.clone(),
        }
    );
    assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    assert_eq!(
        count(&store.db, "SELECT count(*) FROM command_receipts"),
        receipts + 1
    );
    let stamp = store.control.state().unwrap().high_water;
    let named: BTreeMap<String, String> = planned
        .iter()
        .zip(["F'", "B1'", "G'", "G1'"])
        .map(|(id, n)| (id.as_str().to_owned(), n.to_owned()))
        .chain([("root".to_owned(), "root".to_owned())])
        .collect();
    let some = |s: &str| Some(s.to_owned());
    // The copies under the root after `X`, with the source's members.
    assert_eq!(
        planned
            .iter()
            .map(|id| copy_row(&store.db, id, &named))
            .collect::<Vec<_>>(),
        [
            (
                ("F'".into(), some("root"), 3, 2),
                (
                    "F".into(),
                    "https://bookmark.phi/folder".into(),
                    None,
                    None,
                    None
                ),
                (some("local f"), 3, "phi:folder".into(), None, stamp)
            ),
            (
                ("B1'".into(), some("F'"), 0, 1),
                (
                    "One".into(),
                    "https://one.test/".into(),
                    some("https://one-b.test/"),
                    some("One B"),
                    some("vertical")
                ),
                (
                    some("local one"),
                    2,
                    "phi:star".into(),
                    Some(TimestampValue(LocalTimestamp::from_unix_milliseconds(
                        4_000
                    ))),
                    stamp
                )
            ),
            (
                ("G'".into(), some("F'"), 1, 2),
                (
                    "G".into(),
                    "https://bookmark.phi/folder".into(),
                    None,
                    None,
                    None
                ),
                (None, 0, "default".into(), None, stamp)
            ),
            (
                ("G1'".into(), some("G'"), 0, 1),
                (
                    "https://g-one.test/".into(),
                    "https://g-one.test/".into(),
                    None,
                    None,
                    None
                ),
                (None, 0, "default".into(), None, stamp)
            ),
        ]
    );
    assert_eq!(
        assets(&store.db, &planned[1]),
        [(0, 0, vec![7, 7]), (1, 1, vec![1, 2, 3, 4])]
    );
    // The source rows did not change.
    assert_eq!(
        names
            .values()
            .map(|id| copy_row(&store.db, id, &BTreeMap::new()))
            .collect::<Vec<_>>(),
        before
    );
    // The receipt answers again, also after a new mount.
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
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM tab_rows WHERE row_kind IN(1,2)"
        ),
        11
    );
}

#[test]
fn a_folder_that_is_not_whole_is_a_shell_for_its_listed_descendants() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let names = source_tree(&mut store);
    // `F` as a shell with `G1`, lifted out of `G`; and `X` after it.
    let request = at(
        41,
        clone_of(
            &names,
            &[("F", false), ("G1", false), ("X", false)],
            Parent::UseRoot,
            Some(0),
        ),
    );
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Created { ids, .. } if ids == planned
    ));
    let named: BTreeMap<String, String> = planned
        .iter()
        .zip(["F'", "G1'", "X'"])
        .map(|(id, n)| (id.as_str().to_owned(), n.to_owned()))
        .chain([("root".to_owned(), "root".to_owned())])
        .collect();
    let places: Vec<_> = planned
        .iter()
        .map(|id| {
            let ((name, parent, index, _), _, _) = copy_row(&store.db, id, &named);
            (name, parent, index)
        })
        .collect();
    assert_eq!(
        places,
        [
            ("F'".into(), Some("root".into()), 0),
            ("G1'".into(), Some("F'".into()), 0),
            ("X'".into(), Some("root".into()), 1),
        ]
    );
    assert_eq!(
        count(
            &store.db,
            &format!(
                "SELECT count(*) FROM tab_rows WHERE parent_id='{}'",
                planned[0].as_str()
            )
        ),
        1
    );
}

#[test]
fn every_stage_rolls_back_the_complete_data_snapshot() {
    use Failure::*;
    for point in [
        Reservation,
        MoveRow(0),
        Asset(0),
        Asset(1),
        CloneRow(0),
        CloneRow(3),
        CloneLocals,
        Intent,
        Sequence,
        Receipt,
    ] {
        let fixture = fixture(1);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let names = source_tree(&mut store);
        let request = at(
            42,
            clone_of(
                &names,
                &[("F", true), ("B1", false), ("G", true), ("G1", false)],
                Parent::UseRoot,
                Some(0),
            ),
        );
        drop(store);
        let before = fixture.scan().digest();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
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
            Outcome::Created { .. }
        ));
    }
}

/// The first refusal of the single creation commands for the copies of a
/// request, each with its copy's members, under the copy of its nearest
/// listed ancestor or at the destination.
fn single_refusal(store: &mut Store<'_, '_>, command: &CloneBookmarks) -> Option<Rejection> {
    let mut copies: BTreeMap<LocalTabId, LocalTabId> = BTreeMap::new();
    let mut placed = 0;
    for (n, row) in command.rows.iter().enumerate() {
        type Source = (
            i64,
            Option<String>,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let (kind, parent, title, url, second, second_title, layout): Source = store
            .db
            .query_row(
                "SELECT row_kind,parent_id,title,url,secondary_url,secondary_title,layout FROM tab_rows WHERE local_id=?",
                [row.id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .unwrap();
        let mut ancestor = parent;
        let mut copy_parent = None;
        while let Some(a) = ancestor {
            if let Some(copy) = copies.get(&tab(&a)) {
                copy_parent = Some(copy.clone());
                break;
            }
            ancestor = store
                .db
                .query_row(
                    "SELECT parent_id FROM tab_rows WHERE local_id=?",
                    [a.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
        }
        let (destination, index) = match copy_parent {
            Some(parent) => (
                Destination {
                    owner: command.destination.owner.clone(),
                    parent: Parent::Explicit(parent),
                },
                None,
            ),
            None => {
                let index = command.index.map(|i| i + placed);
                placed += 1;
                (command.destination.clone(), index)
            }
        };
        let single = if kind == 2 {
            Command::CreateFolder(CreateFolder {
                title,
                destination,
                index,
            })
        } else {
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized(url),
                title: Some(title),
                empty_title: EmptyTitle::UseUrl,
                secondary: second.map(|url| SecondaryBookmark {
                    url: UrlInput::Serialized(url),
                    title: second_title,
                    layout,
                }),
                assets: [None, None],
                destination,
                index,
            })
        };
        match store
            .execute_at(store.token(), &at(100 + n as u8, single), date())
            .unwrap()
        {
            Outcome::Rejected { reason, .. } => return Some(reason),
            Outcome::Created { ids, .. } => {
                copies.insert(row.id.clone(), ids[0].clone());
            }
            other => panic!("{other:?}"),
        }
    }
    None
}

/// A change of a copy, or of the store before it is sent.
type Change = Box<dyn Fn(&mut CloneBookmarks, &Connection, &BTreeMap<&'static str, LocalTabId>)>;

#[test]
fn whatever_the_single_creation_commands_refuse_refuses_the_copy() {
    // (name, reason, shared with the single commands, change)
    let cases: Vec<(&str, Rejection, bool, Change)> = vec![
        (
            "an empty list",
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _| c.rows.clear()),
        ),
        (
            "a repeated row",
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _| {
                let first = c.rows[0].clone();
                c.rows.push(first);
            }),
        ),
        (
            "too many rows",
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _| {
                c.rows = vec![c.rows[1].clone(); MAX_CLONED_ROWS + 1];
            }),
        ),
        (
            "rows out of pre-order",
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _| c.rows.swap(1, 2)),
        ),
        (
            "a whole folder not closed",
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _| {
                c.rows.pop();
            }),
        ),
        (
            "a whole bookmark",
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _| c.rows[1].whole = true),
        ),
        (
            "the root",
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _| {
                c.rows = vec![ClonedRow {
                    id: tab("root"),
                    whole: false,
                }]
            }),
        ),
        (
            "a Pin",
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _| {
                c.rows = vec![ClonedRow {
                    id: tab("pin-a"),
                    whole: false,
                }]
            }),
        ),
        (
            "an unknown row",
            Rejection::NotFound,
            false,
            Box::new(|c, _, _| {
                c.rows = vec![ClonedRow {
                    id: tab("missing"),
                    whole: false,
                }]
            }),
        ),
        (
            "rows of another owner",
            Rejection::WrongOwner,
            false,
            Box::new(|c, _, _| {
                c.source.space = SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap());
            }),
        ),
        (
            "a missing parent",
            Rejection::InvalidParent,
            true,
            Box::new(|c, _, _| c.destination.parent = Parent::Explicit(tab("missing"))),
        ),
        (
            "a bookmark as parent",
            Rejection::InvalidParent,
            true,
            Box::new(|c, _, _| c.destination.parent = Parent::Explicit(tab("a"))),
        ),
        (
            "a destination without a root",
            Rejection::InvalidParent,
            true,
            Box::new(|c, _, _| {
                c.destination.owner.space =
                    SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap());
            }),
        ),
        (
            "an unavailable Profile",
            Rejection::UnavailableOwner,
            true,
            Box::new(|_, db, _| {
                db.execute(
                    "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                    [],
                )
                .unwrap();
            }),
        ),
        (
            "a stored URL that a new bookmark would not take",
            Rejection::InvalidUrl,
            true,
            Box::new(|_, db, names| {
                db.execute(
                    "UPDATE tab_rows SET url='https://a/a b' WHERE local_id=?",
                    [names["B1"].as_str()],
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
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let names = source_tree(&mut store);
            let Command::CloneBookmarks(mut command) = clone_of(
                &names,
                &[("F", true), ("B1", false), ("G", true), ("G1", false)],
                Parent::UseRoot,
                None,
            ) else {
                panic!()
            };
            change(&mut command, &store.db, &names);
            if single {
                assert_eq!(single_refusal(&mut store, &command), Some(reason), "{name}");
                continue;
            }
            let rows_before = count(&store.db, "SELECT count(*) FROM tab_rows");
            let assets_before = count(&store.db, "SELECT count(*) FROM tab_assets");
            let (view, sequence) = header(&store.db).unwrap();
            let clock = store.control.state().unwrap().high_water;
            let outcome = store
                .execute_at(
                    store.token(),
                    &at(50, Command::CloneBookmarks(command)),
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
            assert_eq!(
                count(&store.db, "SELECT count(*) FROM tab_assets"),
                assets_before,
                "{name}"
            );
            assert_eq!(header(&store.db).unwrap(), (view, sequence + 1), "{name}");
            assert_eq!(store.control.state().unwrap().high_water, clock, "{name}");
        }
    }
}

/// A new Space of `profile` named `name`: its ID and its root.
fn new_space(
    store: &mut Store<'_, '_>,
    operation: u8,
    profile: &str,
    name: &str,
) -> (LocalSpaceId, LocalTabId) {
    match store
        .execute_at(
            store.token(),
            &at(
                operation,
                Command::CreateSpace(phi_core::commands::CreateSpace {
                    profile: LocalProfileId::new(profile.into()).unwrap(),
                    name: name.into(),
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
    }
}
type Owned = (String, Option<String>, i64, i64, Option<String>);
/// A row's owner and place: Profile, parent ID, Space kind, index and Space
/// ID.
fn owned(db: &Connection, id: &LocalTabId) -> Owned {
    db.query_row(
        "SELECT profile_id,parent_id,space_ref_kind,local_index,space_id FROM tab_rows WHERE local_id=?",
        [id.as_str()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )
    .unwrap()
}
fn rank(db: &Connection, id: &LocalTabId) -> String {
    let value: crate::values::RankValue = db
        .query_row(
            "SELECT rank FROM tab_rows WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    value.0.legal_value().unwrap().to_owned()
}

#[test]
fn a_copy_into_another_space_lands_under_its_root_before_its_children() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let names = source_tree(&mut store);
    let (space, space_root) = new_space(&mut store, 30, "Default", "Away");
    let away = TreeOwner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Space(space.clone()),
    };
    // A bookmark that the Space's root holds before the copy.
    let w = made(
        &mut store,
        31,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::Serialized("https://w.test/".into()),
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
    );
    let Command::CloneBookmarks(mut command) = clone_of(
        &names,
        &[("F", true), ("B1", false), ("G", true), ("G1", false)],
        Parent::UseRoot,
        Some(0),
    ) else {
        panic!()
    };
    command.destination.owner = away.clone();
    let command = Command::CloneBookmarks(command);
    assert_eq!(
        crate::data::read::families(&command),
        [crate::data::read::Family::Bookmarks]
    );
    let request = at(40, command);
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    let receipts = count(&store.db, "SELECT count(*) FROM command_receipts");
    let (view, _) = header(&store.db).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Created {
            revision: StoreRevision::new(view + 1).unwrap(),
            ids: planned.clone(),
        }
    );
    assert_eq!(
        count(&store.db, "SELECT count(*) FROM command_receipts"),
        receipts + 1
    );
    let in_space = |parent: &LocalTabId, index: i64| -> Owned {
        (
            "Default".into(),
            Some(parent.as_str().to_owned()),
            1,
            index,
            Some(space.as_str().to_owned()),
        )
    };
    // `F'` at the front of the Space's root, `W` after it; the subtree under
    // `F'`, all owned by the Space.
    assert_eq!(owned(&store.db, &planned[0]), in_space(&space_root, 0));
    assert_eq!(owned(&store.db, &w), in_space(&space_root, 1));
    assert_eq!(owned(&store.db, &planned[1]), in_space(&planned[0], 0));
    assert_eq!(owned(&store.db, &planned[2]), in_space(&planned[0], 1));
    assert_eq!(owned(&store.db, &planned[3]), in_space(&planned[2], 0));
    assert!(rank(&store.db, &planned[0]) < rank(&store.db, &w));
    // The local members came along.
    let named: BTreeMap<String, String> = BTreeMap::new();
    let ((_, _, _, _), _, locals) = copy_row(&store.db, &planned[1], &named);
    assert_eq!(
        locals
            .0
            .as_deref()
            .zip(Some(locals.1))
            .zip(Some(locals.2.as_str())),
        Some((("local one", 2), "phi:star"))
    );
    assert_eq!(
        locals.3,
        Some(TimestampValue(LocalTimestamp::from_unix_milliseconds(
            4_000
        )))
    );
    assert_eq!(assets(&store.db, &planned[1]).len(), 2);
}

#[test]
fn a_copy_into_a_space_of_another_profile_is_admitted() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let names = source_tree(&mut store);
    store
        .db
        .execute(
            "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
            [],
        )
        .unwrap();
    let (space, space_root) = new_space(&mut store, 30, "Other", "Elsewhere");
    let Command::CloneBookmarks(mut command) = clone_of(
        &names,
        &[("B1", false), ("X", false)],
        Parent::UseRoot,
        None,
    ) else {
        panic!()
    };
    command.destination.owner = TreeOwner {
        profile: LocalProfileId::new("Other".into()).unwrap(),
        space: SpaceRef::Space(space.clone()),
    };
    let request = at(41, Command::CloneBookmarks(command));
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    for (n, id) in ids.iter().enumerate() {
        assert_eq!(
            owned(&store.db, id),
            (
                "Other".into(),
                Some(space_root.as_str().to_owned()),
                1,
                n as i64,
                Some(space.as_str().to_owned())
            )
        );
    }
    // The sources stay with their Profile.
    assert_eq!(owned(&store.db, &names["X"]).0, "Default");
}

#[test]
fn a_hidden_source_space_refuses_the_copy() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let Outcome::SpaceCreated { id: space, .. } = store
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
    else {
        panic!()
    };
    let away = TreeOwner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Space(space.clone()),
    };
    let row = made(
        &mut store,
        31,
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::Serialized("https://away.test/".into()),
            title: Some("Away".into()),
            empty_title: EmptyTitle::Preserve,
            secondary: None,
            assets: [None, None],
            destination: Destination {
                owner: away.clone(),
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    );
    store
        .db
        .execute(
            "UPDATE spaces SET visibility=1 WHERE local_id=?",
            [space.as_str()],
        )
        .unwrap();
    let (view, sequence) = header(&store.db).unwrap();
    let rows = count(&store.db, "SELECT count(*) FROM tab_rows");
    let request = at(
        32,
        Command::CloneBookmarks(CloneBookmarks {
            rows: vec![ClonedRow {
                id: row,
                whole: false,
            }],
            source: away,
            destination: into(Parent::UseRoot),
            index: None,
        }),
    );
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Rejected {
            revision: StoreRevision::new(view).unwrap(),
            reason: Rejection::UnavailableOwner,
        }
    );
    assert_eq!(count(&store.db, "SELECT count(*) FROM tab_rows"), rows);
    assert_eq!(header(&store.db).unwrap(), (view, sequence + 1));
}

#[test]
fn the_digest_is_frozen_by_an_independent_encoding() {
    // Independent Python hashlib/struct encoding of kind 32
    // (`clone_digest.py` of the slice's scratchpad).
    let names: BTreeMap<&'static str, LocalTabId> =
        [("F", tab("f")), ("B1", tab("b1"))].into_iter().collect();
    let request = at(
        43,
        clone_of(
            &names,
            &[("F", true), ("B1", false)],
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
        "d37fd2650bf994d87682a576b1e0b63945433fcbbccd5b11ab215318cf220b81"
    );
    let mut changed = request.clone();
    let Command::CloneBookmarks(c) = &mut changed.command else {
        panic!()
    };
    c.rows[0].whole = false;
    assert_ne!(changed.digest(), request.digest());
    let mut changed = request.clone();
    let Command::CloneBookmarks(c) = &mut changed.command else {
        panic!()
    };
    c.index = None;
    assert_ne!(changed.digest(), request.digest());
}
