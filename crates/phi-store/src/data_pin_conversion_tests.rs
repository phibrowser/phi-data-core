//! The conversions between bookmarks and Pins (`ConvertBookmarksToPins`,
//! `ConvertPinToBookmark`) on the Pin fixture in the Profile scope.
#[path = "data_pin_conversion_legacy_tests.rs"]
mod legacy;
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, LocalAsset, SecondaryBookmark},
        deletion::DeleteRequest,
        movement::{Destination, Owner as TreeOwner, Parent, Selection},
    },
    commands::PlannedIds,
    pins::{
        self as core_pins,
        conversion::{BookmarksToPins, FromBookmark, MAX_CONVERTED_BOOKMARKS, PinToBookmark},
    },
};

pub(super) fn tab(id: &str) -> LocalTabId {
    LocalTabId::new(id.into()).unwrap()
}
pub(super) fn tree_owner() -> TreeOwner {
    TreeOwner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    }
}
fn at(operation: u8, command: Command) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command,
    }
}
fn created(outcome: Outcome) -> Vec<LocalTabId> {
    match outcome {
        Outcome::Created { ids, .. } => ids,
        other => panic!("{other:?}"),
    }
}
/// A bookmark under the default root, with a second pane when `second` is set.
pub(super) fn bookmark(
    title: &str,
    url: &str,
    second: Option<(&str, Option<&str>)>,
    favicon: bool,
) -> Command {
    Command::CreateBookmark(CreateBookmark {
        extra_panes: Vec::new(),
        url: UrlInput::Serialized(url.into()),
        title: Some(title.into()),
        empty_title: EmptyTitle::Preserve,
        secondary: second.map(|(url, title)| SecondaryBookmark {
            url: UrlInput::Serialized(url.into()),
            title: title.map(str::to_owned),
            layout: Some("vertical".into()),
        }),
        assets: [favicon.then(|| LocalAsset::Encoded(vec![7, 7, 7])), None],
        destination: Destination {
            owner: tree_owner(),
            parent: Parent::UseRoot,
        },
        index: None,
    })
}
/// Three bookmarks: plain with a favicon, split with a second title, split
/// without one.
fn bookmarks(store: &mut Store<'_, '_>) -> Vec<LocalTabId> {
    [
        bookmark("One", "https://one.test/", None, true),
        bookmark(
            "Two",
            "https://two.test/",
            Some(("https://two-b.test/", Some("Two B"))),
            false,
        ),
        bookmark(
            "Six",
            "https://six.test/",
            Some(("https://six-b.test/", None)),
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    .map(|(n, command)| {
        created(
            store
                .execute_at(store.token(), &at(20 + n as u8, command), date())
                .unwrap(),
        )[0]
        .clone()
    })
    .collect()
}
pub(super) fn to_pins(ids: &[LocalTabId], splits: &[bool]) -> Command {
    Command::ConvertBookmarksToPins(BookmarksToPins {
        bookmarks: ids
            .iter()
            .zip(splits)
            .map(|(id, split)| FromBookmark {
                extra_panes: 0,
                id: id.clone(),
                split: *split,
            })
            .collect(),
        source: tree_owner(),
        target: owner(1),
        scope_generation: Generation::new(4).unwrap(),
        index: Some(0),
    })
}
/// A split pair of the Profile, the second Pin before the first in index
/// order, with a favicon on the lower one.
fn pair(store: &mut Store<'_, '_>) -> (LocalTabId, LocalTabId) {
    let ids = created(
        store
            .execute_at(
                store.token(),
                &at(
                    30,
                    Command::CreatePins(core_pins::Create {
                        owner: owner(1),
                        scope_generation: Generation::new(4).unwrap(),
                        entries: vec![
                            core_pins::NewPin {
                                panes: Vec::new(),
                                title: "Left".into(),
                                url: UrlInput::Serialized("https://left.test/".into()),
                                partner: Some(1),
                                layout: Some("horizontal".into()),
                            },
                            core_pins::NewPin {
                                panes: Vec::new(),
                                title: "Right".into(),
                                url: UrlInput::Serialized("https://right.test/".into()),
                                partner: Some(0),
                                layout: Some("horizontal".into()),
                            },
                        ],
                        index: None,
                    }),
                ),
                date(),
            )
            .unwrap(),
    );
    store
        .db
        .execute(
            "INSERT INTO tab_assets VALUES(?,0,0,x'0102',NULL,NULL)",
            [ids[0].as_str()],
        )
        .unwrap();
    (ids[0].clone(), ids[1].clone())
}
pub(super) fn to_bookmark(pin: &LocalTabId, parent: Parent, index: Option<i64>) -> Command {
    Command::ConvertPinToBookmark(PinToBookmark {
        pin: pin.clone(),
        owner: owner(1),
        scope_generation: Generation::new(4).unwrap(),
        destination: Destination {
            owner: tree_owner(),
            parent,
        },
        index,
    })
}

type PinRow = (
    String,
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    i64,
);
/// The Pins of the Profile in index order: ID, index, title, URL, partner,
/// layout and content stamp.
fn pin_rows(db: &Connection) -> Vec<PinRow> {
    db.prepare("SELECT local_id,local_index,title,url,split_partner,layout,content_stamp FROM tab_rows WHERE row_kind=3 ORDER BY local_index,local_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn asset(db: &Connection, id: &LocalTabId) -> Option<Vec<u8>> {
    db.query_row(
        "SELECT bytes FROM tab_assets WHERE tab_id=? AND pane=0",
        [id.as_str()],
        |r| r.get(0),
    )
    .optional()
    .unwrap()
}
fn exists(db: &Connection, id: &LocalTabId) -> bool {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
        [id.as_str()],
        |r| r.get(0),
    )
    .unwrap()
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn bookmarks_become_pins_in_one_transaction_with_the_members_of_the_legacy_conversion() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let ids = bookmarks(&mut store);
    let request = at(40, to_pins(&ids, &[false, true, true]));
    let PlannedIds::Rows(planned) = request.planned_ids() else {
        panic!()
    };
    assert_eq!(planned.len(), 5);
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
    let id = |n: usize| planned[n].as_str().to_owned();
    let some = |s: &str| Some(s.to_owned());
    // The new Pins first, in order, then the fixture's Pin; one stamp.
    let rows = pin_rows(&store.db);
    assert_eq!(
        rows[..5],
        [
            (
                id(0),
                0,
                "One".into(),
                "https://one.test/".into(),
                None,
                None,
                stamp
            ),
            (
                id(1),
                1,
                "Two".into(),
                "https://two.test/".into(),
                Some(id(2)),
                some("vertical"),
                stamp
            ),
            (
                id(2),
                2,
                "Two B".into(),
                "https://two-b.test/".into(),
                Some(id(1)),
                some("vertical"),
                stamp
            ),
            (
                id(3),
                3,
                "Six".into(),
                "https://six.test/".into(),
                Some(id(4)),
                some("vertical"),
                stamp
            ),
            (
                id(4),
                4,
                "Six".into(),
                "https://six-b.test/".into(),
                Some(id(3)),
                some("vertical"),
                stamp
            ),
        ]
    );
    assert_eq!((rows[5].0.as_str(), rows[5].1), ("pin-a", 5));
    // The first bookmark's favicon went to its Pin; no other Pin has one.
    assert_eq!(asset(&store.db, &planned[0]), Some(vec![7, 7, 7]));
    assert!(planned[1..].iter().all(|p| asset(&store.db, p).is_none()));
    // The new Pins carry the defaults of `CreatePins`: no last seen, no
    // override title, source 0, closed; and content intents as it records.
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND local_id<>'pin-a' AND last_seen IS NULL AND override_title IS NULL AND source=0 AND is_opened=0 AND content_intent IS NOT NULL AND pin_lineage IS NOT NULL"
        ),
        5
    );
    // The bookmarks and their assets are gone; `a` stays.
    assert!(
        ids.iter()
            .all(|b| !exists(&store.db, b) && asset(&store.db, b).is_none())
    );
    assert!(exists(&store.db, &tab("a")));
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
    assert_eq!(pin_rows(&store.db).len(), 6);
}

#[test]
fn a_pin_and_its_partner_become_one_bookmark_whichever_half_is_named() {
    for half in 0..2 {
        let fixture = fixture(1);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let (left, right) = pair(&mut store);
        let named = if half == 0 { &left } else { &right };
        let request = at(41, to_bookmark(named, Parent::UseRoot, Some(0)));
        let PlannedIds::Rows(planned) = request.planned_ids() else {
            panic!()
        };
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert_eq!(created(outcome), planned);
        let row: (String, String, Option<String>, Option<String>, Option<String>, String, i64) = store
            .db
            .query_row(
                "SELECT title,url,secondary_url,secondary_title,layout,parent_id,local_index FROM tab_rows WHERE local_id=?",
                [planned[0].as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .unwrap();
        assert_eq!(
            row,
            (
                "Left".into(),
                "https://left.test/".into(),
                Some("https://right.test/".into()),
                Some("Right".into()),
                Some("horizontal".into()),
                "root".into(),
                0
            ),
            "{half}"
        );
        assert_eq!(asset(&store.db, &planned[0]), Some(vec![1, 2]));
        assert!(!exists(&store.db, &left) && !exists(&store.db, &right));
        assert_eq!(
            pin_rows(&store.db)
                .iter()
                .map(|r| (r.0.as_str(), r.1))
                .collect::<Vec<_>>(),
            [("pin-a", 0)]
        );
    }
}

#[test]
fn every_stage_of_both_directions_rolls_back_the_complete_data_snapshot() {
    use Failure::*;
    for (direction, points) in [
        (
            0,
            vec![
                Reservation,
                PinRow(0),
                PinRow(4),
                PinLink(2),
                PinIntent(4),
                MoveRow(0),
                Row,
                ConversionAssets,
                DeleteRow(0),
                DeleteRow(2),
                ConversionDeleted,
                Sequence,
                Receipt,
            ],
        ),
        (
            1,
            vec![
                Reservation,
                Asset(0),
                MoveRow(0),
                Row,
                ConversionAssets,
                DeleteRow(0),
                DeleteRow(1),
                ConversionDeleted,
                Sequence,
                Receipt,
            ],
        ),
    ] {
        for point in points {
            let fixture = fixture(1);
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let request = if direction == 0 {
                let ids = bookmarks(&mut store);
                at(40, to_pins(&ids, &[false, true, true]))
            } else {
                let (left, _) = pair(&mut store);
                at(41, to_bookmark(&left, Parent::UseRoot, Some(0)))
            };
            drop(store);
            let before = fixture.scan().digest();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            store.failure = Some(point);
            assert_eq!(
                store.execute_at(store.token(), &request, date()),
                Err(Error::Storage(None)),
                "{direction} {point:?}"
            );
            assert_eq!(fixture.scan().digest(), before, "{direction} {point:?}");
            store.failure = None;
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Created { .. }
            ));
        }
    }
}

/// The first refusal of the single commands for a conversion: `CreatePins`
/// with the Pins that it would create and then `DeleteBookmarks`; or
/// `CreateBookmark` and then `DeletePin`.
fn single_refusal(store: &mut Store<'_, '_>, request: &Request) -> Option<Rejection> {
    let mut run = |n: u8, command: Command| match store
        .execute_at(store.token(), &at(100 + n, command), date())
        .unwrap()
    {
        Outcome::Rejected { reason, .. } => Some(reason),
        _ => None,
    };
    match &request.command {
        Command::ConvertBookmarksToPins(c) => {
            let mut entries = Vec::new();
            for b in &c.bookmarks {
                let first = entries.len();
                entries.push(core_pins::NewPin {
                    panes: Vec::new(),
                    title: "t".into(),
                    url: UrlInput::Serialized("https://x.test/".into()),
                    partner: b.split.then_some(first + 1),
                    layout: None,
                });
                if b.split {
                    entries.push(core_pins::NewPin {
                        panes: Vec::new(),
                        title: "t".into(),
                        url: UrlInput::Serialized("https://y.test/".into()),
                        partner: Some(first),
                        layout: None,
                    });
                }
            }
            run(
                0,
                Command::CreatePins(core_pins::Create {
                    owner: c.target.clone(),
                    scope_generation: c.scope_generation,
                    entries,
                    index: c.index,
                }),
            )
            .or_else(|| {
                run(
                    1,
                    Command::DeleteBookmarks(DeleteRequest {
                        selection: Selection::new(
                            c.bookmarks.iter().map(|b| b.id.clone()).collect(),
                        )
                        .unwrap(),
                        owner: c.source.clone(),
                    }),
                )
            })
        }
        Command::ConvertPinToBookmark(c) => run(
            0,
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized("https://x.test/".into()),
                title: None,
                empty_title: EmptyTitle::UseUrl,
                secondary: None,
                assets: [None, None],
                destination: c.destination.clone(),
                index: c.index,
            }),
        )
        .or_else(|| {
            run(
                1,
                Command::DeletePin(core_pins::Delete {
                    only_this_pane: false,
                    id: c.pin.clone(),
                    owner: c.owner.clone(),
                    scope_generation: c.scope_generation,
                }),
            )
        }),
        other => panic!("{other:?}"),
    }
}

/// A change of a conversion, or of the store before it is sent.
type Change = Box<dyn Fn(&mut Command, &Connection, &[LocalTabId], &LocalTabId)>;

#[test]
fn whatever_the_single_commands_of_both_families_refuse_refuses_the_conversion() {
    fn pins(c: &mut Command) -> &mut BookmarksToPins {
        let Command::ConvertBookmarksToPins(c) = c else {
            panic!()
        };
        c
    }
    fn unit(c: &mut Command) -> &mut PinToBookmark {
        let Command::ConvertPinToBookmark(c) = c else {
            panic!()
        };
        c
    }
    // (name, direction, reason, shared with the single commands, change)
    let cases: Vec<(&str, u8, Rejection, bool, Change)> = vec![
        (
            "an empty list",
            0,
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _, _| pins(c).bookmarks.clear()),
        ),
        (
            "a repeated bookmark",
            0,
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _, _| {
                let first = pins(c).bookmarks[0].clone();
                pins(c).bookmarks.push(first);
            }),
        ),
        (
            "too many bookmarks",
            0,
            Rejection::InvalidState,
            false,
            Box::new(|c, _, ids, _| {
                pins(c).bookmarks = vec![
                    FromBookmark {
                        extra_panes: 0,
                        id: ids[0].clone(),
                        split: false
                    };
                    MAX_CONVERTED_BOOKMARKS + 1
                ];
            }),
        ),
        (
            "an unknown bookmark",
            0,
            Rejection::NotFound,
            true,
            Box::new(|c, _, _, _| pins(c).bookmarks[2].id = tab("missing")),
        ),
        (
            "a folder",
            0,
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _, _| pins(c).bookmarks[2].id = tab("root")),
        ),
        (
            "a Pin",
            0,
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _, _| pins(c).bookmarks[2].id = tab("pin-a")),
        ),
        (
            "a second pane not as stated",
            0,
            Rejection::InvalidState,
            false,
            Box::new(|c, _, _, _| pins(c).bookmarks[1].split = false),
        ),
        (
            "a stale scope generation",
            0,
            Rejection::StaleScope,
            true,
            Box::new(|c, _, _, _| pins(c).scope_generation = Generation::new(3).unwrap()),
        ),
        (
            "a target of another scope",
            0,
            Rejection::WrongOwner,
            true,
            Box::new(|c, _, _, _| pins(c).target = owner(0)),
        ),
        (
            "bookmarks of another owner",
            0,
            Rejection::WrongOwner,
            true,
            Box::new(|c, _, _, _| {
                pins(c).source.space = SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap());
            }),
        ),
        (
            "an unavailable Profile",
            0,
            Rejection::UnavailableOwner,
            true,
            Box::new(|_, db, _, _| {
                db.execute(
                    "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                    [],
                )
                .unwrap();
            }),
        ),
        (
            "an unknown Pin",
            1,
            Rejection::NotFound,
            true,
            Box::new(|c, _, _, _| unit(c).pin = tab("missing")),
        ),
        (
            "a dormant Pin",
            1,
            Rejection::InvalidState,
            true,
            Box::new(|_, db, _, pin| {
                db.execute(
                    "UPDATE tab_rows SET pin_dormant=1 WHERE local_id=?",
                    [pin.as_str()],
                )
                .unwrap();
            }),
        ),
        (
            "a Pin of another owner",
            1,
            Rejection::WrongOwner,
            true,
            Box::new(|c, _, _, _| unit(c).owner = owner(0)),
        ),
        (
            "a stale scope generation of the Pin",
            1,
            Rejection::StaleScope,
            true,
            Box::new(|c, _, _, _| unit(c).scope_generation = Generation::new(3).unwrap()),
        ),
        (
            "a missing parent",
            1,
            Rejection::InvalidParent,
            true,
            Box::new(|c, _, _, _| unit(c).destination.parent = Parent::Explicit(tab("missing"))),
        ),
        (
            "a bookmark as parent",
            1,
            Rejection::InvalidParent,
            true,
            Box::new(|c, _, _, _| unit(c).destination.parent = Parent::Explicit(tab("a"))),
        ),
        (
            "an unavailable Profile of the Pin",
            1,
            Rejection::UnavailableOwner,
            true,
            Box::new(|_, db, _, _| {
                db.execute(
                    "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                    [],
                )
                .unwrap();
            }),
        ),
    ];
    for (name, direction, reason, shared, change) in cases {
        for single in [false, true] {
            if single && !shared {
                continue;
            }
            let fixture = fixture(1);
            let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let ids = bookmarks(&mut store);
            let (left, _) = pair(&mut store);
            let mut command = if direction == 0 {
                to_pins(&ids, &[false, true, true])
            } else {
                to_bookmark(&left, Parent::UseRoot, Some(0))
            };
            change(&mut command, &store.db, &ids, &left);
            let request = at(50, command);
            if single {
                assert_eq!(single_refusal(&mut store, &request), Some(reason), "{name}");
                continue;
            }
            let pins_before = pin_rows(&store.db);
            let rows_before = count(&store.db, "SELECT count(*) FROM tab_rows");
            let assets_before = count(&store.db, "SELECT count(*) FROM tab_assets");
            let (view, sequence) = header(&store.db).unwrap();
            let clock = store.control.state().unwrap().high_water;
            let outcome = store
                .execute_at(store.token(), &request, date())
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(
                outcome,
                Outcome::Rejected {
                    revision: StoreRevision::new(view).unwrap(),
                    reason,
                },
                "{name}"
            );
            assert_eq!(pin_rows(&store.db), pins_before, "{name}");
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

#[test]
fn a_pending_scope_choice_refuses_both_conversions() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let ids = bookmarks(&mut store);
    let (left, _) = pair(&mut store);
    let mut choice = request(62, "unused");
    choice.expected_revision = None;
    choice.command = Command::ChangePinScope(phi_core::pins::scope::ChangeScope {
        source: Scope::Profile,
        target: Scope::App,
        generation: Generation::new(4).unwrap(),
        preferred_profile: None,
        preferred_space: None,
    });
    let requested = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(
        matches!(requested, Outcome::PinScopeRequested { .. }),
        "{requested:?}"
    );
    for (n, command) in [
        to_pins(&ids, &[false, true, true]),
        to_bookmark(&left, Parent::UseRoot, None),
    ]
    .into_iter()
    .enumerate()
    {
        let (view, _) = header(&store.db).unwrap();
        assert_eq!(
            store
                .execute_at(store.token(), &at(51 + n as u8, command), date())
                .unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(view).unwrap(),
                reason: Rejection::StaleScope,
            }
        );
    }
}

#[test]
fn the_digests_are_frozen_by_an_independent_encoding() {
    // Independent Python hashlib/struct encodings of kinds 30 and 31
    // (`convert_digest.py` of the slice's scratchpad).
    let hex = |request: &Request| -> String {
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let to_pins = at(40, to_pins(&[tab("b1"), tab("b2")], &[false, true]));
    let to_bookmark = at(
        41,
        to_bookmark(&tab("p1"), Parent::Explicit(tab("f")), Some(2)),
    );
    assert_eq!(
        hex(&to_pins),
        "1cecf1a64908e0e8296ebe1c8a397e58f006b06757fd50cac3b45719b3e79611"
    );
    assert_eq!(
        hex(&to_bookmark),
        "381beb641add13287947b8bd7b819ade68295bcdd9857b3f733e4cce7b478bb0"
    );
    // The split flag, the order and the destination are part of them.
    let mut flipped = to_pins.clone();
    let Command::ConvertBookmarksToPins(c) = &mut flipped.command else {
        panic!()
    };
    c.bookmarks[1].split = false;
    assert_ne!(flipped.digest(), to_pins.digest());
    let mut swapped = to_pins.clone();
    let Command::ConvertBookmarksToPins(c) = &mut swapped.command else {
        panic!()
    };
    c.bookmarks.swap(0, 1);
    assert_ne!(swapped.digest(), to_pins.digest());
    let mut rooted = to_bookmark.clone();
    let Command::ConvertPinToBookmark(c) = &mut rooted.command else {
        panic!()
    };
    c.destination.parent = Parent::UseRoot;
    assert_ne!(rooted.digest(), to_bookmark.digest());
}
