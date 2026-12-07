//! The import of another browser's pinned entries (`ImportPins`) on the Pin
//! fixture: at Space scope the Pin `pin-a` of the Space `work`, at Profile
//! scope the Pin `pin-a` of the Profile `Default`.
#[path = "data_pin_import_legacy_tests.rs"]
mod legacy;
use super::cloning::at;
use super::*;
use phi_core::{
    bookmarks::import::RowFate,
    commands::PlannedIds,
    pins::{
        import::{CopyOwner, ImportPins, ImportedPin, MAX_IMPORTED_PIN_ROWS, SecondPage},
        scope::{ApplyScope, ChangeScope},
    },
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const REFUSED: &str = "https://a/a b";
pub(super) fn serialized(url: &str) -> UrlInput {
    UrlInput::Serialized(url.into())
}
pub(super) fn entry(title: &str, url: &str, second: Option<(&str, &str)>) -> ImportedPin {
    ImportedPin {
        title: title.into(),
        url: serialized(url),
        layout: second.map(|_| "vertical".into()),
        second: second.map(|(title, url)| SecondPage {
            title: title.into(),
            url: serialized(url),
        }),
    }
}
/// A plain entry, a split entry, a refused entry and an entry whose second
/// page is refused.
pub(super) fn entries() -> Vec<ImportedPin> {
    vec![
        entry("A", "https://a.test/", None),
        entry(
            "B",
            "https://b.test/",
            Some(("B second", "https://b-two.test/")),
        ),
        entry("Bad", REFUSED, None),
        entry("C", "https://c.test/", Some(("C second", REFUSED))),
    ]
}
pub(super) fn space(name: Option<&str>) -> Owner {
    Owner::Space {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: name.map_or(SpaceRef::Default, |s| {
            SpaceRef::Space(LocalSpaceId::new(s.into()).unwrap())
        }),
    }
}
pub(super) fn copy_owner(owner: Owner) -> CopyOwner {
    CopyOwner {
        owner,
        scope_generation: Generation::new(4).unwrap(),
        index: None,
    }
}
pub(super) fn import(entries: Vec<ImportedPin>, owners: Vec<Owner>) -> Command {
    Command::ImportPins(ImportPins {
        entries,
        owners: owners.into_iter().map(copy_owner).collect(),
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
    (String, String, i64),
    (String, String, Option<String>, Option<String>),
    (Vec<u8>, i64, i64),
);
/// A Pin: owner kind and ID, index; title, URL, partner, layout; lineage,
/// source and content stamp.
fn shown(db: &Connection, id: &LocalTabId) -> Shown {
    db.query_row(
        &format!(
            "SELECT pin_owner_kind,pin_owner_id,local_index,title,url,split_partner,layout,pin_lineage,{},content_stamp FROM tab_rows WHERE local_id=?",
            ["sour", "ce"].concat()
        ),
        [id.as_str()],
        |r| {
            Ok((
                (r.get::<_, i64>(0)?.to_string(), r.get(1)?, r.get(2)?),
                (r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?),
                (r.get(7)?, r.get(8)?, r.get(9)?),
            ))
        },
    )
    .unwrap()
}
fn open(fixture: &Fixture) -> locking::AccountLock {
    locking::AccountLock::acquire(&fixture.dir).unwrap()
}

#[test]
fn every_owner_gets_one_copy_of_every_kept_entry_under_shared_lineages_in_one_commit() {
    let fixture = fixture(2);
    let mut lock = open(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let request = at(
        40,
        import(entries(), vec![space(None), space(Some("work"))]),
    );
    let ids = planned(&request);
    // Entry-major: A for each owner, B and its second page for each owner,
    // Bad for each owner, C and its second page for each owner.
    assert_eq!(ids.len(), 2 + 4 + 2 + 4);
    let Command::ImportPins(command) = &request.command else {
        panic!()
    };
    assert_eq!(
        command.fates(),
        [
            RowFate::default(),
            RowFate::default(),
            RowFate {
                skipped: true,
                second_pane_dropped: false
            },
            RowFate {
                skipped: false,
                second_pane_dropped: true
            },
        ]
    );
    let (view, sequence) = header(&store.db).unwrap();
    let receipts = count(&store.db, "SELECT count(*) FROM command_receipts");
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    // Written: A, A, B, B2, B, B2, C, C (the skipped entry and the dropped
    // pages not).
    let written: Vec<LocalTabId> = [0, 1, 2, 3, 4, 5, 8, 10]
        .into_iter()
        .map(|i| ids[i].clone())
        .collect();
    assert_eq!(
        outcome,
        Outcome::Created {
            revision: StoreRevision::new(view + 1).unwrap(),
            ids: written.clone(),
        }
    );
    assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    assert_eq!(
        count(&store.db, "SELECT count(*) FROM command_receipts"),
        receipts + 1
    );
    for unused in [6, 7, 9, 11] {
        assert_eq!(
            count(
                &store.db,
                &format!(
                    "SELECT count(*) FROM tab_rows WHERE local_id='{}'",
                    ids[unused].as_str()
                )
            ),
            0
        );
    }
    let stamp = store.control.state().unwrap().high_water;
    let rows: Vec<Shown> = written.iter().map(|id| shown(&store.db, id)).collect();
    let lineage = |n: usize| rows[n].2.0.clone();
    let lineage_of = |ordinal: u64| {
        phi_core::ids::generate_pin_lineage(
            StoreId::from_bytes([2; 16]),
            OperationId::from_bytes([40; 16]),
            ordinal,
        )
        .as_bytes()
        .to_vec()
    };
    // The copies of an entry share its lineage, the second pages another,
    // and every lineage is the one the core mints for the entry and page.
    assert_eq!(
        (0..8).map(lineage).collect::<Vec<_>>(),
        [
            lineage_of(0),
            lineage_of(0),
            lineage_of(2),
            lineage_of(3),
            lineage_of(2),
            lineage_of(3),
            lineage_of(6),
            lineage_of(6)
        ]
    );
    let some = |s: &str| Some(s.to_owned());
    let pin = |owner: &str, index, title: &str, url: &str, partner: Option<&LocalTabId>, layout| {
        (
            ("2".to_owned(), owner.to_owned(), index),
            (
                title.to_owned(),
                url.to_owned(),
                partner.map(|p| p.as_str().to_owned()),
                layout,
            ),
        )
    };
    let places: Vec<_> = rows.iter().map(|r| (r.0.clone(), r.1.clone())).collect();
    // Appended to each owner's Pins, in entry order: the default Space had
    // none, `work` had `pin-a`.
    assert_eq!(
        places,
        [
            pin("default-space", 0, "A", "https://a.test/", None, None),
            pin("work", 1, "A", "https://a.test/", None, None),
            pin(
                "default-space",
                1,
                "B",
                "https://b.test/",
                Some(&written[3]),
                some("vertical")
            ),
            pin(
                "default-space",
                2,
                "B second",
                "https://b-two.test/",
                Some(&written[2]),
                some("vertical")
            ),
            pin(
                "work",
                2,
                "B",
                "https://b.test/",
                Some(&written[5]),
                some("vertical")
            ),
            pin(
                "work",
                3,
                "B second",
                "https://b-two.test/",
                Some(&written[4]),
                some("vertical")
            ),
            pin("default-space", 3, "C", "https://c.test/", None, None),
            pin("work", 4, "C", "https://c.test/", None, None),
        ]
    );
    assert!(rows.iter().all(|r| r.2.1 == 0 && r.2.2 == stamp));
    // The receipt answers again, also after a new mount, writing nothing.
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    drop(store);
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let before = header(&store.db).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(header(&store.db).unwrap(), before);
}

#[test]
fn at_profile_scope_one_listed_owner_gets_one_copy() {
    let fixture = fixture(1);
    let mut lock = open(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let owner = Owner::Profile(LocalProfileId::new("Default".into()).unwrap());
    let request = at(41, import(entries(), vec![owner]));
    let ids = planned(&request);
    assert_eq!(ids.len(), 6);
    let Outcome::Created { ids: written, .. } =
        store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    assert_eq!(written.len(), 4);
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1"
        ),
        5
    );
}

#[test]
fn a_command_whose_every_entry_is_skipped_is_one_receipt_and_changes_nothing() {
    let fixture = fixture(2);
    let mut lock = open(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let request = at(
        42,
        import(
            vec![entry(
                "Bad",
                REFUSED,
                Some(("Second", "https://fine.test/")),
            )],
            vec![space(None), space(Some("work"))],
        ),
    );
    let (view, sequence) = header(&store.db).unwrap();
    let clock = store.control.state().unwrap().high_water;
    let rows = count(&store.db, "SELECT count(*) FROM tab_rows");
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(
        outcome,
        Outcome::Unchanged(StoreRevision::new(view).unwrap())
    );
    assert_eq!(header(&store.db).unwrap(), (view, sequence + 1));
    assert_eq!(count(&store.db, "SELECT count(*) FROM tab_rows"), rows);
    assert_eq!(store.control.state().unwrap().high_water, clock);
    drop(store);
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
}

#[test]
fn every_stage_rolls_back_the_complete_data_snapshot() {
    use Failure::*;
    for point in [
        Reservation,
        PinRow(0),
        PinLink(1),
        PinIntent(0),
        ImportPinsOwner(0),
        ImportPinsOwner(1),
        Intent,
        Sequence,
        Receipt,
    ] {
        let fixture = fixture(2);
        let before = fixture.scan().digest();
        let mut lock = open(&fixture);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let mut command = import(entries(), vec![space(None), space(Some("work"))]);
        // At the front of `work`, so that `pin-a` moves.
        if let Command::ImportPins(c) = &mut command {
            c.owners[1].index = Some(0);
        }
        let request = at(43, command);
        store.failure = Some(point);
        assert_eq!(
            store.execute_at(store.token(), &request, date()),
            Err(Error::Storage(None)),
            "{point:?}"
        );
        drop(store);
        assert_eq!(fixture.scan().digest(), before, "{point:?}");
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Created { .. }
        ));
    }
}

type Change = Box<dyn Fn(&mut ImportPins, &mut Store<'_, '_>)>;

#[test]
fn whatever_create_pins_refuses_refuses_the_command() {
    // (name, reason, shared with `CreatePins`, change)
    let cases: Vec<(&str, Rejection, bool, Change)> = vec![
        (
            "no entry",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.entries.clear()),
        ),
        (
            "no owner",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.owners.clear()),
        ),
        (
            "over the bound",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| {
                c.entries = vec![entry("A", "https://a.test/", None); MAX_IMPORTED_PIN_ROWS / 4 + 1]
            }),
        ),
        (
            "a layout without a second page",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| c.entries[0].layout = Some("vertical".into())),
        ),
        (
            "an owner twice",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| {
                let first = c.owners[0].clone();
                c.owners.push(first);
            }),
        ),
        (
            "owners of two scopes",
            Rejection::InvalidState,
            false,
            Box::new(|c, _| {
                c.owners.push(copy_owner(Owner::Profile(
                    LocalProfileId::new("Default".into()).unwrap(),
                )))
            }),
        ),
        (
            "a taken ID",
            Rejection::InvalidState,
            false,
            Box::new(|c, store| {
                let id = phi_core::ids::generate_local_tab_id(
                    StoreId::from_bytes([2; 16]),
                    OperationId::from_bytes([50; 16]),
                    c.row_ordinal(2, 1, false),
                );
                let columns: Vec<String> = store
                    .db
                    .prepare("SELECT name FROM pragma_table_info('tab_rows')")
                    .unwrap()
                    .query_map([], |r| r.get(0))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                let values: Vec<&str> = columns
                    .iter()
                    .map(|c| match c.as_str() {
                        "local_id" => "?1",
                        "local_index" => "99",
                        "sync_uuid" => "NULL",
                        name => name,
                    })
                    .collect();
                store
                    .db
                    .execute(
                        &format!(
                            "INSERT INTO tab_rows({}) SELECT {} FROM tab_rows WHERE local_id='a'",
                            columns.join(","),
                            values.join(",")
                        ),
                        [id.as_str()],
                    )
                    .unwrap();
            }),
        ),
        (
            "a stale scope generation",
            Rejection::StaleScope,
            true,
            Box::new(|c, _| c.owners[1].scope_generation = Generation::new(3).unwrap()),
        ),
        (
            "owners of another scope",
            Rejection::WrongOwner,
            true,
            Box::new(|c, _| {
                c.owners = vec![copy_owner(Owner::Profile(
                    LocalProfileId::new("Default".into()).unwrap(),
                ))]
            }),
        ),
        (
            "an unavailable owner",
            Rejection::UnavailableOwner,
            true,
            Box::new(|_, store| {
                store
                    .db
                    .execute(
                        "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                        [],
                    )
                    .unwrap();
            }),
        ),
        (
            "a pending scope choice",
            Rejection::StaleScope,
            true,
            Box::new(|_, store| {
                let request = Request {
                    operation: OperationId::from_bytes([62; 16]),
                    store: StoreId::from_bytes([2; 16]),
                    expected_revision: None,
                    command: Command::ChangePinScope(ChangeScope {
                        source: Scope::Space,
                        target: Scope::Profile,
                        generation: Generation::new(4).unwrap(),
                        preferred_profile: None,
                        preferred_space: None,
                    }),
                };
                assert!(matches!(
                    store.execute_at(store.token(), &request, date()).unwrap(),
                    Outcome::PinScopeRequested { .. }
                ));
            }),
        ),
    ];
    for (name, reason, shared, change) in cases {
        for single in [false, true] {
            if single && !shared {
                continue;
            }
            let fixture = fixture(2);
            let mut lock = open(&fixture);
            let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
            let mut store = Store::open(&mut control, &fixture.path).unwrap();
            let Command::ImportPins(mut command) =
                import(entries(), vec![space(None), space(Some("work"))])
            else {
                panic!()
            };
            change(&mut command, &mut store);
            if single {
                // The owner that the change concerns, as `CreatePins`.
                let owner = command.owners.last().unwrap();
                let outcome = store
                    .execute_at(
                        store.token(),
                        &at(
                            51,
                            Command::CreatePins(phi_core::pins::Create {
                                owner: owner.owner.clone(),
                                scope_generation: owner.scope_generation,
                                entries: vec![phi_core::pins::NewPin {
                                    panes: Vec::new(),
                                    title: "A".into(),
                                    url: serialized("https://a.test/"),
                                    partner: None,
                                    layout: None,
                                }],
                                index: None,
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
                .execute_at(store.token(), &at(50, Command::ImportPins(command)), date())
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

/// The Space-scope fixture with a second Space of the Profile. A widening
/// from Space scope of Pins of the default Space is refused in this fixture
/// whatever their origin, so the witnesses of the widening use two Spaces.
fn two_spaces() -> Fixture {
    let fixture = fixture(2);
    fixture.connection().execute("INSERT INTO spaces SELECT 'second-space',profile_id,'Second',color_hex,icon_name,1,1,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
    fixture
}
/// Widens the actual scope from Space to Profile with the existing commands.
fn widen(store: &mut Store<'_, '_>, operation: u8) -> Option<Rejection> {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: state.actual,
            target: Scope::Profile,
            generation: state.generation,
            preferred_profile: None,
            preferred_space: None,
        }),
    };
    let result = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(
        matches!(result, Outcome::PinScopeRequested { .. }),
        "{result:?}"
    );
    let apply = Request {
        operation: OperationId::from_bytes([operation + 1; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::ApplyPinScope(ApplyScope {
            transition: choice.operation,
            desired_revision: result.revision(),
        }),
    };
    match store.execute_at(store.token(), &apply, date()).unwrap() {
        Outcome::Changed(_) => None,
        Outcome::Rejected { reason, .. } => Some(reason),
        other => panic!("{other:?}"),
    }
}
/// The Profile's shown Pins after a widening: title, URL and partner title.
fn profile_pins(db: &Connection) -> BTreeMap<(String, String), usize> {
    let rows: Vec<(String, String, Option<String>)> = db
        .prepare("SELECT title,url,split_partner FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind=1")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut out = BTreeMap::new();
    for (title, url, _) in rows {
        *out.entry((title, url)).or_insert(0) += 1;
    }
    out
}

#[test]
fn widening_the_scope_collapses_the_copies_of_an_entry_and_not_those_of_separate_creations() {
    for imported in [true, false] {
        let fixture = two_spaces();
        fixture.connection().execute("INSERT INTO spaces SELECT 'third-space',profile_id,'Third',color_hex,icon_name,2,2,created_at,updated_at,0,0 FROM spaces WHERE local_id='work'",[]).unwrap();
        let mut lock = open(&fixture);
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        // Two Spaces that hold no Pin, as the Migration's new Spaces.
        let owners = vec![space(Some("second-space")), space(Some("third-space"))];
        if imported {
            let request = at(44, import(entries(), owners.clone()));
            assert!(matches!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                Outcome::Created { .. }
            ));
        } else {
            // One `CreatePins` for each owner, with the kept entries.
            let Command::ImportPins(command) = import(entries(), owners) else {
                panic!()
            };
            for (n, copies) in command.creates().into_iter().enumerate() {
                assert!(matches!(
                    store
                        .execute_at(
                            store.token(),
                            &at(44 + n as u8, Command::CreatePins(copies.create)),
                            date()
                        )
                        .unwrap(),
                    Outcome::Created { .. }
                ));
            }
        }
        let lineages: BTreeSet<Vec<u8>> = store
            .db
            .prepare("SELECT pin_lineage FROM tab_rows WHERE row_kind=3 AND local_id<>'pin-a'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(lineages.len(), if imported { 4 } else { 8 });
        assert_eq!(widen(&mut store, 70), None);
        let shown = profile_pins(&store.db);
        let copies = if imported { 1 } else { 2 };
        let key = |t: &str, u: &str| (t.to_owned(), u.to_owned());
        assert_eq!(
            shown,
            [
                (key("A", "https://a.test/"), copies),
                (key("B", "https://b.test/"), copies),
                (key("B second", "https://b-two.test/"), copies),
                (key("C", "https://c.test/"), copies),
                (key("é", "https://pin.test/"), 1),
            ]
            .into_iter()
            .collect(),
            "imported {imported}"
        );
        // The collapsed split pair stays one linked pair.
        if imported {
            let (b, partner): (String, String) = store
                .db
                .query_row(
                    "SELECT local_id,split_partner FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind=1 AND title='B'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            let (title, back): (String, String) = store
                .db
                .query_row(
                    "SELECT title,split_partner FROM tab_rows WHERE local_id=?",
                    [&partner],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!((title.as_str(), back), ("B second", b));
        }
    }
}

#[test]
fn copies_at_different_places_merge_on_the_widening_as_the_legacy_client_does() {
    let fixture = two_spaces();
    let mut lock = open(&fixture);
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    // `work` holds `pin-a`, the second Space nothing: the copies of an entry
    // get different indexes and ranks.
    let request = at(
        44,
        import(
            vec![entry("A", "https://a.test/", None)],
            vec![space(Some("work")), space(Some("second-space"))],
        ),
    );
    assert!(matches!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Created { .. }
    ));
    let rows = count(&store.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3");
    // Slice 4b (kind-31 v23): old, the conversion refused the lossy collapse
    // and the choice waited; new, place is device data, so the copies merge
    // into one Pin at the representative's place, as the legacy client does.
    assert_eq!(widen(&mut store, 70), None);
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(state.actual, Scope::Profile);
    assert!(state.pending.is_none());
    assert_eq!(
        count(
            &store.db,
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND title='A'"
        ),
        1
    );
    assert!(count(&store.db, "SELECT count(*) FROM tab_rows WHERE row_kind=3") > rows);
}

#[test]
fn the_digest_is_frozen_by_an_independent_encoding() {
    // Independent Python hashlib/struct encoding of kind 34
    // (`import_pins_digest.py` of the slice's scratchpad).
    let mut command = import(
        vec![
            entry("A", "https://a.test/", None),
            entry("B", "https://b.test/", Some(("B2", "https://b2.test/"))),
        ],
        vec![space(None), space(Some("work"))],
    );
    if let Command::ImportPins(c) = &mut command {
        c.owners[1].index = Some(3);
        c.entries[0].url = UrlInput::UserText("a.test".into());
    }
    let request = at(45, command);
    let hex: String = request
        .digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        hex,
        "936c806c88d87d44ca4134dd0b96b2cbc76995454037586b6b11d8d9adc2bb18"
    );
    let Command::ImportPins(base) = &request.command else {
        panic!()
    };
    let changed = |change: &dyn Fn(&mut ImportPins)| {
        let mut c = base.clone();
        change(&mut c);
        Request {
            command: Command::ImportPins(c),
            ..request.clone()
        }
        .digest()
    };
    for change in [
        &(|c: &mut ImportPins| c.owners.swap(0, 1)) as &dyn Fn(&mut ImportPins),
        &|c| c.entries[1].layout = None,
        &|c| c.owners[1].index = None,
    ] {
        assert_ne!(changed(change), request.digest());
    }
}
