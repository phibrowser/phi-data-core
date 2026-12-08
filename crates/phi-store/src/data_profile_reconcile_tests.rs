//! Witnesses of open point 21 (owner decision of 2026-11-19): a store follows
//! the native Profiles of its device (`data_profile_reconcile.rs`). The stores
//! are first-row stores of an empty account (`Empty` and `InitializeAccount`)
//! or, where a gate needs synthetic authority, the shared `Fixture`.
use super::*;
use crate::data::{
    pairing_review::NativeProfile,
    profile_creation as creation,
    profile_reconcile::{Hold, Reconciled, Reconciliation},
    profile_rename as rename,
};
use phi_core::ids::generate_taken_in_profile_guid;
use rusqlite::types::Value;

const OUTSIDE: &str = "Outside";
const CREATED: &str = "Created locally";

fn op(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}
/// A complete native list, as the host answers it.
fn listed(rows: &[(&str, &str)]) -> Vec<NativeProfile> {
    rows.iter()
        .map(|(id, name)| NativeProfile {
            id: profile(id),
            name: (*name).into(),
            device_only: false,
        })
        .collect()
}
const DEFAULT: (&str, &str) = ("Default", "Person 1");
const WORK: (&str, &str) = ("Profile 1", "Work");
const OUTSIDE_ROW: (&str, &str) = (OUTSIDE, "Made outside the core");
const CREATED_ROW: (&str, &str) = (CREATED, "Actual native name");

/// A first-row store with two Profiles, and a second Space owned by
/// `Profile 1` (with its bookmark root folder).
fn two_profiles(store: &mut Store<'_, '_>) -> LocalSpaceId {
    store
        .execute_at(
            store.token(),
            &initialize(
                1,
                vec![native(DEFAULT.0, DEFAULT.1), native(WORK.0, WORK.1)],
                "Default",
                "Bookmarks",
            ),
            date(),
        )
        .unwrap();
    let Outcome::SpaceCreated { id, .. } = run(
        store,
        2,
        Command::CreateSpace(CreateSpace {
            profile: profile(WORK.0),
            name: "Work Space".into(),
            color_hex: "#123456".into(),
            icon_name: "phi:work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    ) else {
        panic!("Space expected")
    };
    id
}
fn revision(store: &Store<'_, '_>) -> i64 {
    header(&store.db).unwrap().0
}
fn availability(store: &Store<'_, '_>, id: &str) -> Option<i64> {
    store
        .db
        .query_row(
            "SELECT availability FROM profiles WHERE local_id=?",
            [id],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}
fn count(store: &Store<'_, '_>, sql: &str) -> i64 {
    store.db.query_row(sql, [], |r| r.get(0)).unwrap()
}
/// The row counts that a reconciliation never changes.
fn counts(store: &Store<'_, '_>) -> Vec<(&'static str, i64)> {
    [
        "spaces",
        "tab_rows",
        "bookmark_roots",
        "url_rules",
        "profile_mappings",
        "space_mappings",
        "entity_cursors",
        "prepared_batches",
        "host_effects",
        "lifecycle_journals",
    ]
    .into_iter()
    .map(|t| (t, count(store, &format!("SELECT count(*) FROM {t}"))))
    .collect()
}
fn pending_deaths(store: &Store<'_, '_>) -> i64 {
    count(
        store,
        "SELECT count(*) FROM entity_cursors WHERE pending_tombstone<>0 OR pending_delete<>0",
    )
}
/// Every row that a Profile owns outside its own row: its Spaces, their tab
/// rows (bookmarks, folders, Pins) and its bookmark roots.
fn owned(store: &Store<'_, '_>, id: &str) -> Vec<Vec<Value>> {
    let mut out = Vec::new();
    for sql in [
        "SELECT * FROM spaces WHERE profile_id=?1 ORDER BY local_id",
        "SELECT * FROM tab_rows WHERE profile_id=?1 ORDER BY local_id",
        "SELECT * FROM bookmark_roots WHERE profile_id=?1 ORDER BY 1,2,3",
    ] {
        let mut q = store.db.prepare(sql).unwrap();
        let n = q.column_count();
        out.extend(
            q.query_map([id], |r| {
                (0..n)
                    .map(|i| r.get::<_, Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .map(Result::unwrap),
        );
    }
    out
}
fn profiles_view(store: &Store<'_, '_>) -> Vec<(String, bool)> {
    match store.read(store.token(), Family::Profiles).unwrap().content {
        Content::Profiles(profiles) => profiles
            .into_iter()
            .map(|p| (p.id.as_str().to_owned(), p.available))
            .collect(),
        other => panic!("{other:?}"),
    }
}
fn space_available(store: &Store<'_, '_>, id: &LocalSpaceId) -> bool {
    strip(store)
        .0
        .into_iter()
        .find(|s| &s.id == id)
        .expect("the Space is in the strip")
        .profile_available
}
fn reconcile(store: &mut Store<'_, '_>, rows: &[(&str, &str)]) -> Reconciliation {
    store
        .reconcile_native_profiles(store.token(), &listed(rows))
        .unwrap()
}
fn ids(list: &[&str]) -> Vec<LocalProfileId> {
    list.iter().map(|id| profile(id)).collect()
}

#[test]
fn reconcile_follows_every_state_of_the_table() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let work_space = two_profiles(&mut store);

    // The list that the rows already follow writes nothing.
    let before = (revision(&store), e.scan());
    assert_eq!(
        reconcile(&mut store, &[DEFAULT, WORK]),
        Reconciliation::Unchanged
    );
    assert_eq!((revision(&store), e.scan()), before);

    // A native Profile that the store does not know is taken in as an
    // ordinary unmapped row: deterministic GUID, no name override, available,
    // and nothing else (no mapping, no cursor, no Space, no bookmark root).
    let counted = counts(&store);
    let at = revision(&store) + 1;
    assert_eq!(
        reconcile(&mut store, &[DEFAULT, WORK, OUTSIDE_ROW]),
        Reconciliation::Changed {
            revision: StoreRevision::new(at).unwrap(),
            changed: Reconciled {
                taken_in: ids(&[OUTSIDE]),
                ..Default::default()
            },
        }
    );
    assert_eq!(revision(&store), at);
    let row: (String, Option<String>, Option<Vec<u8>>, i64, i64) = store
        .db
        .query_row(
            "SELECT guid,display_name,sync_uuid,availability,revision FROM profiles WHERE local_id=?",
            [OUTSIDE],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        (
            generate_taken_in_profile_guid(StoreId::from_bytes(STORE), at, 0),
            None,
            None,
            0,
            at
        )
    );
    assert_eq!(counts(&store), counted);
    assert!(owned(&store, OUTSIDE).is_empty());
    assert_eq!(
        profiles_view(&store),
        [
            ("Default".into(), true),
            (OUTSIDE.into(), true),
            (WORK.0.into(), true)
        ]
    );

    // An available row whose native Profile is not listed is absent: its
    // Space and everything under it stay, the Space shows as unavailable, and
    // no death is pending anywhere.
    let kept = owned(&store, WORK.0);
    assert!(!kept.is_empty());
    assert!(space_available(&store, &work_space));
    let at = revision(&store) + 1;
    assert_eq!(
        reconcile(&mut store, &[DEFAULT, OUTSIDE_ROW]),
        Reconciliation::Changed {
            revision: StoreRevision::new(at).unwrap(),
            changed: Reconciled {
                absent: ids(&[WORK.0]),
                ..Default::default()
            },
        }
    );
    assert_eq!(availability(&store, WORK.0), Some(2));
    assert_eq!(owned(&store, WORK.0), kept);
    assert_eq!(counts(&store), counted);
    assert_eq!(pending_deaths(&store), 0);
    assert!(!space_available(&store, &work_space));
    assert_eq!(
        profiles_view(&store),
        [
            ("Default".into(), true),
            (OUTSIDE.into(), true),
            (WORK.0.into(), false)
        ]
    );
    // An absent row stays absent while it is not listed.
    assert_eq!(
        reconcile(&mut store, &[DEFAULT, OUTSIDE_ROW]),
        Reconciliation::Unchanged
    );

    // Listed again, it is available again with its Space.
    let at = revision(&store) + 1;
    assert_eq!(
        reconcile(&mut store, &[DEFAULT, WORK, OUTSIDE_ROW]),
        Reconciliation::Changed {
            revision: StoreRevision::new(at).unwrap(),
            changed: Reconciled {
                returned: ids(&[WORK.0]),
                ..Default::default()
            },
        }
    );
    assert_eq!(availability(&store, WORK.0), Some(0));
    assert!(space_available(&store, &work_space));
    assert_eq!(owned(&store, WORK.0), kept);

    // A row under a deletion belongs to the deletion flow, listed or not.
    store
        .db
        .execute(
            "UPDATE profiles SET availability=1 WHERE local_id=?",
            [WORK.0],
        )
        .unwrap();
    for rows in [
        &[DEFAULT, WORK, OUTSIDE_ROW][..],
        &[DEFAULT, OUTSIDE_ROW][..],
    ] {
        assert_eq!(reconcile(&mut store, rows), Reconciliation::Unchanged);
        assert_eq!(availability(&store, WORK.0), Some(1));
    }
    store
        .db
        .execute(
            "UPDATE profiles SET availability=0 WHERE local_id=?",
            [WORK.0],
        )
        .unwrap();

    // An invalid list (a duplicate ID) is an error and writes nothing.
    let before = (revision(&store), e.scan());
    assert!(
        store
            .reconcile_native_profiles(
                store.token(),
                &listed(&[DEFAULT, WORK, ("Default", "Again")])
            )
            .is_err()
    );
    assert_eq!((revision(&store), e.scan()), before);
}

#[test]
fn reconcile_writes_one_transaction_that_takes_in_marks_absent_and_returns() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    two_profiles(&mut store);
    assert!(matches!(
        reconcile(&mut store, &[DEFAULT, ("Third", "Three")]),
        Reconciliation::Changed { .. }
    ));
    let sequence = |store: &Store<'_, '_>| header(&store.db).unwrap().1;
    let (v, s) = (revision(&store), sequence(&store));
    // Two take-ins, one absence and one return together.
    let Reconciliation::Changed {
        revision: r,
        changed,
    } = reconcile(
        &mut store,
        &[DEFAULT, WORK, ("Zeta", "Z"), (OUTSIDE, "Outside")],
    )
    else {
        panic!("change expected")
    };
    assert_eq!(
        changed,
        Reconciled {
            taken_in: ids(&[OUTSIDE, "Zeta"]),
            absent: ids(&["Third"]),
            returned: ids(&[WORK.0]),
            released: Vec::new(),
            marked: Vec::new(),
            unmarked: Vec::new(),
            refused: 0,
        }
    );
    assert_eq!(r.get(), v + 1);
    assert_eq!((revision(&store), sequence(&store)), (v + 1, s + 1));
    // The ordinals follow the local ID order of the take-in.
    for (ordinal, id) in [(0, OUTSIDE), (1, "Zeta")] {
        let guid: String = store
            .db
            .query_row("SELECT guid FROM profiles WHERE local_id=?", [id], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            guid,
            generate_taken_in_profile_guid(StoreId::from_bytes(STORE), v + 1, ordinal)
        );
    }
    let changed_rows = count(
        &store,
        &format!("SELECT count(*) FROM profiles WHERE revision={}", v + 1),
    );
    assert_eq!(changed_rows, 4);
}

/// Drives an AddProfile through the check with `rows` as the native list.
fn checked(store: &mut Store<'_, '_>, n: u8, rows: &[(&str, &str)]) -> creation::Operation {
    let creation::Start::Check(q) = store
        .begin_profile_creation(store.token(), op(n), "Work 2".into())
        .unwrap()
    else {
        panic!("new check expected")
    };
    store
        .finish_profile_creation_check(
            q,
            Some(creation::Names {
                native: listed(rows),
                unavailable: false,
            }),
        )
        .unwrap()
        .expect("the check accepts the command")
}
fn issued(store: &mut Store<'_, '_>, n: u8) -> creation::Attempt {
    store.issue_profile_creation(store.token(), op(n)).unwrap()
}
fn created(store: &mut Store<'_, '_>, a: creation::Attempt) -> creation::Operation {
    store
        .finish_profile_creation(
            a,
            creation::Outcome::Created {
                local: profile(CREATED),
                incarnation: [31; 32],
            },
        )
        .unwrap()
}
fn completed(store: &mut Store<'_, '_>, n: u8, rows: &[(&str, &str)]) -> creation::Operation {
    let a = store
        .observe_profile_creation(store.token(), op(n))
        .unwrap();
    store
        .complete_profile_creation(
            a,
            creation::Observation {
                local: profile(CREATED),
                incarnation: [31; 32],
                native: listed(rows),
            },
        )
        .unwrap()
}

#[test]
fn reconcile_never_takes_in_the_profile_of_a_creation_at_created() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    two_profiles(&mut store);
    checked(&mut store, 41, &[DEFAULT, WORK]);
    let a = issued(&mut store, 41);
    assert_eq!(created(&mut store, a).stage, creation::Stage::Created);
    // The creation writes its own row; the reconciliation leaves it out.
    assert_eq!(
        reconcile(&mut store, &[DEFAULT, WORK, CREATED_ROW]),
        Reconciliation::Unchanged
    );
    assert_eq!(availability(&store, CREATED), None);
    let Reconciliation::Changed { changed, .. } =
        reconcile(&mut store, &[DEFAULT, WORK, CREATED_ROW, OUTSIDE_ROW])
    else {
        panic!("change expected")
    };
    assert_eq!(changed.taken_in, ids(&[OUTSIDE]));
    assert_eq!(availability(&store, CREATED), None);
    // The creation completes with its own GUID.
    let done = completed(&mut store, 41, &[DEFAULT, WORK, CREATED_ROW, OUTSIDE_ROW]);
    assert_eq!(done.stage, creation::Stage::Completed);
    let guid: String = store
        .db
        .query_row(
            "SELECT guid FROM profiles WHERE local_id=?",
            [CREATED],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(guid, done.request.guid);
}

/// The hold of a creation that was dispatched without an answer, and the
/// same list after the answer.
#[test]
fn reconcile_is_held_by_a_creation_dispatched_without_an_answer() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    two_profiles(&mut store);
    checked(&mut store, 42, &[DEFAULT, WORK]);
    let a = issued(&mut store, 42);
    let before = (revision(&store), e.scan());
    for rows in [
        &[DEFAULT, WORK, OUTSIDE_ROW][..],
        &[DEFAULT][..],
        &[DEFAULT, WORK, CREATED_ROW][..],
    ] {
        assert_eq!(
            reconcile(&mut store, rows),
            Reconciliation::Held(Hold::Creation)
        );
        assert_eq!((revision(&store), e.scan()), before);
    }
    // The list that the rows follow is Unchanged, held or not.
    assert_eq!(
        reconcile(&mut store, &[DEFAULT, WORK]),
        Reconciliation::Unchanged
    );
    // The answer ends the hold.
    store
        .finish_profile_creation(a, creation::Outcome::NotCreated)
        .unwrap();
    let Reconciliation::Changed { changed, .. } =
        reconcile(&mut store, &[DEFAULT, WORK, OUTSIDE_ROW])
    else {
        panic!("change expected")
    };
    assert_eq!(changed.taken_in, ids(&[OUTSIDE]));
}

/// A pairing that is open holds the Profile set; the completed pairing ends
/// the hold.
#[test]
fn reconcile_is_held_by_an_open_pairing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let private = pairing_completion_tests::prepared(&mut store);
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM lifecycle_journals WHERE kind=7 AND outcome IS NULL"
        ),
        1,
        "the pairing is open"
    );
    let rows = [("Default", "Local"), OUTSIDE_ROW];
    let before = (revision(&store), f.scan());
    assert_eq!(
        reconcile(&mut store, &rows),
        Reconciliation::Held(Hold::Pairing)
    );
    assert_eq!((revision(&store), f.scan()), before);
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    let Reconciliation::Changed { changed, .. } = reconcile(&mut store, &rows) else {
        panic!("change expected")
    };
    assert_eq!(changed.taken_in, ids(&[OUTSIDE]));
    assert_eq!(availability(&store, OUTSIDE), Some(0));
}

/// A pending cleanup holds the Profile set; the completed cleanup ends the
/// hold.
#[test]
fn reconcile_is_held_by_a_pending_cleanup() {
    use crate::data::cleanup::{Mode, Phase};
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _) = sync_tests::paired(&mut store);
    drop(private);
    let cleanup = OperationId::from_bytes([233; 16]);
    let staged = store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            OperationId::from_bytes([191; 16]),
            Mode::Reconfigure,
        )
        .unwrap();
    assert_eq!(staged.phase, Phase::Ready);
    let rows = [("Default", "Local"), OUTSIDE_ROW];
    let before = (revision(&store), f.scan());
    assert_eq!(
        reconcile(&mut store, &rows),
        Reconciliation::Held(Hold::Cleanup)
    );
    assert_eq!((revision(&store), f.scan()), before);
    cleanup_tests::completion_tests::finish_ready_cleanup(&mut store, cleanup);
    let Reconciliation::Changed { changed, .. } = reconcile(&mut store, &rows) else {
        panic!("change expected")
    };
    assert_eq!(changed.taken_in, ids(&[OUTSIDE]));
}

/// (B) AddProfile while a native Profile made outside the core is present.
/// Before open point 21 the check refused with `SyncGate(MappingPaused)`.
#[test]
fn reconcile_lets_add_profile_succeed_beside_an_outside_profile() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    two_profiles(&mut store);
    let prepared = checked(&mut store, 43, &[DEFAULT, WORK, OUTSIDE_ROW]);
    assert_eq!(prepared.stage, creation::Stage::Prepared);
    assert_eq!(availability(&store, OUTSIDE), Some(0));
    let a = issued(&mut store, 43);
    created(&mut store, a);
    let done = completed(&mut store, 43, &[DEFAULT, WORK, OUTSIDE_ROW, CREATED_ROW]);
    assert_eq!(done.stage, creation::Stage::Completed);
    assert_eq!(availability(&store, CREATED), Some(0));
    assert_eq!(
        profiles_view(&store),
        [
            (CREATED.into(), true),
            ("Default".into(), true),
            (OUTSIDE.into(), true),
            (WORK.0.into(), true)
        ]
    );
    // An outside Profile that appears only at the completion is taken in
    // there.
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    two_profiles(&mut store);
    checked(&mut store, 44, &[DEFAULT, WORK]);
    let a = issued(&mut store, 44);
    created(&mut store, a);
    let done = completed(&mut store, 44, &[DEFAULT, WORK, OUTSIDE_ROW, CREATED_ROW]);
    assert_eq!(done.stage, creation::Stage::Completed);
    assert_eq!(availability(&store, OUTSIDE), Some(0));
    assert_eq!(availability(&store, CREATED), Some(0));
}

/// Renames `Default` with `rows` as the native list, through the native
/// receipt.
fn renamed(store: &mut Store<'_, '_>, n: u8, rows: &[(&str, &str)]) -> rename::Operation {
    let rename::Start::Check(q) = store
        .begin_profile_rename(store.token(), op(n), profile("Default"), "Renamed".into())
        .unwrap()
    else {
        panic!("new check expected")
    };
    let observation = rename::Observation {
        local: profile("Default"),
        guid: q.guid().into(),
        incarnation: [42; 32],
        native: listed(rows),
        unavailable: false,
    };
    let prepared = store
        .finish_profile_rename_check_at(q, Some(observation), 100)
        .unwrap()
        .expect("the check accepts the command");
    assert_eq!(prepared.stage, rename::Stage::Prepared);
    let a = store.issue_profile_rename(store.token(), op(n)).unwrap();
    let r = a.request().clone();
    store
        .finish_profile_rename(
            a,
            rename::Outcome::Applied {
                local: r.local,
                guid: r.guid,
                incarnation: r.incarnation,
                name: "Renamed".into(),
            },
        )
        .unwrap()
}

/// (C) A rename while a native Profile made outside the core is present.
/// Before open point 21 the check refused with `SyncGate(MappingPaused)`.
#[test]
fn reconcile_lets_a_rename_succeed_beside_an_outside_profile() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    two_profiles(&mut store);
    let done = renamed(&mut store, 45, &[DEFAULT, WORK, OUTSIDE_ROW]);
    assert_eq!(done.stage, rename::Stage::Applied);
    assert_eq!(availability(&store, OUTSIDE), Some(0));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT count(*) FROM profile_mappings WHERE local_id=?",
                [OUTSIDE],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

/// (D) AddProfile and a rename after a core-known Profile was deleted
/// natively (missing from the list). Before open point 21 both checks
/// refused with `SyncGate(MappingPaused)`.
#[test]
fn reconcile_lets_add_profile_and_a_rename_succeed_after_a_native_deletion() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let work_space = two_profiles(&mut store);
    let kept = owned(&store, WORK.0);
    checked(&mut store, 46, &[DEFAULT]);
    assert_eq!(availability(&store, WORK.0), Some(2));
    let a = issued(&mut store, 46);
    created(&mut store, a);
    let done = completed(&mut store, 46, &[DEFAULT, CREATED_ROW]);
    assert_eq!(done.stage, creation::Stage::Completed);
    let done = renamed(&mut store, 47, &[DEFAULT, CREATED_ROW]);
    assert_eq!(done.stage, rename::Stage::Applied);
    assert_eq!(availability(&store, WORK.0), Some(2));
    assert_eq!(owned(&store, WORK.0), kept);
    assert!(!space_available(&store, &work_space));
    assert_eq!(pending_deaths(&store), 0);

    // The rename alone, on a store whose Profile went missing.
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    two_profiles(&mut store);
    let done = renamed(&mut store, 48, &[DEFAULT]);
    assert_eq!(done.stage, rename::Stage::Applied);
    assert_eq!(availability(&store, WORK.0), Some(2));
}

/// (e) A Profile that comes back: its rows are the rows it had.
#[test]
fn reconcile_brings_back_a_profile_with_its_data_intact() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let work_space = two_profiles(&mut store);
    let kept = owned(&store, WORK.0);
    let guid = |store: &Store<'_, '_>| -> (String, Option<String>) {
        store
            .db
            .query_row(
                "SELECT guid,display_name FROM profiles WHERE local_id=?",
                [WORK.0],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    let identity = guid(&store);
    assert!(matches!(
        reconcile(&mut store, &[DEFAULT]),
        Reconciliation::Changed { .. }
    ));
    assert!(!space_available(&store, &work_space));
    // While it is absent, its Space can still be read and other work goes on.
    run(
        &mut store,
        3,
        Command::EditSpace(EditSpace {
            id: space("default-space"),
            name: Some("Home".into()),
            color_hex: None,
            icon_name: None,
        }),
    );
    let Reconciliation::Changed { changed, .. } = reconcile(&mut store, &[DEFAULT, WORK]) else {
        panic!("change expected")
    };
    assert_eq!(changed.returned, ids(&[WORK.0]));
    assert!(changed.taken_in.is_empty());
    assert_eq!(availability(&store, WORK.0), Some(0));
    assert_eq!(guid(&store), identity, "the same row, not a new one");
    assert_eq!(owned(&store, WORK.0), kept);
    assert!(space_available(&store, &work_space));
    assert_eq!(names(&store), ["Home", "Work Space"]);
}

/// An empty list is never followed (coordinator's decision of 2026-11-19): a
/// device always has a native Profile, and M4's rule that a failed
/// enumeration is never an empty success stands. Nothing is written.
#[test]
fn reconcile_never_follows_an_empty_list() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    two_profiles(&mut store);
    let before = revision(&store);
    assert_eq!(
        reconcile(&mut store, &[]),
        Reconciliation::Held(Hold::EmptyList)
    );
    assert_eq!(revision(&store), before);
    assert_eq!(availability(&store, DEFAULT.0), Some(0));
    assert_eq!(availability(&store, WORK.0), Some(0));
}

/// A non-empty list without `Default` is followed like any other: `Default`
/// is absent. The read model then shows the default Space as a member of
/// the strip, still holding the default role, with `profile_available`
/// false; the app's fallback for that state is M1's (Q6).
#[test]
fn reconcile_follows_a_list_without_default() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let work = two_profiles(&mut store);
    let Reconciliation::Changed { changed, .. } = reconcile(&mut store, &[WORK]) else {
        panic!("a change expected")
    };
    assert_eq!(
        changed,
        Reconciled {
            absent: ids(&["Default"]),
            ..Default::default()
        }
    );
    assert_eq!(availability(&store, DEFAULT.0), Some(2));
    let (spaces, role) = strip(&store);
    assert_eq!(role.as_str(), "default-space", "the role does not move");
    let default = spaces
        .iter()
        .find(|s| s.id.as_str() == "default-space")
        .expect("the default Space stays in the strip");
    assert!(!default.profile_available);
    assert!(space_available(&store, &work));
    assert_eq!(
        profiles_view(&store),
        vec![("Default".into(), false), (WORK.0.into(), true)]
    );
}

/// A store without its first rows takes nothing in (coordinator's decision of
/// 2026-11-19): `InitializeAccount` lists the native Profiles itself and must
/// find the store empty. After the first rows the same list is followed.
#[test]
fn reconcile_waits_for_the_first_rows() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let before = revision(&store);
    assert_eq!(
        reconcile(&mut store, &[DEFAULT, WORK]),
        Reconciliation::Held(Hold::NoFirstRows)
    );
    assert_eq!(revision(&store), before);
    assert_eq!(count(&store, "SELECT count(*) FROM profiles"), 0);
    // The first rows are unaffected.
    two_profiles(&mut store);
    assert_eq!(
        reconcile(&mut store, &[DEFAULT, WORK]),
        Reconciliation::Unchanged
    );
}
