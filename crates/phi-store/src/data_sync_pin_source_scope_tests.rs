//! Hold-rule witnesses (owner decision 2026-10-30): while a scope choice is
//! pending, every incoming Pin input stays raw and nothing Pin-related is
//! interpreted until the device's own Apply or Cancel restores a stable scope.
use super::initial::scope_request;
use super::*;
use crate::data::pin_scope::follower::{Dependency, Progress, Trigger};
#[path = "data_sync_pin_source_scope_exit_tests.rs"]
mod exit_tests;

type Image = Vec<Vec<rusqlite::types::Value>>;

fn image(db: &Connection, sql: &str) -> Image {
    let mut q = db.prepare(sql).unwrap();
    let width = q.column_count();
    q.query_map([], |r| (0..width).map(|i| r.get(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
/// Every Pin-visible durable cell a hold must leave untouched.
fn pin_state(store: &Store<'_, '_>) -> (Image, Image, Option<crate::data::pin_scope::State>) {
    (
        image(
            &store.db,
            "SELECT * FROM entity_cursors WHERE kind=4 ORDER BY identity",
        ),
        image(
            &store.db,
            "SELECT * FROM tab_rows WHERE row_kind=3 ORDER BY local_id",
        ),
        store.inspect_pin_scope(store.token()).unwrap(),
    )
}
/// The raw ledger: arrivals and unmatched deaths, including original envelopes.
fn ledger(store: &Store<'_, '_>) -> (Image, Image) {
    (
        image(
            &store.db,
            "SELECT * FROM unreadable_arrivals ORDER BY tag_hash,server_version",
        ),
        image(&store.db, "SELECT * FROM unmatched_tombstones"),
    )
}
fn held_pin(store: &Store<'_, '_>, version: i64) -> bool {
    store.db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0 AND server_version=?)",[version],|r|r.get(0)).unwrap()
}
fn titled(store: &Store<'_, '_>, title: &str) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND title=?",
            [title],
            |r| r.get(0),
        )
        .unwrap()
}
fn space_cursors(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row(
            "SELECT count(*) FROM entity_cursors WHERE kind=2",
            [],
            |r| r.get(0),
        )
        .unwrap()
}
fn changed(id: &str, partner: &str, title: &str) -> Vec<u8> {
    let mut e = PhiEntity::decode(&pin(id, partner, "V", 200)).unwrap();
    let Some(EntityKind::PinTab(p)) = &mut e.kind else {
        panic!()
    };
    p.title = Some(phi_core::wire::SettingValue::string(title, 200));
    e.encode()
}
fn other_space() -> Vec<u8> {
    let mut e = PhiEntity::decode(&super::super::orphan_tests::space()).unwrap();
    let Some(EntityKind::Space(s)) = &mut e.kind else {
        panic!()
    };
    s.space_uuid = "same-page-space".into();
    e.encode()
}
fn setting(scope: &str, stamp: i64) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Setting(phi_core::wire::SettingEntity {
            values: [(
                "PhiPinnedTabScope".into(),
                phi_core::wire::SettingValue::string(scope, stamp),
            )]
            .into(),
            unknown: vec![],
        })),
        unknown: vec![],
    }
    .encode()
}
fn cancel(store: &mut Store<'_, '_>) {
    let pending = store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    cancel_scope(store, &pending);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Input {
    Update,
    PairUpdate,
    Death,
    SurvivedDeath,
}

/// Claimed source-scope input arrives while a local choice is pending. The page
/// commits other kinds and its marker, but Pin rows, cursors, scope and Apply
/// state stay unchanged; the raw ledger survives reopen. Cancel then releases
/// the input to the ordinary stable-scope page owner.
#[test]
fn pending_scope_holds_claimed_pin_input_raw_until_cancel_releases_it() {
    for input in [
        Input::Update,
        Input::PairUpdate,
        Input::Death,
        Input::SurvivedDeath,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let pair = input == Input::PairUpdate;
        let partner = if pair { "source-b" } else { "" };
        let mut entries = vec![arrival(1, &pin("source-a", partner, "V", 100))];
        if pair {
            entries.push(arrival(1, &pin("source-b", "source-a", "W", 100)));
        }
        let h = drain(&mut store, &private, &proof, &entries);
        claim_tests::settle_empty(&mut store, &h, &private);
        if input == Input::SurvivedDeath {
            edit(&mut store, "source-a", 205);
        }
        let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        let before = pin_state(&store);
        let spaces = space_cursors(&store);
        let pin_entry = match input {
            Input::Update | Input::PairUpdate => arrival(
                2,
                &changed("source-a", partner, "received during pending scope"),
            ),
            Input::Death | Input::SurvivedDeath => deletion_tests::death("source-a", 2),
        };
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"held-during-choice",
                false,
                &[pin_entry, arrival(1, &other_space())],
            ),
        )
        .unwrap();
        // Hold: no Pin cell moved; the other kind and the marker committed.
        assert_eq!(pin_state(&store), before, "{input:?}");
        assert_eq!(space_cursors(&store), spaces + 1, "{input:?}");
        assert_eq!(
            store.sync_state(store.token()).unwrap().unwrap().marker,
            Some(b"held-during-choice".to_vec())
        );
        match input {
            Input::Update | Input::PairUpdate => assert!(held_pin(&store, 2), "{input:?}"),
            Input::Death | Input::SurvivedDeath => assert!(
                store.db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE server_version=2 AND reason=5)",[],|r|r.get::<_,bool>(0)).unwrap(),
                "{input:?}"
            ),
        }
        // New Pin publication stays fenced while the choice is pending.
        assert!(matches!(
            store
                .prepare_sync_next(
                    store.token(),
                    &h,
                    OperationId::from_bytes([215; 16]),
                    &private
                )
                .unwrap(),
            Preparation::Blocked(_)
        ));
        let held = ledger(&store);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            ledger(&store),
            held,
            "{input:?}: held ledger survives reopen"
        );
        assert_eq!(pin_state(&store), before);
        // Apply via the follower consumes held updates and first lands held
        // deaths of claimed sources (see the `held_claimed_source_*`
        // witnesses). This witness covers Cancel, so it never wakes the
        // follower. A direct Apply request does not land the held death: it
        // is rejected and changes no Pin cell.
        if matches!(input, Input::Death | Input::SurvivedDeath) {
            assert!(matches!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                Outcome::Rejected { .. }
            ));
            assert_eq!(ledger(&store), held);
            assert_eq!(pin_state(&store), before);
        }
        // Cancel restores the stable scope; the next ordinary page replays the
        // held ledger under the stable-scope landing policy.
        let proof = fresh(&mut store, &private);
        cancel(&mut store);
        land(&mut store, &private, &proof, b"after-cancel", &[]);
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, phi_core::pins::Scope::App);
        assert!(state.pending.is_none());
        match input {
            Input::Update | Input::PairUpdate => {
                assert!(!held_pin(&store, 2), "{input:?}");
                assert_eq!(titled(&store, "received during pending scope"), 1);
                assert!(store.db.query_row("SELECT server_version=2 AND server_payload=? FROM entity_cursors WHERE kind=4 AND identity=?",params![changed("source-a", partner, "received during pending scope"),key("source-a")],|r|r.get::<_,bool>(0)).unwrap());
            }
            Input::Death | Input::SurvivedDeath => {
                assert!(store.db.query_row("SELECT deleted_at_ms IS NOT NULL AND server_version=2 FROM entity_cursors WHERE kind=4 AND identity=?",[key("source-a")],|r|r.get::<_,bool>(0)).unwrap());
                assert_eq!(
                    store
                        .db
                        .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                            r.get::<_, i64>(0)
                        })
                        .unwrap(),
                    i64::from(input == Input::SurvivedDeath),
                    "{input:?}"
                );
            }
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Held {
    Update,
    PairUpdate,
    /// Two held versions of one tuple: the newest wins, the older is superseded.
    Versions,
    /// An unpublished local edit merges with the held update by the ordinary rule.
    LocalEdit,
}
/// Claimed source Pins, an optional local edit, and the entries to hold.
fn held_setup(
    store: &mut Store<'_, '_>,
    held: Held,
) -> (DevicePrivateKey, DeviceAuthorization, Vec<Vec<u8>>) {
    let (private, proof) = paired(store);
    app_scope(store);
    let pair = held == Held::PairUpdate;
    let partner = if pair { "source-b" } else { "" };
    let mut entries = vec![arrival(1, &pin("source-a", partner, "V", 100))];
    if pair {
        entries.push(arrival(1, &pin("source-b", "source-a", "W", 100)));
    }
    let h = drain(store, &private, &proof, &entries);
    claim_tests::settle_empty(store, &h, &private);
    if held == Held::LocalEdit {
        edit(store, "source-a", 205);
    }
    let mut held_entries = vec![arrival(2, &changed("source-a", partner, "held update"))];
    if held == Held::Versions {
        held_entries.push(arrival(
            3,
            &changed("source-a", partner, "newest held update"),
        ));
    }
    (private, proof, held_entries)
}
/// The App source row title and its exact cursor association/merge cells.
type SourceState = (String, Image);
fn source_state(store: &Store<'_, '_>) -> SourceState {
    let title = store
        .db
        .query_row(
            "SELECT title FROM tab_rows WHERE row_kind=3 AND local_id=?",
            [local(&store.db, "source-a")],
            |r| r.get(0),
        )
        .unwrap();
    let mut q = store.db.prepare("SELECT server_version,server_payload,reconciled_payload,pending_outbound,local_claim FROM entity_cursors WHERE kind=4 AND identity=?").unwrap();
    let cursor = q
        .query_map([key("source-a")], |r| (0..5).map(|i| r.get(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    (title, cursor)
}
/// Only source-a receives versions above 1 in these witnesses.
fn source_disposition(store: &Store<'_, '_>, version: i64) -> (i64, Option<i64>) {
    store.db.query_row("SELECT disposition,resolved_by_version FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND server_version=?",[version],|r|Ok((r.get(0)?,r.get(1)?))).unwrap()
}

/// Owner decision 2026-10-30: Apply consumes held updates of claimed source
/// Pins inside the conversion transaction. The newest held version merges into
/// the source under the ordinary stable-scope rule (exactly the result a stable
/// page reaches), then the merged source converts. Older versions are
/// superseded, the consumed disposition is recorded, and reopen plus exact
/// retry are stable.
#[test]
fn held_claimed_source_pin_input_permits_apply_then_lands_or_parks_without_loss() {
    for held in [
        Held::Update,
        Held::PairUpdate,
        Held::Versions,
        Held::LocalEdit,
    ] {
        // Reference: the same input landed on a stable App scope.
        let reference = {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof, entries) = held_setup(&mut store, held);
            land(&mut store, &private, &proof, b"stable", &entries);
            source_state(&store)
        };
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, entries) = held_setup(&mut store, held);
        let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        let before = pin_state(&store);
        land(&mut store, &private, &proof, b"held", &entries);
        assert_eq!(pin_state(&store), before, "{held:?}: held while pending");
        let newest = if held == Held::Versions { 3 } else { 2 };
        assert!(held_pin(&store, newest), "{held:?}");
        let result = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(
            matches!(result, Outcome::Changed(_)),
            "{held:?}: {result:?}"
        );
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, phi_core::pins::Scope::Profile, "{held:?}");
        assert!(state.pending.is_none());
        // The App source backup carries exactly the stable-scope merge result.
        assert_eq!(source_state(&store), reference, "{held:?}");
        let title = reference.0.clone();
        if held != Held::LocalEdit {
            let expected = if held == Held::Versions {
                "newest held update"
            } else {
                "held update"
            };
            assert_eq!(title, expected, "{held:?}");
        }
        // The converted Profile row and its App backup carry the merged content.
        assert_eq!(titled(&store, &title), 2, "{held:?}");
        assert_eq!(source_disposition(&store, newest).0, 10, "{held:?}");
        if held == Held::Versions {
            assert_eq!(source_disposition(&store, 2), (4, Some(3)));
        }
        assert!(!held_pin(&store, 2) && !held_pin(&store, 3), "{held:?}");
        // Exact retry returns the saved outcome; a later page changes no row.
        let rows = pin_state(&store).1;
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"after-apply", &[]);
        assert_eq!(pin_state(&store).1, rows, "{held:?}");
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            result
        );
        assert_eq!(source_state(&store), reference, "{held:?}");
    }
}

/// Every write boundary of the consuming Apply leaves the previous image; the
/// retry then completes with the newest held update applied.
#[test]
fn held_claimed_source_update_apply_failures_leave_the_previous_image() {
    for failure in (0..=8).map(Failure::PinScope).chain([
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::PinScopeJournal,
        Failure::Commit,
    ]) {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof, entries) = held_setup(&mut store, Held::Versions);
        let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        land(&mut store, &private, &proof, b"held", &entries);
        let before = f.scan();
        let pins = (pin_state(&store), ledger(&store));
        store.failure = Some(failure);
        assert!(
            store.execute_at(store.token(), &apply, date()).is_err(),
            "{failure:?}"
        );
        drop(store);
        if failure != Failure::Commit {
            assert_eq!(f.scan().digest(), before.digest(), "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure != Failure::Commit {
            assert_eq!((pin_state(&store), ledger(&store)), pins, "{failure:?}");
        }
        let done = store.execute_at(store.token(), &apply, date()).unwrap();
        assert!(matches!(done, Outcome::Changed(_)), "{failure:?}: {done:?}");
        assert_eq!(titled(&store, "newest held update"), 2, "{failure:?}");
        assert!(!held_pin(&store, 3), "{failure:?}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// A claimed source Pin and a held remote death of it, optionally with an
/// unpublished local edit that makes the row survive the death.
fn held_death_setup(
    store: &mut Store<'_, '_>,
    survived: bool,
) -> (DevicePrivateKey, DeviceAuthorization, Request) {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(
        store,
        &private,
        &proof,
        &[arrival(1, &pin("source-a", "", "V", 100))],
    );
    claim_tests::settle_empty(store, &h, &private);
    if survived {
        edit(store, "source-a", 205);
    }
    let apply = scope_request(store, phi_core::pins::Scope::Profile, 242);
    land(
        store,
        &private,
        &proof,
        b"held",
        &[deletion_tests::death("source-a", 2)],
    );
    (private, proof, apply)
}
fn pin_rows(store: &Store<'_, '_>) -> i64 {
    store
        .db
        .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
            r.get(0)
        })
        .unwrap()
}
/// Source revival before Apply (review R-g2-1c, E2): publish the survivor's
/// owed revival in the still-actual scope and ACK it at the next version.
pub(super) fn publish_owed_revival(store: &mut Store<'_, '_>, private: &DevicePrivateKey) {
    let proof = fresh(store, private);
    // An empty page opens the round; nothing else is re-delivered.
    let h = begin(store, private, &proof);
    finish(store, &h, private, &page(b"revival", false, &[])).unwrap();
    let (a, j) = issue(store, &h, private, 230);
    let entries = &j.artifact.record().entries;
    assert_eq!(entries.len(), 1, "exactly the owed revival publishes");
    assert!(!entries[0].snapshot.deleted);
    assert_eq!(entries[0].snapshot.base_server_version, 2);
    complete(store, a, &j, 3, 1).unwrap();
}
/// The death's cursor and raw-ledger cells, as the stable-scope page writes them.
fn death_state(store: &Store<'_, '_>) -> (Image, Image) {
    (
        image(
            &store.db,
            "SELECT server_id,server_version,server_payload IS NULL,deleted_at_ms IS NOT NULL,local_claim IS NOT NULL,pending_outbound IS NOT NULL FROM entity_cursors WHERE kind=4 ORDER BY identity",
        ),
        image(
            &store.db,
            "SELECT tag_hash,server_version,reason,disposition,resolved_by_version FROM unreadable_arrivals WHERE inferred_kind=4 OR reason=5 ORDER BY tag_hash,server_version",
        ),
    )
}

/// Owner decision 2026-10-31: immediately before Apply, the follower lands a
/// held death of a claimed source through the ordinary stable-scope death
/// transaction (the one bounded exception to the hold), then applies. Without
/// a survivor the Pin is absent after Apply; with an unpublished local edit the
/// survivor rule keeps it and the survivor converts. The death cells equal what
/// a stable-scope page writes for the same input; reopen and retry are stable.
///
/// Expectation change (review R-g2-1c, E2, source revival before Apply,
/// 2026-11-04): the survivor's death landing leaves the death association plus
/// `pending_outbound`, an owed revival. The first Wake therefore waits on
/// `UnsentRequest` instead of applying (formerly Apply on the first Wake); the
/// revival publishes in the still-actual scope and, after its ACK, the next
/// Wake applies. Without a survivor nothing is owed and the first Wake
/// applies as before.
#[test]
fn held_claimed_source_pin_death_permits_apply_and_honours_the_survivor_rule() {
    for survived in [false, true] {
        let reference = {
            let f = Fixture::new();
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            let (private, proof) = paired(&mut store);
            app_scope(&mut store);
            let h = drain(
                &mut store,
                &private,
                &proof,
                &[arrival(1, &pin("source-a", "", "V", 100))],
            );
            claim_tests::settle_empty(&mut store, &h, &private);
            if survived {
                edit(&mut store, "source-a", 205);
            }
            land(
                &mut store,
                &private,
                &proof,
                b"stable",
                &[deletion_tests::death("source-a", 2)],
            );
            (death_state(&store), pin_rows(&store))
        };
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, _proof, apply) = held_death_setup(&mut store, survived);
        assert_eq!(pin_rows(&store), 1, "{survived}: held, not landed");
        let mut progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        if survived {
            let Progress::Waiting(w) = &progress else {
                panic!("{survived}: {progress:?}")
            };
            assert_eq!(w.dependencies, vec![Dependency::UnsentRequest]);
            // The death landed exactly as on a stable page; the choice waits.
            assert_eq!(death_state(&store), reference.0, "{survived}");
            assert!(
                store
                    .inspect_pin_scope(store.token())
                    .unwrap()
                    .unwrap()
                    .pending
                    .is_some()
            );
            publish_owed_revival(&mut store, &private);
            progress = store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap();
        }
        let Progress::Applied { operation, .. } = progress else {
            panic!("{survived}: {progress:?}")
        };
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, phi_core::pins::Scope::Profile, "{survived}");
        assert!(state.pending.is_none());
        if survived {
            // The App backup holds the revival at version 3, nothing owed.
            assert!(store.db.query_row("SELECT server_version=3 AND server_payload IS NOT NULL AND pending_outbound IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[key("source-a")],|r|r.get::<_,bool>(0)).unwrap());
        } else {
            // The death landed exactly as on a stable page.
            assert_eq!(death_state(&store), reference.0, "{survived}");
        }
        assert_eq!(reference.1, i64::from(survived), "{survived}");
        // Without a survivor the Pin is absent; a survivor converts (App
        // backup plus Profile copy).
        assert_eq!(pin_rows(&store), 2 * reference.1, "{survived}");
        // Retry is stable: the follower is settled and the user's Apply
        // request is now stale.
        assert_eq!(
            store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Stable
        );
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Rejected { .. }
        ));
        let rows = pin_state(&store).1;
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"after-apply", &[]);
        assert_eq!(pin_state(&store).1, rows, "{survived}");
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(pin_rows(&store), 2 * reference.1, "{survived}");
        let _ = operation;
    }
}

/// Faults in the death transaction leave the previous held image; faults in the
/// following Apply leave the landed death and the still-pending choice (a legal
/// state, as if the death had landed before the choice). Either way the next
/// follower wake completes.
#[test]
fn held_source_death_and_apply_failures_leave_a_legal_image() {
    for failure in (0..=3).map(Failure::SyncPin).chain([
        Failure::Row,
        Failure::Sequence,
        Failure::Commit,
        Failure::PinScope(0),
        Failure::PinScope(2),
        Failure::PinScopeJournal,
        Failure::Receipt,
    ]) {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (_private, _proof, _apply) = held_death_setup(&mut store, false);
        let held = (pin_state(&store), ledger(&store));
        let before = f.scan();
        store.failure = Some(failure);
        let result = store.follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()));
        let death_fault = matches!(
            failure,
            Failure::SyncPin(_) | Failure::Row | Failure::Sequence | Failure::Commit
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        if death_fault && failure != Failure::Commit {
            // The follower reports the storage fault as a wait, not success.
            assert!(
                !matches!(result, Ok(Progress::Applied { .. })),
                "{failure:?}: {result:?}"
            );
            assert_eq!(f.scan().digest(), before.digest(), "{failure:?}");
            assert_eq!((pin_state(&store), ledger(&store)), held, "{failure:?}");
        } else if result.is_err() || !matches!(result, Ok(Progress::Applied { .. })) {
            // The death committed; the conversion did not. Still pending, Pin
            // absent, death consumed.
            assert!(state.pending.is_some(), "{failure:?}: {result:?}");
            assert_eq!(pin_rows(&store), 0, "{failure:?}");
        }
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::ExplicitRetry, Some(date()))
            .unwrap();
        if store
            .inspect_pin_scope(store.token())
            .unwrap()
            .unwrap()
            .pending
            .is_some()
        {
            panic!("{failure:?}: retry did not apply: {progress:?}");
        }
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, phi_core::pins::Scope::Profile, "{failure:?}");
        assert_eq!(pin_rows(&store), 0, "{failure:?}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// Unclaimed input held during a pending choice does not block Apply. After
/// Apply the next page lands target-scope input and parks inactive-scope input
/// raw under the stable-scope policy; nothing is lost.
#[test]
fn unclaimed_pin_input_held_during_pending_scope_lands_or_parks_after_apply() {
    for owner_profile in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        let raw = if owner_profile {
            super::super::orphan_tests::owned("new-p", PinOwner::Profile("account-default".into()))
        } else {
            pin("new-a", "", "V", 100)
        };
        let before = pin_state(&store);
        let spaces = space_cursors(&store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(
                b"unclaimed-held",
                false,
                &[arrival(1, &raw), arrival(1, &other_space())],
            ),
        )
        .unwrap();
        assert_eq!(pin_state(&store), before);
        assert!(held_pin(&store, 1));
        assert_eq!(space_cursors(&store), spaces + 1);
        let held = ledger(&store);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(ledger(&store), held);
        let proof = fresh(&mut store, &private);
        assert!(matches!(
            store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap(),
            Progress::Applied { .. }
        ));
        land(&mut store, &private, &proof, b"after-apply", &[]);
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert_eq!(state.actual, phi_core::pins::Scope::Profile);
        if owner_profile {
            assert!(!held_pin(&store, 1));
            assert!(
                store
                    .db
                    .query_row(
                        "SELECT server_payload=? FROM entity_cursors WHERE kind=4",
                        [&raw],
                        |r| r.get::<_, bool>(0)
                    )
                    .unwrap()
            );
            assert_eq!(titled(&store, "new-p"), 1);
        } else {
            // Inactive-scope input parks with its original envelope.
            assert!(held_pin(&store, 1));
            assert_eq!(
                store
                    .db
                    .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .unwrap(),
                0
            );
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// Opaque mismatch and held Settings grant no Pin admission either.
#[test]
fn pending_scope_hold_also_covers_opaque_decisions_and_held_settings() {
    for opaque in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("source-guard", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        if opaque {
            store
                .commit_lifecycle(|db| {
                    db.execute("UPDATE data_settings SET desired_pin_scope=1", [])?;
                    Ok(())
                })
                .unwrap();
        } else {
            scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        }
        let cursors = super::initial::cursor_images(&store.db);
        let mut entries = vec![arrival(2, &pin("source-guard", "", "W", 200))];
        if !opaque {
            entries.push(arrival(3, &setting("future-scope", 3_000_000_000)));
        }
        let h = begin(&mut store, &private, &proof);
        let result = finish(
            &mut store,
            &h,
            &private,
            &page(b"source-fenced", false, &entries),
        );
        if opaque {
            assert_eq!(result, Err(Error::UnsupportedState));
        } else {
            result.unwrap();
            assert!(held_pin(&store, 2));
        }
        assert_eq!(super::initial::cursor_images(&store.db), cursors);
        if opaque {
            store
                .commit_lifecycle(|db| {
                    db.execute("UPDATE data_settings SET desired_pin_scope=0", [])?;
                    Ok(())
                })
                .unwrap();
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// A remote choice written in the same page holds a claimed update that
/// follows the decision in server order (here v4 after the Settings v3; an
/// update that precedes it lands first, see the next witness, review R-g3-7);
/// a later page does not replay it while that choice is pending. Applying the
/// remote choice then consumes the held update inside the conversion.
#[test]
fn pending_remote_scope_holds_same_page_and_later_pin_input() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    app_scope(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &pin("remote-source", "", "V", 100))],
    );
    claim_tests::settle_empty(&mut store, &h, &private);
    let before = pin_state(&store).0;
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(
            b"same-page-choice",
            false,
            &[
                arrival(3, &setting("profile", 3_000_000_000)),
                arrival(4, &pin("remote-source", "", "W", 200)),
            ],
        ),
    )
    .unwrap();
    assert_eq!(pin_state(&store).0, before);
    assert!(held_pin(&store, 4));
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let proof = fresh(&mut store, &private);
    super::super::retired_scope_tests::empty_round(&mut store, &private, &proof);
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert!(state.pending.is_some());
    assert_eq!(pin_state(&store).0, before);
    assert!(held_pin(&store, 4));
    // Applying the remote choice goes through the same ApplyPinScope planner:
    // the held claimed update lands in the source scope inside the conversion
    // and the merged Pin converts (owner decision 2026-10-30).
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!(state.actual, phi_core::pins::Scope::Profile);
    assert!(state.pending.is_none());
    assert!(!held_pin(&store, 4));
    assert!(
        store
            .db
            .query_row(
                "SELECT server_version=4 AND server_payload=? FROM entity_cursors WHERE kind=4",
                [pin("remote-source", "", "W", 200)],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
    // The App source backup and its converted Profile clone.
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        2
    );
    let rows = pin_state(&store).1;
    land(&mut store, &private, &proof, b"after-apply", &[]);
    assert_eq!(pin_state(&store).1, rows);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// Review R-g3-7: page size never changes the landed outcome. A claimed
/// update that precedes a peer's decision in server order (v2 before the
/// Settings v3) lands under the still-actual scope in the page that adopts the
/// decision, exactly as two single-entry pages land it (the update page first,
/// then the decision page). The choice is pending afterwards in both runs and
/// the Pin state and ledger are equal.
#[test]
fn pending_remote_scope_lands_same_page_input_that_precedes_the_decision() {
    let run = |batched: bool| {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("remote-source", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        let update = arrival(2, &pin("remote-source", "", "W", 200));
        let decision = arrival(3, &setting("profile", 3_000_000_000));
        if batched {
            land(&mut store, &private, &proof, b"one", &[decision, update]);
        } else {
            land(&mut store, &private, &proof, b"update", &[update]);
            let proof = fresh(&mut store, &private);
            land(&mut store, &private, &proof, b"decision", &[decision]);
        }
        let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
        assert!(state.pending.is_some(), "batched={batched}");
        assert!(!held_pin(&store, 2), "batched={batched}: the update landed");
        let cursor: (i64, Vec<u8>) = store
            .db
            .query_row(
                "SELECT server_version,server_payload FROM entity_cursors WHERE kind=4",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        (
            cursor,
            image(
                &store.db,
                "SELECT title,url,pin_owner_kind FROM tab_rows WHERE row_kind=3 ORDER BY local_id",
            ),
            image(
                &store.db,
                "SELECT server_version,reason,disposition FROM unreadable_arrivals WHERE inferred_kind=4 ORDER BY server_version",
            ),
        )
    };
    let single = run(false);
    assert_eq!(single.0.0, 2);
    assert_eq!(run(true), single);
}

/// Remote-only unclaimed input held during a pending choice. No empty local
/// contribution or repair case is fabricated for it.
#[test]
fn pending_scope_remote_only_input_is_held_without_fabricated_local_choices() {
    for contradictory in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(&mut store, &private, &proof, &[]);
        claim_tests::settle_empty(&mut store, &h, &private);
        scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        let entries = if contradictory {
            vec![
                arrival(1, &pin("remote-only", "", "V", 100)),
                arrival(1, &pin("remote-only", "", "W", 100)),
            ]
        } else {
            vec![arrival(1, &pin("remote-only", "remote-peer", "V", 100))]
        };
        let before = pin_state(&store);
        let h = begin(&mut store, &private, &proof);
        finish(
            &mut store,
            &h,
            &private,
            &page(b"remote-only-wait", false, &entries),
        )
        .unwrap();
        assert_eq!(pin_state(&store), before);
        let held = ledger(&store);
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(ledger(&store), held);
        let progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
        let proof = fresh(&mut store, &private);
        let next = if contradictory {
            arrival(2, &pin("remote-only", "", "W", 200))
        } else {
            arrival(1, &pin("remote-peer", "remote-only", "W", 100))
        };
        if contradictory {
            // Contradictory held input blocks Apply while no newer evidence
            // exists; repeating the wait does not change that and fabricates
            // no local choice.
            let Progress::Waiting(wait) = progress else {
                panic!("{progress:?}")
            };
            assert!(
                wait.dependencies.contains(&Dependency::ContradictoryInput),
                "{wait:?}"
            );
            let Progress::Waiting(wait) = store
                .follow_pin_scope_at(store.token(), 1, Trigger::ExplicitRetry, Some(date()))
                .unwrap()
            else {
                panic!("contradiction without newer evidence unexpectedly admitted")
            };
            assert!(
                wait.dependencies.contains(&Dependency::ContradictoryInput),
                "{wait:?}"
            );
            // Acceptor's derived ruling 2026-11-03 under the 2026-10-30
            // auto-merge decision (M4 G2.4; the owner may override): the newer
            // authenticated version resolves the contradiction and stays held;
            // Apply then proceeds without Cancel. This replaces the earlier assertion
            // that only Cancel ends this hold.
            let before = pin_state(&store);
            land(&mut store, &private, &proof, b"resolving", &[next]);
            assert_eq!(pin_state(&store), before);
            assert!(held_pin(&store, 2));
            let progress = store
                .follow_pin_scope_at(store.token(), 2, Trigger::Wake, Some(date()))
                .unwrap();
            assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
            land(&mut store, &private, &proof, b"after-apply", &[]);
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(state.actual, phi_core::pins::Scope::Profile);
            assert!(held_pin(&store, 2), "kept raw for the stable-scope owner");
        } else {
            // A missing partner of unclaimed input does not block Apply; the
            // input stays held for the stable-scope owner afterwards.
            assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
            land(&mut store, &private, &proof, b"resolving", &[next]);
            let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
            assert_eq!(state.actual, phi_core::pins::Scope::Profile);
            assert!(held_pin(&store, 1));
        }
        assert!(
            store
                .db
                .query_row(
                    "SELECT NOT EXISTS(SELECT 1 FROM pin_identity_repairs)",
                    [],
                    |r| r.get::<_, bool>(0)
                )
                .unwrap()
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

/// Page faults while holding leave the previous image; a retry holds again and
/// Cancel then releases the input.
#[test]
fn pending_scope_hold_page_failures_leave_the_previous_image() {
    for failure in [Failure::SyncPage(1), Failure::SyncPin(0), Failure::Commit] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        app_scope(&mut store);
        let h = drain(
            &mut store,
            &private,
            &proof,
            &[arrival(1, &pin("source-fault", "", "V", 100))],
        );
        claim_tests::settle_empty(&mut store, &h, &private);
        scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        let h = begin(&mut store, &private, &proof);
        let raw = page(
            b"source-fault",
            false,
            &[arrival(2, &changed("source-fault", "", "faulted"))],
        );
        let before = f.scan();
        let pins = pin_state(&store);
        store.failure = Some(failure);
        let result = finish(&mut store, &h, &private, &raw);
        // A held page never enters Pin landing, so SyncPin(0) does not fire.
        assert_eq!(
            result.is_ok(),
            failure == Failure::SyncPin(0),
            "{failure:?}"
        );
        drop(store);
        if result.is_err() && failure != Failure::Commit {
            assert_eq!(f.scan(), before, "{failure:?}");
        }
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(pin_state(&store), pins, "{failure:?}");
        let proof = fresh(&mut store, &private);
        let h = begin(&mut store, &private, &proof);
        finish(&mut store, &h, &private, &raw).unwrap();
        assert_eq!(pin_state(&store), pins, "{failure:?}");
        assert!(held_pin(&store, 2), "{failure:?}");
        cancel(&mut store);
        land(&mut store, &private, &proof, b"after-cancel", &[]);
        assert_eq!(titled(&store, "faulted"), 1, "{failure:?}");
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}

#[path = "data_sync_pin_source_scope_rg2_tests.rs"]
mod rg2;
