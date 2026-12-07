//! The device-local last seen of a bookmark and of a Pin.
use super::*;
use crate::data::{
    last_seen::Seen,
    read::{Content, Family},
};
use phi_core::pins::scope::ChangeScope;

fn tab(id: &str) -> LocalTabId {
    LocalTabId::new(id.into()).unwrap()
}

/// Everything that sync content, publication, receipts and the logical clock
/// depend on: none of it may change with a mark.
fn untouched(store: &Store<'_, '_>) -> (Vec<Vec<rusqlite::types::Value>>, i64, i64) {
    let rows = store
        .db
        .prepare("SELECT local_id,title,url,content_stamp,content_intent,content_edited_at,location_stamp,location_edited_at,sync_uuid,pin_lineage,pin_projection_seed FROM tab_rows ORDER BY local_id")
        .unwrap()
        .query_map([], |r| (0..r.as_ref().column_count()).map(|i| r.get(i)).collect())
        .unwrap()
        .map(Result::unwrap)
        .chain(
            store
                .db
                .prepare("SELECT * FROM entity_cursors ORDER BY kind,identity")
                .unwrap()
                .query_map([], |r| (0..r.as_ref().column_count()).map(|i| r.get(i)).collect())
                .unwrap()
                .map(Result::unwrap),
        )
        .collect();
    let receipts: i64 = store
        .db
        .query_row("SELECT count(*) FROM command_receipts", [], |r| r.get(0))
        .unwrap();
    (rows, receipts, store.control.state().unwrap().high_water)
}

fn last_seen(store: &Store<'_, '_>, id: &str) -> (Option<i64>, i64, i64) {
    store
        .db
        .query_row(
            "SELECT last_seen,updated_at,revision FROM tab_rows WHERE local_id=?",
            [id],
            |r| {
                let seen: Option<TimestampValue> = r.get(0)?;
                let updated: TimestampValue = r.get(1)?;
                let ms = |d: LocalTimestamp| {
                    d.to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                        .unwrap()
                };
                Ok((seen.map(|s| ms(s.0)), ms(updated.0), r.get(2)?))
            },
        )
        .unwrap()
}

fn read_seen(store: &Store<'_, '_>) -> (Option<i64>, Option<i64>) {
    let bookmark = match store
        .read(store.token(), Family::Bookmarks)
        .unwrap()
        .content
    {
        Content::Bookmarks(rows) => {
            rows.into_iter()
                .find(|r| r.id.as_str() == "a")
                .unwrap()
                .last_seen_ms
        }
        other => panic!("{other:?}"),
    };
    let pin = match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => {
            pins.into_iter()
                .find(|p| p.id.as_str() == "pin-a")
                .unwrap()
                .last_seen_ms
        }
        other => panic!("{other:?}"),
    };
    (bookmark, pin)
}

#[test]
fn last_seen_keeps_the_later_time_without_a_stamp_a_receipt_or_pending_bytes() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let before = untouched(&store);
    let (view, sequence) = header(&store.db).unwrap();
    // The fixture's Pin was seen at 100 ms; the bookmark never.
    assert_eq!(read_seen(&store), (None, Some(100)));

    // A bookmark seen: its row and the view move, and nothing else.
    let marked = store.mark_seen(store.token(), &tab("a"), 5_000).unwrap();
    assert_eq!(
        marked,
        Seen::Marked {
            revision: StoreRevision::new(view + 1).unwrap(),
            pin: false
        }
    );
    assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    assert_eq!(last_seen(&store, "a"), (Some(5_000), 5_000, view + 1));
    // The same and an earlier time change and commit nothing.
    for earlier in [5_000, 4_999, -1] {
        assert_eq!(
            store.mark_seen(store.token(), &tab("a"), earlier).unwrap(),
            Seen::Unchanged(StoreRevision::new(view + 1).unwrap())
        );
        assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    }
    // A Pin seen earlier than it was keeps its time; a later one moves it.
    assert_eq!(
        store.mark_seen(store.token(), &tab("pin-a"), 50).unwrap(),
        Seen::Unchanged(StoreRevision::new(view + 1).unwrap())
    );
    assert_eq!(
        store
            .mark_seen(store.token(), &tab("pin-a"), 7_000)
            .unwrap(),
        Seen::Marked {
            revision: StoreRevision::new(view + 2).unwrap(),
            pin: true
        }
    );
    assert_eq!(read_seen(&store), (Some(5_000), Some(7_000)));
    // No logical stamp was reserved, no receipt kept, no content, intent,
    // cursor or pending byte changed.
    assert_eq!(untouched(&store), before);

    // The times survive a new mount.
    drop(store);
    let store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(read_seen(&store), (Some(5_000), Some(7_000)));
    assert_eq!(untouched(&store), before);
}

#[test]
fn last_seen_is_refused_by_the_gates_of_its_family_and_writes_nothing() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let (view, sequence) = header(&store.db).unwrap();
    let revision = StoreRevision::new(view).unwrap();
    // An unknown row and a folder are no bookmark or Pin.
    for id in ["missing", "root"] {
        assert_eq!(
            store.mark_seen(store.token(), &tab(id), 9_000).unwrap(),
            Seen::Refused(revision, Rejection::NotFound)
        );
    }
    // An owner that is not available.
    store
        .db
        .execute(
            "UPDATE profiles SET availability=1 WHERE local_id='Default'",
            [],
        )
        .unwrap();
    for id in ["a", "pin-a"] {
        assert_eq!(
            store.mark_seen(store.token(), &tab(id), 9_000).unwrap(),
            Seen::Refused(revision, Rejection::UnavailableOwner)
        );
    }
    store
        .db
        .execute(
            "UPDATE profiles SET availability=0 WHERE local_id='Default'",
            [],
        )
        .unwrap();
    // A dormant Pin is not shown in the actual scope.
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_dormant=1 WHERE local_id='pin-a'",
            [],
        )
        .unwrap();
    assert_eq!(
        store
            .mark_seen(store.token(), &tab("pin-a"), 9_000)
            .unwrap(),
        Seen::Refused(revision, Rejection::InvalidState)
    );
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_dormant=0 WHERE local_id='pin-a'",
            [],
        )
        .unwrap();
    assert_eq!(header(&store.db).unwrap(), (view, sequence));
    assert_eq!(last_seen(&store, "a").0, None);
    assert_eq!(last_seen(&store, "pin-a").0, Some(100));

    // A deleted Pin is gone.
    let mut deletion = edit(1, 61, None, None);
    deletion.command = Command::DeletePin(phi_core::pins::Delete {
        only_this_pane: false,
        id: tab("pin-a"),
        owner: owner(1),
        scope_generation: Generation::new(4).unwrap(),
    });
    let deleted = store.execute_at(store.token(), &deletion, date()).unwrap();
    assert!(matches!(deleted, Outcome::Changed(_)), "{deleted:?}");
    let (view, sequence) = header(&store.db).unwrap();
    assert_eq!(
        store
            .mark_seen(store.token(), &tab("pin-a"), 9_000)
            .unwrap(),
        Seen::Refused(StoreRevision::new(view).unwrap(), Rejection::NotFound)
    );
    assert_eq!(header(&store.db).unwrap(), (view, sequence));
}

#[test]
fn a_pending_scope_choice_refuses_a_pin_and_not_a_bookmark() {
    let fixture = fixture(0);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let mut choice = request(62, "unused");
    choice.expected_revision = None;
    choice.command = Command::ChangePinScope(ChangeScope {
        source: Scope::App,
        target: Scope::Profile,
        generation: Generation::new(4).unwrap(),
        preferred_profile: Some(LocalProfileId::new("Default".into()).unwrap()),
        preferred_space: Some(LocalSpaceId::new("work".into()).unwrap()),
    });
    let requested = store.execute_at(store.token(), &choice, date()).unwrap();
    assert!(
        matches!(requested, Outcome::PinScopeRequested { .. }),
        "{requested:?}"
    );
    let (view, sequence) = header(&store.db).unwrap();
    assert_eq!(
        store
            .mark_seen(store.token(), &tab("pin-a"), 9_000)
            .unwrap(),
        Seen::Refused(StoreRevision::new(view).unwrap(), Rejection::StaleScope)
    );
    assert_eq!(header(&store.db).unwrap(), (view, sequence));
    assert!(matches!(
        store.mark_seen(store.token(), &tab("a"), 9_000).unwrap(),
        Seen::Marked { pin: false, .. }
    ));
}

#[test]
fn a_transferred_pin_keeps_its_last_seen_as_every_local_column() {
    let fixture = super::transfer::fixture_target(1, false, false);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert!(matches!(
        store
            .mark_seen(store.token(), &tab("pin-a"), 9_000)
            .unwrap(),
        Seen::Marked { pin: true, .. }
    ));
    let moved = store
        .execute_at(store.token(), &super::transfer::transfer(1, 63), date())
        .unwrap();
    assert!(!matches!(moved, Outcome::Rejected { .. }), "{moved:?}");
    let seen: Vec<Option<i64>> = match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => pins
            .into_iter()
            .filter(|p| {
                p.owner
                    == phi_core::pins::Owner::Profile(LocalProfileId::new("Target".into()).unwrap())
            })
            .map(|p| p.last_seen_ms)
            .collect(),
        other => panic!("{other:?}"),
    };
    assert_eq!(seen, [Some(9_000)]);
}
