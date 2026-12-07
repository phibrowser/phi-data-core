//! Wider splits (slice 5; changed after M4 by the owner's decision of
//! 2026-11-18, the design is the implementer's): the `EditBookmark` patch of
//! panes 3 and 4, driven through the Store's command type (the host schema
//! names it since ABI 1.35, slice 7), on the synced bookmark `a` of the edit fixture
//! (a second pane, a server baseline and pending bytes). Since slice 6 (the
//! wire of Mac 461fd42d) the panes are the synced field `split_extra_panes`:
//! an edit of them takes the command stamp, moves the content edit date and
//! writes the field into the pending bytes (under the wire of Mac 574c20c4 it
//! was a local-only change; the two witnesses below changed meaning).
use super::*;
use phi_core::bookmarks::{
    creation::{ExtraPane, UrlInput},
    editing::{EditBookmark, Patch},
    movement::Owner,
};
use rusqlite::types::Value;

fn edit(operation: u8, change: impl FnOnce(&mut EditBookmark)) -> Request {
    let mut command = EditBookmark {
        id: LocalTabId::new("a".into()).unwrap(),
        owner: Owner {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
        },
        title: None,
        url: None,
        empty_title: EmptyTitle::Preserve,
        secondary_url: Patch::Keep,
        secondary_title: Patch::Keep,
        layout: Patch::Keep,
        icon: None,
        assets: [Patch::Keep, Patch::Keep],
        extra_panes: Patch::Keep,
    };
    change(&mut command);
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::EditBookmark(command),
    }
}
fn pane(url: UrlInput, title: Option<&str>) -> ExtraPane {
    ExtraPane {
        url,
        title: title.map(str::to_owned),
    }
}
fn panes(db: &Connection) -> [Option<String>; 4] {
    db.query_row(
        "SELECT pane3_url,pane3_title,pane4_url,pane4_title FROM tab_rows WHERE local_id='a'",
        [],
        |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
    )
    .unwrap()
}
/// What sync sees of `a`: content stamp, content edit date, intent, and the
/// cursor's pending bytes.
fn synced(db: &Connection) -> Vec<Value> {
    db.query_row(
        "SELECT content_stamp,content_edited_at,content_intent,(SELECT pending_outbound FROM entity_cursors) FROM tab_rows WHERE local_id='a'",
        [],
        |r| (0..4).map(|i| r.get::<_, Value>(i)).collect(),
    )
    .unwrap()
}
fn dump(db: &Connection, table: &str) -> Vec<Vec<Value>> {
    let mut statement = db
        .prepare(&format!("SELECT * FROM {table} ORDER BY 1,2"))
        .unwrap();
    let count = statement.column_count();
    statement
        .query_map([], |r| (0..count).map(|i| r.get::<_, Value>(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// The pending entity's `split_extra_panes`: its text and stamp, if present.
fn pending_extras(db: &Connection) -> Option<(String, i64)> {
    let raw: Vec<u8> = db
        .query_row("SELECT pending_outbound FROM entity_cursors", [], |r| {
            r.get(0)
        })
        .unwrap();
    let entity = phi_core::wire::PhiEntity::decode(&raw).unwrap();
    let Some(phi_core::wire::EntityKind::Bookmark(b)) = entity.kind else {
        panic!()
    };
    b.split_extra_panes
        .map(|v| (v.str().to_owned(), v.updated_at_ms))
}
fn content_stamp(db: &Connection) -> i64 {
    db.query_row(
        "SELECT content_stamp FROM tab_rows WHERE local_id='a'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

/// Slice 6 (was: a local-only change under the wire of Mac 574c20c4).
/// Setting, repeating, retitling and clearing panes 3 and 4 alone is a synced
/// change: each takes a reserved stamp, which becomes the content stamp and
/// the stamp of `split_extra_panes` in the pending bytes, written as the Mac
/// writes it (sorted keys, no whitespace, an empty title left out), and `""`
/// once cleared; a repeat is `Unchanged`.
#[test]
fn an_edit_of_panes_three_and_four_alone_is_a_synced_change() {
    let fixture = fixture();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let before = synced(&store.db);
    let clock = store.control.state().unwrap().high_water;
    assert_eq!(pending_extras(&store.db), None);
    let set = |operation| {
        edit(operation, |c| {
            c.extra_panes = Patch::Set(vec![
                pane(UrlInput::Serialized("https://c.test/".into()), Some("C")),
                pane(UrlInput::UserText(" d.test ".into()), None),
            ])
        })
    };
    let later = LocalTimestamp::from_unix_milliseconds(1_900_000_000_000);
    assert_eq!(
        store.execute_at(store.token(), &set(40), later).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    assert_eq!(
        panes(&store.db),
        [
            Some("https://c.test/".into()),
            Some("C".into()),
            Some("https://d.test".into()),
            None
        ]
    );
    assert_ne!(synced(&store.db), before);
    let stamp = content_stamp(&store.db);
    assert!(stamp > clock);
    assert_eq!(
        pending_extras(&store.db),
        Some((
            "[{\"title\":\"C\",\"url\":\"https://c.test/\"},{\"url\":\"https://d.test\"}]".into(),
            stamp
        ))
    );
    let updated: TimestampValue = store
        .db
        .query_row(
            "SELECT updated_at FROM tab_rows WHERE local_id='a'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(updated, TimestampValue(later));
    // The same panes again: no change.
    assert_eq!(
        store.execute_at(store.token(), &set(41), date()).unwrap(),
        Outcome::Unchanged(StoreRevision::new(1).unwrap())
    );
    // An empty title is none; a set replaces both panes.
    let retitled = edit(42, |c| {
        c.extra_panes = Patch::Set(vec![pane(
            UrlInput::Serialized("https://c.test/".into()),
            Some(""),
        )])
    });
    assert_eq!(
        store.execute_at(store.token(), &retitled, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(2).unwrap())
    );
    assert_eq!(
        panes(&store.db),
        [Some("https://c.test/".into()), None, None, None]
    );
    let retitled_stamp = content_stamp(&store.db);
    assert!(retitled_stamp > stamp);
    assert_eq!(
        pending_extras(&store.db),
        Some(("[{\"url\":\"https://c.test/\"}]".into(), retitled_stamp))
    );
    let clear = edit(43, |c| c.extra_panes = Patch::Clear);
    assert_eq!(
        store.execute_at(store.token(), &clear, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(3).unwrap())
    );
    assert_eq!(panes(&store.db), [None, None, None, None]);
    let cleared_stamp = content_stamp(&store.db);
    assert!(cleared_stamp > retitled_stamp);
    assert_eq!(
        pending_extras(&store.db),
        Some((String::new(), cleared_stamp))
    );
    drop(store);
    Store::open(&mut control, &fixture.path).unwrap();
}

/// Slice 6 (was: the panes added nothing to the stamp or pending bytes). An
/// edit of a title together with panes 3 and 4 takes one stamp: beside a twin
/// store that edits only the title, everything but the pane columns and the
/// pending entity's `split_extra_panes` (written with that same stamp) is
/// equal.
#[test]
fn panes_beside_a_synced_edit_take_its_stamp_in_the_pending_bytes() {
    let (fa, fb) = (fixture(), fixture());
    let mut la = locking::AccountLock::acquire(&fa.dir).unwrap();
    let mut lb = locking::AccountLock::acquire(&fb.dir).unwrap();
    let mut ca = ControlStore::open(&mut la, &fa.identity).unwrap();
    let mut cb = ControlStore::open(&mut lb, &fb.identity).unwrap();
    let mut a = Store::open(&mut ca, &fa.path).unwrap();
    let mut b = Store::open(&mut cb, &fb.path).unwrap();
    let with = edit(40, |c| {
        c.title = Some("Renamed".into());
        c.extra_panes = Patch::Set(vec![pane(
            UrlInput::Serialized("https://c.test/".into()),
            None,
        )]);
    });
    let without = edit(40, |c| c.title = Some("Renamed".into()));
    assert_eq!(
        a.execute_at(a.token(), &with, date()).unwrap(),
        b.execute_at(b.token(), &without, date()).unwrap()
    );
    assert_eq!(
        panes(&a.db),
        [Some("https://c.test/".into()), None, None, None]
    );
    let blank = |db: &Connection| {
        db.execute(
            "UPDATE tab_rows SET pane3_url=NULL,pane3_title=NULL,pane4_url=NULL,pane4_title=NULL",
            [],
        )
        .unwrap();
    };
    assert_ne!(synced(&a.db)[0], Value::Null);
    assert_eq!(
        pending_extras(&a.db),
        Some((
            "[{\"url\":\"https://c.test/\"}]".into(),
            content_stamp(&a.db)
        ))
    );
    assert_eq!(pending_extras(&b.db), None);
    blank(&a.db);
    // Without the field, A's pending bytes are B's.
    let raw: Vec<u8> =
        a.db.query_row("SELECT pending_outbound FROM entity_cursors", [], |r| {
            r.get(0)
        })
        .unwrap();
    let mut entity = phi_core::wire::PhiEntity::decode(&raw).unwrap();
    if let Some(phi_core::wire::EntityKind::Bookmark(b)) = &mut entity.kind {
        b.split_extra_panes = None;
    }
    a.db.execute(
        "UPDATE entity_cursors SET pending_outbound=?",
        [entity.encode()],
    )
    .unwrap();
    for table in ["tab_rows", "entity_cursors", "tab_assets"] {
        assert_eq!(dump(&a.db, table), dump(&b.db, table), "{table}");
    }
    assert_eq!(
        a.control.state().unwrap().high_water,
        b.control.state().unwrap().high_water
    );
}

/// Refusals of the patch, each before any stamp with only a rejection
/// receipt: a set of no panes (that is `Clear`) or of more than two, a URL
/// that the creation check refuses, and a set on a bookmark without a second
/// pane after the patch (the rule of a layout set). Clearing the second pane
/// in the same request is no refusal: it clears panes 3 and 4 and dominates
/// their set, as it dominates its title, layout and image patches.
#[test]
fn the_panes_patch_refuses_what_a_second_pane_refuses_and_yields_to_its_clear() {
    let fixture = fixture();
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let c = || pane(UrlInput::Serialized("https://c.test/".into()), None);
    assert_eq!(
        store
            .execute_at(
                store.token(),
                &edit(40, |e| e.extra_panes = Patch::Set(vec![c(), c()])),
                date()
            )
            .unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    let refusals = [
        (
            edit(41, |e| e.extra_panes = Patch::Set(Vec::new())),
            Rejection::InvalidState,
        ),
        (
            edit(42, |e| e.extra_panes = Patch::Set(vec![c(), c(), c()])),
            Rejection::InvalidState,
        ),
        (
            edit(43, |e| {
                e.title = Some("Renamed".into());
                e.extra_panes = Patch::Set(vec![c(), pane(UrlInput::UserText("   ".into()), None)]);
            }),
            Rejection::InvalidUrl,
        ),
    ];
    let rows = (
        dump(&store.db, "tab_rows"),
        dump(&store.db, "entity_cursors"),
    );
    let clock = store.control.state().unwrap().high_water;
    for (n, (request, reason)) in refusals.into_iter().enumerate() {
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(1).unwrap(),
                reason
            },
            "{n}"
        );
        assert_eq!(
            (
                dump(&store.db, "tab_rows"),
                dump(&store.db, "entity_cursors")
            ),
            rows,
            "{n}"
        );
        assert_eq!(store.control.state().unwrap().high_water, clock, "{n}");
    }
    // Clearing the second pane dominates a set of panes 3 and 4.
    let cleared = edit(44, |e| {
        e.secondary_url = Patch::Clear;
        e.extra_panes = Patch::Set(vec![c()]);
    });
    assert_eq!(
        store.execute_at(store.token(), &cleared, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(2).unwrap())
    );
    assert_eq!(panes(&store.db), [None, None, None, None]);
    let (secondary, stamp): (Option<String>, i64) = store
        .db
        .query_row(
            "SELECT secondary_url,content_stamp FROM tab_rows WHERE local_id='a'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(secondary, None);
    // The second pane's clear is a synced change and takes the stamp.
    assert_eq!(stamp, store.control.state().unwrap().high_water);
    // Now without a second pane: a set is refused.
    let revision = StoreRevision::new(2).unwrap();
    assert_eq!(
        store
            .execute_at(
                store.token(),
                &edit(45, |e| e.extra_panes = Patch::Set(vec![c()])),
                date()
            )
            .unwrap(),
        Outcome::Rejected {
            revision,
            reason: Rejection::InvalidState
        }
    );
    // A set with a new second pane in the same request is applied.
    let both = edit(46, |e| {
        e.secondary_url = Patch::Set(UrlInput::Serialized("https://s2/".into()));
        e.extra_panes = Patch::Set(vec![c()]);
    });
    assert_eq!(
        store.execute_at(store.token(), &both, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(3).unwrap())
    );
    assert_eq!(
        panes(&store.db),
        [Some("https://c.test/".into()), None, None, None]
    );
}
