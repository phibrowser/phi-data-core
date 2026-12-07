//! The custom icon of a Pin (ABI 1.37, `data_pin_icon.rs`): a device-local
//! write by the pattern of the last-seen mark, and where the column goes with
//! the Pin's copies. The Mac behaviour that each witness follows is read
//! from the Mac development line (`461fd42d`), not recorded.
use super::*;
use crate::data::{
    pin_icon::{MAX_PIN_ICON_BYTES, NO_PIN_ICON, PinIcon},
    read::{Content, Family},
};
use phi_core::{bookmarks::movement::Parent, commands::Rejection, pins::scope::ChangeScope};

fn tab(id: &str) -> LocalTabId {
    LocalTabId::new(id.into()).unwrap()
}
fn stored(store: &Store<'_, '_>, id: &str) -> (String, i64, Vec<u8>) {
    store
        .db
        .query_row(
            "SELECT icon,revision,updated_at FROM tab_rows WHERE local_id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}
/// The icons of the Pins family, by Pin ID.
fn shown(store: &Store<'_, '_>) -> Vec<(String, Option<String>)> {
    match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => pins
            .into_iter()
            .map(|p| (p.id.as_str().to_owned(), p.icon))
            .collect(),
        other => panic!("{other:?}"),
    }
}
/// Everything that sync content, publication, receipts and the logical clock
/// depend on: none of it may change with an icon.
fn untouched(store: &Store<'_, '_>) -> (Vec<Vec<rusqlite::types::Value>>, i64, i64) {
    let rows = store
        .db
        .prepare("SELECT local_id,title,url,override_title,content_stamp,content_intent,content_edited_at,location_stamp,location_edited_at,sync_uuid,pin_lineage,pin_projection_seed,last_seen FROM tab_rows ORDER BY local_id")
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

#[test]
fn a_pin_icon_is_set_reset_and_unchanged_without_a_stamp_a_receipt_or_pending_bytes() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let before = untouched(&store);
    let (view, sequence) = header(&store.db).unwrap();
    // The fixture's Pin holds an icon already.
    assert_eq!(shown(&store), [("pin-a".into(), Some("phi:pin".into()))]);
    let (_, _, updated) = stored(&store, "pin-a");

    // A new icon: the row and the view move, and the raw update date.
    assert_eq!(
        store
            .set_pin_icon(store.token(), &tab("pin-a"), Some("emoji:1F680"))
            .unwrap(),
        PinIcon::Set(StoreRevision::new(view + 1).unwrap())
    );
    assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    let (icon, revision, now) = stored(&store, "pin-a");
    assert_eq!((icon.as_str(), revision), ("emoji:1F680", view + 1));
    assert_ne!(now, updated);
    assert_eq!(
        shown(&store),
        [("pin-a".into(), Some("emoji:1F680".into()))]
    );
    // The same icon again changes and commits nothing.
    assert_eq!(
        store
            .set_pin_icon(store.token(), &tab("pin-a"), Some("emoji:1F680"))
            .unwrap(),
        PinIcon::Unchanged(StoreRevision::new(view + 1).unwrap())
    );
    assert_eq!(header(&store.db).unwrap(), (view + 1, sequence + 1));
    // A reset stores the Mac's no-icon value; a second reset is unchanged.
    assert_eq!(
        store
            .set_pin_icon(store.token(), &tab("pin-a"), None)
            .unwrap(),
        PinIcon::Set(StoreRevision::new(view + 2).unwrap())
    );
    assert_eq!(stored(&store, "pin-a").0, NO_PIN_ICON);
    assert_eq!(shown(&store), [("pin-a".into(), None)]);
    assert_eq!(
        store
            .set_pin_icon(store.token(), &tab("pin-a"), None)
            .unwrap(),
        PinIcon::Unchanged(StoreRevision::new(view + 2).unwrap())
    );
    // Values that are no icon are refused before anything is read.
    let long = "x".repeat(MAX_PIN_ICON_BYTES + 1);
    for bad in ["", NO_PIN_ICON, "emoji:\n1F680", long.as_str()] {
        assert_eq!(
            store.set_pin_icon(store.token(), &tab("pin-a"), Some(bad)),
            Err(Error::InvalidData),
            "{bad:?}"
        );
    }
    let longest = "y".repeat(MAX_PIN_ICON_BYTES);
    assert_eq!(
        store
            .set_pin_icon(store.token(), &tab("pin-a"), Some(&longest))
            .unwrap(),
        PinIcon::Set(StoreRevision::new(view + 3).unwrap())
    );
    // No logical stamp was reserved, no receipt kept, no content, intent,
    // cursor, last seen or pending byte changed.
    assert_eq!(untouched(&store), before);

    // The icon survives a new mount.
    drop(store);
    let store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(shown(&store), [("pin-a".into(), Some(longest))]);
    assert_eq!(untouched(&store), before);
}

#[test]
fn a_pin_icon_is_refused_by_the_gates_of_the_pins_and_writes_nothing() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let (view, sequence) = header(&store.db).unwrap();
    let revision = StoreRevision::new(view).unwrap();
    let set = |store: &mut Store<'_, '_>, id: &str| {
        store
            .set_pin_icon(store.token(), &tab(id), Some("emoji:1F3AF"))
            .unwrap()
    };
    // An unknown row, a folder and a bookmark are no Pin.
    for id in ["missing", "root", "a"] {
        assert_eq!(
            set(&mut store, id),
            PinIcon::Refused(revision, Rejection::NotFound)
        );
    }
    for (sql, undo, rejection) in [
        (
            "UPDATE profiles SET availability=1 WHERE local_id='Default'",
            "UPDATE profiles SET availability=0 WHERE local_id='Default'",
            Rejection::UnavailableOwner,
        ),
        (
            "UPDATE profiles SET availability=2 WHERE local_id='Default'",
            "UPDATE profiles SET availability=0 WHERE local_id='Default'",
            Rejection::UnavailableOwner,
        ),
        (
            "UPDATE tab_rows SET pin_dormant=1 WHERE local_id='pin-a'",
            "UPDATE tab_rows SET pin_dormant=0 WHERE local_id='pin-a'",
            Rejection::InvalidState,
        ),
    ] {
        store.db.execute(sql, []).unwrap();
        assert_eq!(
            set(&mut store, "pin-a"),
            PinIcon::Refused(revision, rejection)
        );
        store.db.execute(undo, []).unwrap();
    }
    assert_eq!(header(&store.db).unwrap(), (view, sequence));
    assert_eq!(stored(&store, "pin-a").0, "phi:pin");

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
        set(&mut store, "pin-a"),
        PinIcon::Refused(StoreRevision::new(view).unwrap(), Rejection::NotFound)
    );
    assert_eq!(header(&store.db).unwrap(), (view, sequence));
}

#[test]
fn a_pending_scope_choice_refuses_a_pin_icon() {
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
            .set_pin_icon(store.token(), &tab("pin-a"), Some("emoji:1F3AF"))
            .unwrap(),
        PinIcon::Refused(StoreRevision::new(view).unwrap(), Rejection::StaleScope)
    );
    assert_eq!(header(&store.db).unwrap(), (view, sequence));
}

/// A command prepared before the icon changed names an older revision and is
/// refused as stale, as after any local-only edit of a row.
#[test]
fn a_command_prepared_before_an_icon_change_is_stale() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let (view, _) = header(&store.db).unwrap();
    let mut prepared = edit(1, 63, Some("Renamed"), None);
    prepared.expected_revision = Some(StoreRevision::new(view).unwrap());
    assert!(matches!(
        store
            .set_pin_icon(store.token(), &tab("pin-a"), Some("emoji:1F3AF"))
            .unwrap(),
        PinIcon::Set(_)
    ));
    assert!(matches!(
        store.execute_at(store.token(), &prepared, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::StaleRevision,
            ..
        }
    ));
}

/// The Mac's `copyPinnedTab` (`LocalStore+PinnedTabTransfer.swift`) copies
/// `icon`; the core's transfer copies every local column.
#[test]
fn a_transferred_pin_keeps_its_icon() {
    let fixture = super::cursors::transfer::fixture_target(1, false, false);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    assert!(matches!(
        store
            .set_pin_icon(store.token(), &tab("pin-a"), Some("emoji:1F3AF"))
            .unwrap(),
        PinIcon::Set(_)
    ));
    let moved = store
        .execute_at(
            store.token(),
            &super::cursors::transfer::transfer(1, 64),
            date(),
        )
        .unwrap();
    assert!(!matches!(moved, Outcome::Rejected { .. }), "{moved:?}");
    let target: Vec<Option<String>> = match store.read(store.token(), Family::Pins).unwrap().content
    {
        Content::Pins { pins, .. } => pins
            .into_iter()
            .filter(|p| {
                p.owner
                    == phi_core::pins::Owner::Profile(LocalProfileId::new("Target".into()).unwrap())
            })
            .map(|p| p.icon)
            .collect(),
        other => panic!("{other:?}"),
    };
    assert_eq!(target, [Some("emoji:1F3AF".into())]);
}

/// The Mac's `insertPinnedTabs` (`LocalStore+PinnedTabScope.swift`) writes
/// `model.icon = source.icon` for every copy of a scope change, and its test
/// `testPinnedTabIconSurvivesScopeCopyAndStaleGuidUpdatesOnlySelectedSpace`
/// shows a narrowing to two Spaces with the icon in both, each copy then
/// changing alone. The core's conversion copies the representative's row.
#[test]
fn every_copy_of_a_scope_change_keeps_the_icon_and_then_changes_alone() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    // A second Space of the Profile, beside the fixture's `work`.
    let at = TimestampValue(LocalTimestamp::from_unix_milliseconds(100));
    store
        .commit_lifecycle(|db| {
            db.execute(
                "INSERT INTO spaces VALUES('play','Default','Play','#fff','phi:space',1,1,?,?,0,0)",
                params![at, at],
            )?;
            Ok(())
        })
        .unwrap();
    let mut choice = request(65, "unused");
    choice.expected_revision = None;
    choice.command = Command::ChangePinScope(ChangeScope {
        source: Scope::Profile,
        target: Scope::Space,
        generation: Generation::new(4).unwrap(),
        preferred_profile: None,
        preferred_space: Some(LocalSpaceId::new("work".into()).unwrap()),
    });
    assert!(matches!(
        store.execute_at(store.token(), &choice, date()).unwrap(),
        Outcome::PinScopeRequested { .. }
    ));
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(matches!(progress, Progress::Applied { .. }), "{progress:?}");
    // One copy in each Space of the Profile (`work` and `play`).
    let copies = shown(&store);
    assert!(copies.len() >= 2, "{copies:?}");
    assert!(
        copies
            .iter()
            .all(|(_, icon)| icon.as_deref() == Some("phi:pin")),
        "{copies:?}"
    );
    // One copy changes alone; the others and the source backup keep theirs.
    let first = copies[0].0.clone();
    assert!(matches!(
        store
            .set_pin_icon(store.token(), &tab(&first), Some("emoji:1F3AF"))
            .unwrap(),
        PinIcon::Set(_)
    ));
    for (id, icon) in shown(&store) {
        let expected = if id == first {
            "emoji:1F3AF"
        } else {
            "phi:pin"
        };
        assert_eq!(icon.as_deref(), Some(expected), "{id}");
    }
    assert_eq!(stored(&store, "pin-a").0, "phi:pin");
}

/// The Mac's `convertPinnedTabToBookmark` and `convertBookmarksToPinnedTabs`
/// (`LocalStore+Bookmark.swift`) build new rows that keep the default icon:
/// a Pin's icon does not reach the bookmark, and a bookmark's column does not
/// reach the Pins. The import of another browser's Pins and a new Pin write
/// none either.
#[test]
fn conversions_with_bookmarks_and_the_import_write_no_icon() {
    use super::conversion::{bookmark, to_bookmark, to_pins};
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let at = |operation: u8, command: Command| Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command,
    };
    let created = |outcome: Outcome| match outcome {
        Outcome::Created { ids, .. } => ids,
        other => panic!("{other:?}"),
    };
    // A Pin with an icon becomes a bookmark without one.
    let made = created(
        store
            .execute_at(
                store.token(),
                &at(70, to_bookmark(&tab("pin-a"), Parent::UseRoot, Some(0))),
                date(),
            )
            .unwrap(),
    );
    assert_eq!(stored(&store, made[0].as_str()).0, NO_PIN_ICON);
    // A bookmark whose column holds a value becomes a Pin without one.
    let mark = created(
        store
            .execute_at(
                store.token(),
                &at(71, bookmark("Mark", "https://mark.test/", None, false)),
                date(),
            )
            .unwrap(),
    );
    store
        .db
        .execute(
            "UPDATE tab_rows SET icon='phi:folder' WHERE local_id=?",
            [mark[0].as_str()],
        )
        .unwrap();
    let pins = created(
        store
            .execute_at(store.token(), &at(72, to_pins(&mark, &[false])), date())
            .unwrap(),
    );
    assert_eq!(stored(&store, pins[0].as_str()).0, NO_PIN_ICON);
    // The import of another browser's Pins.
    let imported = created(
        store
            .execute_at(
                store.token(),
                &at(
                    73,
                    super::pin_import::import(
                        vec![phi_core::pins::import::ImportedPin {
                            title: "Imported".into(),
                            url: phi_core::bookmarks::creation::UrlInput::Serialized(
                                "https://imported.test/".into(),
                            ),
                            second: None,
                            layout: None,
                        }],
                        vec![owner(1)],
                    ),
                ),
                date(),
            )
            .unwrap(),
    );
    assert_eq!(stored(&store, imported[0].as_str()).0, NO_PIN_ICON);
    // Neither shows an icon.
    assert!(
        shown(&store).iter().all(|(_, icon)| icon.is_none()),
        "{:?}",
        shown(&store)
    );
}
