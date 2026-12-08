//! Store witnesses of kind-31 plan version 23 (M5 slice 4b): what the merge
//! compares, which copy's device data survives, how stamps and intents merge,
//! and the copy a unit leaves alone. The replica round trips are in
//! `data_sync_pin_widening_replica_tests.rs`.
use super::*;

/// Two copies of `pin-a`'s lineage: `pin-a` in Default and `other-pin` in a
/// second Profile, Other. Every column equal but the owner and ID.
fn copies() -> Fixture {
    let f = fixture(1);
    let db = f.connection();
    db.execute(
        "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
    copy(
        &db,
        "other-pin",
        "00000000-0000-0000-0000-000000000000",
        0,
        Some("Other"),
    );
    drop(db);
    f
}
fn widen_with(store: &mut Store<'_, '_>, preferred: Option<&str>, operation: u8) -> Outcome {
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    let choice = Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::ChangePinScope(ChangeScope {
            source: state.actual,
            target: Scope::App,
            generation: state.generation,
            preferred_profile: preferred.map(|p| LocalProfileId::new(p.into()).unwrap()),
            preferred_space: None,
        }),
    };
    let result = store.execute_at(store.token(), &choice, date()).unwrap();
    store
        .execute_at(
            store.token(),
            &application(&choice, &result, operation + 1),
            date(),
        )
        .unwrap()
}
/// The App rows: (override title, icon, last seen, content stamp, intents,
/// asset bytes of pane 0).
type Merged = (
    Option<String>,
    String,
    Option<Vec<u8>>,
    Option<i64>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);
fn merged(store: &Store<'_, '_>) -> Vec<Merged> {
    store
        .db
        .prepare("SELECT t.override_title,t.icon,t.last_seen,t.content_stamp,t.content_intent,(SELECT bytes FROM tab_assets a WHERE a.tab_id=t.local_id AND pane=0) FROM tab_rows t WHERE t.row_kind=3 AND t.pin_owner_kind=0 ORDER BY t.local_index")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn body_version(store: &Store<'_, '_>) -> (i64, bool) {
    store
        .db
        .query_row(
            "SELECT format_version,evidence FROM lifecycle_journals WHERE kind=31",
            [],
            |r| {
                let raw: Vec<u8> = r.get(1)?;
                let magic = b"phi-pin-scope-conversion-v23\0";
                Ok((r.get(0)?, raw.windows(magic.len()).any(|w| w == magic)))
            },
        )
        .unwrap()
}
/// Both copies differ in device data and stamps: an override title and an
/// icon on each, a later last seen and a later title intent (same value) and
/// content stamp on `other-pin`, and different images. M4 refused this lossy
/// collapse (`ScopeApplicationBlocked`); v23 merges: the representative (the
/// first source, Default by the owner order; Other when it is the preferred
/// Profile) keeps its override title, icon and images, and the merged row has
/// the later last seen, content stamp and title intent. The sources stay as
/// backups, unchanged.
#[test]
fn a_merge_keeps_the_representatives_device_data_and_the_latest_stamps() {
    for preferred in [None, Some("Other")] {
        let f = copies();
        let db = f.connection();
        let later = TimestampValue(LocalTimestamp::from_unix_milliseconds(900));
        let mut value = intents(&db);
        value.edit(Field::Title, "é".into(), 95, None).unwrap();
        db.execute("UPDATE tab_rows SET override_title='other',icon='emoji:1F680',last_seen=?,content_stamp=95,content_intent=? WHERE local_id='other-pin'", params![later, ContentIntentValue(value.clone())]).unwrap();
        db.execute(
            "UPDATE tab_assets SET bytes=x'0a0b0c' WHERE tab_id='other-pin'",
            [],
        )
        .unwrap();
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = images(&store);
        let outcome = widen_with(&mut store, preferred, 211);
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        let rows = merged(&store);
        assert_eq!(rows.len(), 1, "{rows:?}");
        let (override_title, icon, seen, stamp, intent, asset) = rows[0].clone();
        let representative = preferred.is_some();
        assert_eq!(
            (override_title.as_deref(), icon.as_str(), asset),
            if representative {
                (Some("other"), "emoji:1F680", Some(vec![10, 11, 12]))
            } else {
                (Some("local"), "phi:pin", Some(vec![0, 255, 1]))
            }
        );
        assert_eq!(seen, Some(later.0.encode()));
        assert_eq!(stamp, Some(95));
        let intent = Intents::decode(&intent.unwrap()).unwrap();
        assert_eq!(intent.get(Field::Title).unwrap().updated_at_ms, 95);
        assert_eq!(intent.get(Field::Url).unwrap().updated_at_ms, 70);
        assert_eq!(body_version(&store), (22, true));
        let after = images(&store);
        for (id, image) in &before {
            assert_eq!(after[id], *image, "{id} stays as a backup");
        }
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
/// What a merge compares: every cell outside device data, stamps, the seed,
/// the merge key's cells and place. A Pin's secondary title (a bookmark-only
/// cell, NULL on a native Pin) that differs keeps the conversion blocked.
#[test]
fn a_merge_refuses_copies_that_differ_in_a_compared_cell() {
    let f = copies();
    let db = f.connection();
    db.execute(
        "UPDATE tab_rows SET secondary_title='different' WHERE local_id='other-pin'",
        [],
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let original = physical(&store.db);
    let outcome = widen_with(&mut store, None, 213);
    assert!(
        matches!(
            outcome,
            Outcome::Rejected {
                reason: Rejection::ScopeApplicationBlocked,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(physical(&store.db), original);
}
/// A unit of three whose third member's copy differs in content in Other
/// (the legacy client's mode-10 shape). The members that merged agree on
/// Default's list, which is placed whole; the differing copy becomes its own
/// Pin with a derived lineage and is left alone: its anchor, slot and layout
/// are cleared. M4 blocked this conversion (`UnitError::Disagreeing`).
#[test]
fn a_copy_whose_unit_is_not_placed_is_left_alone() {
    let f = copies();
    let db = f.connection();
    copy(&db, "pin-b", "second", 1, Some("Default"));
    copy(&db, "pin-c", "third", 2, Some("Default"));
    copy(&db, "other-b", "second", 1, Some("Other"));
    copy(&db, "other-c", "third", 2, Some("Other"));
    for (anchor, members) in [
        ("pin-a", ["pin-a", "pin-b", "pin-c"]),
        ("other-pin", ["other-pin", "other-b", "other-c"]),
    ] {
        for (slot, member) in members.iter().enumerate() {
            db.execute(
                "UPDATE tab_rows SET split_anchor=?,split_slot=?,layout='grid' WHERE local_id=?",
                params![anchor, slot as i64, member],
            )
            .unwrap();
        }
    }
    let mut value = intents(&db);
    value
        .edit(Field::Title, "changed".into(), 96, None)
        .unwrap();
    db.execute(
        "UPDATE tab_rows SET title='changed',content_stamp=96,content_intent=? WHERE local_id='other-c'",
        [ContentIntentValue(value)],
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let outcome = widen_with(&mut store, None, 215);
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    type Row = (String, Option<String>, Option<i64>, Option<String>);
    let app: Vec<Row> = store
        .db
        .prepare("SELECT title,split_anchor,split_slot,layout FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 ORDER BY local_index")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(app.len(), 4, "{app:?}");
    let anchor = app[0].1.clone().unwrap();
    for (i, row) in app[..3].iter().enumerate() {
        assert_eq!(
            (row.1.as_deref(), row.2, row.3.as_deref()),
            (Some(anchor.as_str()), Some(i as i64), Some("grid"))
        );
    }
    assert_eq!(app[3], ("changed".into(), None, None, None));
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
/// `Alias` stays an explicit scope case (the coordinator's choice; open point
/// 55 of the M5 plan): copies of one Pin whose lineage spellings differ only
/// in case, which only imported legacy data holds. A rule that picked one
/// spelling from local state could make devices diverge, so the widening
/// stays pending: the follower answers `RepairRequired`, a Pin edit
/// `STALE_SCOPE`, nothing is written to the Pins, and a cancel ends it.
#[test]
fn copies_whose_lineage_spellings_differ_stay_an_explicit_case_that_a_cancel_ends() {
    use crate::data::pin_scope::follower::{Progress, Trigger};
    let f = copies();
    let db = f.connection();
    for (id, lineage) in [
        ("pin-a", "ABCDEF00-0000-0000-0000-000000000000"),
        ("other-pin", "abcdef00-0000-0000-0000-000000000000"),
    ] {
        db.execute(
            "UPDATE tab_rows SET pin_lineage=CAST(? AS BLOB) WHERE local_id=?",
            params![lineage, id],
        )
        .unwrap();
    }
    drop(db);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = physical(&store.db);
    let (choice, result) = choose(&mut store, Scope::App, 217);
    let progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    assert!(
        matches!(progress, Progress::RepairRequired { .. }),
        "{progress:?}"
    );
    assert_eq!(physical(&store.db), before);
    let mut edit = Request {
        operation: OperationId::from_bytes([218; 16]),
        store: store.token.store,
        expected_revision: None,
        command: Command::EditPin(Edit {
            id: LocalTabId::new("pin-a".into()).unwrap(),
            owner: Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
            scope_generation: store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .generation,
            title: Some("new".into()),
            url: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &edit, date()).unwrap(),
        Outcome::Rejected {
            reason: Rejection::StaleScope,
            ..
        }
    ));
    edit.operation = OperationId::from_bytes([219; 16]);
    edit.command = Command::CancelPinScope(phi_core::pins::scope::CancelScope {
        transition: choice.operation,
        desired_revision: result.revision(),
    });
    let cancelled = store.execute_at(store.token(), &edit, date()).unwrap();
    assert!(
        !matches!(cancelled, Outcome::Rejected { .. }),
        "{cancelled:?}"
    );
    let state = store.inspect_pin_scope(store.token()).unwrap().unwrap();
    assert_eq!((state.actual, state.pending), (Scope::Profile, None));
    assert_eq!(physical(&store.db), before, "nothing lost");
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// Wider splits slice 6 part 2: a unit in Default and Other (three copies
/// each). `layout` sets Other's layout; `pending` gives Default's members a
/// pending member-list and layout intent. Returns the fixture.
fn unit_copies(other_layout: &str, pending: Option<i64>) -> Fixture {
    let f = copies();
    let db = f.connection();
    copy(&db, "pin-b", "second", 1, Some("Default"));
    copy(&db, "pin-c", "third", 2, Some("Default"));
    copy(&db, "other-b", "second", 1, Some("Other"));
    copy(&db, "other-c", "third", 2, Some("Other"));
    for (anchor, members, layout) in [
        ("pin-a", ["pin-a", "pin-b", "pin-c"], "horizontal"),
        (
            "other-pin",
            ["other-pin", "other-b", "other-c"],
            other_layout,
        ),
    ] {
        for (slot, member) in members.iter().enumerate() {
            db.execute(
                "UPDATE tab_rows SET split_anchor=?,split_slot=?,layout=? WHERE local_id=?",
                params![anchor, slot as i64, layout, member],
            )
            .unwrap();
        }
    }
    if let Some(stamp) = pending {
        let list = phi_core::split_wire::encode_pane_lineages(&[
            "00000000-0000-0000-0000-000000000000".into(),
            "second".into(),
            "third".into(),
        ]);
        for member in ["pin-a", "pin-b", "pin-c"] {
            let mut value = intents_of(&db, member);
            value
                .edit(Field::SplitPanes, list.clone(), stamp, None)
                .unwrap();
            value
                .edit(Field::SplitLayout, "horizontal".into(), stamp, None)
                .unwrap();
            db.execute(
                "UPDATE tab_rows SET content_intent=? WHERE local_id=?",
                params![ContentIntentValue(value), member],
            )
            .unwrap();
        }
    }
    drop(db);
    f
}
fn intents_of(db: &Connection, id: &str) -> Intents {
    db.query_row(
        "SELECT content_intent FROM tab_rows WHERE local_id=?",
        [id],
        |r| r.get::<_, Option<ContentIntentValue>>(0),
    )
    .unwrap()
    .map(|v| v.0)
    .unwrap_or_default()
}
/// The App units: per member (lineage, anchor, slot, SplitPanes intent
/// value and stamp, SplitLayout intent value), by anchor then slot.
type AppMember = (String, String, i64, Option<(String, i64)>, Option<String>);
fn app_units(store: &Store<'_, '_>) -> Vec<AppMember> {
    store
        .db
        .prepare("SELECT pin_lineage,split_anchor,split_slot,content_intent FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND split_anchor IS NOT NULL ORDER BY split_anchor,split_slot")
        .unwrap()
        .query_map([], |r| {
            let intent = r.get::<_, Option<ContentIntentValue>>(3)?.map(|v| v.0);
            Ok((
                String::from_utf8(r.get::<_, Vec<u8>>(0)?).unwrap(),
                r.get(1)?,
                r.get(2)?,
                intent.as_ref().and_then(|i| {
                    i.get(Field::SplitPanes)
                        .map(|v| (v.str().to_owned(), v.updated_at_ms))
                }),
                intent
                    .as_ref()
                    .and_then(|i| i.get(Field::SplitLayout).map(|v| v.str().to_owned())),
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Copies of a unit that differ in layout stay two units (the owner's
/// decision of 2026-11-19); one copy's members get derived lineages. That unit
/// states its own members as a `SplitPanes` intent sealed with the
/// conversion's reserved stamp, so every peer forms it (its seeds still name
/// the source lineages, which leave it unsplit there); the other unit states
/// nothing new.
#[test]
fn a_unit_kept_apart_with_derived_lineages_states_its_own_member_list() {
    let f = unit_copies("vertical-other", None);
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let high = store.control.state().unwrap().high_water;
    let outcome = widen_with(&mut store, None, 217);
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    let units = app_units(&store);
    assert_eq!(units.len(), 6, "{units:?}");
    let mut derived = 0;
    for unit in units.chunks(3) {
        let sources = ["00000000-0000-0000-0000-000000000000", "second", "third"];
        let own: Vec<String> = unit
            .iter()
            .map(|m| phi_core::pin_identity::local_lineage_key(&m.0))
            .collect();
        if unit.iter().map(|m| m.0.as_str()).eq(sources) {
            assert!(unit.iter().all(|m| m.3.is_none()), "{unit:?}");
            continue;
        }
        derived += 1;
        let list = phi_core::split_wire::encode_pane_lineages(&own);
        for m in unit {
            let (value, stamp) = m.3.clone().expect("derived list");
            assert_eq!(value, list);
            assert!(stamp > high, "reserved stamp");
        }
    }
    assert_eq!(derived, 1);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// Equal copies of a unit merge; the representative's pending member-list
/// and layout intents stay on the merged rows (before part 2 the merge wrote
/// only title, URL and partner intents and dropped them).
#[test]
fn a_merged_unit_keeps_the_representatives_pending_list_and_layout() {
    let f = unit_copies("horizontal", Some(97));
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let outcome = widen_with(&mut store, None, 219);
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    let units = app_units(&store);
    assert_eq!(units.len(), 3, "{units:?}");
    let list = phi_core::split_wire::encode_pane_lineages(&[
        "00000000-0000-0000-0000-000000000000".into(),
        "second".into(),
        "third".into(),
    ]);
    for m in &units {
        assert_eq!(m.3, Some((list.clone(), 97)), "{m:?}");
        assert_eq!(m.4.as_deref(), Some("horizontal"), "{m:?}");
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
