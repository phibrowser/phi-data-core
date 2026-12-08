//! Wider splits (slice 4): scope conversion of splits of three or four panes,
//! the Pin ID changes it answers, and the conversions that cannot place a
//! unit whole (blocked, never dissolved).
use super::*;
use phi_core::pins::scope::{ApplyScope, ChangeScope, IdChanges};

/// Copies `from` (and its assets) into the Profile `Other` as `o-<from>`,
/// keeping every other column; a member's anchor becomes `o-<anchor>`.
pub(super) fn copy_to_other(db: &Connection, ids: &[&str]) {
    db.execute_batch("BEGIN").unwrap();
    for id in ids {
        db.execute_batch(&format!(
            "CREATE TEMP TABLE copied AS SELECT * FROM tab_rows WHERE local_id='{id}';
             UPDATE copied SET local_id='o-'||local_id,profile_id='Other',pin_owner_id='Other',split_anchor=CASE WHEN split_anchor IS NULL THEN NULL ELSE 'o-'||split_anchor END;
             INSERT INTO tab_rows SELECT * FROM copied;
             DROP TABLE copied;
             INSERT INTO tab_assets SELECT 'o-'||tab_id,pane,format,bytes,width,height FROM tab_assets WHERE tab_id='{id}';"
        ))
        .unwrap();
    }
    db.execute_batch("COMMIT").unwrap();
}
pub(super) fn add_other_profile(db: &Connection) {
    db.execute(
        "INSERT INTO profiles VALUES('Other','other-guid',NULL,NULL,NULL,0,0,0)",
        [],
    )
    .unwrap();
}
type Unit = Vec<(String, String, i64, Vec<u8>)>;
/// The units of one owner key: (ID, anchor, slot, lineage) in slot order per
/// anchor.
fn units(db: &Connection, owner_kind: i64, owner: &str) -> Unit {
    db.prepare("SELECT local_id,split_anchor,split_slot,pin_lineage FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=? AND pin_owner_id=? AND split_anchor IS NOT NULL ORDER BY split_anchor,split_slot")
        .unwrap()
        .query_map(params![owner_kind, owner], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn convert(
    store: &mut Store<'_, '_>,
    source: Scope,
    target: Scope,
    operation: u8,
) -> (Request, Outcome) {
    let choice = at(
        operation,
        Command::ChangePinScope(ChangeScope {
            source,
            target,
            generation: Generation::new(4).unwrap(),
            preferred_profile: Some(LocalProfileId::new("Default".into()).unwrap()),
            preferred_space: None,
        }),
    );
    let Outcome::PinScopeRequested { revision, .. } =
        store.execute_at(store.token(), &choice, date()).unwrap()
    else {
        panic!("choice refused");
    };
    let apply = at(
        operation + 1,
        Command::ApplyPinScope(ApplyScope {
            transition: choice.operation,
            desired_revision: revision,
        }),
    );
    let outcome = store.execute_at(store.token(), &apply, date()).unwrap();
    (apply, outcome)
}
fn lineage(db: &Connection, id: &str) -> Vec<u8> {
    db.query_row(
        "SELECT pin_lineage FROM tab_rows WHERE local_id=?",
        [id],
        |r| r.get(0),
    )
    .unwrap()
}

/// Widening one Profile into App copies the unit whole: new IDs, the copy of
/// the source anchor as anchor, the pane order kept; the source rows stay as
/// inactive backups with their own unit. The ID changes are read back from
/// the durable record, the same for the command, its retry and a new mount.
#[test]
fn widening_converts_a_unit_whole_and_answers_its_id_changes() {
    let fixture = fixture(1);
    let db = fixture.connection();
    pins(&db, &["pin-b", "pin-c"]);
    join(&db, UNIT);
    let source_lineages: Vec<_> = ["pin-a", "pin-b", "pin-c"]
        .iter()
        .map(|id| lineage(&db, id))
        .collect();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let source_before = units(&store.db, 1, "Default");
    let (apply, outcome) = convert(&mut store, Scope::Profile, Scope::App, 91);
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    assert_eq!(units(&store.db, 1, "Default"), source_before);
    let app = units(&store.db, 0, "");
    assert_eq!(app.len(), 3);
    assert!(app.iter().all(|(_, anchor, _, _)| anchor == &app[0].0));
    assert_eq!(app.iter().map(|u| u.2).collect::<Vec<_>>(), vec![0, 1, 2]);
    assert_eq!(
        app.iter().map(|u| u.3.clone()).collect::<Vec<_>>(),
        source_lineages
    );
    let changes = store
        .pin_scope_id_changes(store.token(), apply.operation)
        .unwrap()
        .unwrap();
    let id = |s: &str| LocalTabId::new(s.into()).unwrap();
    let mut expected: Vec<_> = ["pin-a", "pin-b", "pin-c"]
        .iter()
        .zip(&app)
        .map(|(old, new)| (id(old), id(&new.0)))
        .collect();
    expected.sort();
    assert_eq!(
        changes,
        vec![IdChanges {
            owner: Owner::App,
            changes: expected
        }]
    );
    // A retried Apply answers the same, and so does the map.
    assert_eq!(
        store.execute_at(store.token(), &apply, date()).unwrap(),
        outcome
    );
    assert_eq!(
        store
            .pin_scope_id_changes(store.token(), apply.operation)
            .unwrap()
            .unwrap(),
        changes
    );
    assert_eq!(
        store
            .pin_scope_id_changes(store.token(), OperationId::from_bytes([7; 16]))
            .unwrap(),
        None
    );
    drop(store);
    let store = Store::open(&mut control, &fixture.path).unwrap();
    assert_eq!(
        store
            .pin_scope_id_changes(store.token(), apply.operation)
            .unwrap()
            .unwrap(),
        changes
    );
}

/// Narrowing App into two Profiles copies a unit of four into each Profile,
/// its anchor remapped per owner and its slots kept; one old ID maps to one
/// new ID in each owner.
#[test]
fn narrowing_copies_a_unit_into_every_profile() {
    let fixture = fixture(0);
    let db = fixture.connection();
    add_other_profile(&db);
    pins(&db, &["pin-b", "pin-c", "pin-d"]);
    join(
        &db,
        &[
            ("pin-a", "pin-a", 0),
            ("pin-b", "pin-a", 1),
            ("pin-c", "pin-a", 2),
            ("pin-d", "pin-a", 3),
        ],
    );
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let (apply, outcome) = convert(&mut store, Scope::App, Scope::Profile, 93);
    assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    let changes = store
        .pin_scope_id_changes(store.token(), apply.operation)
        .unwrap()
        .unwrap();
    assert_eq!(changes.len(), 2);
    for (profile, owner_changes) in ["Default", "Other"].iter().zip(&changes) {
        assert_eq!(
            owner_changes.owner,
            Owner::Profile(LocalProfileId::new((*profile).into()).unwrap())
        );
        let unit = units(&store.db, 1, profile);
        assert_eq!(unit.len(), 4, "{profile}");
        assert!(unit.iter().all(|(_, anchor, _, _)| anchor == &unit[0].0));
        assert_eq!(
            unit.iter().map(|u| u.2).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        let old: Vec<_> = owner_changes
            .changes
            .iter()
            .map(|(o, _)| o.as_str())
            .collect();
        assert_eq!(old, vec!["pin-a", "pin-b", "pin-c", "pin-d"]);
        for (old, new) in &owner_changes.changes {
            let slot = unit.iter().find(|u| u.0 == new.as_str()).unwrap().2;
            let source_slot: i64 = store
                .db
                .query_row(
                    "SELECT split_slot FROM tab_rows WHERE local_id=?",
                    [old.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(slot, source_slot);
        }
    }
    drop(store);
    Store::open(&mut control, &fixture.path).unwrap();
}

/// Widening two Profiles that hold equal copies of one unit collapses them
/// into one unit (several old IDs map to one new ID); when one member's copy
/// differs, the other members merge but that one does not, so the merged
/// members would name two target units: the conversion is blocked and
/// nothing changes (the Mac shrinks or splits the lists instead).
#[test]
fn widening_collapses_equal_units_and_leaves_a_differing_member_alone() {
    for differ in [false, true] {
        let fixture = fixture(1);
        let db = fixture.connection();
        add_other_profile(&db);
        pins(&db, &["pin-b", "pin-c"]);
        join(&db, UNIT);
        copy_to_other(&db, &["pin-a", "pin-b", "pin-c"]);
        if differ {
            db.execute(
                "UPDATE tab_rows SET title='changed' WHERE local_id='o-pin-b'",
                [],
            )
            .unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let before = shape(&store.db);
        let (apply, outcome) = convert(&mut store, Scope::Profile, Scope::App, 95);
        if differ {
            // Slice 4b (kind-31 v23): old, the members merged into different
            // candidates blocked the conversion (`Disagreeing`); new, the unit
            // that the members agree on is placed whole and the differing copy
            // of `pin-b` is its own Pin without a split.
            let _ = before;
            assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
            assert_eq!(units(&store.db, 0, "").len(), 3);
            let solo: (String, Option<String>, Option<i64>) = store
                .db
                .query_row(
                    "SELECT title,split_anchor,split_slot FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 AND title='changed'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(solo, ("changed".into(), None, None));
            let changes = store
                .pin_scope_id_changes(store.token(), apply.operation)
                .unwrap()
                .unwrap();
            assert_eq!(changes[0].changes.len(), 6);
            drop(store);
            Store::open(&mut control, &fixture.path).unwrap();
            continue;
        }
        assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
        let app = units(&store.db, 0, "");
        assert_eq!(app.len(), 3);
        let changes = store
            .pin_scope_id_changes(store.token(), apply.operation)
            .unwrap()
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].changes.len(), 6);
        for (n, old) in ["pin-a", "pin-b", "pin-c"].iter().enumerate() {
            for old in [old.to_string(), format!("o-{old}")] {
                let new = &changes[0]
                    .changes
                    .iter()
                    .find(|(o, _)| o.as_str() == old)
                    .unwrap()
                    .1;
                assert_eq!(new.as_str(), app[n].0);
            }
        }
        drop(store);
        Store::open(&mut control, &fixture.path).unwrap();
    }
}
