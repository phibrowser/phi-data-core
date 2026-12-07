//! Schema 11, wider splits (slice 2): the Pin graph admission of splits of
//! three or four panes at mount, the refusals of the paths that would split a
//! unit before their whole-unit rules (slice 4, module `slice4`), the row
//! images of a member, and the bookmark panes 3 and 4 (whose commands slice 5
//! witnesses in `data_bookmark_wide_tests.rs`). The SQL refusals of the unit and pane shapes are
//! witnessed by `schema::tests::wide_split_columns_refuse_illegal_shapes_in_sql`.
use super::conversion::{bookmark, tab, to_pins, tree_owner};
use super::*;
use crate::pin_evidence;
use phi_core::{
    bookmarks::{
        cloning::{CloneBookmarks, ClonedRow},
        editing::Patch,
        movement::{Destination, Parent},
    },
    pins::{Delete, SetPinSplit, Transfer, TransferRequest},
};
use rusqlite::types::Value;

fn at(operation: u8, command: Command) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command,
    }
}
/// Pins copied from `pin-a`'s owner, each with its own lineage and index.
fn pins(db: &Connection, ids: &[&str]) {
    for (n, id) in ids.iter().enumerate() {
        db.execute("INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,profile_id,space_ref_kind,space_id,pin_lineage,pin_dormant,pin_owner_kind,pin_owner_id,revision,layout) SELECT ?1,3,1,'member','https://member.test/',?2,created_at,updated_at,0,'',0,0,0,profile_id,space_ref_kind,space_id,CAST(?1 AS BLOB),0,pin_owner_kind,pin_owner_id,0,'vertical' FROM tab_rows WHERE local_id='pin-a'",params![id,n as i64+1]).unwrap();
    }
}
/// Memberships (row, anchor, slot), written together.
fn join(db: &Connection, members: &[(&str, &str, i64)]) {
    db.execute_batch("BEGIN").unwrap();
    for (id, anchor, slot) in members {
        db.execute(
            "UPDATE tab_rows SET split_anchor=?,split_slot=? WHERE local_id=?",
            params![anchor, slot, id],
        )
        .unwrap();
    }
    db.execute_batch("COMMIT").unwrap();
}
fn mount(fixture: &Fixture) -> Result<(), Error> {
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    Store::open(&mut control, &fixture.path).map(drop)
}
type Shape = Vec<(String, Option<String>, Option<i64>, Option<String>, i64)>;
/// Every Pin's ID, unit membership, partner and index.
fn shape(db: &Connection) -> Shape {
    db.prepare("SELECT local_id,split_anchor,split_slot,split_partner,local_index FROM tab_rows WHERE row_kind=3 ORDER BY local_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
const UNIT: &[(&str, &str, i64)] = &[
    ("pin-a", "pin-a", 0),
    ("pin-b", "pin-a", 1),
    ("pin-c", "pin-a", 2),
];

#[test]
fn wide_units_of_three_and_four_mount() {
    for four in [false, true] {
        let fixture = fixture(1);
        let db = fixture.connection();
        pins(&db, &["pin-b", "pin-c", "pin-d"]);
        join(&db, UNIT);
        if four {
            join(&db, &[("pin-d", "pin-a", 3)]);
        }
        drop(db);
        mount(&fixture).unwrap();
    }
}

/// Each unit shape that SQL cannot refuse, or that a writer bypassing the
/// CHECKs could leave, is refused at mount with the reason of the existing
/// split-link refusals, and the store stays byte-identical.
#[test]
fn inconsistent_wide_units_are_refused_at_mount_without_mutation() {
    type Case = (&'static str, i64, &'static str);
    let cases: &[Case] = &[
        (
            "unit of two",
            1,
            "UPDATE tab_rows SET split_anchor='pin-a',split_slot=0 WHERE local_id='pin-a'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=1 WHERE local_id='pin-b'",
        ),
        (
            "unit of five",
            1,
            "PRAGMA ignore_check_constraints=ON; UPDATE tab_rows SET split_anchor='pin-a',split_slot=0 WHERE local_id='pin-a'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=1 WHERE local_id='pin-b'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=2 WHERE local_id='pin-c'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=3 WHERE local_id='pin-d'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=4 WHERE local_id='pin-e'",
        ),
        (
            "gap in the slots",
            1,
            "UPDATE tab_rows SET split_anchor='pin-a',split_slot=0 WHERE local_id='pin-a'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=1 WHERE local_id='pin-b'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=3 WHERE local_id='pin-c'",
        ),
        (
            "anchor outside slot 0",
            1,
            "PRAGMA ignore_check_constraints=ON; UPDATE tab_rows SET split_anchor='pin-a',split_slot=1 WHERE local_id='pin-a'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=0 WHERE local_id='pin-b'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=2 WHERE local_id='pin-c'",
        ),
        (
            "mixed owners",
            1,
            "UPDATE tab_rows SET profile_id=NULL,pin_owner_kind=0,pin_owner_id='' WHERE local_id='pin-c'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=0 WHERE local_id='pin-a'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=1 WHERE local_id='pin-b'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=2 WHERE local_id='pin-c'",
        ),
        (
            "mixed dormancy",
            2,
            "UPDATE tab_rows SET space_ref_kind=NULL,space_id=NULL,pin_owner_kind=1,pin_owner_id='Default' WHERE local_id IN ('pin-b','pin-c','pin-d'); UPDATE tab_rows SET pin_dormant=1 WHERE local_id='pin-d'; UPDATE tab_rows SET split_anchor='pin-b',split_slot=0 WHERE local_id='pin-b'; UPDATE tab_rows SET split_anchor='pin-b',split_slot=1 WHERE local_id='pin-c'; UPDATE tab_rows SET split_anchor='pin-b',split_slot=2 WHERE local_id='pin-d'",
        ),
        (
            "member with a partner link",
            1,
            "PRAGMA ignore_check_constraints=ON; UPDATE tab_rows SET split_anchor='pin-a',split_slot=0 WHERE local_id='pin-a'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=1,split_partner='pin-d' WHERE local_id='pin-b'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=2 WHERE local_id='pin-c'",
        ),
        (
            "row partnering a member",
            1,
            "UPDATE tab_rows SET split_anchor='pin-a',split_slot=0 WHERE local_id='pin-a'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=1 WHERE local_id='pin-b'; UPDATE tab_rows SET split_anchor='pin-a',split_slot=2 WHERE local_id='pin-c'; UPDATE tab_rows SET split_partner='pin-b' WHERE local_id='pin-d'",
        ),
    ];
    for (name, scope, change) in cases {
        // The same store without the faulty memberships mounts.
        let base = fixture(*scope);
        pins(&base.connection(), &["pin-b", "pin-c", "pin-d", "pin-e"]);
        mount(&base).unwrap();
        let fixture = fixture(*scope);
        let db = fixture.connection();
        pins(&db, &["pin-b", "pin-c", "pin-d", "pin-e"]);
        db.execute_batch(change).unwrap();
        drop(db);
        let before = fixture.scan().digest();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let state = control.state().unwrap();
        let checkpoint = control.checkpoint().unwrap();
        let result = Store::open(&mut control, &fixture.path).map(drop);
        assert!(
            matches!(result, Err(Error::UnsupportedState)),
            "{name}: {result:?}"
        );
        assert_eq!(fixture.scan().digest(), before, "{name}");
        assert_eq!(control.state().unwrap(), state, "{name}");
        assert_eq!(control.checkpoint().unwrap(), checkpoint, "{name}");
    }
}

/// Slice 3 replaced the slice-2 refusals of `DeletePin`, `TransferPin` and
/// `SetPinSplit` with whole-unit rules (`data_pin_wide_command_tests.rs`).
/// Still refused before writing: a partner hint on or naming a member (hints
/// are pair-only) and a two-pane list (a pair is the partner form); slice 5
/// replaced the refusal of the conversion of a member to a bookmark with the
/// conversion of the whole unit (`data_bookmark_wide_tests.rs` and the
/// conversion witnesses). A title edit of a member rewrites no link and is
/// applied; a solo beside the unit is deleted as before and the unit still
/// mounts.
#[test]
fn commands_touching_a_wide_member_refuse_and_title_edits_apply() {
    let fixture = fixture(1);
    let db = fixture.connection();
    pins(&db, &["pin-b", "pin-c", "pin-e"]);
    join(&db, UNIT);
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let generation = Generation::new(4).unwrap();
    let delete = |id: &str| {
        Command::DeletePin(Delete {
            only_this_pane: false,
            id: tab(id),
            owner: owner(1),
            scope_generation: generation,
        })
    };
    let transfer = |id: &str, hint: Option<&str>| {
        Command::TransferPin(TransferRequest {
            scope_generation: generation,
            transfer: Transfer {
                id: tab(id),
                source: owner(1),
                target: owner(1),
                partner_hint: hint.map(tab),
                index: 3,
                index_includes_source: false,
            },
        })
    };
    let split = |id: &str, panes: &[&str]| {
        Command::SetPinSplit(SetPinSplit {
            panes: panes.iter().copied().map(tab).collect(),
            id: tab(id),
            owner: owner(1),
            scope_generation: generation,
            partner: None,
            layout: Patch::Keep,
        })
    };
    let refused = [
        (
            "TransferPin hinting a member",
            transfer("pin-e", Some("pin-b")),
        ),
        (
            "TransferPin of a member with a hint",
            transfer("pin-c", Some("pin-a")),
        ),
        (
            "SetPinSplit with two panes",
            split("pin-e", &["pin-e", "pin-c"]),
        ),
    ];
    let before = shape(&store.db);
    for (n, (name, command)) in refused.into_iter().enumerate() {
        assert_eq!(
            store
                .execute_at(store.token(), &at(40 + n as u8, command), date())
                .unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(0).unwrap(),
                reason: Rejection::InvalidState
            },
            "{name}"
        );
        assert_eq!(shape(&store.db), before, "{name}");
    }
    let mut title = edit(1, 60, Some("Member title"), None);
    let Command::EditPin(e) = &mut title.command else {
        unreachable!()
    };
    e.id = tab("pin-b");
    assert!(matches!(
        store.execute_at(store.token(), &title, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(shape(&store.db), before);
    assert!(matches!(
        store
            .execute_at(store.token(), &at(61, delete("pin-e")), date())
            .unwrap(),
        Outcome::Changed(_)
    ));
    let after = shape(&store.db);
    assert_eq!(
        after
            .iter()
            .map(|r| (r.0.as_str(), r.1.as_deref(), r.2))
            .collect::<Vec<_>>(),
        [
            ("pin-a", Some("pin-a"), Some(0)),
            ("pin-b", Some("pin-a"), Some(1)),
            ("pin-c", Some("pin-a"), Some(2)),
        ]
    );
    drop(store);
    Store::open(&mut control, &fixture.path).unwrap();
}

// Scope conversion, landing, repairs and late deaths of units (slice 4).
#[path = "data_pin_wide_scope_tests.rs"]
mod slice4;

/// A member's original row image carries all six new columns (and a Pin's
/// bookmark panes absent); its comparable image omits only the anchor, a
/// local ID like the partner link, while the slot participates.
#[test]
fn wide_member_images_carry_the_unit_and_compare_without_the_anchor() {
    let fixture = fixture(1);
    let mut db = fixture.connection();
    pins(&db, &["pin-b", "pin-c"]);
    join(&db, UNIT);
    let capture = |db: &mut Connection| {
        let tx = db.transaction().unwrap();
        pin_evidence::capture(
            &tx,
            StoreId::from_bytes([2; 16]),
            StoreRevision::new(0).unwrap(),
            &[tab("pin-b")],
        )
        .unwrap()
        .remove(0)
    };
    let image = capture(&mut db);
    let decoded = image.validate().unwrap();
    let cells: Vec<_> = decoded
        .pin()
        .iter()
        .filter(|c| c.id() >= 38)
        .map(|c| (c.id(), Value::try_from(c.value()).unwrap()))
        .collect();
    assert_eq!(
        cells,
        [
            (38, Value::Text("pin-a".into())),
            (39, Value::Integer(1)),
            (40, Value::Null),
            (41, Value::Null),
            (42, Value::Null),
            (43, Value::Null),
        ]
    );
    // The anchor alone changed: a mechanical reframe keeps the comparable bytes.
    let moved = pin_evidence::rewrite_mechanical(
        &image.original,
        &std::collections::BTreeMap::from([(38, Value::Text("other-anchor".into()))]),
    )
    .unwrap();
    assert_ne!(moved, image.original);
    assert_eq!(
        pin_evidence::decode_original(&moved).unwrap().comparable(),
        image.comparable
    );
    // The slot alone changed: the comparable bytes differ.
    db.execute(
        "UPDATE tab_rows SET split_slot=3 WHERE local_id='pin-b'",
        [],
    )
    .unwrap();
    let reslotted = capture(&mut db);
    assert_ne!(reslotted.comparable, image.comparable);
    // A forged Pin image with a bookmark pane, or a member with a partner
    // link, is no valid original.
    for (id, value) in [
        (40, Value::Text("https://three.test/".into())),
        (21, Value::Text("pin-c".into())),
    ] {
        let mut forged = image.original.clone();
        let decoded = pin_evidence::decode_original(&image.original).unwrap();
        let cell = decoded.pin().iter().find(|c| c.id() == id).unwrap();
        assert_eq!(Value::try_from(cell.value()).unwrap(), Value::Null);
        // NULL is encoded as the column ID then tag 0; splice a TEXT cell in.
        let marker = [&id.to_be_bytes()[..], &[0u8]].concat();
        let at = forged
            .windows(marker.len())
            .position(|w| w == marker.as_slice())
            .unwrap();
        let Value::Text(text) = &value else {
            unreachable!()
        };
        let mut cell = id.to_be_bytes().to_vec();
        cell.push(3);
        cell.extend_from_slice(&(text.len() as u64).to_be_bytes());
        cell.extend_from_slice(text.as_bytes());
        forged.splice(at..at + marker.len(), cell);
        assert_eq!(
            pin_evidence::decode_original(&forged).err(),
            Some(pin_evidence::DecodeError::InvalidRow),
            "{id}"
        );
    }
}

/// Bookmark panes 3 and 4: slice 2 refused cloning or converting a bookmark
/// that has them; slice 5 copies them and converts them as stated (the rules
/// and their reference cases are in `data_bookmark_wide_tests.rs`).
#[test]
fn bookmarks_with_panes_three_and_four_are_cloned_and_converted_with_them() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let Outcome::Created { ids, .. } = store
        .execute_at(
            store.token(),
            &at(
                20,
                bookmark(
                    "Split",
                    "https://one.test/",
                    Some(("https://two.test/", Some("Two"))),
                    false,
                ),
            ),
            date(),
        )
        .unwrap()
    else {
        panic!()
    };
    let id = ids[0].clone();
    store
        .db
        .execute(
            "UPDATE tab_rows SET pane3_url='https://three.test/',pane3_title='Three',pane4_url='https://four.test/' WHERE local_id=?",
            [id.as_str()],
        )
        .unwrap();
    let clone = Command::CloneBookmarks(CloneBookmarks {
        rows: vec![ClonedRow {
            id: id.clone(),
            whole: false,
        }],
        source: tree_owner(),
        destination: Destination {
            owner: tree_owner(),
            parent: Parent::UseRoot,
        },
        index: None,
    });
    // Slice 5 replaced slice 2's refusals: the copy carries panes 3 and 4,
    // and a conversion converts them when the request states them; a request
    // that states the bookmark as a pair is refused as a misstated split.
    let revision = store.revision(store.token()).unwrap();
    assert_eq!(
        store
            .execute_at(
                store.token(),
                &at(30, to_pins(std::slice::from_ref(&id), &[true])),
                date()
            )
            .unwrap(),
        Outcome::Rejected {
            revision,
            reason: Rejection::InvalidState
        }
    );
    let Outcome::Created { ids: copy, .. } = store
        .execute_at(store.token(), &at(31, clone), date())
        .unwrap()
    else {
        panic!()
    };
    let panes = |id: &LocalTabId| -> [Option<String>; 4] {
        store
            .db
            .query_row(
                "SELECT pane3_url,pane3_title,pane4_url,pane4_title FROM tab_rows WHERE local_id=?",
                [id.as_str()],
                |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
            )
            .unwrap()
    };
    assert_eq!(panes(&copy[0]), panes(&id));
    let mut convert = to_pins(std::slice::from_ref(&id), &[true]);
    let Command::ConvertBookmarksToPins(c) = &mut convert else {
        unreachable!()
    };
    c.bookmarks[0].extra_panes = 2;
    let outcome = store
        .execute_at(store.token(), &at(32, convert), date())
        .unwrap();
    let Outcome::Created { ids: pins, .. } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(pins.len(), 4);
}
