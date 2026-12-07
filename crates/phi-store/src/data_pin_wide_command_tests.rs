//! Wider splits (slice 3): the Pin commands that write and change splits of
//! three or four panes, through the Store's command types (the host schema
//! names them since ABI 1.35, slice 7). Each test states its rule; the Mac comparison is
//! in `crates/phi-core/tests/pins.rs`.
use super::transfer::{assets, neighbor, row, target};
use super::*;
use crate::data::{
    images::ImageWrite,
    last_seen::Seen,
    read::{Content, Family},
};
use crate::values::ContentIntentValue;
use phi_core::bookmarks::creation::LocalAsset;
use phi_core::{
    bookmarks::{creation::UrlInput, editing::Patch},
    commands::PlannedIds,
    pins::{Create, Delete, NewPin, SetPinSplit, Transfer, TransferRequest},
};
use rusqlite::types::Value;
use std::collections::BTreeMap;

fn tab(id: &str) -> LocalTabId {
    LocalTabId::new(id.into()).unwrap()
}
fn at(operation: u8, command: Command) -> Request {
    let mut request = edit(1, operation, None, None);
    request.command = command;
    request
}
fn split(id: &str, partner: Option<&str>, panes: &[&str], layout: Patch<String>) -> Command {
    Command::SetPinSplit(SetPinSplit {
        id: tab(id),
        owner: owner(1),
        scope_generation: Generation::new(4).unwrap(),
        partner: partner.map(tab),
        layout,
        panes: panes.iter().copied().map(tab).collect(),
    })
}
fn delete(id: &str, only_this_pane: bool) -> Command {
    Command::DeletePin(Delete {
        id: tab(id),
        owner: owner(1),
        scope_generation: Generation::new(4).unwrap(),
        only_this_pane,
    })
}
/// (anchor, slot, partner, layout, index) of every Pin, by ID.
type Shape = BTreeMap<
    String,
    (
        Option<String>,
        Option<i64>,
        Option<String>,
        Option<String>,
        i64,
    ),
>;
fn shape(db: &Connection) -> Shape {
    db.prepare("SELECT local_id,split_anchor,split_slot,split_partner,layout,local_index FROM tab_rows WHERE row_kind=3")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?),
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn member(
    anchor: &str,
    slot: i64,
    layout: Option<&str>,
    index: i64,
) -> (
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
    i64,
) {
    (
        Some(anchor.into()),
        Some(slot),
        None,
        layout.map(str::to_owned),
        index,
    )
}
fn solo(
    layout: Option<&str>,
    index: i64,
) -> (
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
    i64,
) {
    (None, None, None, layout.map(str::to_owned), index)
}
fn pair(
    partner: &str,
    layout: Option<&str>,
    index: i64,
) -> (
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
    i64,
) {
    (
        None,
        None,
        Some(partner.into()),
        layout.map(str::to_owned),
        index,
    )
}
/// Every Pin's split intent: (value, accepted time), `None` when absent.
fn split_intents(db: &Connection) -> BTreeMap<String, Option<(String, i64)>> {
    db.prepare("SELECT local_id,content_intent FROM tab_rows WHERE row_kind=3")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<ContentIntentValue>>(1)?.and_then(|v| {
                    v.0.get(Field::SplitPartner)
                        .map(|s| (s.str().to_owned(), s.updated_at_ms))
                }),
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
fn panes(store: &Store<'_, '_>) -> BTreeMap<String, Vec<String>> {
    match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => pins
            .into_iter()
            .map(|p| {
                (
                    p.id.as_str().to_owned(),
                    p.panes.iter().map(|id| id.as_str().to_owned()).collect(),
                )
            })
            .collect(),
        other => panic!("{other:?}"),
    }
}
/// `pin-a` (claimed, `vertical`) and unclaimed neighbors, Profile scope.
fn neighbors(pair: bool, ids: &[&str]) -> Fixture {
    let fixture = established(1, pair);
    let db = fixture.connection();
    let start = if pair { 2 } else { 1 };
    for (n, id) in ids.iter().enumerate() {
        let index = start + n as i64;
        neighbor(
            &db,
            id,
            &format!("{id}-lineage"),
            index,
            ["aX", "aY", "aZ"][n],
        );
    }
    fixture
}
fn high_water(store: &Store<'_, '_>) -> i64 {
    store.control.state().unwrap().high_water
}

/// Widening a synced pair publishes its dissolution: both former partners
/// write the cleared partner (`""`) under the command stamp, the joining solo
/// writes nothing; every member takes the command row's layout. Shrinking the
/// unit back to a pair publishes the pair (each names the other, stamped) and
/// leaves the third member a solo with its layout cleared.
#[test]
fn widening_a_synced_pair_publishes_its_dissolution_and_shrinking_publishes_the_pair() {
    let fixture = neighbors(true, &["pin-c"]);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let before = split_intents(&store.db);
    assert_eq!(before["pin-c"], None);
    let widen = at(
        60,
        split("pin-a", None, &["pin-a", "pin-b", "pin-c"], Patch::Keep),
    );
    assert_eq!(
        store.execute_at(store.token(), &widen, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    let stamp = high_water(&store);
    assert!(stamp > 900);
    assert_eq!(
        shape(&store.db),
        BTreeMap::from([
            ("pin-a".into(), member("pin-a", 0, Some("vertical"), 0)),
            ("pin-b".into(), member("pin-a", 1, Some("vertical"), 1)),
            ("pin-c".into(), member("pin-a", 2, Some("vertical"), 2)),
        ])
    );
    let widened = split_intents(&store.db);
    assert_eq!(widened["pin-a"], Some((String::new(), stamp)));
    assert_eq!(widened["pin-b"], Some((String::new(), stamp)));
    assert_eq!(widened["pin-c"], None);
    assert_eq!(
        panes(&store)["pin-b"],
        ["pin-a", "pin-b", "pin-c"].map(String::from)
    );
    let shrink = at(61, split("pin-b", Some("pin-a"), &[], Patch::Keep));
    assert_eq!(
        store.execute_at(store.token(), &shrink, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(2).unwrap())
    );
    let second = high_water(&store);
    assert!(second > stamp);
    assert_eq!(
        shape(&store.db),
        BTreeMap::from([
            ("pin-a".into(), pair("pin-b", Some("vertical"), 0)),
            ("pin-b".into(), pair("pin-a", Some("vertical"), 1)),
            ("pin-c".into(), solo(None, 2)),
        ])
    );
    let shrunk = split_intents(&store.db);
    assert_eq!(shrunk["pin-a"], Some(("other-ǅ".into(), second)));
    assert_eq!(shrunk["pin-b"], Some(("legacy-ǅ".into(), second)));
    assert_eq!(shrunk["pin-c"], None);
    assert!(panes(&store).values().all(Vec::is_empty));
    drop(store);
    Store::open(&mut control, &fixture.path).unwrap();
}

/// The members' `SplitPanes` and `SplitLayout` intents: (list, layout).
fn wide_intents(db: &Connection) -> BTreeMap<String, (Option<String>, Option<String>)> {
    db.prepare("SELECT local_id,content_intent FROM tab_rows WHERE row_kind=3")
        .unwrap()
        .query_map([], |r| {
            let intent = r.get::<_, Option<ContentIntentValue>>(1)?;
            let get = |f| {
                intent
                    .as_ref()
                    .and_then(|v| v.0.get(f).map(|s| s.str().to_owned()))
            };
            Ok((
                r.get::<_, String>(0)?,
                (get(Field::SplitPanes), get(Field::SplitLayout)),
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Forming, widening, reordering, re-laying-out and dissolving a unit whose
/// members publish no partner change no partner intent and no cursor; since
/// wider splits slice 6 (Mac `461fd42d`) each step is stamped and states the
/// members' list (`SplitPanes`, `""` once dissolved) and a non-default layout
/// (`SplitLayout`, dropped once the row leaves every split). Before slice 6
/// this witness was `membership_order_and_layout_changes_of_a_unit_stay_local`
/// (no clock reservation, no intent). A repeat is a no-op.
#[test]
fn membership_order_and_layout_changes_of_a_unit_are_stamped_list_and_layout_intents() {
    let fixture = neighbors(false, &["pin-b", "pin-c", "pin-d"]);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let intents = split_intents(&store.db);
    let cursors = saved_cursors(&store.db);
    let mut last_high_water = high_water(&store);
    let steps = [
        (
            split("pin-a", None, &["pin-a", "pin-b", "pin-c"], Patch::Keep),
            BTreeMap::from([
                ("pin-a".into(), member("pin-a", 0, Some("vertical"), 0)),
                ("pin-b".into(), member("pin-a", 1, Some("vertical"), 1)),
                ("pin-c".into(), member("pin-a", 2, Some("vertical"), 2)),
                ("pin-d".into(), solo(None, 3)),
            ]),
        ),
        // Two members swap slots under the same anchor.
        (
            split("pin-b", None, &["pin-a", "pin-c", "pin-b"], Patch::Keep),
            BTreeMap::from([
                ("pin-a".into(), member("pin-a", 0, Some("vertical"), 0)),
                ("pin-b".into(), member("pin-a", 2, Some("vertical"), 1)),
                ("pin-c".into(), member("pin-a", 1, Some("vertical"), 2)),
                ("pin-d".into(), solo(None, 3)),
            ]),
        ),
        (
            split(
                "pin-d",
                None,
                &["pin-a", "pin-b", "pin-c", "pin-d"],
                Patch::Set("vertical".into()),
            ),
            BTreeMap::from([
                ("pin-a".into(), member("pin-a", 0, Some("vertical"), 0)),
                ("pin-b".into(), member("pin-a", 1, Some("vertical"), 1)),
                ("pin-c".into(), member("pin-a", 2, Some("vertical"), 2)),
                ("pin-d".into(), member("pin-a", 3, Some("vertical"), 3)),
            ]),
        ),
        (
            split(
                "pin-a",
                None,
                &["pin-d", "pin-c", "pin-a", "pin-b"],
                Patch::Keep,
            ),
            BTreeMap::from([
                ("pin-a".into(), member("pin-d", 2, Some("vertical"), 0)),
                ("pin-b".into(), member("pin-d", 3, Some("vertical"), 1)),
                ("pin-c".into(), member("pin-d", 1, Some("vertical"), 2)),
                ("pin-d".into(), member("pin-d", 0, Some("vertical"), 3)),
            ]),
        ),
        (
            split(
                "pin-b",
                None,
                &["pin-d", "pin-c", "pin-a", "pin-b"],
                Patch::Set("horizontal".into()),
            ),
            BTreeMap::from([
                ("pin-a".into(), member("pin-d", 2, Some("horizontal"), 0)),
                ("pin-b".into(), member("pin-d", 3, Some("horizontal"), 1)),
                ("pin-c".into(), member("pin-d", 1, Some("horizontal"), 2)),
                ("pin-d".into(), member("pin-d", 0, Some("horizontal"), 3)),
            ]),
        ),
        (
            split("pin-c", None, &[], Patch::Keep),
            BTreeMap::from([
                ("pin-a".into(), solo(None, 0)),
                ("pin-b".into(), solo(None, 1)),
                ("pin-c".into(), solo(None, 2)),
                ("pin-d".into(), solo(None, 3)),
            ]),
        ),
    ];
    for (n, (command, expected)) in steps.into_iter().enumerate() {
        let request = at(70 + n as u8, command);
        let revisions: Vec<_> = ["pin-a", "pin-b", "pin-c", "pin-d"]
            .iter()
            .map(|id| row(&store.db, id)["revision"].clone())
            .collect();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(StoreRevision::new(n as i64 + 1).unwrap()),
            "{n}"
        );
        assert_eq!(shape(&store.db), expected, "{n}");
        let stamped = high_water(&store);
        assert!(stamped > last_high_water, "{n}");
        last_high_water = stamped;
        assert_eq!(split_intents(&store.db), intents, "{n}");
        assert_eq!(saved_cursors(&store.db), cursors, "{n}");
        // Every member states one list of its unit's size; a solo states `""`
        // (or nothing, if it never was a member); the layout is stated only
        // when it is not the default.
        let wide = wide_intents(&store.db);
        let mut lists = std::collections::BTreeSet::new();
        for (id, shape) in &expected {
            let (list, layout) = &wide[id];
            if shape.0.is_some() {
                let list = list.clone().expect("member list");
                let members: Vec<String> = serde_json_free_split(&list);
                assert_eq!(
                    members.len(),
                    expected.values().filter(|s| s.0.is_some()).count(),
                    "{n} {id}"
                );
                lists.insert(list);
                assert_eq!(
                    layout.as_deref(),
                    (shape.3.as_deref() == Some("horizontal")).then_some("horizontal"),
                    "{n} {id}"
                );
            } else {
                assert!(matches!(list.as_deref(), None | Some("")), "{n} {id}");
                assert_eq!(layout, &None, "{n} {id}");
            }
        }
        assert!(lists.len() <= 1, "{n}");
        // Every row whose split changed carries the new revision.
        for (id, old) in ["pin-a", "pin-b", "pin-c", "pin-d"].iter().zip(revisions) {
            let now = row(&store.db, id)["revision"].clone();
            assert!(
                now == old || now == Value::Integer(n as i64 + 1),
                "{n} {id}"
            );
        }
        let repeat = at(90 + n as u8, request.command.clone());
        assert_eq!(
            store.execute_at(store.token(), &repeat, date()).unwrap(),
            Outcome::Unchanged(StoreRevision::new(n as i64 + 1).unwrap()),
            "{n}"
        );
        assert_eq!(high_water(&store), last_high_water, "{n}");
    }
    drop(store);
    Store::open(&mut control, &fixture.path).unwrap();
}

/// `CreatePins` writes a unit of three in pane order (the anchor is the entry
/// in pane 0) beside a solo, every member with the same split intent as a new
/// solo (`""`); the answer names the rows in entry order. Members that
/// disagree are refused before any write.
#[test]
fn create_pins_writes_units_and_refuses_disagreeing_members() {
    let fixture = fixture(1);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let entry = |title: &str, panes: &[usize], layout: Option<&str>| NewPin {
        title: title.into(),
        url: UrlInput::Serialized(format!("https://{title}.test/")),
        partner: None,
        layout: layout.map(str::to_owned),
        panes: panes.to_vec(),
    };
    let create = |entries| {
        Command::CreatePins(Create {
            owner: owner(1),
            scope_generation: Generation::new(4).unwrap(),
            entries,
            index: Some(0),
        })
    };
    let group = [3, 1, 2];
    let mut refused = at(
        79,
        create(vec![
            entry("solo", &[], None),
            entry("one", &group, Some("horizontal")),
            entry("two", &group, Some("vertical")),
            entry("three", &group, Some("horizontal")),
        ]),
    );
    let rows = shape(&store.db);
    let clock = high_water(&store);
    assert_eq!(
        store.execute_at(store.token(), &refused, date()).unwrap(),
        Outcome::Rejected {
            revision: StoreRevision::new(0).unwrap(),
            reason: Rejection::InvalidState
        }
    );
    assert_eq!(shape(&store.db), rows);
    assert_eq!(high_water(&store), clock);
    refused.operation = OperationId::from_bytes([80; 16]);
    let Command::CreatePins(c) = &mut refused.command else {
        unreachable!()
    };
    c.entries[2].layout = Some("horizontal".into());
    let PlannedIds::Rows(planned) = refused.planned_ids() else {
        panic!()
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &refused, date()).unwrap()
    else {
        panic!()
    };
    assert_eq!(ids, planned);
    let id = |n: usize| ids[n].as_str().to_owned();
    let expected = BTreeMap::from([
        (id(0), solo(None, 0)),
        (id(1), member(&id(3), 1, Some("horizontal"), 1)),
        (id(2), member(&id(3), 2, Some("horizontal"), 2)),
        (id(3), member(&id(3), 0, Some("horizontal"), 3)),
        ("pin-a".into(), solo(Some("vertical"), 4)),
    ]);
    assert_eq!(shape(&store.db), expected);
    let stamp = high_water(&store);
    let intents = split_intents(&store.db);
    for n in 0..4 {
        assert_eq!(intents[&id(n)], Some((String::new(), stamp)), "{n}");
    }
    assert_eq!(panes(&store)[&id(1)], [id(3), id(1), id(2)]);
    assert!(panes(&store)[&id(0)].is_empty());
    drop(store);
    Store::open(&mut control, &fixture.path).unwrap();
}

/// `DeletePin` of a member deletes the whole unit; with `only_this_pane` it
/// deletes the one row and re-forms the rest in the same transaction: four
/// leave three (anchor re-pointed, local), three leave a pair (published,
/// stamped), a pair leaves a solo (cleared partner published, layout
/// cleared). The deleted row's cursor is disposed of as by any deletion.
#[test]
fn deleting_a_unit_or_one_pane_reforms_the_rest_in_one_transaction() {
    // Four to three, pane 0 leaving.
    let fixture = neighbors(false, &["pin-b", "pin-c", "pin-d"]);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let four = at(
        100,
        split(
            "pin-a",
            None,
            &["pin-a", "pin-b", "pin-c", "pin-d"],
            Patch::Keep,
        ),
    );
    store.execute_at(store.token(), &four, date()).unwrap();
    let intents = split_intents(&store.db);
    assert_eq!(
        store
            .execute_at(store.token(), &at(101, delete("pin-a", true)), date())
            .unwrap(),
        Outcome::Changed(StoreRevision::new(2).unwrap())
    );
    assert_eq!(
        shape(&store.db),
        BTreeMap::from([
            ("pin-b".into(), member("pin-b", 0, Some("vertical"), 0)),
            ("pin-c".into(), member("pin-b", 1, Some("vertical"), 1)),
            ("pin-d".into(), member("pin-b", 2, Some("vertical"), 2)),
        ])
    );
    let remaining = split_intents(&store.db);
    for id in ["pin-b", "pin-c", "pin-d"] {
        assert_eq!(remaining[id], intents[id], "{id}");
    }
    let disposed: (bool, Option<String>) = store
        .db
        .query_row(
            "SELECT pending_delete,local_claim FROM entity_cursors WHERE server_id='server-pin-a'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(disposed, (true, None));
    // The whole unit from any member.
    assert_eq!(
        store
            .execute_at(store.token(), &at(102, delete("pin-c", false)), date())
            .unwrap(),
        Outcome::Changed(StoreRevision::new(3).unwrap())
    );
    assert!(shape(&store.db).is_empty());
    drop(store);
    Store::open(&mut control, &fixture.path).unwrap();

    // Three to two, and a pair to a solo, from a synced pair.
    for (removed, expected) in [
        (
            "pin-c",
            BTreeMap::from([
                ("pin-a".into(), pair("pin-b", Some("vertical"), 0)),
                ("pin-b".into(), pair("pin-a", Some("vertical"), 1)),
            ]),
        ),
        (
            "pin-b",
            BTreeMap::from([
                ("pin-a".into(), solo(None, 0)),
                ("pin-c".into(), solo(None, 1)),
            ]),
        ),
    ] {
        let fixture = neighbors(true, &["pin-c"]);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let three = removed == "pin-c";
        if three {
            let widen = at(
                103,
                split("pin-a", None, &["pin-a", "pin-b", "pin-c"], Patch::Keep),
            );
            store.execute_at(store.token(), &widen, date()).unwrap();
        }
        let request = at(104, delete(removed, true));
        let before = fixture.scan().digest();
        // Every write boundary rolls the whole transaction back.
        for failure in [
            Failure::PinIntent(0),
            Failure::DeleteRow(0),
            Failure::PinLink(0),
            Failure::PinLink(1),
            Failure::MoveRow(0),
            Failure::Receipt,
        ] {
            // A pair leaves one survivor (one relink); the last pane of a
            // unit leaves no neighbor to re-place.
            if (!three && failure == Failure::PinLink(1))
                || (three && failure == Failure::MoveRow(0))
            {
                continue;
            }
            store.failure = Some(failure);
            assert_eq!(
                store.execute_at(store.token(), &request, date()),
                Err(Error::Storage(None)),
                "{removed} {failure:?}"
            );
            assert_eq!(fixture.scan().digest(), before, "{removed} {failure:?}");
        }
        store.failure = None;
        assert!(matches!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(_)
        ));
        let stamp = high_water(&store);
        assert_eq!(shape(&store.db), expected, "{removed}");
        let intents = split_intents(&store.db);
        if three {
            assert_eq!(intents["pin-a"], Some(("other-ǅ".into(), stamp)));
            assert_eq!(intents["pin-b"], Some(("legacy-ǅ".into(), stamp)));
        } else {
            assert_eq!(intents["pin-a"], Some((String::new(), stamp)));
            assert_eq!(intents["pin-c"], None);
        }
        drop(store);
        Store::open(&mut control, &fixture.path).unwrap();
    }
}

/// `TransferPin` moves a whole unit inside its owner (same IDs and slots) and
/// copies it to another owner: every member gets a new ID, the copied anchor
/// and its own slot, its layout and assets; the answer names the copies in the
/// source unit's grid order. A partner hint stays pair-only.
#[test]
fn transfers_move_or_copy_whole_units_keeping_pane_order() {
    let fixture = super::transfer::fixture_target(1, false, true);
    let db = fixture.connection();
    for (n, id) in ["pin-b", "pin-c", "pin-d"].iter().enumerate() {
        neighbor(
            &db,
            id,
            &format!("{id}-lineage"),
            1 + n as i64,
            ["aX", "aY", "aZ"][n],
        );
    }
    db.execute(
        "INSERT INTO tab_assets VALUES('pin-c',0,0,x'0c',NULL,NULL)",
        [],
    )
    .unwrap();
    drop(db);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    // Pane order c, a, b differs from the grid order a, b, c.
    let unit = at(
        110,
        split("pin-a", None, &["pin-c", "pin-a", "pin-b"], Patch::Keep),
    );
    store.execute_at(store.token(), &unit, date()).unwrap();
    let move_to = |operation: u8, id: &str, owner: Owner, hint: Option<&str>, index: i64| {
        at(
            operation,
            Command::TransferPin(TransferRequest {
                transfer: Transfer {
                    id: tab(id),
                    source: super::owner(1),
                    target: owner,
                    partner_hint: hint.map(tab),
                    index,
                    index_includes_source: true,
                },
                scope_generation: Generation::new(4).unwrap(),
            }),
        )
    };
    for (n, hint) in [(111, "pin-d"), (112, "pin-b")] {
        assert_eq!(
            store
                .execute_at(
                    store.token(),
                    &move_to(n, "pin-a", owner(1), Some(hint), 9),
                    date()
                )
                .unwrap(),
            Outcome::Rejected {
                revision: StoreRevision::new(1).unwrap(),
                reason: Rejection::InvalidState
            },
            "{hint}"
        );
    }
    assert!(matches!(
        store
            .execute_at(
                store.token(),
                &move_to(113, "pin-b", owner(1), None, 9),
                date()
            )
            .unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(
        shape(&store.db),
        BTreeMap::from([
            ("pin-a".into(), member("pin-c", 1, Some("vertical"), 1)),
            ("pin-b".into(), member("pin-c", 2, Some("vertical"), 2)),
            ("pin-c".into(), member("pin-c", 0, Some("vertical"), 3)),
            ("pin-d".into(), solo(None, 0)),
        ])
    );
    let request = move_to(114, "pin-c", target(1), None, 0);
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    // Grid order of the source unit: pin-a, pin-b, pin-c.
    let copy = |n: usize| ids[n].as_str().to_owned();
    assert_eq!(ids.len(), 3);
    assert_eq!(
        shape(&store.db),
        BTreeMap::from([
            (copy(0), member(&copy(2), 1, Some("vertical"), 0)),
            (copy(1), member(&copy(2), 2, Some("vertical"), 1)),
            (copy(2), member(&copy(2), 0, Some("vertical"), 2)),
            ("pin-d".into(), solo(None, 0)),
        ])
    );
    assert_eq!(
        assets(&store.db, &copy(2)),
        [vec![
            Value::Integer(0),
            Value::Integer(0),
            Value::Blob(vec![0x0c]),
            Value::Null,
            Value::Null
        ]]
    );
    let titles: Vec<String> = ids
        .iter()
        .map(|id| row(&store.db, id.as_str())["pin_lineage"].clone())
        .map(|v| match v {
            Value::Blob(b) => String::from_utf8(b).unwrap(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(titles, ["Legacy-ǅ", "pin-b-lineage", "pin-c-lineage"]);
    drop(store);
    Store::open(&mut control, &fixture.path).unwrap();
}

/// A member keeps the per-row behaviour of slice 2: its title edit, its last
/// seen time and its image change that row only and never its membership.
#[test]
fn members_keep_per_row_edits_images_and_last_seen() {
    let fixture = neighbors(false, &["pin-b", "pin-c"]);
    let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
    let mut store = Store::open(&mut control, &fixture.path).unwrap();
    let unit = at(
        120,
        split("pin-a", None, &["pin-a", "pin-b", "pin-c"], Patch::Keep),
    );
    store.execute_at(store.token(), &unit, date()).unwrap();
    let units = shape(&store.db);
    let mut title = edit(1, 121, Some("Member"), None);
    let Command::EditPin(e) = &mut title.command else {
        unreachable!()
    };
    e.id = tab("pin-b");
    assert!(matches!(
        store.execute_at(store.token(), &title, date()).unwrap(),
        Outcome::Changed(_)
    ));
    assert!(matches!(
        store
            .mark_seen(store.token(), &tab("pin-c"), 5_000)
            .unwrap(),
        Seen::Marked { .. }
    ));
    store
        .set_row_images_at(
            store.token(),
            &[ImageWrite {
                row: tab("pin-b"),
                pane: 0,
                image: Some(LocalAsset::Encoded(vec![9])),
                only_if_missing: false,
                expected_url: None,
            }],
            date(),
        )
        .unwrap();
    assert_eq!(shape(&store.db), units);
    let read = match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => pins,
        other => panic!("{other:?}"),
    };
    let by = |id: &str| read.iter().find(|p| p.id.as_str() == id).unwrap();
    assert_eq!(by("pin-b").title, "Member");
    assert_eq!(by("pin-a").title, "é");
    assert_eq!(by("pin-c").last_seen_ms, Some(5_000));
    assert_eq!(by("pin-b").last_seen_ms, None);
    assert_eq!(by("pin-a").last_seen_ms, Some(100));
    assert_eq!(by("pin-b").images, [true, false]);
    assert_eq!(by("pin-c").images, [false, false]);
    for id in ["pin-a", "pin-b", "pin-c"] {
        assert_eq!(by(id).panes, [tab("pin-a"), tab("pin-b"), tab("pin-c")]);
    }
}

/// The members of a `split_pane_uuids` text (the core's own encoding).
fn serde_json_free_split(text: &str) -> Vec<String> {
    phi_core::split_wire::pane_lineages(&Some(phi_core::wire::SettingValue::string(text, 0)))
}
