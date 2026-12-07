//! A change of a held row's local place (M5 slice S6i; the coordinator's
//! ruling on the implementer's design). Before S6i any pending Pin repair
//! case froze every incoming Pin of the active scope from the first page
//! whose landing would re-number one of its rows: the landing was refused
//! whole and the held copies were replayed with every later page. Since S6i
//! a change of the place alone (`index`) is not a change of a held row;
//! everything else of it stays protected.
use super::*;

const NEW: &str = "7d6e5f4a-3b2c-4d1e-8f9a-0b1c2d3e4f5a";
const LATER: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
const FIRST: &str = "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e";

fn set_seed(store: &Store<'_, '_>, id: &LocalTabId, raw: Vec<u8>) {
    let seed = phi_core::pin_identity::Seed::new(raw).unwrap();
    store
        .db
        .execute(
            "UPDATE tab_rows SET pin_projection_seed=? WHERE local_id=?",
            params![crate::values::PinSeedValue(seed), id.as_str()],
        )
        .unwrap();
}

/// Title, rank, split anchor, slot and partner of each Pin row, by title.
type Held = Vec<(
    String,
    Option<Vec<u8>>,
    Option<String>,
    Option<i64>,
    Option<String>,
)>;
fn held_rows(store: &Store<'_, '_>, titles: &[&str]) -> Held {
    titles
        .iter()
        .map(|t| {
            store
                .db
                .query_row(
                    "SELECT title,rank,split_anchor,split_slot,split_partner FROM tab_rows WHERE row_kind=3 AND title=?",
                    [t],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .unwrap()
        })
        .collect()
}

fn claimed(store: &Store<'_, '_>, title: &str) -> bool {
    store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM tab_rows t JOIN entity_cursors c ON c.kind=4 AND c.local_claim=t.local_id WHERE t.row_kind=3 AND t.title=?)",
            [title],
            |r| r.get(0),
        )
        .unwrap()
}

/// A unit of three here that the account shrank to a pair and a solo stays
/// open (no settlement takes it). Beside it: an unrelated kept Pin `S`
/// (its copy equal but moved among the held rows by another device) and the account's new Pin `N` on the
/// merge page; then a new Pin ranked after every row, a new Pin ranked
/// before the held rows (before S6i this froze every later page), and an
/// account edit of `N`. All land; `S` is matched; the held rows keep their
/// content, rank and membership; only the shape's own copies stay held; the
/// store mounts.
#[test]
fn an_open_case_no_longer_freezes_the_pins_of_its_scope() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let u = unit_store(&mut store, &["A", "B", "C"], "grid");
    let request = Request {
        store: store.token.store,
        operation: OperationId::from_bytes([231; 16]),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: phi_core::pins::Owner::App,
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: "S".into(),
                url: phi_core::bookmarks::creation::UrlInput::Serialized("https://s.test/".into()),
                partner: None,
                layout: None,
            }],
            index: None,
        }),
    };
    let Outcome::Created { ids, .. } = store.execute_at(store.token(), &request, date()).unwrap()
    else {
        panic!()
    };
    let s = key(&store, &ids[0]);
    // `S`'s local rank, appended after the unit (`"V"`, `"k"`, `"s"`).
    let s_rank = "w".to_owned();
    for (n, t) in ["A", "B", "C"].iter().enumerate() {
        set_seed(
            &store,
            &u.ids[n],
            member_copy(&u.lineages[n], &u.lineages, t, &url(n), 1, Some("grid")),
        );
    }
    set_seed(
        &store,
        &ids[0],
        with_rank(&copy(s.lineage(), "S", "https://s.test/", 1), &s_rank),
    );
    let before = held_rows(&store, &["A", "B", "C"]);
    let page = [
        pair_copy(&u.lineages[0], &u.lineages[1], "A", &url(0), 300),
        pair_copy(&u.lineages[1], &u.lineages[0], "B", &url(1), 300),
        pair_copy(&u.lineages[2], "", "C", &url(2), 300),
        // Another device moved `S` among the held rows: its settlement moves
        // them (before S6i it stayed open for that).
        with_rank(&copy(s.lineage(), "S", "https://s.test/", 300), "V"),
        with_rank(&copy(NEW, "N", "https://n.test/", 300), "x"),
    ];
    let input: Vec<_> = page.iter().map(|raw| arrival(1, raw)).collect();
    drain(&mut store, &u.private, &u.proof, &input);
    let later = with_rank(&copy(LATER, "M", "https://m.test/", 400), "y");
    drain(&mut store, &u.private, &u.proof, &[arrival(1, &later)]);
    let first = with_rank(&copy(FIRST, "F", "https://f.test/", 400), "B");
    drain(&mut store, &u.private, &u.proof, &[arrival(1, &first)]);
    let edit = with_rank(&copy(NEW, "N2", "https://n.test/", 500), "x");
    drain(&mut store, &u.private, &u.proof, &[arrival(2, &edit)]);
    for _ in 0..2 {
        assert_eq!(
            statuses(&store).iter().filter(|s| **s == 0).count(),
            2,
            "the reverse shape's cases stay open"
        );
        for title in ["S", "N2", "M", "F"] {
            assert!(claimed(&store, title), "{title} landed");
        }
        assert_eq!(held(&store), 3, "only the shape's own copies");
        assert_eq!(
            held_rows(&store, &["A", "B", "C"]),
            before,
            "held rows kept"
        );
        assert_eq!(units(&store), [grid(&["A", "B", "C"])]);
        drain(&mut store, &u.private, &u.proof, &[]);
    }
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// The rule itself: only the place (and, in a row's image, the bookkeeping
/// of the write that moved it) may differ; rank, partner and unit membership
/// with its slot, and every content cell, may not.
#[test]
fn only_the_place_of_a_held_row_may_change() {
    use phi_core::pins::materialization;
    let id = LocalTabId::new("A5B93315-7A0D-833E-BD7C-A60DF2C9FEB3".into()).unwrap();
    let other = LocalTabId::new("C3C55594-2442-843F-AEA9-A7FC9F332B79".into()).unwrap();
    let row = materialization::Row {
        identity: None,
        pin: phi_core::pins::Row {
            id: id.clone(),
            lineage: phi_core::ids::PinLineage::new(NEW.into()).unwrap(),
            owner: phi_core::pins::Owner::App,
            dormant: false,
            index: 1,
            split_partner: None,
            split_unit: None,
            rank: Some(phi_core::rank::StoredRank::new("k".into(), 0).unwrap()),
        },
    };
    let same = crate::data::pins::same_but_place;
    let mut moved = row.clone();
    moved.pin.index = 4;
    assert!(same(&row, &moved), "place");
    let mut ranked = row.clone();
    ranked.pin.rank = Some(phi_core::rank::StoredRank::new("m".into(), 0).unwrap());
    assert!(!same(&row, &ranked), "rank");
    let mut paired = row.clone();
    paired.pin.split_partner = Some(other.clone());
    assert!(!same(&row, &paired), "partner");
    let mut member = row.clone();
    member.pin.split_unit = Some((other.clone(), 1));
    assert!(!same(&row, &member), "membership");
    let mut slot = row.clone();
    slot.pin.split_unit = Some((other, 1));
    let mut slot2 = slot.clone();
    slot2.pin.split_unit = Some((slot.pin.split_unit.clone().unwrap().0, 2));
    assert!(!same(&slot, &slot2), "slot");

    // The images of a real row: a move keeps it the same, a change of rank,
    // title or partner does not.
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let p = pair_store(&mut store);
    let image = |store: &Store<'_, '_>| -> Vec<u8> {
        let (view, _) = header(&store.db).unwrap();
        crate::pin_evidence::capture_in_view(
            &store.db,
            store.token.store,
            StoreRevision::new(view).unwrap(),
            std::slice::from_ref(&p.ids[0]),
        )
        .unwrap()
        .remove(0)
        .original
    };
    let base = image(&store);
    for (sql, allowed) in [
        (
            "UPDATE tab_rows SET local_index=local_index+7 WHERE local_id=?",
            true,
        ),
        ("UPDATE tab_rows SET title='Moved' WHERE local_id=?", false),
        (
            "UPDATE tab_rows SET split_partner=NULL WHERE local_id=?",
            false,
        ),
        (
            "UPDATE tab_rows SET rank=(SELECT rank FROM tab_rows WHERE local_id<>?1 LIMIT 1) WHERE local_id=?1",
            false,
        ),
    ] {
        let saved = store.db.execute_batch("SAVEPOINT probe").map(|_| ());
        saved.unwrap();
        store.db.execute(sql, [p.ids[0].as_str()]).unwrap();
        assert_eq!(
            crate::pin_evidence::same_but_place(&base, &image(&store)),
            allowed,
            "{sql}"
        );
        store
            .db
            .execute_batch("ROLLBACK TO probe; RELEASE probe")
            .unwrap();
    }
}
