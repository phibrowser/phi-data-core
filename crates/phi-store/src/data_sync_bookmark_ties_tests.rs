//! The rows of one rank are ordered again when one of them gains its
//! published identity (finding 5 of the replica witnesses, the owner's
//! decision of 2026-11-23; `data_sync_bookmark_ties.rs`). The two-device
//! witness is `concurrent_appends_to_one_folder_end_in_one_order` in the
//! runtime. Here the order that a stand-in left is set by hand, because the
//! identity of a new row is not known before its request is prepared.
use super::*;
use crate::values::RankValue;
use claim_tests::{create_distinct, settle_settings};

/// A top-level bookmark of the default Space with the rank `rank`.
fn ranked(id: &str, rank: &str) -> Vec<u8> {
    let mut entity = PhiEntity::decode(&bookmark(id, "", false, 100)).unwrap();
    let Some(EntityKind::Bookmark(b)) = &mut entity.kind else {
        panic!()
    };
    b.rank = Some(SettingValue::string(rank, 100));
    entity.encode()
}

/// The rows of the group of `row` in their order, each with its revision,
/// without the fixture's own bookmark `a`.
fn group(db: &Connection, row: &str) -> Vec<(String, i64)> {
    db.prepare(
        "SELECT local_id,revision FROM tab_rows WHERE local_id<>'a' AND parent_id=(SELECT parent_id FROM tab_rows WHERE local_id=?) ORDER BY local_index",
    )
    .unwrap()
    .query_map([row], |r| Ok((r.get(0)?, r.get(1)?)))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// The rank that the command gave the new row `row`.
fn rank_of(db: &Connection, row: &LocalTabId) -> String {
    db.query_row(
        "SELECT rank FROM tab_rows WHERE local_id=?",
        [row.as_str()],
        |r| r.get::<_, RankValue>(0),
    )
    .unwrap()
    .0
    .legal_value()
    .unwrap()
    .to_owned()
}

fn order(db: &Connection, row: &str) -> Vec<String> {
    group(db, row).into_iter().map(|(id, _)| id).collect()
}

/// Exchanges the places of two rows of one group: an order that the
/// stand-in of a row without an identity decided.
fn exchange(db: &Connection, a: &str, b: &str) {
    let place = |id: &str| -> i64 {
        db.query_row(
            "SELECT local_index FROM tab_rows WHERE local_id=?",
            [id],
            |r| r.get(0),
        )
        .unwrap()
    };
    let (first, second) = (place(a), place(b));
    for (id, place) in [(a, second), (b, first)] {
        db.execute(
            "UPDATE tab_rows SET local_index=? WHERE local_id=?",
            params![place, id],
        )
        .unwrap();
    }
}

/// Prepares and dispatches the first commit of the new row `mine`.
fn first_commit(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    mine: &LocalTabId,
) -> (publish::Attempt, journal::Journal) {
    let (a, j) = issue(store, h, private, 230);
    assert_eq!(j.artifact.record().entries.len(), 1);
    let sent = &j.artifact.record().entries[0].snapshot;
    assert_eq!(sent.local_claim.as_deref(), Some(mine.as_str()));
    assert_eq!(sent.base_server_id, None);
    (a, j)
}

#[test]
fn a_new_row_takes_its_place_among_the_rows_of_its_rank_when_its_first_commit_is_accepted() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    // The local append and the remote one carry the same rank. Every
    // identity that the core gives sorts before "~later".
    let mine = create_distinct(&mut store, 150);
    let rank = rank_of(&store.db, &mine);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[arrival(1, &ranked("~later", &rank))],
    );
    settle_settings(&mut store, &h, &private);
    let later = local(&store.db, "~later");
    let by_identity = vec![mine.as_str().to_owned(), later.clone()];
    assert_eq!(order(&store.db, mine.as_str()), by_identity);
    exchange(&store.db, mine.as_str(), &later);
    let by_stand_in = vec![later.clone(), mine.as_str().to_owned()];

    // A round without arrivals leaves the group, and so does the
    // preparation, which gives the row its identity.
    let h = drain(&mut store, &private, &proof, &[]);
    let (a, j) = first_commit(&mut store, &h, &private, &mine);
    assert_eq!(order(&store.db, mine.as_str()), by_stand_in);

    // The answer publishes the identity: the two rows of the rank are in
    // the order of their identities, as every other device orders them.
    assert_eq!(
        complete(&mut store, a, &j, 1, 1).unwrap(),
        publish::Progress::Accepted
    );
    assert_eq!(order(&store.db, mine.as_str()), by_identity);
    let revision = header(&store.db).unwrap().0;
    assert!(
        group(&store.db, mine.as_str())
            .iter()
            .all(|(_, moved)| *moved == revision)
    );
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(order(&store.db, mine.as_str()), by_identity);
}

#[test]
fn rows_of_other_ranks_and_an_order_that_already_holds_are_not_written() {
    for tied in [false, true] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = paired(&mut store);
        let mine = create_distinct(&mut store, 150);
        // Tied: the order of the identities already holds. Not tied: the
        // remote row has another rank, and the local order, which differs
        // from the order of the ranks, is not this step's to change.
        let rank = rank_of(&store.db, &mine);
        let remote = if tied {
            ranked("~later", &rank)
        } else {
            ranked("~other", &format!("{rank}V"))
        };
        let h = drain(&mut store, &private, &proof, &[arrival(1, &remote)]);
        settle_settings(&mut store, &h, &private);
        let other = local(&store.db, if tied { "~later" } else { "~other" });
        assert_eq!(
            order(&store.db, mine.as_str()),
            [mine.as_str().to_owned(), other.clone()]
        );
        if !tied {
            exchange(&store.db, mine.as_str(), &other);
        }
        let h = drain(&mut store, &private, &proof, &[]);
        let (a, j) = first_commit(&mut store, &h, &private, &mine);
        let before = group(&store.db, mine.as_str());
        assert_eq!(
            complete(&mut store, a, &j, 1, 1).unwrap(),
            publish::Progress::Accepted
        );
        assert_eq!(group(&store.db, mine.as_str()), before, "tied {tied}");
    }
}

#[test]
fn the_accepted_edit_of_a_published_row_orders_nothing() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let h = drain(
        &mut store,
        &private,
        &proof,
        &[
            arrival(1, &ranked("~a", "V")),
            arrival(1, &ranked("~b", "V")),
        ],
    );
    settle_settings(&mut store, &h, &private);
    let (first, second) = (local(&store.db, "~a"), local(&store.db, "~b"));
    assert_eq!(order(&store.db, &first), [first.clone(), second.clone()]);
    exchange(&store.db, &first, &second);
    rename(&mut store, "~a", 235);
    let (a, j) = issue(&mut store, &h, &private, 220);
    assert_eq!(
        j.artifact.record().entries[0].snapshot.key.identity,
        b"~a".to_vec()
    );
    assert_eq!(
        complete(&mut store, a, &j, 2, 1).unwrap(),
        publish::Progress::Accepted
    );
    assert_eq!(order(&store.db, &first), [second, first]);
}
