//! M5 slice S6j2 (the implementer's design under the coordinator's ruling):
//! a page whose physical planner refuses one split component holds that
//! component alone and lands the rest. The refused component here is shape b
//! of slice S6h: the halves of a pair kept without identities, which the
//! account paired with a new Pin `Third` (the planner's `ConflictingClaim`).
//! Before S6j2 such a page landed nothing, and since held copies are replayed
//! with every page, no later page landed anything either. Since slice S6j3
//! shape b itself settles (module `fresh`); the first two witnesses here make
//! it a refused component again with the test switch `FRESH_UNCLOSED` (the
//! page planner's closure before S6j3), to keep witnessing the confinement.
use super::*;

/// Sets the test switch `FRESH_UNCLOSED` for the rest of the test's thread.
fn unclosed() {
    tests::FRESH_UNCLOSED.with(|c| c.set(true));
}

const OTHER: &str = "6e1a9b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c";
const LATER: &str = "1f2e3d4c-5b6a-4978-8a9b-0c1d2e3f4a5b";

fn titles(store: &Store<'_, '_>) -> Vec<String> {
    let mut found: Vec<String> = store
        .db
        .prepare("SELECT title FROM tab_rows WHERE row_kind=3")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    found.sort();
    found
}

fn solo(lineage: &str, title: &str, stamp: i64) -> Vec<u8> {
    with_rank(
        &pair_copy(lineage, "", title, "https://other.test/", stamp),
        AFTER,
    )
}

/// The refused component stays held, exactly as it was; an unrelated new Pin
/// of the same page lands, and a later page lands another new Pin and an edit
/// of the landed one. The store mounts.
#[test]
fn a_refused_component_is_held_alone_and_the_rest_of_the_page_lands() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let p = pair_store(&mut store);
    seeded(&store, &p, "Left");
    let mut copies = repaired(&p);
    copies.push(solo(OTHER, "Other", 300));
    unclosed();
    one_page(&mut store, &p, &copies);
    assert_eq!(titles(&store), ["Left", "Other", "Right"]);
    assert_eq!(pairs(&store), [("Left".to_owned(), "Right".to_owned())]);
    assert_eq!(held(&store), 3, "the component alone");
    assert!(statuses(&store).is_empty());
    let input = vec![
        arrival(1, &solo(LATER, "Later", 300)),
        arrival(2, &solo(OTHER, "OtherEdited", 400)),
    ];
    drain(&mut store, &p.private, &p.proof, &input);
    assert_eq!(titles(&store), ["Later", "Left", "OtherEdited", "Right"]);
    assert_eq!(pairs(&store), [("Left".to_owned(), "Right".to_owned())]);
    assert_eq!(held(&store), 3);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// A store of the build before (`WHOLE_PAGE_REFUSED`, with `FRESH_UNCLOSED`
/// since that build had no S6j3 either) holds every copy of the page; its next
/// page (still without S6j3) lands the unrelated held copy and holds the
/// component.
#[test]
fn a_store_frozen_by_the_build_before_thaws_on_its_next_page() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let p = pair_store(&mut store);
    seeded(&store, &p, "Left");
    let mut copies = repaired(&p);
    copies.push(solo(OTHER, "Other", 300));
    unclosed();
    tests::WHOLE_PAGE_REFUSED.with(|c| c.set(true));
    one_page(&mut store, &p, &copies);
    tests::WHOLE_PAGE_REFUSED.with(|c| c.set(false));
    assert_eq!(titles(&store), ["Left", "Right"]);
    assert_eq!(held(&store), 4, "the whole page");
    drain(&mut store, &p.private, &p.proof, &[]);
    assert_eq!(titles(&store), ["Left", "Other", "Right"]);
    assert_eq!(held(&store), 3);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}

/// The account copies carry stamps newer than the local intents of the pair
/// (made at the fixture's clock), so the account's fields stand.
/// The page re-pairs a synced pair's half with a new Pin but brings no copy
/// of the old partner (slice S6j1's unsafe `re-pair-old-partner-absent`): the
/// link check refuses that component, which is held alone; the unrelated Pin
/// lands; the old partner's copy on a later page completes the re-pair.
#[test]
fn a_re_pair_without_the_old_partners_copy_waits_for_it_alone() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let p = pair_store(&mut store);
    // The pair as synced: its own copies land first (version 1).
    let synced: Vec<Vec<u8>> = (0..2)
        .map(|n| {
            pair_copy(
                &p.lineages[n],
                &p.lineages[1 - n],
                ["Left", "Right"][n],
                &url(n),
                5000,
            )
        })
        .collect();
    one_page(&mut store, &p, &synced);
    assert_eq!(held(&store), 0);
    // `Left`'s held copy carries an unknown field: holding it must leave
    // `Left`'s local projection as it was, so nothing is owed for it.
    let left = {
        let mut entity =
            PhiEntity::decode(&pair_copy(&p.lineages[0], THIRD, "Left", &url(0), 6000)).unwrap();
        let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
            panic!()
        };
        pin.unknown = vec![0xa0, 6, 7];
        entity.encode()
    };
    let input = vec![
        arrival(2, &left),
        arrival(
            1,
            &with_rank(
                &pair_copy(THIRD, &p.lineages[0], "Third", &url(2), 6000),
                AFTER,
            ),
        ),
        arrival(1, &solo(OTHER, "Other", 300)),
    ];
    let h = drain(&mut store, &p.private, &p.proof, &input);
    assert_eq!(titles(&store), ["Left", "Other", "Right"]);
    assert_eq!(pairs(&store), [("Left".to_owned(), "Right".to_owned())]);
    assert_eq!(held(&store), 2, "Left's and Third's copies");
    assert_eq!(published(&mut store, &h, &p, false), None, "nothing owed");
    let input = vec![arrival(
        2,
        &pair_copy(&p.lineages[1], "", "Right", &url(1), 6000),
    )];
    drain(&mut store, &p.private, &p.proof, &input);
    assert_eq!(titles(&store), ["Left", "Other", "Right", "Third"]);
    assert_eq!(pairs(&store), [("Left".to_owned(), "Third".to_owned())]);
    assert_eq!(held(&store), 0);
    drop(store);
    Store::open(&mut control, &f.path).unwrap();
}
