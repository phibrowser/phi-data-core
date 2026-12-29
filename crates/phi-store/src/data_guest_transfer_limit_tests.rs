//! Witnesses of the limits of a transfer (`docs/guest-transfer.md`, section
//! 8): what it adds has short ranks in the guest's order, and an account that
//! the sync could not read afterwards does not get it.
use super::*;
use crate::data::sync::capacity;

/// The largest family of the account, as the check sees it.
fn held(store: &Store<'_, '_>) -> usize {
    let db = &store.db;
    [
        capacity::pins(db),
        capacity::rules(db),
        capacity::spaces(db),
    ]
    .map(|family| usize::try_from(family.unwrap().1).unwrap())
    .into_iter()
    .chain([capacity::bookmarks(db).unwrap().unwrap()])
    .max()
    .unwrap()
}
/// Runs `f` with this much room for every family.
pub(in crate::data::tests) fn within<R>(room: usize, f: impl FnOnce() -> R) -> R {
    let before = capacity::LIMIT.replace(room);
    let answer = f();
    capacity::LIMIT.set(before);
    answer
}
fn names(count: usize, prefix: &str) -> Vec<String> {
    (0..count).map(|n| format!("{prefix}-{n:04}")).collect()
}

/// One byte of room decides, for a guest whose rows are bookmarks in one
/// folder, in a tree, Pins, rules or Spaces.
#[test]
fn a_transfer_ends_where_the_sync_would_stop() {
    for shape in ["wide", "tree", "pins", "rules", "spaces"] {
        let guest = guest(&["Default"]);
        guest.run(|store| {
            let own = in_default("Default");
            match shape {
                "wide" => {
                    let bar = folder(store, &own, None, "bar");
                    exec(store, import(&own, &bar, &names(150, "row")));
                }
                "tree" => {
                    let mut above = folder(store, &own, None, "bar");
                    for level in 0..8 {
                        exec(store, import(&own, &above, &names(10, &format!("{level}"))));
                        above = folder(store, &own, Some(&above), &format!("folder-{level}"));
                    }
                }
                "pins" => {
                    let names = names(30, "pin");
                    let names: Vec<_> = names.iter().map(String::as_str).collect();
                    pins_alone(store, of_profile("Default"), &names);
                }
                "rules" => {
                    for host in names(30, "host") {
                        rule(store, Target::Default, &format!("{host}.test"), None, false);
                    }
                }
                _ => {
                    for name in names(30, "space") {
                        space(store, "Default", &name);
                    }
                }
            }
        });
        let small = |store: &mut Store<'_, '_>| {
            bookmark(store, &in_default("Default"), None, "own");
        };
        let free = account(&["Default"]);
        free.run(small);
        moved(&free, &guest, 1);
        let needed = free.run(|store| held(store));

        let side = account(&["Default"]);
        side.run(|store| {
            small(store);
            let own = held(store);
            assert!(own + 1_000 < needed, "{shape}: the guest is what counts");
            let before = (tree(store), header(&store.db).unwrap(), guest.digest());
            within(needed - 1, || {
                assert_eq!(
                    start(store, &guest, 1).unwrap(),
                    Transferred::Refused(Refusal::TooLarge),
                    "{shape}"
                );
            });
            assert_eq!(
                (tree(store), header(&store.db).unwrap(), guest.digest()),
                before
            );
            assert_eq!(
                store
                    .guest_transfer_status(store.token(), OperationId::from_bytes([1; 16]))
                    .unwrap(),
                None
            );
            // The same transfer, with the one byte.
            within(needed, || {
                assert!(
                    matches!(start(store, &guest, 1).unwrap(), Transferred::Committed(_)),
                    "{shape}"
                );
            });
            assert_eq!(held(store), needed, "{shape}");
        });
    }
}

/// An account that is beyond the bound already takes nothing more; a guest
/// without anything to move asks for no room.
#[test]
fn an_account_beyond_the_bound_takes_no_guest() {
    let full = guest(&["Default"]);
    full.run(|store| {
        bookmark(store, &in_default("Default"), None, "one");
    });
    let empty = Side::new("other", 0x61);
    empty.run(|store| first_rows(store, &["Default"]));
    account(&["Default"]).run(|store| {
        let own = in_default("Default");
        let bar = folder(store, &own, None, "bar");
        exec(store, import(&own, &bar, &names(100, "row")));
        let before = (tree(store), held(store));
        within(before.1 - 1, || {
            assert_eq!(
                start(store, &full, 1).unwrap(),
                Transferred::Refused(Refusal::TooLarge)
            );
            assert!(matches!(
                start(store, &empty, 2).unwrap(),
                Transferred::NothingToTransfer(_)
            ));
        });
        assert_eq!((tree(store), held(store)), before);
    });
}

/// What the bookmarks are charged depends on what they hold, and not on the
/// order of their IDs: whichever row is read first, in a folder or not.
#[test]
fn the_charge_does_not_depend_on_the_ids_of_the_rows() {
    let charges: BTreeSet<usize> = (0..16)
        .map(|_| {
            account(&["Default"]).run(|store| {
                let own = in_default("Default");
                let bar = folder(store, &own, None, "bar");
                for name in ["a", "b", "c"] {
                    bookmark(store, &own, Some(&bar), name);
                }
                capacity::bookmarks(&store.db).unwrap().unwrap()
            })
        })
        .collect();
    assert_eq!(charges.len(), 1, "{charges:?}");
}

/// A large folder arrives in the guest's order with ranks of three characters,
/// where an append after an append would reach a hundred.
#[test]
fn a_large_folder_keeps_its_order_with_short_ranks() {
    let guest = guest(&["Default"]);
    guest.run(|store| {
        let own = in_default("Default");
        let bar = folder(store, &own, None, "bar");
        // The titles run against the order.
        let titles: Vec<_> = names(600, "row").into_iter().rev().collect();
        exec(store, import(&own, &bar, &titles));
        folder(store, &own, Some(&bar), "last");
    });
    let side = account(&["Default"]);
    moved(&side, &guest, 1);
    let shown = guest.run(|store| tree(store));
    side.run(|store| {
        let under: Vec<_> = tree(store)
            .iter()
            .filter(|line| !line.ends_with(FOLDER))
            .map(|line| line.replace(&format!("/{FOLDER}"), ""))
            .collect();
        assert_eq!(under, shown);
        let rows: Vec<(i64, Vec<u8>)> = store
            .db
            .prepare("SELECT local_index,rank FROM tab_rows WHERE row_kind IN(1,2) AND parent_id=(SELECT local_id FROM tab_rows WHERE title='bar') ORDER BY local_index")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows.len(), 601);
        let ranks: Vec<_> = rows
            .iter()
            .map(|(_, rank)| {
                let rank = phi_core::rank::StoredRank::decode(rank).unwrap();
                rank.legal_value().unwrap().to_owned()
            })
            .collect();
        assert!(ranks.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(ranks.iter().all(|rank| rank.len() <= 3));
    });
}
