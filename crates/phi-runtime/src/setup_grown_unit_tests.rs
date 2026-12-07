//! Slice S6g of the settlement of Pin conflicts (the coordinator's rulings
//! under the owner's decisions of 2026-11-19 and 2026-11-25; the design is the
//! implementer's): a device whose split of three panes another device grew
//! into four while it was not syncing joins again by a merge. The added pane
//! is a new Pin of the account that lands as a Pin of its own; the group of
//! the members' cases takes it and settles. Unchanged here: one unit of four,
//! nothing published. Changed here too: the account's unit of four and this
//! device's unit kept apart as a whole copy, on every device.
use super::*;

const THREE: [&str; 3] = ["One", "Two", "Three"];
const FOUR: [&str; 4] = ["One", "Two", "Three", "Four"];

impl Host {
    /// Adds the Pin `Four` and makes the unit of `THREE` a unit of `FOUR`,
    /// then syncs.
    fn grows_the_unit(&mut self) {
        self.makes_pin("Four");
        self.sets_unit("One", &FOUR, None);
        self.syncs();
        assert_eq!(self.units().len(), 1);
        assert_eq!(self.units()[0].0, FOUR);
    }
}

/// A's unit of three, B grows it while A is removed, A (with `renamed`,
/// after renaming `Two` while unpaired) merges back.
fn grown_while_a_was_unpaired(renamed: bool) -> (Host, Host, String) {
    let (mut a, mut b, code) = removed_with_own_unit(&THREE, "grid");
    a.hands_over(&mut b);
    b.grows_the_unit();
    b.hands_over(&mut a);
    if renamed {
        a.renames_pin("Two", "TwoOnA");
    }
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    (a, b, code)
}

/// Only the account changed the unit: A ends with B's unit of four, nothing
/// more on the service, and B is unchanged. A second removal and merge keeps
/// the same Pins and opens no case.
#[test]
fn a_unit_grown_by_another_device_is_taken_whole_after_a_merge() {
    let (mut a, mut b, code) = grown_while_a_was_unpaired(false);
    let four = b.units();
    assert_eq!(a.units(), four);
    assert_eq!(a.pin_family().2.len(), 4);
    assert_eq!(a.service_pins().len(), 4, "nothing published");
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.units(), four);
    b.hands_over(&mut a);
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    assert_eq!(a.units(), four);
    assert_eq!(a.service_pins().len(), 4);
}

/// The other direction: B joined A's unit, B was removed, A grew the unit,
/// and B merges back: the same result on B.
#[test]
fn a_unit_grown_by_the_device_that_stayed_is_taken_whole_by_the_one_that_left() {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_unit(&THREE, "grid");
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    assert_eq!(b.pin_family().2.len(), 3);
    removed(&mut b);
    b.hands_over(&mut a);
    a.grows_the_unit();
    let four = a.units();
    a.hands_over(&mut b);
    b.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut b);
    assert!(b.repair_cases().is_empty(), "{:?}", b.repair_cases());
    assert_eq!(b.units(), four);
    assert_eq!(b.service_pins().len(), 4, "nothing published");
}

/// Both sides changed the unit (A renamed a member while unpaired): A keeps
/// the account's unit of four and its own unit of three apart and publishes
/// the latter; B and a third device C converge on the same two units, with
/// no case anywhere.
#[test]
fn three_devices_converge_on_a_grown_unit_and_a_kept_one() {
    let (mut a, mut b, code) = removed_with_own_unit(&THREE, "grid");
    let mut c = Host::with_profiles(&[("Default", "Me")]);
    c.key = [113; 32];
    a.hands_over(&mut c);
    assert_eq!(c.joins(&code).1, Join::Joined);
    assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
    c.views();
    assert_eq!(c.pairs(None).1, Pairing::Paired);
    c.unlocks();
    assert_eq!(c.pin_family().2.len(), 3);
    c.hands_over(&mut b);
    b.grows_the_unit();
    b.hands_over(&mut a);
    a.renames_pin("Two", "TwoOnA");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    let expected = [
        unit(&["One", "Two", "Three", "Four"], "grid"),
        unit(&["One", "TwoOnA", "Three"], "grid"),
    ];
    let mut wanted = expected.to_vec();
    wanted.sort();
    assert_eq!(a.pin_family().2.len(), 7, "A");
    assert_eq!(a.service_pins().len(), 7, "the kept unit published");
    a.hands_over(&mut b);
    b.syncs();
    b.hands_over(&mut c);
    c.syncs();
    c.hands_over(&mut a);
    a.syncs();
    for (who, host) in [("A", &mut a), ("B", &mut b), ("C", &mut c)] {
        let mut units = host.units();
        units.sort();
        assert_eq!(
            units.iter().map(|u| u.0.clone()).collect::<Vec<_>>(),
            wanted.iter().map(|u| u.0.clone()).collect::<Vec<_>>(),
            "{who}"
        );
        assert_eq!(host.pin_family().2.len(), 7, "{who}");
        assert!(host.repair_cases().is_empty(), "{who}");
    }
}

/// Slice S6g2's shape, settled since slice S6i: B moves `Four` to the first
/// place before it joins the unit. On A's one-page merge `Four` is held with
/// the members' copies (the page stages their cases, whose rows it protects
/// whole); from the next page on its landing only moves the members' rows,
/// which no longer counts against their cases, so it lands and the group
/// settles: one unit of four, nothing published, no case.
#[test]
fn a_grown_unit_whose_added_pane_sorts_first_settles_after_the_merge() {
    let (mut a, mut b, code) = removed_with_own_unit(&THREE, "grid");
    a.hands_over(&mut b);
    b.makes_pin("Four");
    b.moves_pin_first("Four");
    b.sets_unit("One", &FOUR, None);
    b.syncs();
    let four = b.units();
    b.hands_over(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    assert_eq!(a.units(), four);
    assert_eq!(a.service_pins().len(), 4, "nothing published");
}

// Slice S6i: an open case no longer holds the other Pins of its scope.

/// The open origin since slice S6i: A's unit of `titles` (three), B makes its
/// first two members a pair (the third a solo) while A is removed, A (after
/// renaming `renamed` while unpaired) merges back. No settlement takes a
/// unit that the account shrank to a pair, so the members' cases stay open.
pub(super) fn with_shrunk_unit(
    titles: &[&str],
    renamed: Option<(&str, &str)>,
) -> (Host, Host, String) {
    let (mut a, mut b, code) = removed_with_own_unit(titles, "grid");
    a.hands_over(&mut b);
    b.pairs_pin(titles[0], titles[1]);
    b.syncs();
    assert_eq!(b.pin_pairs().len(), 1);
    b.hands_over(&mut a);
    if let Some((from, to)) = renamed {
        a.renames_pin(from, to);
    }
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    let cases = a.repair_cases();
    assert!(!cases.is_empty() && cases.iter().all(|c| c.0), "{cases:?}");
    (a, b, code)
}

/// A keeps open cases (`with_shrunk_unit`); B adds a Pin and moves it to the
/// first place (before A's held rows), adds another, then renames and moves
/// one of them. Every change arrives on A, while A's held unit stays as it
/// is and its cases stay open (before S6i the first Pin placed before the
/// held rows froze every later incoming Pin of the scope).
#[test]
fn an_open_case_does_not_hold_the_other_pins_of_its_scope() {
    let (mut a, mut b, _code) = with_shrunk_unit(&THREE, None);
    let cases = a.repair_cases();
    let units = a.units();
    a.hands_over(&mut b);
    b.makes_pin("New");
    b.moves_pin_first("New");
    b.makes_pin("Later");
    b.syncs();
    b.hands_over(&mut a);
    a.syncs();
    a.syncs();
    let titles = a.pin_family().2;
    assert!(
        titles.contains(&"New".to_owned()) && titles.contains(&"Later".to_owned()),
        "{titles:?}"
    );
    a.hands_over(&mut b);
    b.renames_pin("Later", "LaterOnB");
    b.moves_pin_first("LaterOnB");
    b.syncs();
    b.hands_over(&mut a);
    a.syncs();
    a.syncs();
    let titles = a.pin_family().2;
    assert!(titles.contains(&"LaterOnB".to_owned()), "{titles:?}");
    assert!(!titles.contains(&"Later".to_owned()), "{titles:?}");
    assert_eq!(a.repair_cases(), cases);
    assert_eq!(a.units(), units);
}
// Slice S6h (the coordinator's rulings under the owner's decisions of
// 2026-11-19 and 2026-11-25; the design is the implementer's): a pair that
// another device grew into a split of three panes, or whose half it paired
// with a new Pin, while this device was unpaired. The pair's case takes the
// added Pin that landed here as context and settles with it.

const PAIR: [&str; 2] = ["One", "Two"];
const GROWN_PAIR: [&str; 3] = ["One", "Two", "Three"];

impl Host {
    /// The pairs: the halves' titles, each pair sorted, all sorted.
    pub(super) fn pin_pairs(&mut self) -> Vec<(String, String)> {
        let rows = self.pin_rows().2;
        let title =
            |id: &phi_core::ids::LocalTabId| rows.iter().find(|r| &r.0 == id).unwrap().1.clone();
        let mut pairs: Vec<_> = rows
            .iter()
            .filter_map(|row| {
                let other = title(row.2.as_ref()?);
                (row.1 < other).then(|| (row.1.clone(), other))
            })
            .collect();
        pairs.sort();
        pairs
    }

    /// Pairs the Pin titled `title` with the Pin titled `partner`.
    pub(super) fn pairs_pin(&mut self, title: &str, partner: &str) {
        let (owner, generation) = self.pin_owner();
        let id = self.pin_id(title);
        let partner = self.pin_id(partner);
        self.next_operation += 1;
        let set = self.commands(
            self.next_operation,
            Command::SetPinSplit(pins::SetPinSplit {
                id,
                owner,
                scope_generation: generation,
                partner: Some(partner),
                layout: phi_core::bookmarks::editing::Patch::Keep,
                panes: Vec::new(),
            }),
        );
        assert!(!matches!(set, Outcome::Rejected { .. }), "{set:?}");
    }

    /// Adds the Pin `Three` and makes the pair `PAIR` a unit of `GROWN_PAIR`,
    /// then syncs.
    fn grows_the_pair(&mut self) {
        self.makes_pin("Three");
        self.sets_unit("One", &GROWN_PAIR, None);
        self.syncs();
        assert_eq!(self.units().len(), 1);
        assert_eq!(self.units()[0].0, GROWN_PAIR);
        assert!(self.pin_pairs().is_empty());
    }
}

/// A's pair (layout `grid`), B grows it into a unit of three while A is
/// removed, A (with `renamed`, after renaming `Two` while unpaired) merges
/// back on one page.
fn pair_grown_while_a_was_unpaired(renamed: bool) -> (Host, Host, String) {
    let (mut a, mut b, code) = removed_with_own_pins(&PAIR, Some("grid"));
    a.hands_over(&mut b);
    b.grows_the_pair();
    b.hands_over(&mut a);
    if renamed {
        a.renames_pin("Two", "TwoOnA");
    }
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    (a, b, code)
}

/// Only the account changed the pair: A ends with B's unit of three in its
/// own two rows and the landed `Three`, no pair, nothing more on the service,
/// and B is unchanged. A second removal and merge keeps the same Pins and
/// opens no case.
#[test]
fn a_pair_grown_by_another_device_is_taken_whole_after_a_merge() {
    let (mut a, mut b, code) = pair_grown_while_a_was_unpaired(false);
    let rows = a.pin_rows().2;
    let three = b.units();
    assert_eq!(a.units(), three);
    assert!(a.pin_pairs().is_empty());
    assert_eq!(a.pin_family().2, ["One", "Three", "Two"]);
    assert_eq!(a.service_pins().len(), 3, "nothing published");
    a.hands_over(&mut b);
    b.syncs();
    assert_eq!(b.units(), three);
    assert_eq!(b.pin_family().2, ["One", "Three", "Two"]);
    b.hands_over(&mut a);
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    assert_eq!(a.units(), three);
    assert_eq!(a.pin_rows().2, rows, "the same Pins in the same rows");
    assert_eq!(a.service_pins().len(), 3);
}

/// The other direction: B joined A's pair, B was removed, A grew the pair,
/// and B merges back: the same result on B.
#[test]
fn a_pair_grown_by_the_device_that_stayed_is_taken_whole_by_the_one_that_left() {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_pins(&PAIR, Some("grid"));
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    assert_eq!(b.pin_pairs().len(), 1);
    removed(&mut b);
    b.hands_over(&mut a);
    a.grows_the_pair();
    let three = a.units();
    a.hands_over(&mut b);
    b.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut b);
    assert!(b.repair_cases().is_empty(), "{:?}", b.repair_cases());
    assert_eq!(b.units(), three);
    assert!(b.pin_pairs().is_empty());
    assert_eq!(b.service_pins().len(), 3, "nothing published");
}

/// Both sides changed the pair (A renamed a half while unpaired): A keeps the
/// account's unit of three and its own pair apart and publishes the latter;
/// B and a third device C converge on the same unit and pair, with no case
/// anywhere. A second removal and merge of A keeps the same Pins.
#[test]
fn three_devices_converge_on_a_grown_pair_and_a_kept_one() {
    let (mut a, mut b, code) = removed_with_own_pins(&PAIR, Some("grid"));
    let mut c = Host::with_profiles(&[("Default", "Me")]);
    c.key = [114; 32];
    a.hands_over(&mut c);
    assert_eq!(c.joins(&code).1, Join::Joined);
    assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
    c.views();
    assert_eq!(c.pairs(None).1, Pairing::Paired);
    c.unlocks();
    assert_eq!(c.pin_pairs().len(), 1);
    c.hands_over(&mut b);
    b.grows_the_pair();
    b.hands_over(&mut a);
    a.renames_pin("Two", "TwoOnA");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    let pair = vec![("One".to_owned(), "TwoOnA".to_owned())];
    assert_eq!(a.units(), [unit(&GROWN_PAIR, "grid")], "A");
    assert_eq!(a.pin_pairs(), pair, "A");
    assert_eq!(a.pin_family().2.len(), 5, "A");
    assert_eq!(a.service_pins().len(), 5, "the kept pair published");
    a.hands_over(&mut b);
    b.syncs();
    b.hands_over(&mut c);
    c.syncs();
    c.hands_over(&mut a);
    a.syncs();
    for (who, host) in [("A", &mut a), ("B", &mut b), ("C", &mut c)] {
        assert_eq!(host.units(), [unit(&GROWN_PAIR, "grid")], "{who}");
        assert_eq!(host.pin_pairs(), pair, "{who}");
        assert_eq!(host.pin_family().2.len(), 5, "{who}");
        assert!(host.repair_cases().is_empty(), "{who}");
    }
    let rows = a.pin_rows().2;
    removed(&mut a);
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    assert_eq!(a.pin_rows().2, rows, "the same Pins after a second merge");
    assert_eq!(a.service_pins().len(), 5);
}

/// A changed only its pair's layout while unpaired: that is a change here
/// too, so A keeps its pair apart with its own layout (the copies state it as
/// an intent; their seeds carry the earlier layout) and B receives it so.
#[test]
fn a_pair_whose_layout_changed_here_is_kept_apart_with_that_layout() {
    let (mut a, mut b, code) = removed_with_own_pins(&PAIR, Some("grid"));
    a.hands_over(&mut b);
    b.grows_the_pair();
    b.hands_over(&mut a);
    a.sets_pair_layout("One", "horizontal");
    a.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut a);
    assert!(a.repair_cases().is_empty(), "{:?}", a.repair_cases());
    a.hands_over(&mut b);
    b.syncs();
    for (who, host) in [("A", &mut a), ("B", &mut b)] {
        assert_eq!(host.units(), [unit(&GROWN_PAIR, "grid")], "{who}");
        assert_eq!(
            host.pin_pairs(),
            [("One".to_owned(), "Two".to_owned())],
            "{who}"
        );
        let layouts: Vec<_> = host
            .pin_rows()
            .2
            .into_iter()
            .filter(|row| row.2.is_some())
            .map(|row| row.3)
            .collect();
        assert_eq!(
            layouts,
            [Some("horizontal".to_owned()), Some("horizontal".to_owned())],
            "{who}"
        );
    }
}

// Shape b (B paired the half `One` with a new Pin while A was unpaired)
// settles since slice S6j3: module `rejoin::fresh`.
