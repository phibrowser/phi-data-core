//! M5 slice S6j3 (the implementer's design under the coordinator's rulings,
//! after the owner's decisions of 2026-11-19 and 2026-11-25): while one device
//! was removed, the other paired a Pin that the removed device kept (a half of
//! a pair, or a solo) with another Pin: a new one, a solo of the account, or a
//! half of another pair (a swap). The removed device merges back. Only the
//! account changed those Pins: the device takes the account's Pins and pairs,
//! publishes nothing, and a second removal and merge keeps the same Pins.
//! The device changed its pair (or solo) too: the account's Pins stand and its
//! own pair (or solo) is kept apart whole and published; every device ends
//! with the same Pins. Before S6j3 the copies of a pair whose half was paired
//! with a new Pin stayed held after the merge, for good.
use super::*;

/// The Pins on the service as tag and version (compact in a failure).
fn versions(host: &Host) -> Vec<(String, u64)> {
    host.service_pins()
        .into_iter()
        .map(|(tag, version, _)| (tag, version))
        .collect()
}

/// The layouts of the paired Pins as title and layout in the wire's form,
/// sorted (a solo's local layout has no effect and is not compared).
fn paired_layouts(host: &mut Host) -> Vec<(String, Option<String>)> {
    let mut out: Vec<_> = host
        .pin_rows()
        .2
        .into_iter()
        .filter(|r| r.2.is_some())
        .map(|r| {
            let wire = phi_core::split_wire::wire_layout(r.3.as_deref());
            (
                r.1,
                phi_core::split_wire::local_layout(wire).map(str::to_owned),
            )
        })
        .collect();
    out.sort();
    out
}

/// A made `batches` (two titles: a pair of the layout `grid`; one: a solo),
/// B joined and pulled them, and A pulled B's echo. B holds the services.
fn account(batches: &[&[&str]]) -> (Host, Host, String) {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    for titles in batches {
        a.makes_pins(titles, (titles.len() == 2).then_some("grid"));
    }
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    b.hands_over(&mut a);
    a.syncs();
    a.hands_over(&mut b);
    (a, b, code)
}

/// One device (`a_leaves`: A, else B) is removed; the other pairs `One` with
/// `partner` (made first when `new`) and syncs; the removed one merges back,
/// pulling `limit` copies a page. Returns (merged, stayed, code, the Pins on
/// the service before the merge).
fn re_paired_while_removed(
    batches: &[&[&str]],
    partner: &str,
    new: bool,
    a_leaves: bool,
    limit: usize,
    explicit: bool,
) -> (Host, Host, String, Vec<(String, u64)>) {
    let (mut a, mut b, code) = account(batches);
    let (mut gone, mut stays) = if a_leaves {
        b.hands_over(&mut a);
        (a, b)
    } else {
        (b, a)
    };
    removed(&mut gone);
    gone.hands_over(&mut stays);
    if new {
        stays.makes_pin(partner);
    }
    stays.pairs_pin("One", partner);
    // With `explicit`, the command states the layout; without, `Patch::Keep`
    // (since slice S6j5 both halves take the anchor's and state it).
    if explicit {
        stays.sets_pair_layout("One", "grid");
    }
    stays.syncs();
    let service = versions(&stays);
    stays.hands_over(&mut gone);
    gone.pull_limit = limit;
    gone.sets_up_again(&code, Method::Merge);
    syncs_after_unit_setup(&mut gone);
    (gone, stays, code, service)
}

/// Only the account changed: the merged device ends with the other device's
/// Pins and pairs (`One` with `partner`, `Two` solo), publishes nothing, opens
/// no case, and a Pin made afterwards on the other device arrives. A second
/// removal and merge keeps the same Pins in the same rows.
fn takes_the_accounts_pairs(
    batches: &[&[&str]],
    partner: &str,
    new: bool,
    limits: &[usize],
    explicit: bool,
) {
    for a_leaves in [true, false] {
        for &limit in limits {
            let ctx = format!("{partner} a_leaves {a_leaves} limit {limit}");
            let (mut gone, mut stays, code, service) =
                re_paired_while_removed(batches, partner, new, a_leaves, limit, explicit);
            assert_eq!(versions(&gone), service, "{ctx}: nothing published");
            gone.hands_over(&mut stays);
            stays.syncs();
            let pairs = stays.pin_pairs();
            let family = stays.pin_family().2;
            let layouts = paired_layouts(&mut stays);
            // The pair's halves hold one layout on the device that made it.
            let rows = stays.pin_rows().2;
            let one = rows.iter().find(|r| r.1 == "One").unwrap();
            let other = rows.iter().find(|r| Some(&r.0) == one.2.as_ref()).unwrap();
            let wire = |l: &Option<String>| {
                phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(l.as_deref()))
                    .map(str::to_owned)
            };
            assert_eq!(wire(&one.3), wire(&other.3), "{ctx}: one layout");
            stays.hands_over(&mut gone);
            assert!(gone.repair_cases().is_empty(), "{ctx}");
            assert_eq!(gone.pin_pairs(), pairs, "{ctx}");
            assert_eq!(gone.pin_family().2, family, "{ctx}");
            assert_eq!(
                paired_layouts(&mut gone),
                layouts,
                "{ctx}: the same pair layouts"
            );
            let one = ("One".min(partner).to_owned(), "One".max(partner).to_owned());
            assert!(pairs.contains(&one), "{ctx}: {pairs:?}");
            assert!(
                pairs.iter().all(|p| p.0 != "Two" && p.1 != "Two"),
                "{ctx}: Two solo"
            );
            let rows = gone.pin_rows().2;
            removed(&mut gone);
            gone.sets_up_again(&code, Method::Merge);
            syncs_after_unit_setup(&mut gone);
            assert!(gone.repair_cases().is_empty(), "{ctx}");
            assert_eq!(gone.pin_rows().2, rows, "{ctx}: the same Pins");
            assert_eq!(versions(&gone), service, "{ctx}: nothing new");
            gone.hands_over(&mut stays);
            stays.makes_pin("Later");
            stays.syncs();
            stays.hands_over(&mut gone);
            gone.syncs_any();
            assert!(gone.pin_family().2.contains(&"Later".to_owned()), "{ctx}");
        }
    }
}

/// The flow of the slice: `One` of the kept pair `One/Two` paired with a new
/// Pin `Three` (before S6j3 every copy stayed held after the merge).
#[test]
fn a_half_paired_with_a_new_pin_is_taken_with_it_after_a_merge() {
    takes_the_accounts_pairs(&[&["One", "Two"]], "Three", true, &[100, 1], true);
}

/// `One` paired with a solo of the account that the removed device kept, by
/// the command with `Patch::Keep` (no layout stated), on one page and with
/// pages of one. Before slice S6j4 the second merge with pages of one failed
/// a pull (`InvalidData`): the first merge's settlement had left the pair's
/// halves with their copies' different layouts, and the anchor's copy, alone
/// on a page, rewrote the other half under the rejoin match that held it.
#[test]
fn a_half_paired_with_a_kept_solo_is_taken_after_a_merge() {
    takes_the_accounts_pairs(
        &[&["One", "Two"], &["Solo"]],
        "Solo",
        false,
        &[100, 1],
        false,
    );
}

/// `One` paired with a half of another kept pair (a swap: `PY`'s old partner
/// `PX` ends solo, as `Two` does).
#[test]
fn a_swap_of_halves_is_taken_after_a_merge() {
    takes_the_accounts_pairs(
        &[&["One", "Two"], &["PX", "PY"]],
        "PY",
        false,
        &[100, 1],
        true,
    );
    let (mut gone, _stays, _code, _service) = re_paired_while_removed(
        &[&["One", "Two"], &["PX", "PY"]],
        "PY",
        false,
        true,
        100,
        true,
    );
    assert_eq!(
        gone.pin_pairs(),
        [("One".to_owned(), "PY".to_owned())],
        "PX and Two solo"
    );
}

/// Both sides changed: A renamed `Two` while removed, B paired `One` with a
/// new Pin `Three`. A keeps the account's Pins (`One/Three`, `Two` solo) and
/// its own pair `One/TwoOnA` apart, and publishes only that pair. B, and a
/// device C that joins afterwards, end with the same Pins; a second removal
/// and merge of A keeps them and publishes nothing new.
#[test]
fn a_pair_changed_on_both_sides_is_kept_apart_whole_on_every_device() {
    for limit in [100, 1] {
        let (mut a, mut b, code) = removed_with_own_pins(&["One", "Two"], Some("grid"));
        a.hands_over(&mut b);
        b.makes_pin("Three");
        b.pairs_pin("One", "Three");
        b.sets_pair_layout("One", "grid");
        b.syncs();
        let before = b.service_pins().len();
        b.hands_over(&mut a);
        a.renames_pin("Two", "TwoOnA");
        a.pull_limit = limit;
        a.sets_up_again(&code, Method::Merge);
        syncs_after_unit_setup(&mut a);
        let pairs = vec![
            ("One".to_owned(), "Three".to_owned()),
            ("One".to_owned(), "TwoOnA".to_owned()),
        ];
        let family = ["One", "One", "Three", "Two", "TwoOnA"];
        assert!(a.repair_cases().is_empty(), "{limit}");
        assert_eq!(a.pin_pairs(), pairs, "{limit}");
        assert_eq!(a.pin_family().2, family, "{limit}");
        assert_eq!(a.service_pins().len(), before + 2, "{limit}: the kept pair");
        a.hands_over(&mut b);
        b.syncs();
        assert_eq!(b.pin_pairs(), pairs, "{limit}: B");
        assert_eq!(b.pin_family().2, family, "{limit}: B");
        let mut c = Host::with_profiles(&[("Default", "Me")]);
        c.key = [115; 32];
        b.hands_over(&mut c);
        assert_eq!(c.joins(&code).1, Join::Joined);
        assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
        c.views();
        assert_eq!(c.pairs(None).1, Pairing::Paired);
        c.unlocks();
        assert_eq!(c.pin_pairs(), pairs, "{limit}: C");
        assert_eq!(c.pin_family().2, family, "{limit}: C");
        assert!(c.repair_cases().is_empty(), "{limit}: C");
        let service = versions(&c);
        c.hands_over(&mut a);
        a.syncs();
        let rows = a.pin_rows().2;
        removed(&mut a);
        a.sets_up_again(&code, Method::Merge);
        syncs_after_unit_setup(&mut a);
        assert!(a.repair_cases().is_empty(), "{limit}");
        assert_eq!(a.pin_rows().2, rows, "{limit}: the same Pins");
        assert_eq!(versions(&a), service, "{limit}: nothing new");
    }
}

/// A kept solo that B paired with a new Pin `New` while A was removed:
/// unchanged on A → A takes B's pair and publishes nothing; renamed on A → A
/// keeps the account's pair and its own solo apart, publishes that solo, and
/// B receives it.
#[test]
fn a_kept_solo_paired_with_a_new_pin_settles_after_a_merge() {
    for renamed in [false, true] {
        let (mut a, mut b, code) = removed_with_own_pins(&["Solo"], None);
        a.hands_over(&mut b);
        b.makes_pin("New");
        b.pairs_pin("Solo", "New");
        b.sets_pair_layout("Solo", "grid");
        b.syncs();
        let before = versions(&b);
        b.hands_over(&mut a);
        if renamed {
            a.renames_pin("Solo", "SoloOnA");
        }
        a.sets_up_again(&code, Method::Merge);
        syncs_after_unit_setup(&mut a);
        assert!(a.repair_cases().is_empty(), "{renamed}");
        assert_eq!(
            a.pin_pairs(),
            [("New".to_owned(), "Solo".to_owned())],
            "{renamed}"
        );
        if renamed {
            assert_eq!(a.pin_family().2, ["New", "Solo", "SoloOnA"]);
            assert_eq!(a.service_pins().len(), before.len() + 1);
            a.hands_over(&mut b);
            b.syncs();
            assert_eq!(b.pin_family().2, ["New", "Solo", "SoloOnA"]);
            assert_eq!(b.pin_pairs(), [("New".to_owned(), "Solo".to_owned())]);
        } else {
            assert_eq!(a.pin_family().2, ["New", "Solo"]);
            assert_eq!(versions(&a), before, "nothing published");
        }
    }
}
