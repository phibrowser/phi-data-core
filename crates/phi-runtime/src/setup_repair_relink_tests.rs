//! M5 slice S6j1 (the implementer's design under the coordinator's ruling):
//! another device re-pairs a half of a split pair while this device is paired
//! and syncing. Before S6j1 the physical planner refused the page that carries
//! the re-pair (`InconsistentSplit`, an occupied target), and the Store held
//! every incoming Pin of the scope on every later page, silently. The device
//! now takes the account's pairs as they are, publishes nothing of its own,
//! and later Pins arrive.
use super::*;

impl Host {
    /// Pairs the Pin titled `title` with the Pin titled `partner`.
    fn re_pairs(&mut self, title: &str, partner: &str) {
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

    /// The pairs by title, each sorted, all sorted.
    fn title_pairs(&mut self) -> Vec<(String, String)> {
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

    /// The layout of the Pin titled `title` in the wire's form.
    fn layout_of(&mut self, title: &str) -> Option<String> {
        let rows = self.pin_rows().2;
        let row = rows.iter().find(|r| r.1 == title).unwrap();
        phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(row.3.as_deref()))
            .map(str::to_owned)
    }
}

/// A's pairs `One/Two` and `PX/PY` (layout `grid`) and the solos `SoloA`,
/// `SoloB`; B joined and pulled them, and A pulled B's echo.
fn paired() -> (Host, Host, String) {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_pins(&["One", "Two"], Some("grid"));
    a.makes_pin("SoloA");
    a.makes_pin("SoloB");
    a.makes_pins(&["PX", "PY"], Some("grid"));
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    assert_eq!(b.pin_family().2.len(), 6);
    b.hands_over(&mut a);
    a.syncs();
    (a, b, code)
}

/// B pairs `One` with `partner` (made first when `new`), with `layout` set
/// on the new pair when given, and syncs; A pulls with `limit` copies a page.
/// A ends with B's Pins, pairs and layouts, publishes nothing, and a Pin that
/// B adds afterwards arrives.
fn re_paired(partner: &str, new: bool, layout: Option<&str>, limit: usize) {
    let (mut a, mut b, _code) = paired();
    a.hands_over(&mut b);
    if new {
        b.makes_pin(partner);
    }
    b.re_pairs("One", partner);
    if let Some(layout) = layout {
        b.sets_pair_layout("One", layout);
    }
    b.syncs();
    let service = b.service_pins();
    b.hands_over(&mut a);
    a.pull_limit = limit;
    a.syncs();
    a.syncs();
    let label = format!("{partner} {layout:?} {limit}");
    assert_eq!(a.pin_family().2, b.pin_family().2, "{label}");
    assert_eq!(a.title_pairs(), b.title_pairs(), "{label}");
    let pair = ("One".min(partner).to_owned(), "One".max(partner).to_owned());
    assert!(
        a.title_pairs().contains(&pair),
        "{label}: {:?}",
        a.title_pairs()
    );
    assert!(
        a.title_pairs().iter().all(|p| p.0 != "Two" && p.1 != "Two"),
        "{label}: Two ends solo"
    );
    // The pair takes the layout that its anchor's copy states (wider splits,
    // slice 6), on one page as on pages of one. Without `layout`, B's
    // `SetPinSplit` publishes no layout for a half that never had one, so the
    // anchor may state none and decide nothing (not asserted here).
    if let Some(layout) = layout {
        assert_eq!(a.layout_of("One").as_deref(), Some(layout), "{label}");
        assert_eq!(a.layout_of(partner).as_deref(), Some(layout), "{label}");
        assert_eq!(b.layout_of("One").as_deref(), Some(layout), "{label}");
    }
    assert_eq!(
        a.layout_of("Two"),
        None,
        "{label}: the old partner's layout cleared"
    );
    assert_eq!(a.service_pins(), service, "{label}: nothing published by A");
    assert!(a.repair_cases().is_empty(), "{label}");
    a.hands_over(&mut b);
    b.makes_pin("Later");
    b.syncs();
    b.hands_over(&mut a);
    a.syncs();
    assert!(a.pin_family().2.contains(&"Later".to_owned()), "{label}");
}

#[test]
fn a_half_re_paired_with_a_new_pin_on_another_device_arrives_whole() {
    for limit in [100, 1] {
        re_paired("New", true, None, limit);
    }
}

#[test]
fn a_half_re_paired_with_a_solo_or_with_a_half_of_another_pair_arrives_whole() {
    for partner in ["SoloA", "PX"] {
        for limit in [100, 1] {
            re_paired(partner, false, None, limit);
        }
    }
}

/// The re-paired pair's layout is the one its copies state: B sets another
/// layout on the new pair, and A's rows follow it, not the layout they held.
#[test]
fn a_re_paired_pair_takes_the_layout_that_its_copies_state() {
    for limit in [100, 1] {
        re_paired("New", true, Some("horizontal"), limit);
    }
}

/// Three devices: B re-pairs, A and C pull, all end with the same Pins and
/// pairs, and none holds a case.
#[test]
fn three_devices_converge_on_a_re_pair() {
    let (mut a, mut b, code) = paired();
    let mut c = Host::with_profiles(&[("Default", "Me")]);
    c.key = [114; 32];
    a.hands_over(&mut c);
    assert_eq!(c.joins(&code).1, Join::Joined);
    assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
    c.views();
    assert_eq!(c.pairs(None).1, Pairing::Paired);
    c.unlocks();
    c.hands_over(&mut b);
    b.makes_pin("New");
    b.re_pairs("One", "New");
    b.syncs();
    b.hands_over(&mut a);
    a.syncs();
    a.hands_over(&mut c);
    c.syncs();
    c.hands_over(&mut b);
    b.syncs();
    let pairs = b.title_pairs();
    assert_eq!(
        pairs,
        [
            ("New".to_owned(), "One".to_owned()),
            ("PX".to_owned(), "PY".to_owned())
        ]
    );
    for (who, host) in [("A", &mut a), ("B", &mut b), ("C", &mut c)] {
        assert_eq!(host.title_pairs(), pairs, "{who}");
        assert_eq!(host.pin_family().2.len(), 7, "{who}");
        assert!(host.repair_cases().is_empty(), "{who}");
    }
}
