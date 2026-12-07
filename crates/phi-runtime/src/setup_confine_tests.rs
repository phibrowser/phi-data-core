//! M5 slice S6j2 (the implementer's design under the coordinator's ruling):
//! a page whose physical planner refuses one split component holds that
//! component alone and lands the rest. Before S6j2 such a page landed no Pin
//! copy at all, and since held copies are replayed with every page, no later
//! Pin change of the scope arrived either. The held component stays as it was
//! and the host can count it (`ReadHeldInput`: Pins awaiting landing).
use super::*;
use phi_store::data::held_input::InboundHold;

impl Host {
    /// Pairs the Pin titled `title` with the Pin titled `partner`.
    fn pairs_with(&mut self, title: &str, partner: &str) {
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

    /// The Pins as titles with their partner's title, in order.
    fn pin_view(&mut self) -> Vec<String> {
        let rows = self.pin_rows().2;
        rows.iter()
            .map(|r| match &r.2 {
                Some(id) => {
                    let other = rows.iter().find(|o| &o.0 == id).unwrap();
                    format!("{}<->{}", r.1, other.1)
                }
                None => r.1.clone(),
            })
            .collect()
    }

    /// The Pin copies that the host is told wait for landing.
    fn held_pins(&mut self) -> u64 {
        let ticket = self
            .runtime
            .submit(self.handle, Work::ReadHeldInput { store: self.store })
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::HeldInput(held),
                } if answered == ticket => {
                    return held
                        .inbound
                        .iter()
                        .filter(|c| {
                            c.family.is_some_and(|f| format!("{f:?}") == "Pins")
                                && c.reason == InboundHold::AwaitingLanding
                        })
                        .map(|c| c.count)
                        .sum();
                }
                Event::Changed { .. } | Event::Sync(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

/// A's pair `One/Two` (grid), solos `SoloA`, `SoloB`, pair `PX/PY`, and a
/// bookmark; B joined. A is removed; B pairs `One` with a new Pin `New` (shape
/// b of slice S6h), renames `SoloB`; A merges. Until slice S6j3 the component
/// `One`, `Two`, `New` was held alone (S6j2) and stayed so; since S6j3 A takes
/// B's pairs (`One<->New`, `Two` solo) and nothing stays held. Everything else
/// lands, A's edits of other Pins are published, and later changes of B
/// arrive. (The witness of a held component through the runtime is now the
/// concurrent pairing below.)
#[test]
fn a_re_pair_with_a_new_pin_after_a_merge_lands_with_the_rest() {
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
    b.hands_over(&mut a);
    a.syncs();
    removed(&mut a);
    a.hands_over(&mut b);
    b.makes_pin("New");
    b.pairs_with("One", "New");
    b.renames_pin("SoloB", "SoloBOnB");
    b.syncs();
    b.hands_over(&mut a);
    a.sets_up_again(&code, Method::Merge);
    a.unlocks_any();
    a.syncs_any();
    let view = [
        "One<->New",
        "Two",
        "SoloA",
        "SoloBOnB",
        "PX<->PY",
        "PY<->PX",
        "New<->One",
    ];
    assert_eq!(a.pin_view(), view, "everything as the account has it");
    assert_eq!(a.held_pins(), 0, "nothing held");
    a.renames_pin("SoloA", "SoloAOnA");
    a.syncs_any();
    a.hands_over(&mut b);
    b.syncs();
    assert!(b.pin_family().2.contains(&"SoloAOnA".to_owned()));
    b.makes_pin("Later");
    b.renames_pin("SoloBOnB", "SoloBAgain");
    b.syncs();
    b.hands_over(&mut a);
    a.syncs_any();
    let titles = a.pin_family().2;
    assert!(titles.contains(&"Later".to_owned()), "{titles:?}");
    assert!(titles.contains(&"SoloBAgain".to_owned()), "{titles:?}");
    assert!(titles.contains(&"New".to_owned()), "{titles:?}");
    assert!(a.pin_view().contains(&"One<->New".to_owned()));
    assert_eq!(a.held_pins(), 0);
    assert_eq!(
        last_report().map(|r| (r.problem, r.failed_rounds)),
        Some((None, 0))
    );
}

/// Two devices pair one Pin with different partners before either syncs.
/// What a third device that pulls both ends with is recorded as it behaves:
/// the Pins of the account land; at most the contested component is held.
#[test]
fn concurrent_pairings_of_one_pin_hold_at_most_their_component() {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_pin("X");
    a.makes_pin("Y");
    a.makes_pin("Z");
    a.makes_pin("Plain");
    a.unlocks();
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    let mut c = Host::with_profiles(&[("Default", "Me")]);
    c.key = [114; 32];
    b.hands_over(&mut c);
    assert_eq!(c.joins(&code).1, Join::Joined);
    assert_eq!(c.registers_device().1, DeviceRegistration::Registered);
    c.views();
    assert_eq!(c.pairs(None).1, Pairing::Paired);
    c.unlocks();
    c.hands_over(&mut a);
    a.syncs();
    // B and C pair X while neither has the other's change.
    a.hands_over(&mut b);
    b.pairs_with("X", "Y");
    c.pairs_with("X", "Z");
    b.syncs();
    b.hands_over(&mut c);
    c.syncs();
    c.hands_over(&mut a);
    a.makes_pin("Fresh");
    a.syncs_any();
    a.hands_over(&mut b);
    b.makes_pin("AfterAll");
    b.syncs();
    b.hands_over(&mut a);
    a.syncs_any();
    let titles = a.pin_family().2;
    assert!(titles.contains(&"AfterAll".to_owned()), "{titles:?}");
    assert!(titles.contains(&"Plain".to_owned()), "{titles:?}");
    eprintln!(
        "S6J2 concurrent: A {:?} held {} / B {:?} / C {:?}",
        a.pin_view(),
        a.held_pins(),
        b.pin_view(),
        c.pin_view()
    );
    assert!(a.held_pins() <= 3, "at most X, Y and Z");
}
