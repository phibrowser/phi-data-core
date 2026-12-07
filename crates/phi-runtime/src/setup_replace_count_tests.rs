//! Finding V10 of the run in the virtual machine (2026-11-25): the setup's
//! method step counted every Pin row of the device and every Pin entity of
//! the account, so after a change of the Pin scope each pinned tab counted
//! once per scope it ever had. The counts are the pinned tabs that the user
//! sees: the device's rows of its actual scope, and the account's Pins of the
//! scope that its setting names.
use super::*;

impl Host {
    /// Asks for the Pin scope `target` and runs a round, which applies it.
    pub(super) fn changes_scope_to(&mut self, target: pins::Scope) {
        let (scope, generation, _) = self.pin_scope_state();
        self.next_operation += 1;
        let chosen = self.commands(
            self.next_operation,
            Command::ChangePinScope(pins::scope::ChangeScope {
                source: scope,
                target,
                generation,
                preferred_profile: None,
                preferred_space: None,
            }),
        );
        assert!(
            matches!(chosen, Outcome::PinScopeRequested { .. }),
            "{chosen:?}"
        );
        assert_eq!(self.rounds_noting_scope().1, 1, "applied");
        assert_eq!(self.pin_scope_state().0, target);
    }
}

/// A device with three Pins, removed after `scopes` changes of its Pin scope,
/// joins again and reviews: the plan of the method step.
fn plan_after(scopes: &[pins::Scope]) -> ReplacePlan {
    let (mut a, code) = Host::paired_with(&[("Default", "Me")]);
    a.makes_pins(&["One", "Two", "Three"], None);
    a.unlocks();
    // A second device, so that A may be removed.
    let mut b = Host::joined(&mut a, &code, &[("Default", "Me")]);
    b.views();
    assert_eq!(b.pairs(None).1, Pairing::Paired);
    b.unlocks();
    b.hands_over(&mut a);
    for scope in scopes {
        a.changes_scope_to(*scope);
    }
    assert_eq!(a.pin_family().2, ["One", "Three", "Two"]);
    removed(&mut a);
    assert_eq!(a.joins(&code).1, Join::Joined);
    assert_eq!(a.registers_device().1, DeviceRegistration::Registered);
    a.views();
    a.plan()
}

/// After a change of the Pin scope there and back, the device holds the
/// rows of two scopes and the account the Pins of two scopes: both counts
/// are the three pinned tabs that the user sees. The device still holds
/// data.
#[test]
fn the_method_step_counts_the_pinned_tabs_of_the_scope_that_is_shown() {
    let plan = plan_after(&[pins::Scope::Space, pins::Scope::Profile]);
    assert_eq!(plan.device.pins, 3, "{plan:?}");
    assert!(plan.device.holds_data);
    assert_eq!(
        plan.account.items.map(|items| items.pins),
        Some(3),
        "{plan:?}"
    );
}

/// The same after one change: the Space scope's rows and Pins.
#[test]
fn the_method_step_counts_the_pinned_tabs_after_one_change_of_the_scope() {
    let plan = plan_after(&[pins::Scope::Space]);
    assert_eq!(plan.device.pins, 3, "{plan:?}");
    assert_eq!(
        plan.account.items.map(|items| items.pins),
        Some(3),
        "{plan:?}"
    );
}

/// A device that never changed its scope counts as before.
#[test]
fn the_method_step_counts_as_before_without_a_change_of_the_scope() {
    let plan = plan_after(&[]);
    assert_eq!(plan.device.pins, 3, "{plan:?}");
    assert!(plan.device.holds_data);
    assert_eq!(
        plan.account.items.map(|items| items.pins),
        Some(3),
        "{plan:?}"
    );
}
