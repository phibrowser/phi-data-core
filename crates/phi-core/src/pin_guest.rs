//! Where the Pins of a guest go in the account at sign-in
//! (`docs/guest-transfer.md`, section 3). The account's Pin scope wins: a
//! guest Pin is projected into it, so one Pin of a wider scope becomes one in
//! each owner that shows it, and Pins of a narrower scope meet in one owner.
use super::{Owner, Scope};
use crate::{commands::SpaceRef, ids::LocalProfileId};
use std::collections::BTreeSet;

/// The owners that the account can give a Pin, after the guest's Spaces were
/// added to it: only owners that are available and shown.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Inventory {
    pub profiles: Vec<LocalProfileId>,
    /// Each Space with its Profile, in the strip's order.
    pub spaces: Vec<(SpaceRef, LocalProfileId)>,
    /// The Profiles that the account's store keeps on this device: a Pin of
    /// the App scope is not theirs, and theirs is not the App's.
    pub device_only: BTreeSet<LocalProfileId>,
}

/// Why a Pin has no owner in the account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoOwner {
    /// A Pin of a device-only Profile, where the account's Pins are the
    /// App's: it would leave the device with them.
    DeviceOnly,
    /// No available owner shows it.
    Absent,
}

/// The owners in the account's `scope` of a Pin that the guest showed for
/// `source`, which already names the account's Space. The order is the
/// inventory's, without repeats.
pub fn owners(source: &Owner, scope: Scope, inventory: &Inventory) -> Result<Vec<Owner>, NoOwner> {
    let shared = |profile: &LocalProfileId| !inventory.device_only.contains(profile);
    let targets: Vec<Owner> = match (scope, source) {
        (Scope::App, Owner::App) => vec![Owner::App],
        (Scope::App, Owner::Profile(profile) | Owner::Space { profile, .. }) => {
            if !shared(profile) {
                return Err(NoOwner::DeviceOnly);
            }
            vec![Owner::App]
        }
        (Scope::Profile, Owner::App) => inventory
            .profiles
            .iter()
            .filter(|p| shared(p))
            .cloned()
            .map(Owner::Profile)
            .collect(),
        (Scope::Profile, Owner::Profile(profile) | Owner::Space { profile, .. }) => inventory
            .profiles
            .iter()
            .filter(|p| *p == profile)
            .cloned()
            .map(Owner::Profile)
            .collect(),
        // The default Space can hold a Pin of another Profile than its own;
        // the Pin keeps it.
        (Scope::Space, Owner::Space { space: of, .. }) => inventory
            .spaces
            .iter()
            .filter(|(space, _)| of == space)
            .map(|_| source.clone())
            .collect(),
        (Scope::Space, Owner::App | Owner::Profile(_)) => inventory
            .spaces
            .iter()
            .filter(|(_, profile)| match source {
                Owner::Profile(of) => of == profile,
                _ => shared(profile),
            })
            .map(|(space, profile)| Owner::Space {
                profile: profile.clone(),
                space: space.clone(),
            })
            .collect(),
    };
    if targets.is_empty() {
        return Err(NoOwner::Absent);
    }
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::LocalSpaceId;

    fn profile(id: &str) -> LocalProfileId {
        LocalProfileId::new(id.into()).unwrap()
    }
    fn space(id: &str) -> SpaceRef {
        SpaceRef::Space(LocalSpaceId::new(id.into()).unwrap())
    }
    fn of(id: &str, space: SpaceRef) -> Owner {
        Owner::Space {
            profile: profile(id),
            space,
        }
    }
    fn inventory() -> Inventory {
        Inventory {
            profiles: vec![profile("a"), profile("b"), profile("agent")],
            spaces: vec![
                (SpaceRef::Default, profile("a")),
                (space("work"), profile("a")),
                (space("home"), profile("b")),
                (space("robot"), profile("agent")),
            ],
            device_only: [profile("agent")].into(),
        }
    }

    #[test]
    fn a_wider_pin_goes_to_every_owner_that_shows_it() {
        let i = inventory();
        assert_eq!(
            owners(&Owner::App, Scope::Profile, &i),
            Ok(vec![
                Owner::Profile(profile("a")),
                Owner::Profile(profile("b"))
            ])
        );
        assert_eq!(
            owners(&Owner::App, Scope::Space, &i),
            Ok(vec![
                of("a", SpaceRef::Default),
                of("a", space("work")),
                of("b", space("home"))
            ])
        );
        assert_eq!(
            owners(&Owner::Profile(profile("a")), Scope::Space, &i),
            Ok(vec![of("a", SpaceRef::Default), of("a", space("work"))])
        );
    }

    #[test]
    fn a_narrower_pin_goes_to_the_owner_around_it() {
        let i = inventory();
        let pin = of("b", space("home"));
        assert_eq!(owners(&pin, Scope::App, &i), Ok(vec![Owner::App]));
        assert_eq!(
            owners(&pin, Scope::Profile, &i),
            Ok(vec![Owner::Profile(profile("b"))])
        );
        assert_eq!(owners(&pin, Scope::Space, &i), Ok(vec![pin.clone()]));
        let foreign = of("b", SpaceRef::Default);
        assert_eq!(
            owners(&foreign, Scope::Space, &i),
            Ok(vec![foreign.clone()])
        );
        assert_eq!(
            owners(&foreign, Scope::Profile, &i),
            Ok(vec![Owner::Profile(profile("b"))])
        );
        assert_eq!(
            owners(&of("b", space("gone")), Scope::Space, &i),
            Err(NoOwner::Absent)
        );
    }

    #[test]
    fn a_pin_of_a_device_only_profile_stays_with_it() {
        let i = inventory();
        let agent = Owner::Profile(profile("agent"));
        assert_eq!(owners(&agent, Scope::App, &i), Err(NoOwner::DeviceOnly));
        assert_eq!(owners(&agent, Scope::Profile, &i), Ok(vec![agent.clone()]));
        assert_eq!(
            owners(&agent, Scope::Space, &i),
            Ok(vec![of("agent", space("robot"))])
        );
    }
}
