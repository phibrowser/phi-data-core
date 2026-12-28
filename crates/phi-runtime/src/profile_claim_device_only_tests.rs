//! The discovery of a Profile of the account on a device that keeps a
//! device-only Profile (`docs/sync-design.md`, "Device-only Profiles"): the
//! device-only Profile takes no part in the claim, and the account's Profile
//! is made on this device under a name that no native Profile has.
use super::*;

impl Host {
    /// Every Profile row of the read model: ID, device-only, available.
    fn flagged_rows(&mut self) -> Vec<(String, bool, bool)> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Profiles))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => {
                    let phi_store::data::read::Content::Profiles(rows) = snapshot.content else {
                        panic!()
                    };
                    return rows
                        .iter()
                        .map(|p| (p.id.as_str().to_owned(), p.device_only, p.available))
                        .collect();
                }
                Event::Changed { .. } | Event::Sync(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// The host lists one more native Profile, `Profile 7`, with the mark
    /// of a device-only Profile, as a host lists a Profile of its agents.
    pub(super) fn keeps_device_only(&mut self, name: &str) {
        self.natives.as_mut().unwrap().push(NativeProfileName {
            id: local("Profile 7"),
            name: name.into(),
            device_only: true,
        });
    }
}

/// A device that keeps a device-only Profile, in an account that holds a
/// Profile that the device does not map: the next startup follows the mark,
/// finds the account's Profile in its discovery and makes it natively, and
/// the startup ends `Ready`. With a free name the new Profile takes the
/// account's name; with the name of the device-only Profile it takes the
/// next candidate, because the host's creation refuses every name that a
/// native Profile has. (Before the correction the claim was abandoned after
/// the comparison of the names, the startup stayed `Resolving` and every
/// round answered `NotReady`.)
#[test]
fn a_profile_of_the_account_is_made_beside_a_device_only_profile() {
    for (agent, made) in [("Agents", "Work"), ("Work", "Work (2)")] {
        let (mut second, _first) = Host::another_device_added("Work");
        second.keeps_device_only(agent);
        let asked = second.starts(None);
        assert_eq!(
            second.statuses,
            [
                SyncStatus::Unlocking,
                SyncStatus::Resolving,
                SyncStatus::Ready
            ],
            "{agent}: {asked:?}"
        );
        assert_eq!(
            claim_of(&asked),
            [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES],
            "{agent}"
        );
        // The device-only Profile never stands for the account's Profile.
        assert_eq!(
            second.compared,
            [("Work".to_owned(), vec!["Me".to_owned()])],
            "{agent}"
        );
        assert_eq!(second.made.len(), 1, "{agent}");
        // A Profile that the store took in from the native list keeps its
        // name natively only.
        let mut expected = rows(&[("Default", "Me"), ("Profile 2", made)]);
        expected.push(("Profile 7".to_owned(), None));
        assert_eq!(second.profile_rows(), expected, "{agent}");
        assert_eq!(
            second
                .natives
                .as_ref()
                .unwrap()
                .iter()
                .map(|native| native.name.as_str())
                .collect::<Vec<_>>(),
            ["Me", agent, made],
            "{agent}"
        );
        assert_eq!(second.space_names(), ["Default", "Desk"], "{agent}");
        // The rounds go on.
        let round = second.syncs();
        assert!(round.contains(&"pull".to_owned()), "{agent}: {round:?}");
        assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    }
}

/// The mirror case: the device-only Profile is gone from the native list
/// (the host no longer lists it) while a discovery runs. The store follows
/// the list first, marks the row unavailable and keeps it, and the claim of
/// the account's Profile goes on as on a device without it.
#[test]
fn a_device_only_profile_that_is_gone_natively_does_not_hold_a_discovery() {
    let (mut second, mut first) = Host::another_device_added("Work");
    second.keeps_device_only("Agents");
    second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    // Another device adds one more Profile, which a round brings.
    second.hands_over(&mut first);
    assert_eq!(first.adds(72, "Play").1, added("Profile 2", "Play"));
    first.starts_again();
    first.syncs();
    first.hands_over(&mut second);
    second.syncs();
    // The host lists the device-only Profile no more.
    second
        .natives
        .as_mut()
        .unwrap()
        .retain(|native| !native.device_only);
    // A native ID is never given again: the host counts the Profile that
    // left it.
    second.gone.insert(EffectId::from_bytes([0x77; 16]));
    let asked = second.starts(None);
    assert_eq!(
        second.statuses,
        [
            SyncStatus::Unlocking,
            SyncStatus::Resolving,
            SyncStatus::Ready
        ]
    );
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    // The row of the device-only Profile is kept, unavailable, and still
    // device-only.
    assert_eq!(
        second.flagged_rows(),
        [
            ("Default".to_owned(), false, true),
            ("Profile 2".to_owned(), false, true),
            ("Profile 3".to_owned(), false, true),
            ("Profile 7".to_owned(), true, false)
        ]
    );
    assert_eq!(second.space_names(), ["Default", "Desk"]);
}

/// A neighbour of the same defect: a Profile that the user makes on a
/// device that keeps a device-only Profile is registered with the account
/// at the next startup. (Before the correction the key of the Profile was
/// created on the service, the completion of the registration was refused
/// as stale, and the startup stayed `Resolving`.)
#[test]
fn a_profile_that_the_user_makes_beside_a_device_only_profile_is_registered() {
    let (mut second, _first) = Host::another_device_added("Work");
    second.keeps_device_only("Agents");
    second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    let keys = second.service.profiles.len();
    assert_eq!(second.adds(71, "Play").1, added("Profile 3", "Play"));
    let asked = second.starts(None);
    assert_eq!(
        second.statuses,
        [
            SyncStatus::Unlocking,
            SyncStatus::Resolving,
            SyncStatus::Ready
        ]
    );
    assert_eq!(second.service.profiles.len(), keys + 1);
    assert!(asked.contains(&"commit Profile 1".to_owned()), "{asked:?}");
    // The device-only Profile is still device-only.
    assert!(
        second
            .flagged_rows()
            .contains(&("Profile 7".to_owned(), true, true))
    );
    let round = second.syncs();
    assert!(round.contains(&"pull".to_owned()), "{round:?}");
}
