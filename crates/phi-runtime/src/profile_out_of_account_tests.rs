//! A Profile taken out of the account and kept on the device, through the
//! runtime (ABI 1.71; `docs/sync-design.md`, "Taking a Profile out of the
//! account"). The expectations are stated by hand from the legacy Mac client
//! at `ea473d12`: `ProfileManager.setProfileAgentOnly`
//! (`Sources/States/ProfileManager.swift:295-372`) and
//! `PhiSyncEngine.reconcileProfileDeletionIntents`; the Mac has no test of
//! this feature to record a reference set from.
use super::*;
use phi_store::data::profile_deletion::removal::{Outcome as Made, Refusal};

impl Host {
    /// The user's command (ABI 1.71) and its answer. The command asks
    /// nothing of the host: an effect before the answer fails the test.
    fn makes_device_only(&mut self, profile: &str, remove: bool) -> Made {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::MakeProfileDeviceOnly {
                    store: self.store,
                    profile: local(profile),
                    remove_from_account: remove,
                },
            )
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::ProfileDeviceOnly(made),
                } if answered == ticket => return made,
                Event::Changed { revision, .. } => self.revisions.push(revision.get()),
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?}"),
            }
        }
    }

    /// The host marks the Profile in its own record, or drops the mark.
    fn records_device_only(&mut self, profile: &str, device_only: bool) {
        for native in self.natives.as_mut().unwrap() {
            if native.id.as_str() == profile {
                native.device_only = device_only;
            }
        }
    }

    /// The read model's flags of a Profile: device-only, in the account,
    /// leaving it.
    fn account_flags(&mut self, profile: &str) -> (bool, bool, bool) {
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
                    let row = rows.iter().find(|p| p.id.as_str() == profile).unwrap();
                    return (row.device_only, row.in_account, row.leaving_account);
                }
                Event::Changed { .. } | Event::Sync(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// Two devices of one account that both have the Profile `Work` of the
    /// account, without a Space: the first made it (`Profile 1`), the second
    /// made its copy natively at its startup. The first holds the service.
    fn two_with_work() -> (Self, Self, String) {
        let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
        first.unlocks();
        let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
        second.views();
        assert_eq!(second.pairs(None).1, Pairing::Paired);
        second.unlocks();
        second.hands_over(&mut first);
        assert_eq!(first.adds(70, "Work").1, added("Profile 1", "Work"));
        first.starts_again();
        first.syncs();
        first.hands_over(&mut second);
        second.syncs();
        second.starts(None);
        assert_eq!(second.native_names(), ["Me", "Work"]);
        second.hands_over(&mut first);
        (first, second, code)
    }

    /// The local ID of the visible Space `name`.
    fn space_id(&mut self, name: &str) -> LocalSpaceId {
        self.strip()
            .into_iter()
            .find(|(_, n)| n == name)
            .map(|(id, _)| id)
            .unwrap_or_else(|| panic!("no Space {name}"))
    }

    /// The visible Spaces: local ID and name.
    fn strip(&mut self) -> Vec<(LocalSpaceId, String)> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Spaces))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => {
                    let phi_store::data::read::Content::Spaces { strip, .. } = snapshot.content
                    else {
                        panic!()
                    };
                    return strip.into_iter().map(|s| (s.id, s.name)).collect();
                }
                Event::Changed { .. } | Event::Sync(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// The user deletes a Space of this device; the host answers every step.
    fn deletes_space(&mut self, space: &LocalSpaceId, byte: u8) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::DeleteSpace {
                    operation: operation(byte),
                    store: self.store,
                    space: space.clone(),
                },
            )
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered, ..
                } if answered == ticket => return,
                Event::Changed { .. } | Event::Sync(_) | Event::SyncReport(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// The names of the account's Profiles that are not deleted.
    fn account_profiles(&self, code: &str) -> Vec<String> {
        let mut names: Vec<String> = account_entities(self, code, commits::Kind::Profile)
            .iter()
            .map(|(_, entity)| entity_name(entity))
            .collect();
        names.sort();
        names
    }

    /// The account's Profile entities that are not deleted: row ID and name.
    fn account_profile_rows(&self, code: &str) -> Vec<(String, String)> {
        let mut rows: Vec<(String, String)> = account_entities(self, code, commits::Kind::Profile)
            .iter()
            .map(|(row, entity)| (row.id.clone(), entity_name(entity)))
            .collect();
        rows.sort();
        rows
    }
}

/// ProfileManager.swift:316 and 324-326: a Profile of the account leaves it
/// only with the user's confirmation; the device keeps it, the other device
/// deletes its copy, and its own tombstone never deletes it here, also after
/// a restart.
#[test]
fn a_profile_leaves_the_account_its_copy_elsewhere_is_deleted_and_it_stays_here() {
    let (mut first, mut second, code) = Host::two_with_work();
    assert_eq!(first.account_profiles(&code), ["Me", "Work"]);
    assert_eq!(first.account_flags("Profile 1"), (false, true, false));
    let (answer, _) = chromium_passphrase(&first.runtime, first.handle, first.store, "Profile 1");
    assert!(
        matches!(answer, crate::ChromiumPassphrase::Ready { .. }),
        "{answer:?}"
    );
    keys_notices();
    assert_eq!(
        first.makes_device_only("Profile 1", false),
        Made::Refused(Refusal::InAccount)
    );
    assert_eq!(keys_notices(), 0);
    assert!(matches!(
        first.makes_device_only("Profile 1", true),
        Made::Removed(_)
    ));
    first.records_device_only("Profile 1", true);
    // The passphrase follows the account's Profile: none from now on, and
    // the notice was given (a poll takes it after the answer).
    let (answer, secret) =
        chromium_passphrase(&first.runtime, first.handle, first.store, "Profile 1");
    assert_eq!(answer, crate::ChromiumPassphrase::Unmapped);
    assert_eq!(secret, None);
    assert!(keys_notices() > 0);
    assert_eq!(first.account_flags("Profile 1"), (true, false, true));
    // The next round publishes the tombstone; nothing is deleted here.
    let told = first.round_asks();
    assert!(!told.contains(&DELETE.to_owned()), "{told:?}");
    assert_eq!(first.account_profiles(&code), ["Me"]);
    assert_eq!(first.account_flags("Profile 1"), (true, false, false));
    assert_eq!(first.native_names(), ["Me", "Work"]);
    // The other device deletes its copy by the ordinary rules.
    first.hands_over(&mut second);
    let told = second.round_asks();
    assert_eq!(count(&told, DELETE), 1, "{told:?}");
    assert_eq!(second.native_names(), ["Me"]);
    // The tombstone comes back to the first device: no deletion, also
    // after a restart.
    second.hands_over(&mut first);
    let told = first.round_asks();
    assert!(!told.contains(&OBSERVE_PROFILE.to_owned()), "{told:?}");
    assert!(!told.contains(&DELETE.to_owned()), "{told:?}");
    let asked = first.starts(None);
    assert!(!asked.contains(&DELETE.to_owned()), "{asked:?}");
    let told = first.round_asks();
    assert!(!told.contains(&DELETE.to_owned()), "{told:?}");
    assert!(first.deletions.is_empty());
    assert_eq!(first.native_names(), ["Me", "Work"]);
    assert_eq!(first.account_flags("Profile 1"), (true, false, false));
}

/// ProfileManager.swift:340-352 (back to user): after the tombstone was
/// committed, dropping the mark makes the Profile ordinary, and it enters the
/// account as a new Profile; the old account Profile is not taken up again.
#[test]
fn turning_a_profile_back_after_the_commit_registers_a_new_account_profile() {
    let (mut first, _second, code) = Host::two_with_work();
    let before = first.account_profile_rows(&code);
    assert!(matches!(
        first.makes_device_only("Profile 1", true),
        Made::Removed(_)
    ));
    first.records_device_only("Profile 1", true);
    first.round_asks();
    assert_eq!(first.account_profiles(&code), ["Me"]);
    first.records_device_only("Profile 1", false);
    first.starts_again();
    first.round_asks();
    assert_eq!(first.account_flags("Profile 1"), (false, true, false));
    let after = first.account_profile_rows(&code);
    assert_eq!(after.len(), 2, "{after:?}");
    let old = before.iter().find(|(_, name)| name == "Work").unwrap();
    let new = after.iter().find(|(_, name)| name == "Work").unwrap();
    assert_ne!(old.0, new.0);
}

/// ProfileManager.swift:345-346: turning it back is refused while the
/// tombstone is not committed. The core's follow waits instead: the row
/// stays device-only, and the round still publishes the tombstone. This is
/// also the result of a stop between the command and the host's own mark.
#[test]
fn turning_a_profile_back_before_the_commit_waits_and_a_stop_before_the_mark_loses_nothing() {
    let (mut first, _second, code) = Host::two_with_work();
    assert!(matches!(
        first.makes_device_only("Profile 1", true),
        Made::Removed(_)
    ));
    assert_eq!(first.account_flags("Profile 1"), (true, false, true));
    // The host never marks it (it stopped before its own mark), and the
    // app starts again. The startup's follow waits while the Profile leaves
    // (otherwise the row would be ordinary and registered again at once),
    // and its round settles the tombstone.
    let asked = first.starts(None);
    assert!(!asked.contains(&DELETE.to_owned()), "{asked:?}");
    assert_eq!(first.account_flags("Profile 1"), (true, false, false));
    assert_eq!(first.account_profiles(&code), ["Me"]);
    // The leaving ended: the next follow makes the row ordinary and it is
    // registered as a new account Profile.
    first.starts_again();
    first.round_asks();
    assert_eq!(first.account_flags("Profile 1"), (false, true, false));
    assert_eq!(first.account_profiles(&code), ["Me", "Work"]);
    assert_eq!(first.native_names(), ["Me", "Work"]);
}

/// ProfileManager.swift:318-319 (`.local`): a store that never syncs marks
/// the Profile at once; nothing is sent and nothing asks the host.
#[test]
fn a_store_that_does_not_sync_makes_the_profile_device_only_locally() {
    let mut host = Host::with_profiles(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    assert_eq!(host.account_flags("Profile 1"), (false, false, false));
    assert_eq!(
        host.makes_device_only("Default", false),
        Made::Refused(Refusal::DefaultProfile)
    );
    assert!(matches!(
        host.makes_device_only("Profile 1", false),
        Made::Marked(_)
    ));
    assert_eq!(host.makes_device_only("Profile 1", true), Made::Already);
    assert_eq!(host.account_flags("Profile 1"), (true, false, false));
    assert!(host.sync.rows.is_empty());
}

/// `SpaceManager.isProfileInUse` ("remotely soft-deleted rows ignored"): a
/// Space that the account deleted and this device keeps hidden does not keep
/// the Profile in use, as for a Profile tombstone (`Space::Hidden`). The
/// removal goes through, nothing of the hidden Space is published, the store
/// keeps syncing, turning the Profile back registers it again, and this
/// device can still be removed.
#[test]
fn a_space_that_the_account_deleted_does_not_keep_the_profile_in_use() {
    let (mut first, mut second, code) = Host::two_with_work();
    first.makes_space_in("Profile 1", "Desk");
    first.round_asks();
    first.hands_over(&mut second);
    second.round_asks();
    let desk = second.space_id("Desk");
    second.deletes_space(&desk, 181);
    second.round_asks();
    second.hands_over(&mut first);
    let told = first.round_asks();
    assert!(told.contains(&HIDE_SPACE.to_owned()), "{told:?}");
    assert!(first.strip().iter().all(|(_, name)| name != "Desk"));
    let spaces = account_entities(&first, &code, commits::Kind::Space).len();
    assert!(matches!(
        first.makes_device_only("Profile 1", true),
        Made::Removed(_)
    ));
    first.records_device_only("Profile 1", true);
    let told = first.round_asks();
    assert!(!told.contains(&DELETE.to_owned()), "{told:?}");
    assert_eq!(first.account_profiles(&code), ["Me"]);
    assert_eq!(first.account_flags("Profile 1"), (true, false, false));
    assert_eq!(first.statuses.last(), Some(&SyncStatus::Ready));
    // Rounds go on, also after a restart; the hidden Space stays out.
    let asked = first.starts(None);
    assert!(!asked.contains(&DELETE.to_owned()), "{asked:?}");
    first.round_asks();
    assert_eq!(first.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(
        account_entities(&first, &code, commits::Kind::Space).len(),
        spaces
    );
    // Turning it back registers it as a new account Profile; the hidden
    // Space is not published again.
    first.records_device_only("Profile 1", false);
    first.starts_again();
    first.round_asks();
    assert_eq!(first.account_flags("Profile 1"), (false, true, false));
    assert_eq!(first.account_profiles(&code), ["Me", "Work"]);
    assert_eq!(
        account_entities(&first, &code, commits::Kind::Space).len(),
        spaces
    );
    assert!(first.strip().iter().all(|(_, name)| name != "Desk"));
    assert_eq!(first.statuses.last(), Some(&SyncStatus::Ready));
    // Nor does it hold the removal of this device.
    let (_, answer) = first.cleans(CleanupMode::RemoveThisDevice);
    assert_eq!(answer.outcome, CleanupOutcome::DeviceRemoved);
}

/// The other device protects its copy (a Space of its own in it that the
/// account does not know yet) and publishes the Profile again over this
/// device's tombstone (`incarnation::recreate`, the kind-43 record's
/// successor). This device keeps its device-only Profile with its data, is
/// never asked to delete it, and makes a new Profile for the account's one by
/// the ordinary rules, under the next name since the device-only Profile
/// holds `Work`; also after a restart.
#[test]
fn a_device_that_protects_its_copy_publishes_it_again_and_this_device_makes_a_new_profile() {
    let (mut first, mut second, code) = Host::two_with_work();
    let copy = second
        .natives
        .as_deref()
        .unwrap()
        .iter()
        .find(|native| native.name == "Work")
        .map(|native| native.id.as_str().to_owned())
        .unwrap();
    // Made while the other device holds the service: the account does not
    // know it when this device takes the Profile out.
    second.makes_space_in(&copy, "Kept");
    assert!(matches!(
        first.makes_device_only("Profile 1", true),
        Made::Removed(_)
    ));
    first.records_device_only("Profile 1", true);
    first.round_asks();
    assert_eq!(first.account_profiles(&code), ["Me"]);
    first.hands_over(&mut second);
    let told = second.round_asks();
    assert!(!told.contains(&DELETE.to_owned()), "{told:?}");
    assert_eq!(second.account_profiles(&code), ["Me", "Work"]);
    second.hands_over(&mut first);
    let mut told = first.round_asks();
    told.extend(first.starts(None));
    told.extend(first.round_asks());
    assert!(!told.contains(&DELETE.to_owned()), "{told:?}");
    assert!(first.deletions.is_empty());
    assert_eq!(first.account_flags("Profile 1"), (true, false, false));
    assert_eq!(first.native_names(), ["Me", "Work", "Work (2)"]);
    assert_eq!(first.statuses.last(), Some(&SyncStatus::Ready));
    assert!(first.strip().iter().any(|(_, name)| name == "Kept"));
    // After a restart the same.
    let asked = first.starts(None);
    assert!(!asked.contains(&DELETE.to_owned()), "{asked:?}");
    first.round_asks();
    assert_eq!(first.native_names(), ["Me", "Work", "Work (2)"]);
    assert_eq!(first.account_flags("Profile 1"), (true, false, false));
    assert_eq!(first.statuses.last(), Some(&SyncStatus::Ready));
}
