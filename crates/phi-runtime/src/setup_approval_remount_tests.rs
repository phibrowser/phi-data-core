//! A device that joined its account by the approval of another device
//! syncs after its store is mounted again (found on a device on
//! 2026-12-07). The registration of such a device depended on the grant
//! permit that only the mount that read the grant holds, so after a remount
//! the unlock's check of the device was refused at every pass and the host
//! saw only "will try again". Once the service holds the device, its later
//! steps check the approval's durable facts only (the coordinator's ruling
//! of 2026-12-07).
//!
//! On the real runtime path: the synthetic key and sync services, an
//! approving device that acts as the legacy Mac client acts or a first
//! device on the core, and the second device's own store, key and host.
use super::*;
use crate::{CleanupMode, CleanupOutcome, JoinRequestDecision, JoinRequests, SpaceChoice};

/// Who approves the join of the second device.
#[derive(Clone, Copy, Debug)]
enum Approver {
    /// A device that acts as the legacy Mac client acts.
    Legacy,
    /// The first device, on the core.
    Core,
}

impl Host {
    /// Asks to join by approval and has `approver` approve: `first` holds
    /// the services while it decides. Then the grant is opened, the device
    /// registered and the pairing confirmed.
    fn joins_by_approval(&mut self, first: &mut Host, ark: &SymmetricKey, approver: Approver) {
        self.service.joins.now_ms = crate::wall_ms();
        let (_, answer) = self.asks_approval();
        let JoinApproval::Waiting { code, .. } = answer else {
            panic!("{answer:?}")
        };
        match approver {
            Approver::Legacy => assert_eq!(self.legacy_approves(ark), 204),
            Approver::Core => {
                self.hands_over(first);
                let JoinRequests::Listed { requests: list, .. } = first.lists_requests() else {
                    panic!()
                };
                let request = list
                    .iter()
                    .find(|request| request.verification_code == code)
                    .unwrap();
                let (_, decision) = first.decides(&request.request_id, Some(&code));
                assert_eq!(decision, JoinRequestDecision::Approved);
                first.hands_over(self);
            }
        }
        assert_eq!(self.checks_approval().1, JoinApproval::Approved);
        assert_eq!(self.registers_device().1, DeviceRegistration::Registered);
        self.pairs_merging();
    }

    /// Reviews the pairing and confirms it, each Space of the device
    /// standing for the account's Space of its name (a device that a cleanup
    /// left with its Spaces merges them).
    pub(super) fn pairs_merging(&mut self) {
        let view = self.views();
        let spaces = view
            .spaces
            .iter()
            .map(|space| {
                let account = view
                    .account_spaces
                    .iter()
                    .find(|other| other.name == space.name)
                    .unwrap();
                (space.id.clone(), SpaceChoice::Existing(account.id.clone()))
            })
            .collect();
        let choices = PairingChoices {
            spaces,
            ..PairingChoices::default()
        };
        assert_eq!(self.pairs(Some(choices)).1, Pairing::Paired);
    }

    /// An edit of `first` arrives here, and an edit of this device reaches
    /// `first`, each by a round.
    pub(super) fn exchanges_edits(&mut self, first: &mut Host, tag: &str) {
        self.hands_over(first);
        let from_first = format!("First {tag}");
        first.makes_space(&from_first);
        first.syncs();
        first.hands_over(self);
        self.syncs();
        assert!(self.space_names().contains(&from_first), "{tag}");
        let from_here = format!("Second {tag}");
        self.makes_space(&from_here);
        let round = self.syncs();
        assert!(
            round.iter().any(|command| command.starts_with("commit")),
            "{round:?}"
        );
        self.hands_over(first);
        first.syncs();
        assert!(first.space_names().contains(&from_here), "{tag}");
        first.hands_over(self);
    }
}

/// An account that a first device created and paired, whose sync is ready,
/// and a second device that joined it by `approver`'s approval, paired and
/// synced once. Returns both, and the recovery code.
fn approved_pair(approver: Approver) -> (Host, Host, String) {
    let (mut first, code) = Host::paired();
    let ark = account_key(&first, &code);
    first.unlocks();
    let mut second = Host::second(&mut first);
    second.joins_by_approval(&mut first, &ark, approver);
    second.unlocks();
    second.exchanges_edits(&mut first, "joined");
    (first, second, code)
}

#[test]
fn a_device_that_joined_by_approval_syncs_after_each_remount() {
    for approver in [Approver::Legacy, Approver::Core] {
        let (mut first, mut second, _) = approved_pair(approver);
        for remount in 1..=2 {
            second.remount();
            // The unlock reaches `Ready` and its first round runs.
            second.statuses.clear();
            assert!(
                second.unlocks().contains(&"pull".to_owned()),
                "{approver:?}"
            );
            second.exchanges_edits(&mut first, &format!("{approver:?} {remount}"));
        }
    }
}

#[test]
fn a_remount_between_the_registration_and_the_pairing_lets_the_setup_finish() {
    for approver in [Approver::Legacy, Approver::Core] {
        let (mut first, code) = Host::paired();
        let ark = account_key(&first, &code);
        first.unlocks();
        let mut second = Host::second(&mut first);
        second.service.joins.now_ms = crate::wall_ms();
        let (_, answer) = second.asks_approval();
        let JoinApproval::Waiting { code: shown, .. } = answer else {
            panic!("{answer:?}")
        };
        match approver {
            Approver::Legacy => assert_eq!(second.legacy_approves(&ark), 204),
            Approver::Core => {
                second.hands_over(&mut first);
                let JoinRequests::Listed { requests: list, .. } = first.lists_requests() else {
                    panic!()
                };
                let (_, decision) = first.decides(&list[0].request_id, Some(&shown));
                assert_eq!(decision, JoinRequestDecision::Approved);
                first.hands_over(&mut second);
            }
        }
        assert_eq!(second.checks_approval().1, JoinApproval::Approved);
        assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
        // The app ends before the pairing, twice; each mount checks the
        // device again (a check is held by its mount), and the last one
        // pairs.
        for _ in 0..2 {
            second.remount();
            assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
        }
        second.pairs_merging();
        second.remount();
        second.unlocks();
        second.exchanges_edits(&mut first, &format!("{approver:?}"));
    }
}

#[test]
fn a_device_that_joined_by_approval_is_removed_after_a_remount_and_joins_again() {
    for approver in [Approver::Legacy, Approver::Core] {
        let (mut first, mut second, code) = approved_pair(approver);
        second.remount();
        second.unlocks();
        // Remove This Mac, in a mount that never read the grant.
        let (_, answer) = second.cleans(CleanupMode::RemoveThisDevice);
        assert_eq!(
            answer.outcome,
            CleanupOutcome::DeviceRemoved,
            "{approver:?}"
        );
        assert_ne!(second.key, OTHER_DEVICE_KEY);

        // It joins again by approval, with its new key, and survives a
        // remount.
        let ark = account_key(&second, &code);
        second.joins_by_approval(&mut first, &ark, approver);
        second.unlocks();
        second.remount();
        second.unlocks();
        second.exchanges_edits(&mut first, &format!("{approver:?} again"));

        // Removed once more, it joins with the recovery code, and survives
        // a remount.
        second.remount();
        second.unlocks();
        let (_, answer) = second.cleans(CleanupMode::RemoveThisDevice);
        assert_eq!(
            answer.outcome,
            CleanupOutcome::DeviceRemoved,
            "{approver:?}"
        );
        assert_eq!(second.joins(&code).1, Join::Joined);
        assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
        second.pairs_merging();
        second.unlocks();
        second.remount();
        second.unlocks();
        second.exchanges_edits(&mut first, &format!("{approver:?} by code"));
    }
}
