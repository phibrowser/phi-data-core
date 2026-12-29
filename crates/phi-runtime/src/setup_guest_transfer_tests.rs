//! The setup of sync after a guest's data moved into the account's store
//! (ABI 1.73), with the synthetic services of the setup witnesses: a first
//! setup publishes it, a join merges it, "use your account's data" removes
//! it, and a transfer stands between two steps of a round, a review and a
//! cleanup.
use super::*;
use crate::{
    CleanupMode, CleanupOutcome, GuestTransferFinish, GuestTransferred,
    tests::guest_transfer::{closed_guest, guest_store, transfer},
};

impl Host {
    /// Moves this guest's data into the store, whatever else runs in the
    /// mount. Nothing is asked of the host for it.
    fn takes(&mut self, guest: &Account) -> GuestTransferred {
        let ticket = self
            .runtime
            .submit(self.handle, transfer(self.store, 0x51, guest_store(guest)))
            .unwrap();
        loop {
            match self.event() {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::GuestTransferred(answer),
                } if answered == ticket => return answer,
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?}"),
            }
        }
    }

    fn takes_all_of(&mut self, guest: &Account) {
        let answer = self.takes(guest);
        assert!(
            matches!(answer, GuestTransferred::Committed(_)),
            "{answer:?}"
        );
    }

    fn finishes(&mut self) -> GuestTransferFinish {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::FinishGuestTransfer {
                    store: self.store,
                    transfer: operation(0x51),
                },
            )
            .unwrap();
        match self.runs(ticket) {
            (asked, Completion::GuestTransferFinished(finish)) if asked.is_empty() => finish,
            other => panic!("{other:?}"),
        }
    }

    /// The titles of the bookmarks and of the Pins and the hosts of the
    /// rules, sorted.
    fn content(&mut self) -> Vec<String> {
        let mut content = Vec::new();
        for family in [Family::Bookmarks, Family::Pins, Family::Rules] {
            let ticket = self
                .runtime
                .submit(self.handle, Work::Read(family))
                .unwrap();
            match self.runs(ticket).1 {
                Completion::Snapshot(snapshot) => match snapshot.content {
                    Content::Bookmarks(rows) => content.extend(
                        rows.into_iter()
                            .filter(|row| row.parent.is_some())
                            .map(|row| row.title),
                    ),
                    Content::Pins { pins, .. } => {
                        content.extend(pins.into_iter().map(|pin| pin.title));
                    }
                    Content::Rules(rules) => {
                        content.extend(rules.into_iter().map(|rule| rule.host));
                    }
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            }
        }
        content.sort();
        content
    }
}

/// What a guest of [`closed_guest`] brings, sorted.
const MOVED: [&str; 5] = ["From Guest Mode", "a", "b", "p", "r.test"];

/// The first device of an account that took a guest's data before anything of
/// sync was set up, as a sign-in does it, and has synced.
fn first_with_a_guest(runtime: &Runtime) -> (Host, String) {
    let guest = closed_guest(runtime);
    let mut host = Host::new();
    host.takes_guest_first(&guest);
    let code = host.code();
    let ticket = host.confirm_with_key(&code);
    host.serves_create();
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    host.check_device();
    host.reviews_nothing();
    assert_eq!(host.pairs(None).1, Pairing::Paired);
    let commands = host.unlocks();
    for kind in ["Space", "Bookmark", "Pin", "Rule"] {
        assert!(
            commands
                .iter()
                .any(|command| command.starts_with("commit") && command.contains(kind)),
            "{kind}: {commands:?}"
        );
    }
    (host, code)
}
impl Host {
    fn takes_guest_first(&mut self, guest: &Account) {
        self.takes_all_of(guest);
        assert_eq!(self.finishes(), GuestTransferFinish::Retired);
        assert_eq!(self.space_names(), ["Default", "Own"]);
        assert_eq!(self.content(), MOVED);
    }
}

#[test]
fn a_first_setup_publishes_what_the_guest_brought_and_a_second_device_gets_it() {
    let runtime = Runtime::new();
    let (mut first, code) = first_with_a_guest(&runtime);
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    assert_eq!(second.space_names(), ["Default", "Own"]);
    assert_eq!(second.content(), MOVED);
}

#[test]
fn a_join_merges_what_the_guest_brought_into_the_account() {
    let runtime = Runtime::new();
    let (mut first, code) = first_with_a_guest(&runtime);
    first.makes_space("Shared");
    first.syncs();
    // The second device has a guest of its own, whose data moves in before
    // the join.
    let guest = closed_guest(&runtime);
    let mut second = Host::with_profiles(&[("Default", "Me")]);
    second.takes_guest_first(&guest);
    second.key = OTHER_DEVICE_KEY;
    first.hands_over(&mut second);
    assert_eq!(second.joins(&code).1, Join::Joined);
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    let view = second.views();
    assert_eq!(
        view.spaces
            .iter()
            .map(|space| space.name.as_str())
            .collect::<Vec<_>>(),
        ["Own"]
    );
    let choices = second.makes_space_choices(&view);
    assert_eq!(second.pairs(Some(choices)).1, Pairing::Paired);
    second.unlocks();
    second.syncs();
    // The chosen new Space stands beside the account's, and the two devices
    // show the same.
    let mut spaces = second.space_names();
    spaces.sort();
    assert_eq!(spaces, ["Default", "Own", "Own", "Shared"]);
    let content = second.content();
    second.hands_over(&mut first);
    first.syncs();
    let mut spaces = first.space_names();
    spaces.sort();
    assert_eq!(spaces, ["Default", "Own", "Own", "Shared"]);
    assert_eq!(first.content(), content);
    for title in MOVED {
        assert!(content.contains(&title.to_owned()), "{title}: {content:?}");
    }
}

#[test]
fn using_the_accounts_data_removes_what_the_guest_brought() {
    let runtime = Runtime::new();
    let (mut first, code) = Host::paired();
    first.makes_space("Shared");
    first.unlocks();
    let guest = closed_guest(&runtime);
    let mut second = Host::with_profiles(&[("Default", "Me")]);
    second.takes_all_of(&guest);
    second.key = OTHER_DEVICE_KEY;
    first.hands_over(&mut second);
    assert_eq!(second.joins(&code).1, Join::Joined);
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    second.views();
    let device = second.plan().device;
    assert_eq!(
        (
            device.spaces,
            device.bookmarks,
            device.folders,
            device.pins,
            device.rules
        ),
        (2, 2, 1, 1, 1)
    );
    assert!(device.holds_data);
    assert!(matches!(
        second.replaces(7, &[]),
        LocalReplacement::Replaced { .. }
    ));
    assert_eq!(second.space_names(), ["Default"]);
    assert!(second.content().is_empty());
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    assert_eq!(second.space_names(), ["Default", "Shared"]);
    assert!(second.content().is_empty());
    // The guest was moved, whatever became of it here: it is not moved a
    // second time, and is retired.
    let GuestTransferred::Committed(report) = second.takes(&guest) else {
        panic!()
    };
    assert!(report.moved);
    assert!(second.content().is_empty());
    assert_eq!(second.finishes(), GuestTransferFinish::Retired);
}

#[test]
fn a_transfer_stands_between_two_steps_of_a_round() {
    let runtime = Runtime::new();
    let (mut host, _) = Host::paired();
    host.unlocks();
    let guest = closed_guest(&runtime);
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::Sync {
                store: host.store,
                demand: SyncDemand::User,
            },
        )
        .unwrap();
    // The round waits for the answer to its pull; the transfer is answered
    // meanwhile.
    let (token, request) = host.round_waits(ticket);
    host.takes_all_of(&guest);
    assert_eq!(host.content(), MOVED);
    host.does(token, Effect::Http(request));
    // Nobody asks for another round.
    let commands = host.settles();
    for kind in ["Space", "Bookmark", "Pin", "Rule"] {
        assert!(
            commands
                .iter()
                .any(|command| command.starts_with("commit") && command.contains(kind)),
            "{kind}: {commands:?}"
        );
    }
    assert_eq!(host.content(), MOVED);
}
/// In a store that syncs, a transfer is a local edit: a round follows it
/// without a request.
#[test]
fn a_transfer_wakes_the_next_round() {
    let runtime = Runtime::new();
    let (mut host, _) = Host::paired();
    host.unlocks();
    assert!(host.settles().is_empty());
    host.takes_all_of(&closed_guest(&runtime));
    let commands = host.settles();
    assert!(
        commands.iter().any(|command| command.contains("Bookmark")),
        "{commands:?}"
    );
}

impl Host {
    /// Goes on until the round asks for its first pull, which stays
    /// unanswered.
    fn round_waits(&mut self, asked: Ticket) -> (EffectToken, http::Request) {
        loop {
            match self.event() {
                Event::Completed { ticket, .. } if ticket == asked => {}
                Event::Sync(status) => self.statuses.push(status),
                Event::Effect {
                    token,
                    effect: Effect::Http(request),
                } => return (token, request),
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn a_transfer_during_the_setup_has_the_host_review_again() {
    let runtime = Runtime::new();
    let (mut first, code) = Host::paired();
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    let guest = closed_guest(&runtime);
    second.views();
    second.takes_all_of(&guest);
    // What the user was shown no longer holds.
    assert_eq!(second.previews(), ReplacePreview::NothingReviewed);
    assert_eq!(second.pairs(None).1, Pairing::NothingReviewed);
    let view = second.views();
    assert_eq!(view.spaces.len(), 1);
    let choices = second.makes_space_choices(&view);
    assert_eq!(second.pairs(Some(choices)).1, Pairing::Paired);
    second.unlocks();
    assert_eq!(second.space_names(), ["Default", "Own"]);
    assert_eq!(second.content(), MOVED);
}

#[test]
fn a_transfer_and_a_removal_of_the_device_do_not_disturb_each_other() {
    let runtime = Runtime::new();
    let (mut first, code) = Host::paired();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    let guest = closed_guest(&runtime);
    let ticket = second.clean(CleanupMode::RemoveThisDevice);
    let (token, effect) = loop {
        match second.event() {
            Event::Effect {
                token,
                effect: Effect::ReadDeviceKey,
            } => {
                second.does(token, Effect::ReadDeviceKey);
            }
            Event::Effect { token, effect } => break (token, effect),
            other => panic!("{other:?}"),
        }
    };
    second.takes_all_of(&guest);
    second.does(token, effect);
    let (_, completion) = second.runs(ticket);
    assert!(
        matches!(
            &completion,
            Completion::SyncCleanup(answer) if answer.outcome == CleanupOutcome::DeviceRemoved
        ),
        "{completion:?}"
    );
    // The removal keeps the device's data.
    assert_eq!(second.space_names(), ["Default", "Own"]);
    assert_eq!(second.content(), MOVED);
    assert_eq!(second.finishes(), GuestTransferFinish::Retired);
}
