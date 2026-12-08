//! The steps of the core that hold a complete native list follow it, as the
//! mount does (open point 21): the creation and the rename of a Profile on a
//! device whose Profiles changed outside the core succeed, and the host is
//! told what moved. A reconciliation that the Store holds asks again later.
//! A round whose list differs from the rows is not admitted, and one new
//! round begins at once.
use super::*;
use crate::ProfileAddition;

/// The families that a reconciliation names.
const FOLLOWED: [Family; 2] = [Family::Profiles, Family::Spaces];
/// When a held reconciliation asks again, and how often a mount does
/// (`native_profiles.rs`).
const HELD_RETRY_MS: u64 = 10_000;
const HELD_ASKS: u32 = 30;

fn native(id: &str, name: &str) -> NativeProfileName {
    NativeProfileName {
        id: local(id),
        name: name.into(),
        device_only: false,
    }
}

impl Host {
    /// An account whose Profiles changed outside the core: the device lost
    /// `Profile 8` and has `Profile 9`, which the store does not know.
    fn drifted() -> Self {
        let mut host = Host::with_profiles(&[("Default", "Person 1"), ("Profile 8", "Old")]);
        host.natives = Some(vec![
            native("Default", "Person 1"),
            native("Profile 9", "Outside"),
        ]);
        host
    }

    /// Each Profile row of the read model with whether it is available.
    fn marks(&mut self) -> Vec<(String, bool)> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Profiles))
            .unwrap();
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::Snapshot(snapshot),
            } if answered == ticket => match snapshot.content {
                Content::Profiles(rows) => rows
                    .into_iter()
                    .map(|row| (row.id.as_str().to_owned(), row.available))
                    .collect(),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    /// The next event is the answer to a receipt query that a wake sent.
    fn woken(&mut self, ticket: Ticket) {
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::Receipt(None),
            } if answered == ticket => {}
            other => panic!("{other:?}"),
        }
    }
}

fn marks(expected: &[(&str, bool)]) -> Vec<(String, bool)> {
    expected
        .iter()
        .map(|(id, available)| ((*id).to_owned(), *available))
        .collect()
}

#[test]
fn a_profile_is_added_on_a_device_whose_profiles_changed_outside_the_core() {
    let mut host = Host::drifted();
    let announced = host.announced.len();
    let (asked, addition) = host.adds(40, "Travel");
    assert_eq!(asked, [NAMES, MAKE, NATIVES]);
    let ProfileAddition::Added { local: made, name } = addition else {
        panic!("{addition:?}")
    };
    assert_eq!(name, "Travel");
    // The check of the name followed the host's list: the outside Profile
    // was taken in, the lost one marked absent, and the host was told so
    // before the creation went on.
    assert_eq!(host.announced[announced], FOLLOWED);
    let mut expected = marks(&[("Default", true), ("Profile 8", false), ("Profile 9", true)]);
    expected.push((made.as_str().to_owned(), true));
    expected.sort();
    assert_eq!(host.marks(), expected);
    assert!(host.revision_is_current());
}

#[test]
fn a_profile_is_renamed_on_a_device_whose_profiles_changed_outside_the_core() {
    let mut host = Host::drifted();
    let announced = host.announced.len();
    let (asked, answer) = host.renames_own(50, "Default", "Home");
    assert_eq!(asked, [OBSERVE_PROFILE, NAMES, RENAME]);
    assert_eq!(answer, renamed("Home"));
    assert_eq!(host.announced[announced], FOLLOWED);
    assert_eq!(
        host.marks(),
        marks(&[("Default", true), ("Profile 8", false), ("Profile 9", true)])
    );
    assert!(host.revision_is_current());
}

/// M5 slice K3, A (ABI 1.36). Old: `RenameLocalProfile` of a native Profile
/// that the store had not followed yet failed with `STALE_SESSION` before it
/// asked the host anything. New: the rename follows the device's list first
/// (`ObserveProfiles`), the store takes the Profile in (the host is told
/// before anything else), and the rename runs. A Profile that the list does
/// not hold is `Gone`, and only the list was asked.
#[test]
fn a_rename_of_a_profile_that_the_store_has_not_followed_follows_the_list_first() {
    let mut host = Host::drifted();
    let announced = host.announced.len();
    let (asked, answer) = host.renames_own(52, "Profile 9", "Trips");
    assert_eq!(asked, [NATIVES, OBSERVE_PROFILE, NAMES, RENAME]);
    assert_eq!(answer, renamed("Trips"));
    assert_eq!(host.announced[announced], FOLLOWED);
    assert_eq!(
        host.marks(),
        marks(&[("Default", true), ("Profile 8", false), ("Profile 9", true)])
    );
    // The absent Profile and one that the device never had are not there.
    for (byte, profile) in [(53, "Profile 8"), (54, "Profile 7")] {
        let (asked, answer) = host.renames_own(byte, profile, "Elsewhere");
        assert_eq!(asked, [NATIVES], "{profile}");
        assert_eq!(answer, LocalProfileRename::Gone, "{profile}");
    }
    assert!(host.revision_is_current());
}

#[test]
fn a_creation_without_an_answer_holds_the_mounts_list_which_is_asked_again_later() {
    let mut host = Host::new();
    mount_lists();
    let (clock, _) = host.remounts_clocked();
    host.quiet();
    let list = mount_lists().pop().unwrap();

    // A creation is dispatched, and the host has not answered it: the
    // Profile that it made, if any, is not known yet.
    let ticket = host.add(41, "Travel");
    host.does_next(NAMES);
    let (create, effect) = match host.event() {
        Event::Effect {
            token,
            effect: effect @ Effect::CreateProfile { .. },
        } => (token, effect),
        other => panic!("{other:?}"),
    };

    // The mount's list shows a Profile that the store does not know. The
    // Store holds it and writes nothing.
    let outside = vec![
        native("Default", "Person 1"),
        native("Profile 9", "Outside"),
    ];
    host.runtime
        .complete_effect(
            host.handle,
            list,
            EffectResult::Profiles(Some(outside.clone())),
        )
        .unwrap();
    host.quiet();
    assert_eq!(host.marks(), marks(&[("Default", true)]));

    // The host is asked again after the lane's interval, not before, and
    // as long as the hold lasts, a bounded number of times.
    let mut byte = 200;
    clock.fetch_add(HELD_RETRY_MS - 1, Ordering::SeqCst);
    let woken = host.wakes_unpolled(byte);
    host.woken(woken);
    host.quiet();
    for asked in 0..HELD_ASKS {
        clock.fetch_add(if asked == 0 { 1 } else { HELD_RETRY_MS }, Ordering::SeqCst);
        byte = byte.wrapping_add(1);
        let woken = host.wakes_unpolled(byte);
        host.woken(woken);
        let again = match host.event() {
            Event::Effect {
                token,
                effect: Effect::ObserveProfiles,
            } => token,
            other => panic!("{other:?}"),
        };
        host.runtime
            .complete_effect(
                host.handle,
                again,
                EffectResult::Profiles(Some(outside.clone())),
            )
            .unwrap();
        host.quiet();
    }
    clock.fetch_add(HELD_RETRY_MS, Ordering::SeqCst);
    let woken = host.wakes_unpolled(byte.wrapping_add(1));
    host.woken(woken);
    host.quiet();
    assert_eq!(host.marks(), marks(&[("Default", true)]));

    // The creation ends: its own last step follows the list, and the
    // outside Profile is taken in beside the new one.
    host.natives = Some(outside);
    let announced = host.announced.len();
    assert_eq!(host.does(create, effect).as_deref(), Some(MAKE));
    let (asked, addition) = host.runs(ticket);
    assert_eq!(asked, [NATIVES]);
    assert!(matches!(
        addition,
        Completion::ProfileAddition(ProfileAddition::Added { .. })
    ));
    assert!(host.announced[announced..].contains(&FOLLOWED.to_vec()));
    assert_eq!(
        host.marks(),
        marks(&[("Default", true), ("Profile 2", true), ("Profile 9", true)])
    );
}

impl Host {
    /// Asks for a round and does everything that the rounds ask for until
    /// nothing more comes, as `round_asks` does. The native list of the
    /// first question is `first`; every later one is the host's own.
    fn round_asks_listing_first(&mut self, first: Vec<NativeProfileName>) -> Vec<String> {
        self.runtime
            .submit(
                self.handle,
                Work::Sync {
                    store: self.store,
                    demand: SyncDemand::User,
                },
            )
            .unwrap();
        let mut told = Vec::new();
        let mut first = Some(first);
        loop {
            match polled(&self.runtime, self.handle, Duration::from_millis(400)) {
                None => return told,
                Some(Event::Completed {
                    completion: Completion::Sync(_),
                    ..
                }) => {}
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { revision, families }) => {
                    self.revisions.push(revision.get());
                    told.push(format!("changed {}", families.len()));
                }
                Some(Event::Effect {
                    token,
                    effect: Effect::ObserveProfiles,
                }) if first.is_some() => {
                    self.runtime
                        .complete_effect(self.handle, token, EffectResult::Profiles(first.take()))
                        .unwrap();
                    told.push(NATIVES.to_owned());
                }
                Some(Event::Effect { token, effect }) => told.extend(self.does(token, effect)),
                Some(other) => panic!("{other:?}"),
            }
        }
    }
}

/// What a round tells when the store followed the native list at its
/// boundary: the Profiles and the Spaces, the families that a
/// reconciliation can change (precise announcements, 2026-11-22).
const ROUND_CHANGED: &str = "changed 2";

/// A paired account with two mapped Profiles whose rounds settled, and the
/// host's full native list and that list without `Profile 1`.
fn paired_two() -> (Host, Vec<NativeProfileName>, Vec<NativeProfileName>) {
    let (mut host, _) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    host.unlocks();
    let told = host.round_asks();
    assert_eq!(
        told.iter().filter(|told| *told == NATIVES).count(),
        1,
        "{told:?}"
    );
    let full = host.natives.clone().unwrap();
    let lost = full
        .iter()
        .filter(|profile| profile.id.as_str() != "Profile 1")
        .cloned()
        .collect();
    (host, full, lost)
}

#[test]
fn a_round_whose_list_differs_ends_and_one_new_round_begins_at_once() {
    let (mut host, _, lost) = paired_two();
    // The device lost a Profile of the account. The round's list differs
    // from the rows: the Store marks the row absent at the round's boundary
    // and does not admit the round, and the host is told before anything
    // else. One new round begins at once with a fresh list, which matches
    // the rows, and the Store admits it: it pulls.
    host.natives = Some(lost);
    let told = host.round_asks();
    assert_eq!(
        told[..4],
        [NATIVES, ROUND_CHANGED, NATIVES, "pull"],
        "{told:?}"
    );
    assert_eq!(
        told.iter().filter(|told| *told == NATIVES).count(),
        2,
        "{told:?}"
    );
    assert_eq!(
        host.marks(),
        marks(&[("Default", true), ("Profile 1", false)])
    );
}

#[test]
fn a_new_round_whose_list_differs_again_ends_and_no_third_round_begins_at_once() {
    let (mut host, full, lost) = paired_two();
    // The first list lacks a Profile, and the new round's list has it
    // again: the Store follows each at the boundary, and each round ends
    // without admission. No third round begins at once, and nothing is
    // pulled.
    let told = host.round_asks_listing_first(lost);
    assert_eq!(
        told,
        [NATIVES, ROUND_CHANGED, NATIVES, ROUND_CHANGED],
        "{told:?}"
    );
    assert_eq!(
        host.marks(),
        marks(&[("Default", true), ("Profile 1", true)])
    );
    // The next round that the host asks for is admitted as before.
    host.natives = Some(full);
    let told = host.round_asks();
    assert!(told.contains(&"pull".to_owned()), "{told:?}");
    assert_eq!(
        told.iter().filter(|told| *told == NATIVES).count(),
        1,
        "{told:?}"
    );
}
