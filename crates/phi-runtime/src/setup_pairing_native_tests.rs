//! The native Profiles that a pairing makes on a device, through the
//! runtime: a second device with fewer Profiles than the account, and a
//! synthetic host that makes Profiles and keeps which creation each was made
//! for.
use super::*;
use crate::PairingCancellation;

#[path = "setup_pairing_cancel_tests.rs"]
mod cancel;

/// The choices that make a native Profile for each of these Profiles of the
/// account.
fn creating(profiles: &[&ProfileUuid]) -> PairingChoices {
    PairingChoices {
        create: profiles.iter().map(|id| (*id).clone()).collect(),
        new_profile_name: "Profile".into(),
        ..PairingChoices::default()
    }
}

/// The Profile of the account that the view shows under this name.
fn named(view: &PairingView, name: &str) -> ProfileUuid {
    view.account_profiles
        .iter()
        .find(|profile| profile.name.as_deref() == Some(name))
        .unwrap()
        .id
        .clone()
}

fn native(id: &str, name: &str) -> NativeProfileName {
    NativeProfileName {
        id: local(id),
        name: name.into(),
        device_only: false,
    }
}

/// How often the host was asked for this, in a list of what a work asked
/// for.
fn count(asked: &[String], what: &str) -> usize {
    asked.iter().filter(|request| *request == what).count()
}

impl Host {
    /// An account whose first device has a default Profile and `Work`, and a
    /// second device with a default Profile alone that joined and is
    /// registered. Returns the second device, the first, and the account's
    /// `Work`.
    fn fewer() -> (Self, Self, ProfileUuid) {
        let (mut first, code) =
            Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
        let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
        let view = second.views();
        let work = named(&view, "Work");
        (second, first, work)
    }

    /// The Profiles of the read model, each with its name.
    fn profile_rows(&mut self) -> Vec<(String, Option<String>)> {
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
                    return match snapshot.content {
                        Content::Profiles(rows) => rows
                            .into_iter()
                            .map(|row| (row.id.as_str().to_owned(), row.display_name))
                            .collect(),
                        other => panic!("{other:?}"),
                    };
                }
                Event::Changed { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn a_device_with_fewer_profiles_gets_a_native_profile_for_a_profile_of_the_account() {
    let (mut first, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    let view = second.views();
    let (home, work) = (named(&view, "Person 1"), named(&view, "Work"));
    // The view says which Profile of the account can have a native Profile
    // here: not the default one, which the default Profile stands for.
    assert_eq!(
        view.account_profiles
            .iter()
            .map(|profile| (profile.name.as_deref(), profile.creatable))
            .collect::<Vec<_>>(),
        [(Some("Person 1"), false), (Some("Work"), true)]
    );

    // Choices that are no plan. Nothing is asked of the host but its key,
    // and nothing is made.
    let unknown = ProfileUuid::new("no-such-profile".into()).unwrap();
    for (what, choices, expected) in [
        (
            "the proposal makes no Profile",
            None,
            Pairing::ChoicesIncomplete,
        ),
        (
            "no name to fall back on",
            Some(PairingChoices {
                new_profile_name: " \t".into(),
                ..creating(&[&work])
            }),
            Pairing::ChoicesRefused,
        ),
        (
            "the default Profile of the account gets no second Profile",
            Some(creating(&[&home, &work])),
            Pairing::ChoicesRefused,
        ),
        (
            "a Profile that the account does not hold",
            Some(creating(&[&work, &unknown])),
            Pairing::ChoicesRefused,
        ),
        (
            "a Profile to make and to adopt",
            Some(PairingChoices {
                account_profiles: [(work.clone(), local("Default"))].into(),
                ..creating(&[&work])
            }),
            Pairing::ChoicesRefused,
        ),
    ] {
        assert_eq!(second.pairs(choices), refused(expected), "{what}");
    }
    assert!(second.checked.is_empty());
    assert!(second.made.is_empty());

    // The user chooses to have the account's Work on this device. The
    // confirmation reads the keys of both Profiles, asks the host which names
    // it would refuse and has it make one Profile. The host's list holds a
    // Profile more then, so the account is read, reviewed and confirmed
    // again; the host is asked what became of the creation before the keys
    // are prepared again and before the pairing is completed.
    let keys = second.service.profiles.clone();
    let round = [PROFILES, PROFILE_KEY, PROFILE_KEY, "pull", NATIVES];
    let mut expected = vec![DEVICE];
    expected.extend(round);
    expected.extend([PROFILE_KEY, PROFILE_KEY, NAMES, MAKE]);
    expected.extend(round);
    expected.extend(round);
    expected.extend([PROFILE_KEY, PROFILE_KEY, LOOKUP]);
    expected.extend([PROFILE_KEY, PROFILE_KEY, LOOKUP]);
    assert_eq!(
        second.pairs(Some(creating(&[&work]))),
        (
            expected.into_iter().map(str::to_owned).collect(),
            Pairing::Paired
        )
    );
    // The host was asked about the name of the account's Profile and its
    // numbered forms, with no name reserved, and made one Profile under the
    // first: the account's name.
    assert_eq!(second.checked.len(), 1);
    let (candidates, reserved) = &second.checked[0];
    assert_eq!(candidates.len(), 51);
    assert_eq!(candidates[..3], ["Work", "Work (2)", "Work (3)"]);
    assert!(reserved.is_empty());
    assert_eq!(
        second.natives.as_deref().unwrap(),
        [native("Default", "Me"), native("Profile 1", "Work")]
    );
    assert_eq!(second.made.len(), 1);
    // The account keeps its two Profiles: no key was created.
    assert_eq!(second.service.profiles, keys);

    // The store has a Profile row for the Profile that the host made, and
    // sync unlocks and runs.
    assert_eq!(
        second.profile_rows(),
        [
            ("Default".to_owned(), Some("Me".to_owned())),
            ("Profile 1".to_owned(), Some("Work".to_owned()))
        ]
    );
    second.unlocks();
    for confirm in [false, true] {
        let ticket = if confirm {
            second.confirm_pairing()
        } else {
            second.review()
        };
        let (asked, completion) = second.runs(ticket);
        assert!(asked.is_empty(), "{asked:?}");
        assert!(
            matches!(
                completion,
                Completion::PairingReview(PairingReview::Paired)
                    | Completion::Pairing(Pairing::Paired)
            ),
            "{completion:?}"
        );
    }
}

#[test]
fn the_core_chooses_the_first_name_that_the_host_does_not_refuse() {
    // The device has a Profile whose name differs from the account's Work
    // in case only: the pairing model does not match them, and the host's
    // creation refuses the account's name.
    let (mut first, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    let mut second = Host::joined(
        &mut first,
        &code,
        &[("Default", "Me"), ("Profile 1", "work")],
    );
    let view = second.views();
    let work = named(&view, "Work");
    assert_eq!(view.profiles[1].proposal, ProfileChoice::RegisterNew);
    let (asked, outcome) = second.pairs(Some(creating(&[&work])));
    assert_eq!(outcome, Pairing::Paired);
    assert_eq!(
        (
            count(&asked, NAMES),
            count(&asked, MAKE),
            count(&asked, CREATE_PROFILE_KEY)
        ),
        (1, 1, 1)
    );
    assert_eq!(
        second.natives.as_deref().unwrap(),
        [
            native("Default", "Me"),
            native("Profile 1", "work"),
            native("Profile 2", "Work (2)")
        ]
    );
    // The device's own Profile became a third Profile of the account, under
    // its own name.
    assert_eq!(second.service.profiles.len(), 3);
}

#[test]
fn a_pairing_makes_a_native_profile_for_each_chosen_profile_of_the_account() {
    let (mut first, code) = Host::paired_with(&[
        ("Default", "Person 1"),
        ("Profile 1", "Work"),
        ("Profile 2", "Play"),
        ("Profile 3", "Rest"),
    ]);
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    let view = second.views();
    let (work, play, rest) = (
        named(&view, "Work"),
        named(&view, "Play"),
        named(&view, "Rest"),
    );
    // Two of the three leave the third without a Profile.
    assert_eq!(
        second.pairs(Some(creating(&[&work, &play]))),
        refused(Pairing::ChoicesIncomplete)
    );
    // The three are made in one round of review and confirmation, and one
    // more round shows them.
    let (asked, outcome) = second.pairs(Some(creating(&[&work, &play, &rest])));
    assert_eq!(outcome, Pairing::Paired);
    assert_eq!((count(&asked, NAMES), count(&asked, MAKE)), (3, 3));
    assert_eq!(count(&asked, NATIVES), 3);
    let mut made: Vec<_> = second.natives.as_deref().unwrap()[1..]
        .iter()
        .map(|profile| profile.name.as_str())
        .collect();
    made.sort_unstable();
    assert_eq!(made, ["Play", "Rest", "Work"]);
    assert_eq!(second.checked.len(), 3);
    assert_eq!(second.made.len(), 3);
    assert_eq!(second.service.profiles.len(), 4);
    assert_eq!(second.profile_rows().len(), 4);
}

/// Reading the whole account again after each creation makes an account with
/// many Profiles take thousands of requests to pair a device. The requests
/// grow with the Profiles and not with their square.
#[test]
fn the_requests_of_a_pairing_grow_with_the_profiles_that_it_makes() {
    for profiles in [3, 12] {
        let names: Vec<_> = (0..profiles)
            .map(|index| match index {
                0 => ("Default".to_owned(), "Person 1".to_owned()),
                _ => (format!("Profile {index}"), format!("Name {index}")),
            })
            .collect();
        let names: Vec<_> = names
            .iter()
            .map(|(id, name)| (id.as_str(), name.as_str()))
            .collect();
        let (mut first, code) = Host::paired_with(&names);
        let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
        let view = second.views();
        let wanted: Vec<_> = names[1..]
            .iter()
            .map(|(_, name)| named(&view, name))
            .collect();
        let (asked, outcome) = second.pairs(Some(creating(&wanted.iter().collect::<Vec<_>>())));
        assert_eq!(outcome, Pairing::Paired);
        // Three readings of the account, and three passes over the keys of
        // the pairing, however many Profiles are made.
        assert_eq!(count(&asked, PROFILES), 3);
        assert_eq!(count(&asked, PROFILE_KEY), 6 * profiles);
        assert_eq!(count(&asked, NATIVES), 3);
        assert_eq!(count(&asked, NAMES), profiles - 1);
        // The creations follow each other, after the last name.
        let begins = asked.iter().position(|request| request == MAKE).unwrap();
        assert!(
            asked[begins..begins + profiles - 1]
                .iter()
                .all(|request| request == MAKE)
        );
        assert_eq!(count(&asked[begins + profiles - 1..], NAMES), 0);
        assert_eq!(count(&asked, MAKE), profiles - 1);
        assert_eq!(second.made.len(), profiles - 1);
        assert_eq!(second.profile_rows().len(), profiles);
    }
}

#[test]
fn profiles_of_one_name_get_different_names_before_any_of_them_is_made() {
    let (mut first, code) = Host::paired_with(&[
        ("Default", "Person 1"),
        ("Profile 1", "Work"),
        ("Profile 2", "Work"),
    ]);
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    let view = second.views();
    let wanted: Vec<_> = view
        .account_profiles
        .iter()
        .filter(|profile| profile.creatable)
        .map(|profile| &profile.id)
        .collect();
    assert_eq!(wanted.len(), 2);
    assert_eq!(second.pairs(Some(creating(&wanted))).1, Pairing::Paired);
    // The host's list did not hold the first one when it was asked about the
    // second: the Store's reservation keeps the names apart.
    assert_eq!(second.checked[1].1, ["Work"]);
    let made: Vec<_> = second.natives.as_deref().unwrap()[1..]
        .iter()
        .map(|profile| profile.name.as_str())
        .collect();
    assert_eq!(made, ["Work", "Work (2)"]);
}

/// How the second creation of three ends.
#[derive(Clone, Copy, Debug)]
enum Second {
    /// The host makes none, for good.
    Refused,
    /// The host makes the Profile, and its answer says nothing.
    Silent,
    /// The mount ends before the host answers; the host makes the Profile.
    Unmounted,
}

#[test]
fn a_pairing_that_ends_between_its_creations_goes_on_without_making_one_twice() {
    for second_ends in [Second::Refused, Second::Silent, Second::Unmounted] {
        let (mut first, code) = Host::paired_with(&[
            ("Default", "Person 1"),
            ("Profile 1", "Work"),
            ("Profile 2", "Play"),
            ("Profile 3", "Rest"),
        ]);
        let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
        let view = second.views();
        let all = ["Work", "Play", "Rest"].map(|name| named(&view, name));
        let ticket = second.confirm_with(creating(&all.iter().collect::<Vec<_>>()));
        let mut makes = 0;
        let outcome = loop {
            match second.event() {
                Event::Effect { token, effect } => {
                    if let Effect::CreateProfile {
                        creation,
                        name,
                        lookup: false,
                    } = &effect
                    {
                        makes += 1;
                        match second_ends {
                            _ if makes != 2 => {}
                            Second::Refused => second.making = Making::Refuses,
                            Second::Silent => second.making = Making::MakesInSilence,
                            Second::Unmounted => {
                                second.remount();
                                second.makes_profile(*creation, name);
                                second.check_device();
                                break Pairing::ProfileUnresolved;
                            }
                        }
                    }
                    second.does(token, effect);
                }
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Pairing(outcome),
                } if answered == ticket => break outcome,
                other => panic!("{other:?}"),
            }
        };
        // Nothing is made after the creation that did not end well.
        assert_eq!(makes, 2, "{second_ends:?}");
        let expected = match second_ends {
            Second::Refused => {
                assert_eq!(outcome, Pairing::ProfileNotCreated);
                assert_eq!(second.cancels(), PairingCancellation::Cancelled);
                1
            }
            Second::Silent | Second::Unmounted => {
                assert_eq!(outcome, Pairing::ProfileUnresolved);
                2
            }
        };
        assert_eq!(second.made.len(), expected, "{second_ends:?}");

        // The next review shows what was made as Profiles of the device,
        // each proposed for the Profile of the account that it was made for,
        // and the next confirmation makes the others.
        let view = second.views();
        assert_eq!(view.profiles.len(), 1 + expected);
        let stands: Vec<_> = view
            .profiles
            .iter()
            .map(|profile| match &profile.proposal {
                ProfileChoice::Remote(remote) => remote.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        let rest: Vec<_> = all.iter().filter(|id| !stands.contains(id)).collect();
        assert_eq!(rest.len(), 3 - expected);
        let choices = PairingChoices {
            profiles: view
                .profiles
                .iter()
                .map(|profile| (profile.id.clone(), profile.proposal.clone()))
                .collect(),
            ..creating(&rest)
        };
        let (asked, outcome) = second.pairs(Some(choices));
        assert_eq!(outcome, Pairing::Paired, "{second_ends:?}");
        assert_eq!(count(&asked, MAKE), 3 - expected);
        assert_eq!(second.made.len(), 3);
        let mut names: Vec<_> = second
            .profile_rows()
            .into_iter()
            .map(|(_, name)| name.unwrap())
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["Me", "Play", "Rest", "Work"]);
        // The Profiles of the account are the ones that it had.
        assert_eq!(second.service.profiles.len(), 4);
    }
}

#[test]
fn a_host_that_makes_no_profile_ends_the_pairing_and_one_that_cannot_say_is_asked_again() {
    // The host cannot say which names its creation would refuse: the work
    // ends, nothing is made, and the same confirmation goes on later.
    let (mut second, _first, work) = Host::fewer();
    second.no_names = true;
    let (asked, outcome) = second.pairs(Some(creating(&[&work])));
    assert_eq!(outcome, Pairing::ProfilesUnavailable);
    assert_eq!((count(&asked, NAMES), count(&asked, MAKE)), (1, 0));
    second.no_names = false;
    second.views();
    let (asked, outcome) = second.pairs(Some(creating(&[&work])));
    assert_eq!(outcome, Pairing::Paired);
    assert_eq!((count(&asked, NAMES), count(&asked, MAKE)), (1, 1));
    assert_eq!(second.made.len(), 1);

    // The host refuses to make the Profile, for good. The pairing ends and
    // cannot go on: the same confirmation asks the host for nothing more
    // about that Profile and ends the same way.
    let (mut second, _first, work) = Host::fewer();
    second.making = Making::Refuses;
    let (asked, outcome) = second.pairs(Some(creating(&[&work])));
    assert_eq!(outcome, Pairing::ProfileNotCreated);
    assert_eq!(count(&asked, MAKE), 1);
    second.views();
    let (asked, outcome) = second.pairs(Some(creating(&[&work])));
    assert_eq!(outcome, Pairing::ProfileNotCreated);
    assert_eq!(
        (
            count(&asked, NAMES),
            count(&asked, MAKE),
            count(&asked, LOOKUP)
        ),
        (0, 0, 0)
    );
    assert!(second.made.is_empty());
    assert_eq!(second.natives.as_deref().unwrap().len(), 1);

    // The host made the Profile, and its answer said nothing. The work
    // ends. The next review asks the host first what became of the
    // creation, shows the new Profile with the account's Work as its
    // proposal, and the confirmation of that proposal pairs without making
    // anything more.
    let (mut second, _first, work) = Host::fewer();
    second.making = Making::MakesInSilence;
    let (asked, outcome) = second.pairs(Some(creating(&[&work])));
    assert_eq!(outcome, Pairing::ProfileUnresolved);
    assert_eq!(asked.last().map(String::as_str), Some(MAKE));
    assert_eq!(second.made.len(), 1);
    let ticket = second.review();
    let (asked, completion) = second.runs(ticket);
    assert_eq!(asked[..2], [DEVICE, LOOKUP]);
    let Completion::PairingReview(PairingReview::ChoicesRequired(view)) = completion else {
        panic!("{completion:?}")
    };
    assert_eq!(
        view.profiles
            .iter()
            .map(|profile| (profile.id.as_str(), &profile.proposal))
            .collect::<Vec<_>>(),
        [
            ("Default", &ProfileChoice::Remote(named(&view, "Person 1"))),
            ("Profile 1", &ProfileChoice::Remote(work.clone()))
        ]
    );
    // The Profile that the pairing made stands for the account's Work:
    // another choice for it is refused.
    assert_eq!(
        second.pairs(Some(PairingChoices {
            profiles: [(local("Profile 1"), ProfileChoice::RegisterNew)].into(),
            ..PairingChoices::default()
        })),
        refused(Pairing::ChoicesRefused)
    );
    let (asked, outcome) = second.pairs(None);
    assert_eq!(outcome, Pairing::Paired);
    assert_eq!(
        (
            count(&asked, NAMES),
            count(&asked, MAKE),
            count(&asked, LOOKUP)
        ),
        (0, 0, 2)
    );
    assert_eq!(second.made.len(), 1);
    assert_eq!(second.natives.as_deref().unwrap().len(), 2);

    // The host made nothing, and its answer said nothing. The next review
    // asks, and the host, which never ran the creation, says for good that
    // it made none: that review and every later confirmation end there.
    let (mut second, _first, work) = Host::fewer();
    second.making = Making::DoesNotSay;
    assert_eq!(
        second.pairs(Some(creating(&[&work]))).1,
        Pairing::ProfileUnresolved
    );
    let ticket = second.review();
    let (asked, completion) = second.runs(ticket);
    assert_eq!(asked, [DEVICE, LOOKUP]);
    assert!(
        matches!(
            completion,
            Completion::PairingReview(PairingReview::ProfileNotCreated)
        ),
        "{completion:?}"
    );
    second.views();
    assert_eq!(
        second.pairs(Some(creating(&[&work]))).1,
        Pairing::ProfileNotCreated
    );
    assert!(second.made.is_empty());

    // The host cannot say what became of a creation that it ran: each work
    // ends there, and when the host can say, the pairing goes on.
    let (mut second, _first, work) = Host::fewer();
    second.forgetful = true;
    let (asked, outcome) = second.pairs(Some(creating(&[&work])));
    assert_eq!(outcome, Pairing::ProfileUnresolved);
    assert_eq!(asked.last().map(String::as_str), Some(LOOKUP));
    assert_eq!(second.made.len(), 1);
    second.forgetful = false;
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    assert_eq!(second.made.len(), 1);

    // The Profile that a pairing made leaves the host before the pairing
    // had its answer. The host's proof that it is gone settles nothing for
    // the pairing: the record is no proof of a Profile, and no ground to
    // make another.
    let (mut second, _first, work) = Host::fewer();
    second.making = Making::MakesInSilence;
    assert_eq!(
        second.pairs(Some(creating(&[&work]))).1,
        Pairing::ProfileUnresolved
    );
    let creation = *second.made.keys().next().unwrap();
    let (left, _) = second.made[&creation].clone();
    second
        .natives
        .as_mut()
        .unwrap()
        .retain(|profile| profile.id != left);
    second.gone.insert(creation);
    // The creation stays open: each review asks again and ends the same.
    for _ in 0..2 {
        let ticket = second.review();
        let (asked, completion) = second.runs(ticket);
        assert_eq!(asked.last().map(String::as_str), Some(LOOKUP));
        assert!(
            matches!(
                completion,
                Completion::PairingReview(PairingReview::ProfileUnresolved)
            ),
            "{completion:?}"
        );
    }
    assert_eq!(second.made.len(), 1);
}

#[test]
fn a_mount_that_ends_while_the_host_makes_a_profile_leaves_a_creation_to_ask_about() {
    let (mut second, _first, work) = Host::fewer();
    let ticket = second.confirm_with(creating(&[&work]));
    // The host is asked to make the Profile, and the mount ends before it
    // answers. The host makes the Profile all the same.
    let (creation, name) = loop {
        match second.event() {
            Event::Effect {
                effect:
                    Effect::CreateProfile {
                        creation,
                        name,
                        lookup: false,
                    },
                ..
            } => break (creation, name),
            Event::Effect { token, effect } => {
                second.does(token, effect);
            }
            other => panic!("{other:?}"),
        }
    };
    let undelivered = second.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket: answered,
                completion: Completion::Pairing(Pairing::Unavailable),
            } if *answered == ticket
        )),
        "{undelivered:?}"
    );
    second.makes_profile(creation, &name);

    // The next mount checks the device, and its review asks the host what
    // became of the creation before anything else. The Profile is there, so
    // the review shows it, and the confirmation pairs without making one.
    second.check_device();
    let ticket = second.review();
    let (asked, completion) = second.runs(ticket);
    assert_eq!(asked[..2], [DEVICE, LOOKUP]);
    let Completion::PairingReview(PairingReview::ChoicesRequired(view)) = completion else {
        panic!("{completion:?}")
    };
    assert_eq!(view.profiles.len(), 2);
    assert_eq!(view.profiles[1].proposal, ProfileChoice::Remote(work));
    let (asked, outcome) = second.pairs(None);
    assert_eq!(outcome, Pairing::Paired);
    assert_eq!(count(&asked, MAKE), 0);
    assert_eq!(second.made.len(), 1);
    assert_eq!(
        close(&second.runtime, second.handle).report,
        CloseReport::Clean
    );
    assert!(unlockable(&second.account));
}
