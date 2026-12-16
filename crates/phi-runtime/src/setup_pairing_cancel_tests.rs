//! The cancellation of a staged pairing through the runtime: the way out of a
//! pairing that cannot go on, and the way to other choices.
use super::*;

#[path = "setup_pairing_options_tests.rs"]
mod options;

impl Host {
    fn cancel(&mut self) -> Ticket {
        self.runtime
            .submit(self.handle, Work::CancelPairing { store: self.store })
            .unwrap()
    }

    /// Cancels the staged pairing. The work asks nothing of the host.
    pub(super) fn cancels(&mut self) -> PairingCancellation {
        let ticket = self.cancel();
        match self.runs(ticket) {
            (asked, Completion::PairingCancellation(outcome)) => {
                assert!(asked.is_empty(), "{asked:?}");
                outcome
            }
            (_, other) => panic!("{other:?}"),
        }
    }

    /// The choices that confirm what a view proposes for the Profiles of the
    /// device, with a native Profile for each of these Profiles of the
    /// account.
    fn proposed(view: &PairingView, create: &[&ProfileUuid]) -> PairingChoices {
        PairingChoices {
            profiles: view
                .profiles
                .iter()
                .map(|profile| (profile.id.clone(), profile.proposal.clone()))
                .collect(),
            ..creating(create)
        }
    }
}

#[test]
fn a_pairing_that_cannot_go_on_is_cancelled_and_a_new_one_pairs() {
    // The host refuses to make the Profile, for good: the pairing that
    // asked cannot go on.
    let (mut second, _first, work) = Host::fewer();
    second.making = Making::Refuses;
    assert_eq!(
        second.pairs(Some(creating(&[&work]))).1,
        Pairing::ProfileNotCreated
    );
    let revisions = second.revisions.len();
    // The cancellation asks nothing of the host and is announced.
    assert_eq!(second.cancels(), PairingCancellation::Cancelled);
    assert!(second.revisions.len() > revisions);
    assert!(second.revision_is_current());
    // Nothing is staged then: a second cancellation says so.
    assert_eq!(second.cancels(), PairingCancellation::NothingStaged);
    // A new review shows the account as before, and a new pairing asks the
    // host for a Profile under a creation of its own, which the host makes.
    let view = second.views();
    assert_eq!(view.profiles.len(), 1);
    assert_eq!(view.account_profiles.len(), 2);
    let (asked, outcome) = second.pairs(Some(creating(&[&work])));
    assert_eq!(outcome, Pairing::Paired);
    assert_eq!((count(&asked, NAMES), count(&asked, MAKE)), (1, 1));
    assert_eq!(second.made.len(), 1);
    assert_eq!(second.sealed.len(), 1);
    assert!(!second.sealed.contains(second.made.keys().next().unwrap()));
    // A pairing that completed is not cancelled.
    assert_eq!(second.cancels(), PairingCancellation::Paired);
}

#[test]
fn a_cancellation_forgets_the_review_that_waits_and_needs_no_staged_pairing() {
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    assert_eq!(host.cancels(), PairingCancellation::NothingStaged);
    host.reviews_nothing();
    let revisions = host.revisions.len();
    assert_eq!(host.cancels(), PairingCancellation::NothingStaged);
    assert_eq!(host.revisions.len(), revisions);
    // The review is forgotten: a confirmation has nothing to confirm.
    assert_eq!(host.pairs(None), (Vec::new(), Pairing::NothingReviewed));
    // Another store, and one step at a time.
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::CancelPairing {
                store: StoreId::from_bytes([7; 16]),
            },
        )
        .unwrap();
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(data::Error::StaleSession),
        } if answered == ticket
    ));
    let waiting = host.review();
    let key = host.key_effect(false);
    let busy = host.cancel();
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::PairingCancellation(PairingCancellation::Busy),
        } if answered == busy
    ));
    host.give_key(key, DEVICE_KEY);
    let (_, completion) = host.runs(waiting);
    assert!(
        matches!(
            completion,
            Completion::PairingReview(PairingReview::NothingToChoose)
        ),
        "{completion:?}"
    );
    // The pairing still works afterwards.
    assert_eq!(host.pairs(None).1, Pairing::Paired);
}

#[test]
fn a_staged_pairing_goes_on_only_with_its_choices_until_it_is_cancelled() {
    // The device has a Profile of its own besides the default one. The
    // user makes it a new Profile of the account and has the account's Work
    // on the device. The first key read of the pairing gets no answer: the
    // pairing is staged, nothing is registered or made, and the work ends.
    let (mut first, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    let mut second = Host::joined(
        &mut first,
        &code,
        &[("Default", "Me"), ("Profile 1", "Mine")],
    );
    let view = second.views();
    let work = named(&view, "Work");
    let staged = Host::proposed(&view, &[&work]);
    let ticket = second.confirm_with(staged.clone());
    // Two key reads belong to the reading that confirms; the third is the
    // first of the pairing's own.
    let (token, _) = second.runs_until(PROFILE_KEY, 3);
    second.answer(token, HttpAnswer::NoResponse);
    let (_, completion) = second.runs(ticket);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Unavailable)),
        "{completion:?}"
    );
    let keys = second.service.profiles.clone();
    assert_eq!(keys.len(), 2);

    // The user now wants the device's Profile to stand for the account's
    // Work. That is a plan, and it is not the staged one: the answer says
    // so, nothing changes, and no review waits.
    let other = PairingChoices {
        profiles: [(local("Profile 1"), ProfileChoice::Remote(work.clone()))].into(),
        ..PairingChoices::default()
    };
    second.views();
    let (asked, outcome) = second.pairs(Some(other.clone()));
    assert_eq!(outcome, Pairing::ChoicesDiffer, "{asked:?}");
    assert_eq!(
        (
            count(&asked, NAMES),
            count(&asked, MAKE),
            count(&asked, CREATE_PROFILE_KEY)
        ),
        (0, 0, 0)
    );
    assert_eq!(
        second.pairs(Some(other.clone())),
        (Vec::new(), Pairing::NothingReviewed)
    );
    assert_eq!(second.service.profiles, keys);

    // After the cancellation the other choices pair: the device's Profile
    // adopts the account's Work, and nothing is registered or made.
    assert_eq!(second.cancels(), PairingCancellation::Cancelled);
    second.views();
    let (asked, outcome) = second.pairs(Some(other));
    assert_eq!(outcome, Pairing::Paired, "{asked:?}");
    assert_eq!(second.service.profiles, keys);
    assert!(second.made.is_empty());
    assert_eq!(second.natives.as_deref().unwrap().len(), 2);

    // Without the cancellation the staged pairing goes on with its own
    // choices, on another device of the same kind.
    let mut third = Host::with_profiles(&[("Default", "Me"), ("Profile 1", "Mine")]);
    third.key = [113; 32];
    second.hands_over(&mut third);
    assert_eq!(third.joins(&code).1, Join::Joined);
    assert_eq!(third.registers_device().1, DeviceRegistration::Registered);
    let view = third.views();
    let staged = Host::proposed(&view, &[&work]);
    let ticket = third.confirm_with(staged.clone());
    let (token, _) = third.runs_until(PROFILE_KEY, 3);
    third.answer(token, HttpAnswer::NoResponse);
    let (_, completion) = third.runs(ticket);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Unavailable)),
        "{completion:?}"
    );
    third.views();
    let (asked, outcome) = third.pairs(Some(staged));
    assert_eq!(outcome, Pairing::Paired, "{asked:?}");
    assert_eq!((count(&asked, NAMES), count(&asked, MAKE)), (1, 1));
    assert_eq!(third.service.profiles.len(), 3);
}

#[test]
fn a_new_pairing_uses_what_a_cancelled_one_made() {
    // The pairing registered the device's own Profile with the account and
    // had the host make a Profile for the account's Work. The host's answer
    // said nothing, and the user cancels.
    let (mut first, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    let mut second = Host::joined(
        &mut first,
        &code,
        &[("Default", "Me"), ("Profile 1", "Mine")],
    );
    let view = second.views();
    let work = named(&view, "Work");
    second.making = Making::MakesInSilence;
    assert_eq!(
        second.pairs(Some(Host::proposed(&view, &[&work]))).1,
        Pairing::ProfileUnresolved
    );
    assert_eq!(second.cancels(), PairingCancellation::Cancelled);
    assert_eq!(second.service.profiles.len(), 3);
    assert_eq!(second.made.len(), 1);

    // The next review asks the host first what became of the creation of
    // the cancelled pairing. Its view shows the Profile that the host made
    // and the Profile that the cancelled pairing registered, each matched
    // by its name.
    let ticket = second.review();
    let (asked, completion) = second.runs(ticket);
    assert_eq!(asked[..2], [DEVICE, LOOKUP]);
    let Completion::PairingReview(PairingReview::ChoicesRequired(view)) = completion else {
        panic!("{completion:?}")
    };
    let mine = named(&view, "Mine");
    assert_eq!(
        view.profiles
            .iter()
            .map(|profile| (profile.name.as_str(), &profile.proposal))
            .collect::<Vec<_>>(),
        [
            ("Me", &ProfileChoice::Remote(named(&view, "Person 1"))),
            ("Mine", &ProfileChoice::Remote(mine)),
            ("Work", &ProfileChoice::Remote(work)),
        ]
    );
    // The confirmation of that proposal pairs: nothing is registered and
    // nothing is made again, and the Profile of the cancelled pairing is
    // proven by the host before the keys are prepared and before the pairing
    // is completed.
    let keys = second.service.profiles.clone();
    let (asked, outcome) = second.pairs(None);
    assert_eq!(outcome, Pairing::Paired);
    assert_eq!(
        (
            count(&asked, NAMES),
            count(&asked, MAKE),
            count(&asked, LOOKUP),
            count(&asked, CREATE_PROFILE_KEY)
        ),
        (0, 0, 2, 0)
    );
    assert_eq!(second.service.profiles, keys);
    assert_eq!(second.made.len(), 1);
    assert_eq!(second.profile_rows().len(), 3);
}
