//! What choices mean for the review of a pairing, through the runtime: the
//! rows of a wizard as the pairing models give them.
use super::*;

#[path = "setup_pairing_replace_tests.rs"]
mod replace;
use crate::{
    AccountProfileChoice, PairingAccountProfileOptions, PairingEvaluation, PairingOptions,
    PairingProfileOptions, PairingSpaceChange, PairingSpaceField, PairingSpaceOptions,
    PairingSpaceOverwrite, PairingSpaceValue,
};

impl Host {
    fn evaluate(&mut self, choices: PairingChoices) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::EvaluatePairing {
                    store: self.store,
                    choices,
                },
            )
            .unwrap()
    }

    /// Evaluates choices. The work asks nothing of the host.
    fn evaluates(&mut self, choices: PairingChoices) -> PairingEvaluation {
        let ticket = self.evaluate(choices);
        match self.runs(ticket) {
            (asked, Completion::PairingEvaluation(evaluation)) => {
                assert!(asked.is_empty(), "{asked:?}");
                evaluation
            }
            (_, other) => panic!("{other:?}"),
        }
    }

    /// The choices that make every Space of the device which the view lists
    /// a new Space of the account.
    fn makes_space_choices(&self, view: &PairingView) -> PairingChoices {
        PairingChoices {
            spaces: view
                .spaces
                .iter()
                .map(|space| (space.id.clone(), SpaceChoice::AddAsNew))
                .collect(),
            ..PairingChoices::default()
        }
    }

    /// The rows of the wizard under these choices.
    fn options(&mut self, choices: PairingChoices) -> PairingOptions {
        match self.evaluates(choices) {
            PairingEvaluation::Evaluated(options) => *options,
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn the_evaluation_shows_what_each_profile_can_become() {
    let (mut first, code) = Host::paired_with(&[
        ("Default", "Person 1"),
        ("Profile 1", "Work"),
        ("Profile 2", "Play"),
    ]);
    let mut second = Host::joined(
        &mut first,
        &code,
        &[
            ("Default", "Me"),
            ("Profile 1", "Work"),
            ("Profile 2", "Mine"),
        ],
    );
    let view = second.views();
    let (home, work, play) = (
        named(&view, "Person 1"),
        named(&view, "Work"),
        named(&view, "Play"),
    );
    let revisions = second.revisions.len();
    let profile = |id: &str, selection: ProfileChoice, fixed: bool, options: &[&ProfileUuid]| {
        PairingProfileOptions {
            id: local(id),
            selection,
            fixed,
            options: options.iter().map(|id| (*id).clone()).collect(),
        }
    };
    let waiting =
        |choice: Option<AccountProfileChoice>, adopters: &[&str]| PairingAccountProfileOptions {
            id: play.clone(),
            choice,
            adopters: adopters.iter().map(|id| local(id)).collect(),
            creatable: true,
        };

    // Under the proposal of the view: the default Profile is fixed to the
    // account's default one; Work stands for its namesake and could stand
    // for Play; Mine becomes a new Profile and could stand for Play, which
    // is the one Profile of the account that waits. It can be adopted by
    // Mine or get a native Profile. The choices are no plan yet.
    let proposed = Host::proposed(&view, &[]);
    let options = second.options(PairingChoices {
        new_profile_name: String::new(),
        ..proposed.clone()
    });
    assert_eq!(
        options.profiles,
        [
            profile(
                "Default",
                ProfileChoice::Remote(home.clone()),
                true,
                &[&home]
            ),
            profile(
                "Profile 1",
                ProfileChoice::Remote(work.clone()),
                false,
                &[&work, &play]
            ),
            profile("Profile 2", ProfileChoice::RegisterNew, false, &[&play]),
        ]
    );
    assert_eq!(options.account_profiles, [waiting(None, &["Profile 2"])]);
    assert!(!options.complete);
    assert!(options.spaces.is_empty() && options.overwrites.is_empty());

    // Mine adopts Play, or Play gets a native Profile: each is a plan.
    let adopted = second.options(PairingChoices {
        account_profiles: [(play.clone(), local("Profile 2"))].into(),
        new_profile_name: String::new(),
        ..proposed.clone()
    });
    assert_eq!(
        adopted.account_profiles,
        [waiting(
            Some(AccountProfileChoice::AdoptedBy(local("Profile 2"))),
            &["Profile 2"]
        )]
    );
    assert!(adopted.complete);
    let created = second.options(PairingChoices {
        create: [play.clone()].into(),
        ..proposed.clone()
    });
    assert_eq!(
        created.account_profiles,
        [waiting(Some(AccountProfileChoice::Create), &["Profile 2"])]
    );
    assert!(created.complete);

    // Without choices no Profile but the fixed one stands for another: both
    // other Profiles of the account wait, and each of the two other Profiles
    // of the device can adopt each.
    let empty = second.options(PairingChoices::default());
    assert_eq!(
        empty
            .profiles
            .iter()
            .map(|profile| &profile.selection)
            .collect::<Vec<_>>(),
        [
            &ProfileChoice::Remote(home.clone()),
            &ProfileChoice::RegisterNew,
            &ProfileChoice::RegisterNew
        ]
    );
    assert_eq!(
        empty
            .account_profiles
            .iter()
            .map(|profile| (&profile.id, profile.adopters.len()))
            .collect::<Vec<_>>(),
        [(&work, 2), (&play, 2)]
    );
    // A choice that the model sets aside shows as what the model takes: the
    // account's default Profile is not Work's to stand for.
    let aside = second.options(PairingChoices {
        profiles: [(local("Profile 1"), ProfileChoice::Remote(home.clone()))].into(),
        ..PairingChoices::default()
    });
    assert_eq!(aside.profiles[1].selection, ProfileChoice::RegisterNew);
    // Two Profiles of the device for one of the account are no state of the
    // model at all.
    assert_eq!(
        second.evaluates(PairingChoices {
            profiles: [
                (local("Profile 1"), ProfileChoice::Remote(work.clone())),
                (local("Profile 2"), ProfileChoice::Remote(work.clone())),
            ]
            .into(),
            ..PairingChoices::default()
        }),
        PairingEvaluation::ChoicesRefused
    );

    // The evaluations wrote nothing and asked nothing, and the review still
    // waits: the choices that were a plan pair.
    assert_eq!(second.revisions.len(), revisions);
    second.quiet();
    assert_eq!(
        second
            .pairs(Some(PairingChoices {
                account_profiles: [(play, local("Profile 2"))].into(),
                new_profile_name: String::new(),
                ..proposed
            }))
            .1,
        Pairing::Paired
    );
}

#[test]
fn the_evaluation_suggests_spaces_and_shows_what_a_choice_overwrites() {
    // The account holds the Spaces Work and Play.
    let (mut first, code) = Host::paired();
    first.makes_space("Work");
    first.makes_space("Play");
    first.unlocks();
    // The device has a Work of its own and an Office.
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    let own_work = second.makes_space("Work");
    let office = second.makes_space("Office");
    let view = second.views();
    let account = |name: &str| {
        view.account_spaces
            .iter()
            .find(|space| space.name == name)
            .unwrap()
            .id
            .clone()
    };
    let (work, play) = (account("Work"), account("Play"));
    // The Spaces of the account keep the order of the view.
    let both: Vec<_> = view
        .account_spaces
        .iter()
        .map(|space| space.id.clone())
        .collect();
    assert_eq!(both.len(), 2);

    // Without choices each Space of the device can stand for either Space
    // of the account. The device's Work is suggested the account's Work: the
    // one Space of that name in the Profile that its own Profile stands for.
    // Nothing is assigned, so both Spaces of the account would come with the
    // first sync, nothing is overwritten, and the choices are no plan.
    let options = second.options(PairingChoices::default());
    assert_eq!(
        options.spaces,
        [
            PairingSpaceOptions {
                id: own_work.clone(),
                assignment: None,
                options: both.clone(),
                suggestion: Some(work.clone()),
            },
            PairingSpaceOptions {
                id: office.clone(),
                assignment: None,
                options: both.clone(),
                suggestion: None,
            },
        ]
    );
    assert_eq!(options.unassigned_account_spaces, both);
    assert!(options.overwrites.is_empty());
    assert!(!options.complete);

    // The device's Work stands for the account's Work, and its Office for
    // the account's Play. Each keeps only its own Space as an option: the
    // other one is taken. Work and Work differ in nothing; Office gets the
    // name of Play.
    let chosen = PairingChoices {
        spaces: [
            (own_work.clone(), SpaceChoice::Existing(work.clone())),
            (office.clone(), SpaceChoice::Existing(play.clone())),
        ]
        .into(),
        ..PairingChoices::default()
    };
    let options = second.options(chosen.clone());
    assert_eq!(
        options.spaces,
        [
            PairingSpaceOptions {
                id: own_work.clone(),
                assignment: Some(SpaceChoice::Existing(work.clone())),
                options: vec![work.clone()],
                suggestion: None,
            },
            PairingSpaceOptions {
                id: office.clone(),
                assignment: Some(SpaceChoice::Existing(play.clone())),
                options: vec![play.clone()],
                suggestion: None,
            },
        ]
    );
    assert!(options.unassigned_account_spaces.is_empty());
    assert_eq!(
        options.overwrites,
        [PairingSpaceOverwrite {
            space: office.clone(),
            name: "Office".into(),
            icon_name: "phi:phi-icon-view-grid-add".into(),
            changes: vec![PairingSpaceChange {
                field: PairingSpaceField::Name,
                local: PairingSpaceValue::Text("Office".into()),
                account: PairingSpaceValue::Text("Play".into()),
            }],
        }]
    );
    assert!(options.complete);
    // A Space that becomes a new one overwrites nothing and leaves the
    // account's Space to come with the sync.
    let options = second.options(PairingChoices {
        spaces: [
            (own_work, SpaceChoice::Existing(work)),
            (office, SpaceChoice::AddAsNew),
        ]
        .into(),
        ..PairingChoices::default()
    });
    assert_eq!(options.spaces[1].assignment, Some(SpaceChoice::AddAsNew));
    assert_eq!(options.unassigned_account_spaces, [play]);
    assert!(options.overwrites.is_empty() && options.complete);

    // The choices that were evaluated as a plan pair.
    assert_eq!(second.pairs(Some(chosen)).1, Pairing::Paired);
}

#[test]
fn an_evaluation_needs_a_review_that_waits() {
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    assert_eq!(
        host.evaluates(PairingChoices::default()),
        PairingEvaluation::NothingReviewed
    );
    // The review of an account that holds nothing is evaluated too: the one
    // Profile becomes a new Profile of the account.
    host.reviews_nothing();
    let options = host.options(PairingChoices::default());
    assert_eq!(
        options.profiles,
        [PairingProfileOptions {
            id: local("Default"),
            selection: ProfileChoice::RegisterNew,
            fixed: false,
            options: Vec::new(),
        }]
    );
    assert!(options.account_profiles.is_empty() && options.complete);
    // Another store, and one step at a time.
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::EvaluatePairing {
                store: StoreId::from_bytes([7; 16]),
                choices: PairingChoices::default(),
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
    let busy = host.evaluate(PairingChoices::default());
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::PairingEvaluation(PairingEvaluation::Busy),
        } if answered == busy
    ));
    host.give_key(key, DEVICE_KEY);
    host.runs(waiting);
    // After the pairing no review waits.
    assert_eq!(host.pairs(None).1, Pairing::Paired);
    assert_eq!(
        host.evaluates(PairingChoices::default()),
        PairingEvaluation::NothingReviewed
    );
}

#[test]
fn a_review_that_no_longer_holds_asks_for_a_new_review() {
    // The device gets a Space after the review. The evaluation forgets the
    // review, and a confirmation has nothing to confirm then.
    let (mut first, code) = Host::paired();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    second.makes_space("Later");
    assert_eq!(
        second.evaluates(PairingChoices::default()),
        PairingEvaluation::NothingReviewed
    );
    assert_eq!(second.pairs(None), (Vec::new(), Pairing::NothingReviewed));

    // Without an evaluation in between, the confirmation finds the change
    // itself after the device key, and no review waits afterwards.
    second.views();
    second.makes_space("Latest");
    assert_eq!(second.pairs(None), refused(Pairing::ChoicesRequired));
    assert_eq!(second.pairs(None), (Vec::new(), Pairing::NothingReviewed));

    // The account gets a Profile after the review: the reading that
    // confirms shows it, and the confirmation ends the same way.
    let view = second.views();
    let later = second.makes_space_choices(&view);
    let foreign = foreign_default(&second, &code);
    second.service.profiles.push(foreign);
    let (asked, outcome) = second.pairs(Some(later));
    assert_eq!(outcome, Pairing::ChoicesRequired);
    assert_eq!(asked[..2], [DEVICE, PROFILES]);
    assert_eq!(count(&asked, CREATE_PROFILE_KEY), 0);
    assert_eq!(second.pairs(None), (Vec::new(), Pairing::NothingReviewed));
    assert_eq!(
        close(&second.runtime, second.handle).report,
        CloseReport::Clean
    );
    assert!(!unlockable(&second.account));
}

#[test]
fn a_profile_of_the_account_that_the_device_cannot_read_is_shown_and_asks_for_nothing() {
    let (mut first, code) = Host::paired();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    // The key service lists a Profile whose key is sealed with a key that
    // this account does not have.
    let sealed = profiles::seal(
        &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
        "Hidden",
        Some(false),
        &SymmetricKey::from_bytes(&[40; 32]).unwrap(),
    )
    .unwrap();
    second.service.profiles.push((
        "hidden-profile".to_owned(),
        base64::engine::general_purpose::STANDARD.encode(sealed),
    ));
    let view = second.views();
    let hidden = ProfileUuid::new("hidden-profile".into()).unwrap();
    assert_eq!(
        view.account_profiles[1],
        PairingAccountProfile {
            id: hidden.clone(),
            name: None,
            is_default: None,
            creatable: false,
        }
    );
    // It is no row of the wizard, and the choices are a plan without it.
    let options = second.options(PairingChoices::default());
    assert!(options.account_profiles.is_empty());
    assert_eq!(options.profiles[0].options.len(), 1);
    assert!(options.complete);
    // No choice can name it.
    assert_eq!(
        second.pairs(Some(creating(&[&hidden]))),
        refused(Pairing::ChoicesRefused)
    );
    assert_eq!(second.pairs(None).1, Pairing::Paired);
}
