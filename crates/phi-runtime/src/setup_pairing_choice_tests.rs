//! The pairing of a device with an account that holds Profiles and Spaces:
//! the view of the review, the user's choices, and the rounds of sync that
//! follow. A second device with a store, a device key and a host of its own
//! uses the key service and the sync service of the first.
use super::*;
use crate::{PairingLocalSpace, SpaceChoice, SyncDemand, SyncRequest};
use phi_core::{
    commands::CreateSpace,
    ids::{LocalSpaceId, SpaceUuid},
    wire::{EntityKind, Message, PhiEntity, SettingValue, SpaceEntity, commits::Kind},
};
use phi_store::data::read::Content;

#[path = "setup_pairing_native_tests.rs"]
mod native;

/// What a confirmation asks for when every Profile of the device stands for
/// a Profile of the account and the account lists this many Profiles: the
/// reading that confirms the choices, and the key of each Profile of the
/// device.
fn confirmation_of_adoptions(listed: usize, adopted: usize) -> Vec<String> {
    let mut expected = vec![DEVICE, PROFILES];
    expected.extend(std::iter::repeat_n(PROFILE_KEY, listed));
    expected.extend(["pull", NATIVES]);
    expected.extend(std::iter::repeat_n(PROFILE_KEY, adopted));
    expected.into_iter().map(str::to_owned).collect()
}

/// A confirmation whose choices are no plan asks for the device key and no
/// more.
fn refused(outcome: Pairing) -> (Vec<String>, Pairing) {
    (vec![DEVICE.to_owned()], outcome)
}

fn local(id: &str) -> LocalProfileId {
    LocalProfileId::new(id.into()).unwrap()
}

impl Host {
    /// A second device of the account of `first` that joined it with the
    /// recovery code and is registered.
    fn joined(first: &mut Host, code: &str, profiles: &[(&str, &str)]) -> Self {
        let mut host = Host::with_profiles(profiles);
        host.key = OTHER_DEVICE_KEY;
        host.service = std::mem::take(&mut first.service);
        host.sync = std::mem::take(&mut first.sync);
        assert_eq!(host.joins(code).1, Join::Joined);
        assert_eq!(host.registers_device().1, DeviceRegistration::Registered);
        host
    }

    /// An account that a first device with these Profiles created,
    /// registered with and paired.
    fn paired_with(profiles: &[(&str, &str)]) -> (Self, String) {
        let (mut first, code) = Host::registered(profiles);
        first.reviews_nothing();
        assert_eq!(first.pairs(None).1, Pairing::Paired);
        (first, code)
    }

    /// Hands the two services to the device that uses them next.
    pub(super) fn hands_over(&mut self, to: &mut Host) {
        to.service = std::mem::take(&mut self.service);
        to.sync = std::mem::take(&mut self.sync);
    }

    /// Reviews the pairing of an account that holds something, and takes
    /// the view.
    pub(super) fn views(&mut self) -> PairingView {
        let ticket = self.review();
        match self.runs(ticket).1 {
            Completion::PairingReview(PairingReview::ChoicesRequired(view)) => *view,
            other => panic!("{other:?}"),
        }
    }

    /// Confirms the review, with the user's choices or with none, and does
    /// everything that the pairing asks for.
    pub(super) fn pairs(&mut self, choices: Option<PairingChoices>) -> (Vec<String>, Pairing) {
        let ticket = match choices {
            Some(choices) => self.confirm_with(choices),
            None => self.confirm_pairing(),
        };
        match self.runs(ticket) {
            (asked, Completion::Pairing(outcome)) => (asked, outcome),
            (_, other) => panic!("{other:?}"),
        }
    }

    /// Unlocks sync and does everything that the startup and the first
    /// round ask for. Returns the commands of the sync protocol.
    pub(super) fn unlocks(&mut self) -> Vec<String> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Unlock { store: self.store })
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Unlock(start),
                } if answered == ticket => {
                    assert_eq!(start, UnlockStart::Started);
                    // `settles` ends when the worker rests, so a startup that
                    // still works is never taken for its end.
                    let commands = self.settles();
                    assert_eq!(self.statuses.last(), Some(&SyncStatus::Ready));
                    return commands;
                }
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { .. } => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// Asks for a round and does everything that the rounds ask for until
    /// nothing more comes: a round of the Store's own schedule can be under
    /// way. Returns the commands of the sync protocol.
    pub(super) fn syncs(&mut self) -> Vec<String> {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::Sync {
                    store: self.store,
                    demand: SyncDemand::User,
                },
            )
            .unwrap();
        let mut commands = Vec::new();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Sync(request),
                } if answered == ticket => {
                    assert_eq!(request, SyncRequest::Requested);
                    commands.extend(self.settles());
                    return commands;
                }
                Event::Effect { token, effect } => {
                    if let Some(name) = self.does(token, effect)
                        && (name == "pull" || name.starts_with("commit"))
                    {
                        commands.push(name);
                    }
                }
                Event::Changed { .. } | Event::Sync(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// Makes a Space of the default Profile.
    pub(super) fn makes_space(&mut self, name: &str) -> LocalSpaceId {
        self.next_operation += 1;
        let made = self.commands(
            self.next_operation,
            Command::CreateSpace(CreateSpace {
                profile: local("Default"),
                name: name.into(),
                color_hex: "#3A6FF8".into(),
                icon_name: "phi:phi-icon-view-grid-add".into(),
                root_title: "Bookmarks".into(),
                after: None,
            }),
        );
        match made {
            Outcome::SpaceCreated { id, .. } => id,
            other => panic!("{other:?}"),
        }
    }

    /// The names of the Spaces of the strip, in its order.
    pub(super) fn space_names(&mut self) -> Vec<String> {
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
                    return match snapshot.content {
                        Content::Spaces { strip, .. } => {
                            strip.into_iter().map(|space| space.name).collect()
                        }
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
fn a_second_device_pairs_with_the_accounts_profile_and_syncs() {
    // The first device creates the account, pairs, makes a Space and syncs.
    let (mut first, code) = Host::paired();
    first.makes_space("Shared");
    assert_eq!(
        first.unlocks(),
        [
            "pull",
            "commit Settings 1",
            "commit Profile 1",
            "commit Space 1, Space 1"
        ]
    );

    // A second device joins and registers. Its review shows the account's
    // Profile, which its own default Profile stands for, and the account's
    // Space.
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    assert_eq!(second.space_names(), ["Default"]);
    let view = second.views();
    let account = ProfileUuid::new(second.service.profiles[0].0.clone()).unwrap();
    assert_eq!(
        view.profiles,
        [PairingLocalProfile {
            id: local("Default"),
            name: "Me".into(),
            is_default: true,
            proposal: ProfileChoice::Remote(account.clone()),
            fixed: true,
        }]
    );
    assert_eq!(
        view.account_profiles,
        [PairingAccountProfile {
            id: account.clone(),
            name: Some("Person 1".into()),
            is_default: Some(true),
            creatable: false,
        }]
    );
    assert!(view.spaces.is_empty());
    assert_eq!(
        view.account_spaces
            .iter()
            .map(|space| (
                space.name.as_str(),
                &space.profile,
                space.profile_name.as_deref()
            ))
            .collect::<Vec<_>>(),
        [("Shared", &account, Some("Person 1"))]
    );
    assert_eq!(view.skipped_entities, 0);

    // The confirmation without choices confirms the proposal. The key of
    // the account's Profile is read, and nothing is created.
    let keys = second.service.profiles.clone();
    assert_eq!(
        second.pairs(None),
        (confirmation_of_adoptions(1, 1), Pairing::Paired)
    );
    assert_eq!(second.service.profiles, keys);

    // Sync has something to unlock, and the first round brings the
    // account's Space.
    assert_eq!(second.unlocks(), ["pull"]);
    assert_eq!(second.space_names(), ["Default", "Shared"]);

    // What the second device makes reaches the first.
    second.makes_space("Second");
    let round = second.syncs();
    assert!(round.contains(&"commit Space 1".to_owned()), "{round:?}");
    second.hands_over(&mut first);
    first.syncs();
    assert_eq!(first.space_names(), ["Default", "Shared", "Second"]);
}

#[test]
fn the_users_choices_decide_what_each_profile_of_the_device_becomes() {
    let (mut first, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    let mut second = Host::joined(
        &mut first,
        &code,
        &[
            ("Default", "Me"),
            ("Profile 1", "Work"),
            ("Profile 2", "Play"),
        ],
    );
    let view = second.views();
    let named = |name: &str| {
        view.account_profiles
            .iter()
            .find(|profile| profile.name.as_deref() == Some(name))
            .unwrap()
            .id
            .clone()
    };
    let (home, work) = (named("Person 1"), named("Work"));
    // The proposal: the default Profile stands for the account's default
    // one, the Profile of the same name for its namesake, and the third
    // becomes a new one.
    assert_eq!(
        view.profiles
            .iter()
            .map(|profile| (profile.name.as_str(), &profile.proposal, profile.fixed))
            .collect::<Vec<_>>(),
        [
            ("Me", &ProfileChoice::Remote(home.clone()), true),
            ("Work", &ProfileChoice::Remote(work.clone()), false),
            ("Play", &ProfileChoice::RegisterNew, false),
        ]
    );

    // Choices that are no plan. Each asks for the device key and no more,
    // and writes nothing.
    let profiles = |choices: &[(&str, ProfileChoice)]| PairingChoices {
        profiles: choices
            .iter()
            .map(|(id, choice)| (local(id), choice.clone()))
            .collect(),
        ..PairingChoices::default()
    };
    let unknown = ProfileUuid::new("no-such-profile".into()).unwrap();
    let keys = second.service.profiles.clone();
    for (what, choices, expected) in [
        (
            "without a choice the device's Work becomes a new Profile, and the account's has none",
            PairingChoices::default(),
            Pairing::ChoicesIncomplete,
        ),
        (
            "the account's default Profile is the default Profile's alone",
            profiles(&[("Profile 1", ProfileChoice::Remote(home.clone()))]),
            Pairing::ChoicesRefused,
        ),
        (
            "the default Profile keeps the account's default one",
            profiles(&[("Default", ProfileChoice::RegisterNew)]),
            Pairing::ChoicesRefused,
        ),
        (
            "two Profiles of the device for one of the account",
            profiles(&[
                ("Profile 1", ProfileChoice::Remote(work.clone())),
                ("Profile 2", ProfileChoice::Remote(work.clone())),
            ]),
            Pairing::ChoicesRefused,
        ),
        (
            "a Profile that the account does not hold",
            profiles(&[("Profile 1", ProfileChoice::Remote(unknown.clone()))]),
            Pairing::ChoicesRefused,
        ),
        (
            "a Profile that the device does not hold",
            profiles(&[
                ("Profile 1", ProfileChoice::Remote(work.clone())),
                ("Profile 9", ProfileChoice::RegisterNew),
            ]),
            Pairing::ChoicesRefused,
        ),
        (
            "the default Profile cannot adopt a second Profile of the account",
            PairingChoices {
                account_profiles: [(work.clone(), local("Default"))].into(),
                ..PairingChoices::default()
            },
            Pairing::ChoicesRefused,
        ),
        (
            "an adoption of a Profile that the account does not hold",
            PairingChoices {
                account_profiles: [(unknown.clone(), local("Profile 2"))].into(),
                ..profiles(&[("Profile 1", ProfileChoice::Remote(work.clone()))])
            },
            Pairing::ChoicesRefused,
        ),
    ] {
        assert_eq!(second.pairs(Some(choices)), refused(expected), "{what}");
    }
    assert_eq!(second.service.profiles, keys);

    // The review still waits. With choices that are a plan the device is
    // paired: its Work becomes a new Profile of the account, and its Play
    // adopts the account's Work.
    let (asked, outcome) = second.pairs(Some(PairingChoices {
        account_profiles: [(work.clone(), local("Profile 2"))].into(),
        ..profiles(&[("Profile 1", ProfileChoice::RegisterNew)])
    }));
    assert_eq!(outcome, Pairing::Paired);
    assert_eq!(
        asked
            .iter()
            .filter(|request| *request == CREATE_PROFILE_KEY)
            .count(),
        1
    );
    assert_eq!(second.service.profiles.len(), 3);
    let ark = account_key(&second, &code);
    let created = second
        .service
        .profiles
        .iter()
        .find(|(id, _)| id != home.as_str() && id != work.as_str())
        .unwrap();
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(&created.1)
        .unwrap();
    let payload = profiles::Payload::open(&sealed, &ark).unwrap();
    assert_eq!(
        (payload.name(), payload.is_default()),
        ("Work", Some(false))
    );
    assert_eq!(
        close(&second.runtime, second.handle).report,
        CloseReport::Clean
    );
    assert!(unlockable(&second.account));
}

#[test]
fn a_confirmation_without_choices_confirms_the_proposal_of_the_review() {
    let (mut first, code) = Host::paired_with(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    let mut second = Host::joined(
        &mut first,
        &code,
        &[
            ("Default", "Me"),
            ("Profile 1", "Work"),
            ("Profile 2", "Play"),
        ],
    );
    let view = second.views();
    let known: Vec<String> = second
        .service
        .profiles
        .iter()
        .map(|(id, _)| id.clone())
        .collect();
    // The two Profiles that the proposal matches adopt the account's, and
    // the third is registered: one key is created, named after it.
    let (asked, outcome) = second.pairs(None);
    assert_eq!(outcome, Pairing::Paired);
    assert_eq!(
        asked
            .iter()
            .filter(|request| *request == CREATE_PROFILE_KEY)
            .count(),
        1
    );
    assert_eq!(second.service.profiles.len(), 3);
    let created = second
        .service
        .profiles
        .iter()
        .find(|(id, _)| !known.contains(id))
        .unwrap();
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(&created.1)
        .unwrap();
    let payload = profiles::Payload::open(&sealed, &account_key(&second, &code)).unwrap();
    assert_eq!(
        (payload.name(), payload.is_default()),
        ("Play", Some(false))
    );
    // The same choices, sent as the user's, are the proposal: a third
    // device with the same Profiles pairs with them and creates nothing,
    // because the account now holds a Profile for each.
    let mut third = Host::with_profiles(&[
        ("Default", "Me"),
        ("Profile 1", "Work"),
        ("Profile 2", "Play"),
    ]);
    third.key = [113; 32];
    second.hands_over(&mut third);
    assert_eq!(third.joins(&code).1, Join::Joined);
    assert_eq!(third.registers_device().1, DeviceRegistration::Registered);
    let shown = third.views();
    assert_eq!(shown.account_profiles.len(), 3);
    assert_eq!(view.account_profiles.len(), 2);
    let keys = third.service.profiles.clone();
    let proposed = PairingChoices {
        profiles: shown
            .profiles
            .iter()
            .map(|profile| (profile.id.clone(), profile.proposal.clone()))
            .collect(),
        ..PairingChoices::default()
    };
    assert!(
        proposed
            .profiles
            .values()
            .all(|choice| matches!(choice, ProfileChoice::Remote(_)))
    );
    assert_eq!(
        third.pairs(Some(proposed)),
        (confirmation_of_adoptions(3, 3), Pairing::Paired)
    );
    assert_eq!(third.service.profiles, keys);
}

#[test]
fn the_users_choices_decide_what_each_space_of_the_device_becomes() {
    // The account holds a Space named Work.
    let (mut first, code) = Host::paired();
    first.makes_space("Work");
    first.unlocks();
    // The second device has two Spaces of its own before it pairs.
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    let office = second.makes_space("Office");
    let play = second.makes_space("Play");
    let view = second.views();
    assert_eq!(
        view.spaces,
        [("Office", &office), ("Play", &play)].map(|(name, id)| PairingLocalSpace {
            id: id.clone(),
            profile: local("Default"),
            name: name.into(),
            color_hex: "#3A6FF8".into(),
            icon_name: "phi:phi-icon-view-grid-add".into(),
        })
    );
    assert_eq!(
        view.account_spaces
            .iter()
            .map(|space| space.name.as_str())
            .collect::<Vec<_>>(),
        ["Work"]
    );
    let work = view.account_spaces[0].id.clone();

    // Choices that are no plan. The account holds a Space, so the review
    // proposes nothing for the Spaces of the device.
    let spaces = |choices: &[(&LocalSpaceId, SpaceChoice)]| {
        Some(PairingChoices {
            spaces: choices
                .iter()
                .map(|(id, choice)| ((*id).clone(), choice.clone()))
                .collect(),
            ..PairingChoices::default()
        })
    };
    let unknown = SpaceUuid::new("no-such-space".into()).unwrap();
    let stranger = LocalSpaceId::new("no-such-space".into()).unwrap();
    for (what, choices, expected) in [
        ("the proposal", None, Pairing::ChoicesIncomplete),
        (
            "a Space without a choice",
            spaces(&[(&office, SpaceChoice::Existing(work.clone()))]),
            Pairing::ChoicesIncomplete,
        ),
        (
            "a Space that the account does not hold",
            spaces(&[
                (&office, SpaceChoice::Existing(unknown)),
                (&play, SpaceChoice::AddAsNew),
            ]),
            Pairing::ChoicesRefused,
        ),
        (
            "two Spaces of the device for one of the account",
            spaces(&[
                (&office, SpaceChoice::Existing(work.clone())),
                (&play, SpaceChoice::Existing(work.clone())),
            ]),
            Pairing::ChoicesRefused,
        ),
        (
            "a Space that the device does not hold",
            spaces(&[
                (&office, SpaceChoice::Existing(work.clone())),
                (&play, SpaceChoice::AddAsNew),
                (&stranger, SpaceChoice::AddAsNew),
            ]),
            Pairing::ChoicesRefused,
        ),
    ] {
        assert_eq!(second.pairs(choices), refused(expected), "{what}");
    }
    assert_eq!(second.space_names(), ["Default", "Office", "Play"]);

    // The device's Office stands for the account's Work, and its Play
    // becomes a new Space of the account.
    assert_eq!(
        second.pairs(spaces(&[
            (&office, SpaceChoice::Existing(work)),
            (&play, SpaceChoice::AddAsNew),
        ])),
        (confirmation_of_adoptions(1, 1), Pairing::Paired)
    );
    // After the first rounds the content of the account's Work replaced
    // that of the device's Office, on the device and for the first device,
    // and Play reached the first device.
    second.unlocks();
    assert_eq!(second.space_names(), ["Default", "Work", "Play"]);
    second.hands_over(&mut first);
    first.syncs();
    assert_eq!(first.space_names(), ["Default", "Work", "Play"]);
}

#[test]
fn a_new_account_takes_every_space_of_its_first_device() {
    // The device has a Space of its own before it pairs. The account holds
    // nothing, so nothing is to choose, and the Space becomes one of the
    // account.
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    host.makes_space("Extra");
    host.reviews_nothing();
    assert_eq!(host.pairs(None).1, Pairing::Paired);
    assert_eq!(
        host.unlocks(),
        [
            "pull",
            "commit Settings 1",
            "commit Profile 1",
            "commit Space 1, Space 1"
        ]
    );
    assert_eq!(host.space_names(), ["Default", "Extra"]);
}

#[test]
fn a_reading_that_skipped_an_entity_proves_no_empty_account() {
    // The account holds one entity that this device cannot read.
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    let extra = host.makes_space("Extra");
    let unreadable = PhiEntity {
        kind: Some(EntityKind::Space(SpaceEntity {
            space_uuid: "another-space".into(),
            profile_uuid: Some(SettingValue::string("another-profile", 1)),
            name: Some(SettingValue::string("Unreadable", 1)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode();
    host.sync.seed(Kind::Space, &unreadable);
    // The review does not say that nothing is to choose. Its view shows no
    // Space of the account and one skipped entity.
    let view = host.views();
    assert_eq!(view.skipped_entities, 1);
    assert!(view.account_profiles.is_empty());
    assert!(view.account_spaces.is_empty());
    assert_eq!(
        view.spaces
            .iter()
            .map(|space| &space.id)
            .collect::<Vec<_>>(),
        [&extra]
    );
    // The proposal makes the Space of the device no new Space by itself:
    // the user says so.
    assert_eq!(host.pairs(None), refused(Pairing::ChoicesIncomplete));
    let (_, outcome) = host.pairs(Some(PairingChoices {
        spaces: [(extra, SpaceChoice::AddAsNew)].into(),
        ..PairingChoices::default()
    }));
    assert_eq!(outcome, Pairing::Paired);
}
