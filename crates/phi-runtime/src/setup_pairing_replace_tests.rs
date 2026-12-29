//! "Use your account's data" through the runtime: the Phi data of a device is
//! removed between its join and its pairing, so that the account's lands
//! instead of a merge of the two.
use super::*;

#[path = "setup_guest_transfer_tests.rs"]
mod guest;
#[path = "setup_state_tests.rs"]
mod state;
use crate::{
    LocalReplacement, ReplaceAccountCounts, ReplaceAdmission, ReplaceDeviceCounts,
    ReplaceItemCounts, ReplacePlan, ReplacePreview,
};

/// The counts of an account without bookmarks, Pins and URL rules.
const NO_ITEMS: Option<ReplaceItemCounts> = Some(ReplaceItemCounts {
    bookmarks: 0,
    pins: 0,
    rules: 0,
});

impl Host {
    /// Asks what a replace would do. The work asks nothing of the host.
    fn previews(&mut self) -> ReplacePreview {
        let ticket = self
            .runtime
            .submit(self.handle, Work::PreviewReplace { store: self.store })
            .unwrap();
        match self.runs(ticket) {
            (asked, Completion::ReplacePreview(preview)) => {
                assert!(asked.is_empty(), "{asked:?}");
                preview
            }
            (_, other) => panic!("{other:?}"),
        }
    }

    fn plan(&mut self) -> ReplacePlan {
        match self.previews() {
            ReplacePreview::Previewed(plan) => *plan,
            other => panic!("{other:?}"),
        }
    }

    /// Submits a replace under this operation that names these Profiles as
    /// the ones that the user was shown.
    fn replace(&mut self, byte: u8, shown: &[&str]) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::ReplaceLocalData {
                    store: self.store,
                    operation: operation(byte),
                    profiles: shown.iter().map(|id| local(id)).collect(),
                },
            )
            .unwrap()
    }

    /// Replaces the data of the device, or is refused. The work asks nothing
    /// of the host.
    fn replaces(&mut self, byte: u8, shown: &[&str]) -> LocalReplacement {
        let (asked, replacement) = self.replaces_asking(byte, shown);
        assert!(asked.is_empty(), "{asked:?}");
        replacement
    }

    /// Replaces the data of the device, and does what the work asks for:
    /// the observation and the deletion of its native Profiles (ABI 1.44).
    fn replaces_asking(&mut self, byte: u8, shown: &[&str]) -> (Vec<String>, LocalReplacement) {
        let ticket = self.replace(byte, shown);
        match self.runs(ticket) {
            (asked, Completion::LocalReplacement(replacement)) => (asked, replacement),
            (_, other) => panic!("{other:?}"),
        }
    }
}

#[test]
fn the_devices_data_is_replaced_by_the_accounts_before_the_pairing() {
    // The account holds two Profiles and, besides its default Space, two
    // more.
    let (mut first, code) = Host::paired_with(&[("Default", "Me"), ("Profile 1", "Work")]);
    first.makes_space("Shared");
    first.makes_space("Team");
    first.unlocks();
    // The device has a Profile that the account has a namesake for, a
    // Profile of its own, and a Space of its own.
    let mut second = Host::joined(
        &mut first,
        &code,
        &[
            ("Default", "Me"),
            ("Profile 1", "Work"),
            ("Profile 2", "Mine"),
        ],
    );
    second.makes_space("Own");
    second.views();

    // The preview: the replace is offered, it removes the Profile that would
    // become a new Profile of the account and keeps the namesake, and the
    // two sides in numbers.
    assert_eq!(
        second.plan(),
        ReplacePlan {
            admission: ReplaceAdmission::Replaceable,
            removed_profiles: vec![local("Profile 2")],
            device: ReplaceDeviceCounts {
                profiles: 3,
                spaces: 2,
                bookmarks: 0,
                folders: 0,
                pins: 0,
                rules: 0,
                holds_data: true,
            },
            account: ReplaceAccountCounts {
                profiles: 2,
                spaces: 3,
                items: NO_ITEMS,
            },
        }
    );

    // A replace that names other Profiles than the preview showed removes
    // nothing, and the review goes on waiting.
    for shown in [&[][..], &["Profile 1", "Profile 2"], &["Profile 1"]] {
        assert_eq!(
            second.replaces(7, shown),
            LocalReplacement::PlanChanged,
            "{shown:?}"
        );
    }
    assert_eq!(second.space_names(), ["Default", "Own"]);
    assert_eq!(second.profile_rows().len(), 3);

    // The replace removes the rows, has the host observe and delete the
    // native Profile, and is announced. One fresh default Space stands. No
    // review waits afterwards.
    let revisions = second.revisions.len();
    let replaced = LocalReplacement::Replaced {
        profiles: vec![local("Profile 2")],
    };
    assert_eq!(
        second.replaces_asking(7, &["Profile 2"]),
        (
            vec![OBSERVE_PROFILE.to_owned(), DELETE.to_owned()],
            replaced.clone()
        )
    );
    assert!(second.revisions.len() > revisions);
    assert_eq!(second.space_names(), ["Default"]);
    assert_eq!(
        second
            .natives
            .as_deref()
            .unwrap()
            .iter()
            .map(|native| native.id.as_str())
            .collect::<Vec<_>>(),
        ["Default", "Profile 1"]
    );
    assert_eq!(
        second.profile_rows(),
        [
            ("Default".to_owned(), Some("Me".to_owned())),
            ("Profile 1".to_owned(), Some("Work".to_owned())),
        ]
    );
    assert_eq!(second.pairs(None), (Vec::new(), Pairing::NothingReviewed));
    assert_eq!(second.previews(), ReplacePreview::NothingReviewed);
    // The same operation with the same Profiles again answers the same and
    // changes nothing: the native Profile is gone. With other Profiles it is
    // another replace.
    let revisions = second.revisions.len();
    assert_eq!(second.replaces(7, &["Profile 2"]), replaced);
    assert_eq!(second.replaces(7, &[]), LocalReplacement::OperationReused);
    assert_eq!(second.revisions.len(), revisions);

    // The host reviews again. The device holds no Space of its own now but
    // the fresh default one, a replace would remove no Profile, and its two
    // Profiles stand for the account's.
    let view = second.views();
    assert_eq!(view.profiles.len(), 2);
    assert!(view.spaces.is_empty());
    let plan = second.plan();
    assert!(plan.removed_profiles.is_empty());
    assert_eq!((plan.device.profiles, plan.device.spaces), (2, 1));
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    // The first sync brings the account's Spaces, its default one too.
    second.unlocks();
    let names = second.space_names();
    assert_eq!(names.len(), 3, "{names:?}");
    assert!(names.contains(&"Shared".to_owned()), "{names:?}");
    assert!(names.contains(&"Team".to_owned()), "{names:?}");
    // A paired device is not replaced, and the replace that was made still
    // says which Profiles it removed.
    assert_eq!(second.replaces(8, &[]), LocalReplacement::Paired);
    assert_eq!(second.replaces(7, &["Profile 2"]), replaced);
    assert_eq!(second.space_names(), names);
}

#[test]
fn a_replace_follows_a_review_of_an_account_that_has_something_to_replace_with() {
    // Without a review nothing is previewed and nothing replaced.
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    assert_eq!(host.previews(), ReplacePreview::NothingReviewed);
    assert_eq!(host.replaces(7, &[]), LocalReplacement::NothingReviewed);

    // An account that holds nothing offers no replace, and the default
    // Profile is never one that a replace removes. The device is as a new
    // installation is.
    host.reviews_nothing();
    let plan = host.plan();
    assert_eq!(plan.admission, ReplaceAdmission::AccountEmpty);
    assert_eq!(
        plan.account,
        ReplaceAccountCounts {
            profiles: 0,
            spaces: 1,
            items: NO_ITEMS,
        }
    );
    assert!(!plan.device.holds_data && plan.removed_profiles.is_empty());
    // A Space of its own is data, and changes nothing about the account.
    host.makes_space("Own");
    host.reviews_nothing();
    let plan = host.plan();
    assert_eq!(plan.admission, ReplaceAdmission::AccountEmpty);
    assert!(plan.device.holds_data);
    assert_eq!(host.replaces(7, &[]), LocalReplacement::AccountEmpty);
    assert_eq!(host.space_names(), ["Default", "Own"]);

    // Another store, and one step at a time.
    for work in [
        Work::PreviewReplace {
            store: StoreId::from_bytes([7; 16]),
        },
        Work::ReplaceLocalData {
            store: StoreId::from_bytes([7; 16]),
            operation: operation(7),
            profiles: BTreeSet::new(),
        },
    ] {
        let ticket = host.runtime.submit(host.handle, work).unwrap();
        assert!(matches!(
            host.event(),
            Event::Completed {
                ticket: answered,
                completion: Completion::Failed(data::Error::StaleSession),
            } if answered == ticket
        ));
    }
    let waiting = host.review();
    let key = host.key_effect(false);
    let preview = host
        .runtime
        .submit(host.handle, Work::PreviewReplace { store: host.store })
        .unwrap();
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::ReplacePreview(ReplacePreview::Busy),
        } if answered == preview
    ));
    let replace = host.replace(7, &[]);
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::LocalReplacement(LocalReplacement::Busy),
        } if answered == replace
    ));
    host.give_key(key, DEVICE_KEY);
    host.runs(waiting);

    // The account holds something and no Profile: an entity that this
    // device cannot read. The replace is offered, and the device's default
    // Profile becomes the account's first.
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
    host.views();
    let plan = host.plan();
    assert_eq!(plan.admission, ReplaceAdmission::Replaceable);
    assert_eq!(plan.account.profiles, 0);
    assert_eq!(plan.account.items, None);

    // The account has a Profile, and none that this device can read as its
    // default one: the emptied device would have no Profile to stand for it.
    let sealed = profiles::seal(
        &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
        "Hidden",
        Some(true),
        &SymmetricKey::from_bytes(&[40; 32]).unwrap(),
    )
    .unwrap();
    host.service.profiles.push((
        "hidden-profile".to_owned(),
        base64::engine::general_purpose::STANDARD.encode(sealed),
    ));
    host.views();
    let plan = host.plan();
    assert_eq!(plan.admission, ReplaceAdmission::DefaultUnavailable);
    assert_eq!(plan.account.profiles, 1);
    assert_eq!(host.replaces(7, &[]), LocalReplacement::DefaultUnavailable);
    assert_eq!(host.space_names(), ["Default", "Own"]);
}

#[test]
fn a_store_that_began_a_pairing_or_changed_after_the_review_is_not_replaced() {
    let (mut first, code) = Host::paired();
    let mut second = Host::joined(
        &mut first,
        &code,
        &[("Default", "Me"), ("Profile 1", "Mine")],
    );
    // The device changes after the review: the preview and the replace
    // forget that review.
    second.views();
    second.makes_space("Own");
    assert_eq!(second.previews(), ReplacePreview::NothingReviewed);
    second.views();
    second.makes_space("Other");
    assert_eq!(
        second.replaces(7, &["Profile 1"]),
        LocalReplacement::NothingReviewed
    );
    assert_eq!(second.pairs(None), (Vec::new(), Pairing::NothingReviewed));

    // An operation that names other work of the store replaces nothing: the
    // last command of the device used this one.
    second.views();
    assert_eq!(
        second.replaces(second.next_operation, &["Profile 1"]),
        LocalReplacement::OperationReused
    );
    assert_eq!(second.space_names(), ["Default", "Own", "Other"]);

    // A pairing is begun and cancelled. Its history stays, and the store is
    // not replaced any more.
    let view = second.views();
    let ticket = second.confirm_with(PairingChoices {
        spaces: view
            .spaces
            .iter()
            .map(|space| (space.id.clone(), SpaceChoice::AddAsNew))
            .collect(),
        ..Host::proposed(&view, &[])
    });
    let (token, _) = second.runs_until(PROFILE_KEY, 2);
    second.answer(token, HttpAnswer::NoResponse);
    let (_, completion) = second.runs(ticket);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Unavailable)),
        "{completion:?}"
    );
    assert_eq!(second.cancels(), PairingCancellation::Cancelled);
    second.views();
    let plan = second.plan();
    assert_eq!(plan.admission, ReplaceAdmission::Replaceable);
    let shown: Vec<&str> = plan
        .removed_profiles
        .iter()
        .map(LocalProfileId::as_str)
        .collect();
    assert_eq!(second.replaces(9, &shown), LocalReplacement::History);
    assert_eq!(second.space_names(), ["Default", "Own", "Other"]);
    assert_eq!(second.profile_rows().len(), 2);
}

/// The Profile IDs that the host lists.
fn listed(host: &Host) -> Vec<String> {
    host.natives
        .as_deref()
        .unwrap()
        .iter()
        .map(|native| native.id.as_str().to_owned())
        .collect()
}

/// A second device of an account with one Profile, with two Profiles of
/// its own and a Space of its own, reviewed and previewed: a replace removes
/// "Profile 2" and "Profile 3".
fn device_with_two_profiles_to_remove() -> Host {
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.makes_space("Shared");
    first.unlocks();
    let mut second = Host::joined(
        &mut first,
        &code,
        &[
            ("Default", "Me"),
            ("Profile 2", "Mine"),
            ("Profile 3", "Other"),
        ],
    );
    second.makes_space("Own");
    second.views();
    assert_eq!(
        second.plan().removed_profiles,
        [local("Profile 2"), local("Profile 3")]
    );
    second
}

#[test]
fn the_replace_deletes_its_native_profiles_through_the_hosts_deletions_and_resumes() {
    let mut second = device_with_two_profiles_to_remove();
    let shown = ["Profile 2", "Profile 3"];
    // The host cannot observe "Profile 2" now, and declines the deletion of
    // "Profile 3": its answer says nothing.
    second.unobservable.insert(local("Profile 2"));
    second.deleting = Deleting::Declines;
    let (asked, replacement) = second.replaces_asking(7, &shown);
    assert_eq!(asked, [OBSERVE_PROFILE, OBSERVE_PROFILE, DELETE]);
    assert_eq!(
        replacement,
        LocalReplacement::ProfilesRemain {
            profiles: vec![local("Profile 2"), local("Profile 3")],
        }
    );
    // The data is replaced: the fresh default Space alone, no row of either
    // Profile, and both native Profiles are still there.
    assert_eq!(second.space_names(), ["Default"]);
    assert_eq!(second.profile_rows().len(), 1);
    assert_eq!(listed(&second), ["Default", "Profile 2", "Profile 3"]);

    // The app ends and starts again. The mount follows the native list,
    // which still names both: neither is taken in again.
    second.remount();
    assert_eq!(second.profile_rows().len(), 1);

    // The same work resumes: "Profile 2" is observed afresh; the declined
    // deletion of "Profile 3" is asked about as a lookup of its operation,
    // which never ran, and is tried again in the next work.
    second.unobservable.clear();
    second.deleting = Deleting::Deletes;
    let (asked, replacement) = second.replaces_asking(7, &shown);
    assert_eq!(asked, [OBSERVE_PROFILE, DELETE, LOOK_UP_DELETE]);
    assert_eq!(
        replacement,
        LocalReplacement::ProfilesRemain {
            profiles: vec![local("Profile 3")],
        }
    );
    assert_eq!(listed(&second), ["Default", "Profile 3"]);
    let (asked, replacement) = second.replaces_asking(7, &shown);
    assert_eq!(asked, [OBSERVE_PROFILE, DELETE]);
    let replaced = LocalReplacement::Replaced {
        profiles: vec![local("Profile 2"), local("Profile 3")],
    };
    assert_eq!(replacement, replaced);
    assert_eq!(listed(&second), ["Default"]);
    // Each deletion named the incarnation that the host observed, and the
    // second attempt of "Profile 3" another operation than the first.
    let ops: Vec<_> = second
        .deletions
        .iter()
        .filter(|(_, profile, _)| profile == &local("Profile 3"))
        .map(|(operation, _, lookup)| (*operation, *lookup))
        .collect();
    assert_eq!(ops.len(), 3);
    assert!(!ops[0].1);
    assert_eq!(ops[1], (ops[0].0, true));
    assert_ne!(ops[2].0, ops[0].0);
    assert!(!ops[2].1);
    // Done: the same work asks nothing more.
    let (asked, replacement) = second.replaces_asking(7, &shown);
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(replacement, replaced);
    // The device pairs (this mount checks the device again first), and the
    // account's default Space overwrites the fresh one.
    assert_eq!(second.registers_device().1, DeviceRegistration::Registered);
    let view = second.views();
    assert_eq!(view.profiles.len(), 1);
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    let mut names = second.space_names();
    names.sort();
    assert_eq!(names, ["Default", "Shared"]);
}

#[test]
fn a_deletion_whose_answer_was_lost_is_asked_about_after_the_app_ended() {
    let mut second = device_with_two_profiles_to_remove();
    let shown = ["Profile 2", "Profile 3"];
    // The host deletes "Profile 2", and the app ends before its answer
    // arrives.
    let ticket = second.replace(7, &shown);
    let deleted = loop {
        match second.event() {
            Event::Effect {
                token,
                effect:
                    Effect::DeleteProfile {
                        operation,
                        profile,
                        incarnation,
                        lookup,
                    },
            } => {
                assert!(!lookup);
                assert!(second.deletes_profile(operation, &profile, incarnation));
                break (token, operation);
            }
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
                completion: Completion::LocalReplacement(LocalReplacement::ProfilesRemain { profiles }),
            } if *answered == ticket && profiles == &[local("Profile 2"), local("Profile 3")]
        )),
        "{undelivered:?}"
    );
    let _ = deleted.0;
    // The same work asks what that deletion did, under its operation, and
    // goes on with the other Profile.
    let (asked, replacement) = second.replaces_asking(7, &shown);
    assert_eq!(asked, [LOOK_UP_DELETE, OBSERVE_PROFILE, DELETE]);
    assert_eq!(
        replacement,
        LocalReplacement::Replaced {
            profiles: vec![local("Profile 2"), local("Profile 3")],
        }
    );
    assert_eq!(
        second.deletions[second.deletions.len() - 2],
        (deleted.1, local("Profile 2"), true)
    );
    assert_eq!(listed(&second), ["Default"]);
}

#[test]
fn a_profile_made_anew_under_the_same_id_is_not_deleted() {
    let mut second = device_with_two_profiles_to_remove();
    let shown = ["Profile 2", "Profile 3"];
    // When asked to delete, the host finds that the physical Profile it was
    // asked about is gone and another one has the same ID: it deletes
    // nothing. The host refuses the deletion of "Profile 3".
    second.deleting = Deleting::Recreates;
    let (asked, replacement) = second.replaces_asking(7, &shown);
    assert_eq!(asked, [OBSERVE_PROFILE, DELETE, OBSERVE_PROFILE, DELETE]);
    assert_eq!(
        replacement,
        LocalReplacement::ProfilesRemain {
            profiles: vec![local("Profile 2"), local("Profile 3")],
        }
    );
    // The next work observes again: the incarnation that the replace
    // observed is gone, so nothing of the Profile that the user confirmed is
    // left, and the Profile there now is not deleted.
    second.deleting = Deleting::Deletes;
    let made_anew = second.incarnations.clone();
    let (asked, replacement) = second.replaces_asking(7, &shown);
    assert_eq!(asked, [OBSERVE_PROFILE, OBSERVE_PROFILE]);
    assert_eq!(
        replacement,
        LocalReplacement::Replaced {
            profiles: vec![local("Profile 2"), local("Profile 3")],
        }
    );
    assert_eq!(listed(&second), ["Default", "Profile 2", "Profile 3"]);
    assert_eq!(second.incarnations, made_anew);
    // The hold stands until a list without the ID: the Profiles made anew
    // are not taken in while they are listed.
    second.remount();
    assert_eq!(second.profile_rows().len(), 1);
}
