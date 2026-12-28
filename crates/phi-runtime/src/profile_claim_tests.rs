//! Adopting a Profile of the account, through the startup of the runtime: a
//! Profile that another device added becomes a Profile of this device in the
//! discovery of a repair pass.
use super::*;

#[path = "profile_backfill_tests.rs"]
mod backfill;
#[path = "profile_claim_device_only_tests.rs"]
mod device_only;
#[path = "profile_maintenance_tests.rs"]
mod maintenance;
#[path = "profile_names_tests.rs"]
mod names;

/// What goes wrong in one startup.
#[derive(Clone, Copy)]
enum Trouble {
    /// The mount ends when this is asked for, without an answer.
    EndsAt(&'static str),
    /// The service refuses the account's token at the read of a claim's
    /// Profile key, which follows the comparison of the names.
    RefusesClaimKey,
    /// The service refuses the account's token at the first read of a
    /// Profile key after the startup is `Ready`: the read of the backfill.
    RefusesBackfillKey,
    /// Before the service takes a replacement of a Profile key envelope,
    /// this changes what it holds.
    BeforeReplace(fn(&mut Host)),
}

/// The name under which these tests tell an effect that is no request.
fn told(effect: &Effect) -> Option<&'static str> {
    match effect {
        Effect::CompareProfileNames { .. } => Some(COMPARE),
        Effect::CheckProfileNames { .. } => Some(NAMES),
        Effect::CreateProfile { lookup: true, .. } => Some(LOOKUP),
        Effect::CreateProfile { .. } => Some(MAKE),
        Effect::ObserveProfiles => Some(NATIVES),
        _ => None,
    }
}

/// What a claim asked for: from the comparison of the names to the native
/// Profile list of its completion, or to the end when no list follows.
fn claim_of(asked: &[String]) -> &[String] {
    let Some(first) = asked.iter().position(|name| name == COMPARE) else {
        return &[];
    };
    match asked[first..].iter().position(|name| name == NATIVES) {
        Some(list) => &asked[first..=first + list],
        None => &asked[first..],
    }
}

fn rows(rows: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
    rows.iter()
        .map(|(id, name)| ((*id).to_owned(), Some((*name).to_owned())))
        .collect()
}

impl Host {
    /// Two paired devices of one account that unlocked and synced. The
    /// first then made the Profile `Profile 1` with this name, registered it
    /// with the account at its next startup, made the Space `Desk` in it
    /// and published both. Returns the second device, which holds the
    /// services and has pulled, and the first one. The default Profiles of
    /// both devices have the name `Me`.
    fn another_device_added(name: &str) -> (Self, Self) {
        Self::another_device_added_beside(name, "Me")
    }

    /// As `another_device_added`, for an account whose default Profile has
    /// the name `own` on both devices: a round renames no native Profile.
    fn another_device_added_beside(name: &str, own: &str) -> (Self, Self) {
        let (first, code) = Host::paired_with(&[("Default", own)]);
        Self::another_device_added_after(first, &code, name, own, Renaming::Renames)
    }

    /// As `another_device_added`, for an account whose default Profile has
    /// the name `Person 1` and a second device whose default Profile has
    /// the name `own`, and whose host refuses every rename: the Profile
    /// keeps the name `own`.
    fn another_device_added_refusing(name: &str, own: &str) -> (Self, Self) {
        let (first, code) = Host::paired();
        Self::another_device_added_after(first, &code, name, own, Renaming::Refuses)
    }

    fn another_device_added_after(
        mut first: Self,
        code: &str,
        name: &str,
        own: &str,
        renaming: Renaming,
    ) -> (Self, Self) {
        first.unlocks();
        let mut second = Host::joined(&mut first, code, &[("Default", own)]);
        second.renaming = renaming;
        second.views();
        assert_eq!(second.pairs(None).1, Pairing::Paired);
        second.unlocks();
        second.hands_over(&mut first);
        assert_eq!(first.adds(70, name).1, added("Profile 1", name));
        first.starts_again();
        first.makes_space_in("Profile 1", "Desk");
        first.syncs();
        first.hands_over(&mut second);
        // A round brings the Profile of the account and its Space. Nothing
        // adopts the Profile in this mount, since no pass of the Profile
        // maintenance runs by itself, and its Space has no place yet.
        second.syncs();
        assert_eq!(second.profile_rows(), rows(&[("Default", own)]));
        assert_eq!(second.space_names(), ["Default"]);
        (second, first)
    }

    /// Runs one command of the next operation and returns its outcome. A
    /// round that the clock starts after an earlier change can ask the host
    /// in between (a quarter of a second after the change, so only when the
    /// machine is slow): its effects are answered as a host answers them,
    /// and its status events are passed over, where the plain `run` would
    /// stop at them.
    fn executes(&mut self, command: Command) -> Outcome {
        self.next_operation += 1;
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::Execute(Box::new(Request {
                    operation: operation(self.next_operation),
                    store: self.store,
                    expected_revision: None,
                    command,
                })),
            )
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Outcome(outcome),
                } if answered == ticket => return outcome,
                Event::Changed { .. } | Event::Sync(_) | Event::SyncReport(_) => {}
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Makes a Space of a Profile of this device.
    fn makes_space_in(&mut self, profile: &str, name: &str) -> LocalSpaceId {
        let made = self.executes(Command::CreateSpace(CreateSpace {
            profile: local(profile),
            name: name.into(),
            color_hex: "#3A6FF8".into(),
            icon_name: "phi:phi-icon-view-grid-add".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }));
        match made {
            Outcome::SpaceCreated { id, .. } => id,
            other => panic!("{other:?}"),
        }
    }

    /// As `view_revision`, while the host holds an effect that it has not
    /// answered yet and `rest` waits for the worker: a fence that is still
    /// out completes on the way and is taken by `rest`.
    fn view_revision_in(&mut self, rest: &mut Rest) -> i64 {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Profiles))
            .unwrap();
        loop {
            match rest.next_holding(&self.runtime, self.handle) {
                Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(snapshot),
                } if answered == ticket => return snapshot.revision.get(),
                Event::Changed { revision, .. } => self.revisions.push(revision.get()),
                Event::Sync(status) => self.statuses.push(status),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Mounts anew, unlocks and does what the startup and its first round
    /// ask for until the worker rests (`Rest`). Returns everything that the host
    /// was asked for, in order. At each effect of a claim that is no
    /// request, the host was told the store's view revision before.
    fn starts(&mut self, trouble: Option<Trouble>) -> Vec<String> {
        self.remount();
        self.statuses.clear();
        self.announced.clear();
        let mounted = self.view_revision();
        self.revisions.push(mounted);
        let ticket = self
            .runtime
            .submit(self.handle, Work::Unlock { store: self.store })
            .unwrap();
        let mut asked: Vec<String> = Vec::new();
        // How much was asked for when the startup became `Ready`.
        let mut ready = None;
        let mut refused_backfill = false;
        let mut rest = Rest::default();
        loop {
            let event = rest.next(&self.runtime, self.handle, self.store);
            match event {
                None => return asked,
                Some(Event::Completed {
                    ticket: answered,
                    completion: Completion::Unlock(UnlockStart::Started),
                }) if answered == ticket => {}
                Some(Event::Sync(status)) => {
                    if status == SyncStatus::Ready && ready.is_none() {
                        ready = Some(asked.len());
                    }
                    self.statuses.push(status);
                }
                Some(Event::Changed { revision, families }) => {
                    self.revisions.push(revision.get());
                    self.announced.push(families);
                }
                Some(Event::Effect { token, effect }) => {
                    let name = told(&effect);
                    if let Some(name) = name.filter(|name| *name != NATIVES) {
                        // What is told after the effect is too late for it.
                        let told = self.revisions.last().copied();
                        assert_eq!(told, Some(self.view_revision_in(&mut rest)), "{name}");
                    }
                    if let Some(Trouble::EndsAt(end)) = trouble
                        && name == Some(end)
                    {
                        asked.push(end.to_owned());
                        return asked;
                    }
                    let key_read = matches!(&effect, Effect::Http(request)
                        if request.method == Method::Get
                            && request.path.starts_with("/keys/v1/profiles/"));
                    let mut refused = matches!(trouble, Some(Trouble::RefusesClaimKey))
                        && asked.last().is_some_and(|last| last == COMPARE)
                        && key_read;
                    // The backfill's list is the first thing that a ready
                    // startup asks for, and its read follows that answer.
                    if matches!(trouble, Some(Trouble::RefusesBackfillKey))
                        && !refused_backfill
                        && ready.is_some_and(|ready| asked.len() > ready)
                        && key_read
                    {
                        refused_backfill = true;
                        refused = true;
                    }
                    if let Some(Trouble::BeforeReplace(change)) = trouble
                        && matches!(&effect, Effect::Http(request)
                            if request.method == Method::Patch)
                    {
                        change(self);
                    }
                    if refused {
                        asked.push(PROFILE_KEY.to_owned());
                        self.answer(token, response(401, b""));
                    } else {
                        asked.extend(self.does(token, effect));
                    }
                }
                Some(other) => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn a_profile_that_another_device_added_is_made_on_this_device_at_a_later_startup() {
    let (mut second, mut first) = Host::another_device_added("Work");
    let keys = second.service.profiles.clone();

    // The next startup finds the Profile in its discovery. The host
    // compares its name with the name of the one Profile of the device,
    // which is another; the key of the Profile is read; the host says which
    // names its creation would refuse and makes the native Profile; and the
    // claim is completed against the native Profile list.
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
    assert_eq!(
        second.compared,
        [("Work".to_owned(), vec!["Me".to_owned()])]
    );
    let (candidates, reserved) = second.checked.last().unwrap();
    assert_eq!(candidates.first().map(String::as_str), Some("Work"));
    assert!(reserved.is_empty());
    assert_eq!(second.made.len(), 1);
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
    // The completion is a change of the Profiles.
    assert!(second.announced.contains(&vec![Family::Profiles]));
    // A claim reads the key of its Profile and creates none.
    assert_eq!(second.service.profiles, keys);
    // The Space of the Profile, which an earlier round had brought, has its
    // place now.
    assert_eq!(second.space_names(), ["Default", "Desk"]);

    // What this device makes in the Profile reaches the device that added
    // it.
    second.makes_space_in("Profile 1", "Shelf");
    second.syncs();
    second.hands_over(&mut first);
    first.syncs();
    assert_eq!(first.space_names(), ["Default", "Desk", "Shelf"]);

    // A later startup has nothing to adopt.
    first.hands_over(&mut second);
    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    assert!(claim_of(&asked).is_empty(), "{asked:?}");
    assert_eq!(second.made.len(), 1);
}

#[test]
fn a_profile_of_the_device_with_the_same_name_stands_for_the_profile_of_the_account() {
    let (mut second, _first) = Host::another_device_added("Work");
    // This device has a Profile of its own that the account does not know.
    // Its platform takes its name for the same as the account's.
    assert_eq!(second.adds(71, "work").1, added("Profile 1", "work"));
    let keys = second.service.profiles.clone();

    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    // The Store chose the Profile of the device: nothing is named or made.
    assert_eq!(claim_of(&asked), [COMPARE, PROFILE_KEY, NATIVES]);
    assert_eq!(
        second.compared,
        [("Work".to_owned(), vec!["Me".to_owned(), "work".to_owned()])]
    );
    assert_eq!(second.made.len(), 1);
    // It is the account's Profile now: the registration review that follows
    // registers nothing, and the Space of the account's Profile is a Space
    // of it. The claim keeps its own name, and the round that follows the
    // startup renames it after the account's Profile.
    assert!(
        asked.iter().position(|told| told == RENAME)
            > asked.iter().position(|told| told == COMPARE),
        "{asked:?}"
    );
    assert_eq!(
        second
            .renames
            .iter()
            .map(|(_, profile, name, _)| (profile.as_str(), name.as_str()))
            .collect::<Vec<_>>(),
        [("Profile 1", "Work")]
    );
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
    assert_eq!(second.service.profiles, keys);
    assert_eq!(second.space_names(), ["Default", "Desk"]);
}

#[test]
fn a_profile_of_the_device_with_another_name_does_not_stand_for_the_profile_of_the_account() {
    let (mut second, _first) = Host::another_device_added("Work");
    // This device has a Profile of its own that the account does not know,
    // under another name.
    assert_eq!(second.adds(71, "Play").1, added("Profile 1", "Play"));
    let keys = second.service.profiles.len();

    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    // No name is the same: a native Profile is made for the account's
    // Profile, and the Profile of the device stays what it was.
    assert_eq!(
        second.compared,
        [("Work".to_owned(), vec!["Me".to_owned(), "Play".to_owned()])]
    );
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(
        second.profile_rows(),
        rows(&[
            ("Default", "Me"),
            ("Profile 1", "Play"),
            ("Profile 2", "Work")
        ])
    );
    // The registration review of the same startup then registers the
    // device's own Profile as a new Profile of the account.
    assert_eq!(second.service.profiles.len(), keys + 1);
    assert_eq!(second.space_names(), ["Default", "Desk"]);
}

#[test]
fn a_name_that_the_host_refuses_gives_the_new_profile_the_next_candidate() {
    // The one Profile of this device has the name of the account's new
    // Profile, and it stands for another Profile of the account already.
    // Its host refuses to rename it, so it keeps that name.
    let (mut second, _first) = Host::another_device_added_refusing("Work", "work");
    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    // The host takes the names for the same, and the Store does not choose
    // a Profile that is taken: a native Profile is made. The host's
    // creation refuses the name of a Profile that exists, so the Profile
    // gets the next candidate.
    assert_eq!(
        second.compared,
        [("Work".to_owned(), vec!["work".to_owned()])]
    );
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(
        second
            .natives
            .as_ref()
            .unwrap()
            .iter()
            .map(|native| native.name.as_str())
            .collect::<Vec<_>>(),
        ["work", "Work (2)"]
    );
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "work"), ("Profile 1", "Work (2)")])
    );
    assert_eq!(second.space_names(), ["Default", "Desk"]);
}

#[test]
fn a_creation_whose_answer_never_came_is_asked_about_and_never_made_twice() {
    let (mut second, _first) = Host::another_device_added("Work");
    // The host makes the Profile, and its answer says nothing.
    second.making = Making::MakesInSilence;
    let asked = second.starts(None);
    assert_eq!(asked.last().map(String::as_str), Some(MAKE));
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Resolving));
    assert_eq!(second.made.len(), 1);
    assert_eq!(second.profile_rows(), rows(&[("Default", "Me")]));

    // The next startup asks what became of the creation before its first
    // native list, and again in the discovery, before that list. The Store
    // then takes the Profile that was made for the one of its claim: its
    // key is read anew, nothing is named or made, and the claim completes.
    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    let lists: Vec<usize> = asked
        .iter()
        .enumerate()
        .filter(|(_, name)| *name == NATIVES)
        .map(|(index, _)| index)
        .collect();
    let lookups: Vec<usize> = asked
        .iter()
        .enumerate()
        .filter(|(_, name)| *name == LOOKUP)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(lookups.len(), 2, "{asked:?}");
    assert!(lookups[0] < lists[0], "{asked:?}");
    assert!(lists[0] < lookups[1] && lookups[1] < lists[1], "{asked:?}");
    assert_eq!(claim_of(&asked), [COMPARE, PROFILE_KEY, NATIVES]);
    assert_eq!(second.made.len(), 1);
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
    assert_eq!(second.space_names(), ["Default", "Desk"]);
}

#[test]
fn a_host_that_makes_no_profile_ends_the_claim_and_a_later_startup_claims_anew() {
    let (mut second, _first) = Host::another_device_added("Work");
    // The host refuses for good.
    second.making = Making::Refuses;
    let asked = second.starts(None);
    // The answer ends the claim, and the pass goes on to `Ready` without
    // the Profile: the native list that follows is the one of the
    // registration review.
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert!(second.made.is_empty());
    assert_eq!(second.sealed.len(), 1);
    assert_eq!(second.profile_rows(), rows(&[("Default", "Me")]));
    let refused = second.sealed.clone();

    // The claim is over. The next startup claims the Profile anew, under
    // another creation, and the host makes the Profile.
    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    assert!(!asked.contains(&LOOKUP.to_owned()), "{asked:?}");
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(second.made.len(), 1);
    assert!(second.made.keys().all(|made| !refused.contains(made)));
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
}

#[test]
fn a_creation_that_the_host_never_ran_is_ended_by_the_next_startup() {
    let (mut second, _first) = Host::another_device_added("Work");
    // The host makes nothing, and its answer says nothing.
    second.making = Making::DoesNotSay;
    let asked = second.starts(None);
    assert_eq!(asked.last().map(String::as_str), Some(MAKE));
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Resolving));
    assert!(second.made.is_empty());

    // Asked before the first native list of the next startup, the host
    // says that it made nothing and will make nothing. That ends the claim,
    // and the discovery of the same startup claims the Profile anew.
    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    let list = asked.iter().position(|name| name == NATIVES).unwrap();
    assert_eq!(
        asked
            .iter()
            .enumerate()
            .filter(|(_, name)| *name == LOOKUP)
            .map(|(index, _)| index < list)
            .collect::<Vec<_>>(),
        [true],
        "{asked:?}"
    );
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(second.made.len(), 1);
    assert_eq!(second.sealed.len(), 1);
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
}

#[test]
fn a_claim_that_the_end_of_the_mount_interrupted_goes_on_under_its_operation() {
    let (mut second, _first) = Host::another_device_added("Work");
    // The mount ends when the host is asked for the names: the claim is
    // reserved, its key is read, and no creation was sent.
    let asked = second.starts(Some(Trouble::EndsAt(NAMES)));
    assert_eq!(claim_of(&asked), [COMPARE, PROFILE_KEY, NAMES]);

    // The next startup reserves no second claim for the Profile: the Store
    // would refuse one. It goes on with the one that stands.
    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    assert!(!asked.contains(&LOOKUP.to_owned()), "{asked:?}");
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(second.made.len(), 1);
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
}

#[test]
fn a_host_that_cannot_compare_names_leaves_the_profile_for_a_later_startup() {
    let (mut second, _first) = Host::another_device_added("Work");
    second.no_names = true;
    let asked = second.starts(None);
    // Nothing is claimed, and nothing follows in this pass.
    assert_eq!(asked.last().map(String::as_str), Some(COMPARE));
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Resolving));
    assert!(second.made.is_empty());

    second.no_names = false;
    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
}

#[test]
fn a_token_that_the_service_refuses_at_the_key_of_a_claim_ends_the_pass() {
    let (mut second, _first) = Host::another_device_added("Work");
    let asked = second.starts(Some(Trouble::RefusesClaimKey));
    assert_eq!(claim_of(&asked), [COMPARE, PROFILE_KEY]);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::NotSignedIn));
    assert!(second.made.is_empty());

    // The claim stands, and the next startup goes on with it.
    let asked = second.starts(None);
    assert_eq!(second.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(second.made.len(), 1);
}
