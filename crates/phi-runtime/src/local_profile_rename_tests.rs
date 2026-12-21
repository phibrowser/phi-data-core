//! The user's rename of a Profile through the runtime: the host observes
//! the native Profile, checks the name and renames it bound to its physical
//! Profile, and the store holds the new name. A rename that is not finished
//! is taken forward by the lane of the mount, after a mount and when a round
//! starts.
use super::*;
use crate::LocalProfileRename;
use phi_store::data::profile_rename;

#[path = "native_profiles_steps_tests.rs"]
mod native_profiles_steps;

fn renamed(name: &str) -> LocalProfileRename {
    LocalProfileRename::Renamed { name: name.into() }
}

impl Host {
    fn rename_work(&mut self, byte: u8, profile: &str, name: &str) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::RenameLocalProfile {
                    operation: operation(byte),
                    store: self.store,
                    profile: local(profile),
                    name: name.into(),
                },
            )
            .unwrap()
    }

    /// Renames a Profile and does everything that the work asks for.
    fn renames_own(
        &mut self,
        byte: u8,
        profile: &str,
        name: &str,
    ) -> (Vec<String>, LocalProfileRename) {
        let ticket = self.rename_work(byte, profile, name);
        match self.runs(ticket) {
            (asked, Completion::LocalProfileRename(rename)) => (asked, rename),
            (_, other) => panic!("{other:?}"),
        }
    }

    /// The answer to `ticket`, which is the next event.
    fn rename_answer(&mut self, ticket: Ticket) -> Completion {
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion,
            } if answered == ticket => completion,
            other => panic!("{other:?}"),
        }
    }

    /// The next event is the rename of a native Profile, which the host
    /// runs and does not answer. Returns its token.
    fn holds_rename(&mut self) -> EffectToken {
        match self.event() {
            Event::Effect {
                token,
                effect:
                    Effect::RenameProfile {
                        operation,
                        profile,
                        name,
                        lookup: false,
                        incarnation,
                    },
            } => {
                assert!(incarnation.is_some());
                self.renames_profile(operation, &profile, &name);
                self.renames.push((operation, profile, name, false));
                self.bound.push(incarnation);
                token
            }
            other => panic!("{other:?}"),
        }
    }

    /// Closes the mount and mounts the account again with a clock that only
    /// the test moves. Returns the clock and what no poll had taken.
    fn remounts_clocked(&mut self) -> (Arc<AtomicU64>, Vec<Event>) {
        let closed = close(&self.runtime, self.handle);
        assert_eq!(closed.report, CloseReport::Clean);
        let clock = Arc::new(AtomicU64::new(0));
        let mut config = self.account.config();
        config.probe.clock = Some(clock.clone());
        self.handle = self.runtime.open(config).unwrap();
        self.store = match next(&self.runtime, self.handle) {
            Event::Mount(MountStatus::Ready { store, .. }) => store,
            other => panic!("{other:?}"),
        };
        self.revisions.clear();
        (clock, closed.undelivered)
    }

    /// Wakes the worker with a work that asks nothing, without taking
    /// anything that the core says. Returns the work's ticket.
    fn wakes_unpolled(&mut self, byte: u8) -> Ticket {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Receipt(operation(byte)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        ticket
    }

    /// Takes what the core says until nothing more comes: only the
    /// announcement of a change of the Profiles may arrive.
    fn calms(&mut self) {
        while let Some(event) = polled(&self.runtime, self.handle, Duration::from_millis(200)) {
            match event {
                Event::Changed { revision, families } if families == [Family::Profiles] => {
                    self.revisions.push(revision.get());
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// The incarnation that the host keeps for a native Profile.
    fn incarnation(&mut self, profile: &str) -> [u8; 32] {
        self.incarnation_of(&local(profile))
    }
}

/// Writes a prepared rename into the closed store, as a mount that ended
/// between the record and its dispatch leaves it: the Store's own check
/// with a complete observation of the host's Profiles.
fn prepared_in_store(host: &mut Host, byte: u8, name: &str) {
    let incarnation = host.incarnation("Default");
    let natives = host.natives.clone().unwrap();
    let mut lock = AccountLock::acquire(&host.account.directory).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    let mut store = Store::open(&mut control, &host.account.directory.join("data.sqlite")).unwrap();
    let profile_rename::Start::Check(check) = store
        .begin_profile_rename(
            store.token(),
            operation(byte),
            local("Default"),
            name.into(),
        )
        .unwrap()
    else {
        panic!("a new check")
    };
    let observation = profile_rename::Observation {
        local: local("Default"),
        guid: check.guid().to_owned(),
        incarnation,
        native: natives
            .into_iter()
            .map(|native| data::pairing_review::NativeProfile {
                id: native.id,
                name: native.name,
                device_only: false,
            })
            .collect(),
        unavailable: false,
    };
    let known = store
        .finish_profile_rename_check(check, Some(observation))
        .unwrap()
        .unwrap();
    assert_eq!(known.stage, profile_rename::Stage::Prepared);
}

#[test]
fn a_profile_is_renamed_at_the_users_request_and_the_store_holds_its_name() {
    let mut host = Host::new();
    let person = ("Default".to_owned(), Some("Person 1".to_owned()));
    assert_eq!(host.profile_rows(), std::slice::from_ref(&person));

    // The host observes the Profile, says whether it would refuse the name
    // for it, and renames it bound to the physical Profile that it
    // observed. The name is the one that the Store trims.
    let revisions = host.revisions.len();
    let announced = host.announced.len();
    let (asked, answer) = host.renames_own(50, "Default", "  Work  ");
    assert_eq!(asked, [OBSERVE_PROFILE, NAMES, RENAME]);
    assert_eq!(answer, renamed("Work"));
    assert_eq!(
        host.checked.last().unwrap(),
        &(vec!["Work".to_owned()], Vec::new())
    );
    assert_eq!(host.excluded, [local("Default")]);
    let incarnation = host.incarnation("Default");
    assert_eq!(host.bound, [Some(incarnation)]);
    assert_eq!(
        host.asked_renames(),
        [("Default".to_owned(), "Work".to_owned(), false)]
    );
    assert_eq!(host.profile_rows(), rows(&[("Default", "Work")]));
    // Each step that wrote was announced as a change of the Profiles, and
    // the host knows the revision that its next command is checked against.
    assert!(host.revisions.len() > revisions);
    assert!(
        host.announced[announced..]
            .iter()
            .all(|families| families == &[Family::Profiles]),
        "{:?}",
        host.announced
    );
    assert!(host.revision_is_current());

    // The same operation again answers from the record and asks nothing.
    // Another name, another Profile, or the operation of other work is
    // another work.
    assert_eq!(
        host.renames_own(50, "Default", "Work"),
        (Vec::new(), renamed("Work"))
    );
    for (byte, profile, name) in [(50, "Default", "Play"), (1, "Default", "Play")] {
        assert_eq!(
            host.renames_own(byte, profile, name),
            (Vec::new(), LocalProfileRename::OperationReused)
        );
    }

    // The name that the Profile has already changes nothing, and the host
    // renames nothing.
    assert_eq!(
        host.renames_own(51, "Default", "Work"),
        (
            vec![OBSERVE_PROFILE.to_owned(), NAMES.to_owned()],
            LocalProfileRename::Unchanged
        )
    );
    assert_eq!(host.renames.len(), 1);

    // A name that the host would refuse for the Profile, and a host that
    // cannot say, rename nothing and write nothing.
    assert_eq!(
        host.adds(40, "Play").1,
        ProfileAddition::Added {
            local: local("Profile 1"),
            name: "Play".into(),
        }
    );
    let before = host.revisions.last().copied();
    assert_eq!(
        host.renames_own(52, "Default", "play"),
        (
            vec![OBSERVE_PROFILE.to_owned(), NAMES.to_owned()],
            LocalProfileRename::NameTaken
        )
    );
    host.no_names = true;
    assert_eq!(
        host.renames_own(52, "Default", "Home"),
        (
            vec![OBSERVE_PROFILE.to_owned(), NAMES.to_owned()],
            LocalProfileRename::Unavailable
        )
    );
    host.no_names = false;
    assert_eq!(host.revisions.last().copied(), before);
    assert_eq!(host.renames.len(), 1);

    // A Profile that the host says is gone is renamed neither: the host
    // kept its incarnation.
    host.incarnation("Profile 1");
    host.loses(40);
    assert_eq!(
        host.renames_own(53, "Profile 1", "Desk"),
        (vec![OBSERVE_PROFILE.to_owned()], LocalProfileRename::Gone)
    );
    assert_eq!(host.revisions.last().copied(), before);

    // A Profile that the store does not hold. Old (M5 before ABI 1.36):
    // `StaleSession` before any effect. New (slice K3, A): the rename follows
    // the device's list first, and a Profile that it does not hold is gone.
    assert_eq!(
        host.renames_own(55, "Profile 9", "Desk"),
        (vec![NATIVES.to_owned()], LocalProfileRename::Gone)
    );

    // A name that is empty once it is trimmed, and another store.
    for (work, error) in [
        (
            Work::RenameLocalProfile {
                operation: operation(54),
                store: host.store,
                profile: local("Default"),
                name: "   ".into(),
            },
            data::Error::InvalidData,
        ),
        (
            Work::RenameLocalProfile {
                operation: operation(54),
                store: StoreId::from_bytes([7; 16]),
                profile: local("Default"),
                name: "Desk".into(),
            },
            data::Error::StaleSession,
        ),
    ] {
        let ticket = host.runtime.submit(host.handle, work).unwrap();
        match host.rename_answer(ticket) {
            Completion::Failed(failed) => assert_eq!(failed, error),
            other => panic!("{other:?}"),
        }
    }
    host.quiet();

    // A later mount holds the name, asks the host nothing, and the
    // operation still answers.
    host.remount();
    assert_eq!(
        host.profile_rows(),
        rows(&[("Default", "Work"), ("Profile 1", "Play")])
    );
    host.quiet();
    assert_eq!(
        host.renames_own(50, "Default", "Work"),
        (Vec::new(), renamed("Work"))
    );
}

#[test]
fn a_profile_made_again_under_its_id_before_the_dispatch_is_not_renamed() {
    let mut host = Host::new();
    let ticket = host.rename_work(60, "Default", "Home");
    host.does_next(OBSERVE_PROFILE);
    host.does_next(NAMES);
    let observed = host.incarnation("Default");
    // Between the check and the dispatch the native Profile is deleted and
    // made again under the same ID: it is another physical Profile.
    let made_again = [0x99; 32];
    host.incarnations.insert(local("Default"), made_again);
    host.does_next(RENAME);
    assert_eq!(host.bound, [Some(observed)]);
    match host.rename_answer(ticket) {
        Completion::LocalProfileRename(answer) => {
            assert_eq!(answer, LocalProfileRename::NotRenamed);
        }
        other => panic!("{other:?}"),
    }
    // The host renamed nothing, and the store recorded no rename against
    // the physical Profile that it observed: the record is refused, and the
    // operation answers so without asking again.
    assert_eq!(host.native_names(), ["Person 1"]);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    assert_eq!(
        host.renames_own(60, "Default", "Home"),
        (Vec::new(), LocalProfileRename::NotRenamed)
    );
    // The Profile under that ID is another physical Profile now: the
    // Store does not take an observation of it for the model that it
    // bound to the first one, and nothing is dispatched.
    let ticket = host.rename_work(61, "Default", "Home");
    host.does_next(OBSERVE_PROFILE);
    host.does_next(NAMES);
    match host.rename_answer(ticket) {
        Completion::Failed(error) => assert_eq!(error, data::Error::InvalidData),
        Completion::LocalProfileRename(answer) => panic!("{answer:?}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(host.renames.len(), 1);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
}

#[test]
fn a_rename_without_an_answer_is_settled_by_the_lane_after_the_next_mount() {
    let mut host = Host::new();
    host.renaming = Renaming::RenamesInSilence;
    assert_eq!(
        host.renames_own(62, "Default", "Home"),
        (
            vec![
                OBSERVE_PROFILE.to_owned(),
                NAMES.to_owned(),
                RENAME.to_owned()
            ],
            LocalProfileRename::Unresolved
        )
    );
    // The host renamed the Profile; the store does not know it yet, and the
    // record of the dispatch was announced.
    assert_eq!(host.native_names(), ["Home"]);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    assert!(host.revision_is_current());
    // Another rename of the Profile waits for this one, and nothing is
    // asked of the host in this mount.
    assert_eq!(
        host.renames_own(63, "Default", "Desk"),
        (Vec::new(), LocalProfileRename::NotNow)
    );
    host.quiet();
    host.renaming = Renaming::Renames;

    // The next mount looks the rename up by itself, bound to the physical
    // Profile, and the store takes the host's record.
    host.remount();
    host.does_next(LOOK_UP_RENAME);
    let incarnation = host.incarnation("Default");
    assert_eq!(host.bound, [Some(incarnation), Some(incarnation)]);
    assert_eq!(host.renames[1].0, host.renames[0].0);
    host.calms();
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
    assert_eq!(host.renames.len(), 2);
    // The host's operation answers from the store's record.
    assert_eq!(
        host.renames_own(62, "Default", "Home"),
        (Vec::new(), renamed("Home"))
    );
    // A mount after that has nothing to take forward.
    host.remount();
    host.quiet();
}

#[test]
fn a_mount_that_closes_leaves_a_dispatched_rename_to_the_next_one() {
    let mut host = Host::new();
    let ticket = host.rename_work(64, "Default", "Home");
    host.does_next(OBSERVE_PROFILE);
    host.does_next(NAMES);
    // The host renames the Profile and the mount closes before it
    // answered: the work cannot say what the rename did.
    let held = host.holds_rename();
    let undelivered = host.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket: answered,
                completion: Completion::LocalProfileRename(LocalProfileRename::Unresolved),
            } if *answered == ticket
        )),
        "{undelivered:?}"
    );
    // The new mount looks it up; the answer to the old effect names
    // nothing.
    host.does_next(LOOK_UP_RENAME);
    host.calms();
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
    let late = EffectResult::ProfileRenamed(ProfileRename::Renamed {
        profile: local("Default"),
        name: "Home".into(),
    });
    assert!(
        host.runtime
            .complete_effect(host.handle, held, late)
            .is_err()
    );
}

#[test]
fn a_prepared_rename_that_a_mount_left_is_checked_afresh_and_dispatched_once() {
    let mut host = Host::new();
    // A mount checks the rename, records it and ends before its dispatch.
    let closed = close(&host.runtime, host.handle);
    assert_eq!(closed.report, CloseReport::Clean);
    prepared_in_store(&mut host, 65, "Home");
    host.handle = host.runtime.open(host.account.config()).unwrap();
    host.store = match next(&host.runtime, host.handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    host.revisions.clear();
    // The lane checks it afresh against the same physical Profile and
    // dispatches it bound to that Profile; the Store has no cancel for it.
    host.does_next(OBSERVE_PROFILE);
    host.does_next(NAMES);
    host.does_next(RENAME);
    host.calms();
    let incarnation = host.incarnation("Default");
    assert_eq!(host.bound, [Some(incarnation)]);
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
    // The host's work with that operation, and with an untrimmed name,
    // answers from the record; one with another name is another work.
    assert_eq!(
        host.renames_own(65, "Default", "Home"),
        (Vec::new(), renamed("Home"))
    );
    assert_eq!(
        host.renames_own(65, "Default", " Home "),
        (Vec::new(), renamed("Home"))
    );
    assert_eq!(
        host.renames_own(65, "Default", "Desk"),
        (Vec::new(), LocalProfileRename::OperationReused)
    );
    assert_eq!(host.renames.len(), 1);
}

#[test]
fn a_work_with_the_operation_in_flight_joins_it_and_others_wait() {
    let mut host = Host::new();
    host.renaming = Renaming::RenamesInSilence;
    assert_eq!(
        host.renames_own(66, "Default", "Home").1,
        LocalProfileRename::Unresolved
    );
    host.renaming = Renaming::Renames;
    // The work asks what the rename did. While its lookup waits for the
    // host, the same operation joins it, the same operation for another
    // Profile is refused at once, and a rename of another operation waits.
    let first = host.rename_work(66, "Default", "Home");
    let lookup = match host.event() {
        Event::Effect {
            token,
            effect: effect @ Effect::RenameProfile { lookup: true, .. },
        } => (token, effect),
        other => panic!("{other:?}"),
    };
    let joined = host.rename_work(66, "Default", "Home");
    let other_profile = host.rename_work(66, "Profile 9", "Home");
    match host.rename_answer(other_profile) {
        Completion::LocalProfileRename(answer) => {
            assert_eq!(answer, LocalProfileRename::OperationReused);
        }
        other => panic!("{other:?}"),
    }
    // A work of the operation with the name as the user typed it is
    // answered against the store's record once the lookup ended.
    let untrimmed = host.rename_work(66, "Default", " Home ");
    let waiting = host.rename_work(67, "Default", "Desk");
    host.quiet();
    assert_eq!(
        host.does(lookup.0, lookup.1).as_deref(),
        Some(LOOK_UP_RENAME)
    );
    // The works of the operation get its answer, and ask nothing more;
    // then the other rename runs.
    for ticket in [first, joined, untrimmed] {
        match host.rename_answer(ticket) {
            Completion::LocalProfileRename(answer) => assert_eq!(answer, renamed("Home")),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(host.renames.len(), 2);
    let (asked, completion) = host.runs(waiting);
    assert_eq!(asked, [OBSERVE_PROFILE, NAMES, RENAME]);
    assert!(matches!(
        completion,
        Completion::LocalProfileRename(LocalProfileRename::Renamed { .. })
    ));
    assert_eq!(host.profile_rows(), rows(&[("Default", "Desk")]));
}

#[test]
fn a_host_that_does_not_poll_gets_no_more_than_one_effect_of_the_lane() {
    let mut host = Host::new();
    host.renaming = Renaming::RenamesInSilence;
    assert_eq!(
        host.renames_own(68, "Default", "Home").1,
        LocalProfileRename::Unresolved
    );
    host.renaming = Renaming::Renames;
    // The next mount hands the lookup to the host, which does not poll.
    // After two minutes the lane gives it up, and it leaves the queue; the
    // time that passes after that adds nothing.
    let (clock, _) = host.remounts_clocked();
    let mut tickets = Vec::new();
    for byte in 0..4u8 {
        clock.fetch_add(60_000, Ordering::SeqCst);
        tickets.push(host.wakes_unpolled(200 + byte));
    }
    let mut events = Vec::new();
    while let Some(event) = polled(&host.runtime, host.handle, Duration::from_millis(200)) {
        events.push(event);
    }
    assert!(
        events.iter().all(|event| matches!(
            event,
            Event::Completed {
                completion: Completion::Receipt(None),
                ..
            }
        )),
        "{events:?}"
    );
    assert_eq!(events.len(), tickets.len());
    assert_eq!(host.profile_rows(), rows(&[("Default", "Person 1")]));
    // The next trigger asks again.
    host.remount();
    host.does_next(LOOK_UP_RENAME);
    host.calms();
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
}

#[test]
fn a_round_takes_an_open_rename_forward_when_it_starts_and_publishes_the_name() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1")]);
    host.unlocks();
    host.renaming = Renaming::RenamesInSilence;
    assert_eq!(
        host.renames_own(69, "Default", "Home").1,
        LocalProfileRename::Unresolved
    );
    host.renaming = Renaming::Renames;
    assert_eq!(account_names(&host, &code), ["Person 1"]);
    // The round's start hands the lookup to the host beside its first
    // effect, before the pull; the rename is settled before anything is
    // published, and the round publishes the name.
    let told = host.round_asks();
    assert_eq!(
        told.iter().filter(|told| *told == LOOK_UP_RENAME).count(),
        1,
        "{told:?}"
    );
    assert!(at(&told, NATIVES) < at(&told, LOOK_UP_RENAME), "{told:?}");
    assert!(at(&told, LOOK_UP_RENAME) < at(&told, "pull"), "{told:?}");
    assert!(publishes_a_profile(&told), "{told:?}");
    assert_eq!(host.profile_rows(), rows(&[("Default", "Home")]));
    assert_eq!(account_names(&host, &code), ["Home"]);
    // The next round has nothing to take forward.
    let told = host.round_asks();
    assert!(!told.contains(&LOOK_UP_RENAME.to_owned()), "{told:?}");
}

#[test]
fn a_rename_on_one_device_reaches_the_native_profile_of_another() {
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    second.hands_over(&mut first);

    // The user renames the Profile on the first device. Nothing reaches the
    // account before the next round, which publishes the name as a local
    // edit.
    let (asked, answer) = first.renames_own(70, "Default", "Home");
    assert_eq!(asked, [OBSERVE_PROFILE, NAMES, RENAME]);
    assert_eq!(answer, renamed("Home"));
    assert_eq!(account_names(&first, &code), ["Me"]);
    let told = first.round_asks();
    assert!(publishes_a_profile(&told), "{told:?}");
    assert_eq!(account_names(&first, &code), ["Home"]);

    // The second device's round pulls the name and asks its host to rename
    // the mapped native Profile with the round's own rename, which names
    // no physical Profile.
    first.hands_over(&mut second);
    let told = second.round_asks();
    assert!(at(&told, "pull") < at(&told, RENAME), "{told:?}");
    assert_eq!(
        second.asked_renames(),
        [("Default".to_owned(), "Home".to_owned(), false)]
    );
    assert_eq!(second.bound, [None]);
    assert_eq!(second.native_names(), ["Home"]);
    assert_eq!(second.profile_rows(), rows(&[("Default", "Home")]));
    // It publishes nothing for the name: it follows the account.
    assert!(!publishes_a_profile(&told), "{told:?}");
}

/// Whether a round asked for the native Profile list up to the answer to
/// `ticket`, which woke the worker, and shortly after it. Every effect is
/// done. The silence after the answer says only that no round started: a
/// round that runs can be silent for longer on a busy machine, so
/// `round_publishes` waits for what a round does.
fn round_started_until(host: &mut Host, ticket: Ticket) -> bool {
    let mut started = false;
    let mut answered = false;
    // A timer that came due with the work is taken at the next turn.
    loop {
        let event = if answered {
            match polled(&host.runtime, host.handle, Duration::from_millis(200)) {
                Some(event) => event,
                None => return started,
            }
        } else {
            next(&host.runtime, host.handle)
        };
        started |= does_of_round(host, ticket, event, &mut answered);
    }
}

/// Does everything that the core asks for until the account's Profiles have
/// `names`, which a round has to publish. Fails when nothing comes for the
/// whole wait of `next`.
fn round_publishes(host: &mut Host, ticket: Ticket, code: &str, names: &[&str]) {
    let mut started = false;
    let mut answered = false;
    while !(started && answered && account_names(host, code) == names) {
        let event = next(&host.runtime, host.handle);
        started |= does_of_round(host, ticket, event, &mut answered);
    }
}

/// Takes one event of a round, or the answer to `ticket`. Returns whether it
/// is the request for the native Profile list, with which a round starts.
fn does_of_round(host: &mut Host, ticket: Ticket, event: Event, answered: &mut bool) -> bool {
    match event {
        Event::Completed {
            ticket: done,
            completion: Completion::Receipt(None),
        } if done == ticket => *answered = true,
        Event::Effect { token, effect } => {
            let started = matches!(effect, Effect::ObserveProfiles);
            host.does(token, effect);
            return started;
        }
        Event::Changed { .. } | Event::Sync(_) => {}
        other => panic!("{other:?}"),
    }
    false
}

#[test]
fn a_rename_asks_for_a_round_as_a_local_edit_does() {
    let (mut host, code) = Host::paired_with(&[("Default", "Person 1")]);
    host.unlocks();
    let clock = host.remounts_on_test_clock();
    assert_eq!(host.renames_own(72, "Default", "Home").1, renamed("Home"));
    // The Store gathers the demand for its window, and then a round starts
    // by itself and publishes the name.
    clock.fetch_add(phi_core::sync::schedule::COALESCE_MS - 1, Ordering::SeqCst);
    let ticket = host.wakes_unpolled(212);
    assert!(!round_started_until(&mut host, ticket));
    assert_eq!(account_names(&host, &code), ["Person 1"]);
    clock.fetch_add(1, Ordering::SeqCst);
    let ticket = host.wakes_unpolled(213);
    round_publishes(&mut host, ticket, &code, &["Home"]);
}
