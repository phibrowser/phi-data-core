//! The Profile maintenance after `Ready`, through the runtime: a Profile
//! that the core made is registered in the mount that made it, and a Profile
//! that a round brought is adopted between two rounds.
use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

impl Host {
    /// Mounts anew with a clock that only the test moves, and returns it.
    fn remounts_with_clock(&mut self) -> Arc<AtomicU64> {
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
        clock
    }

    /// Does everything that the mount asks for by itself until nothing more
    /// comes, after harmless work that lets the worker look at its timers.
    /// Returns everything that the host was asked for, in order. The first
    /// `lost` reads of a Profile key that the service does not hold get no
    /// answer.
    fn tells(&mut self, mut lost: usize) -> Vec<String> {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Profiles))
            .unwrap();
        let mut asked = Vec::new();
        loop {
            let event = polled(&self.runtime, self.handle, Duration::from_millis(400));
            match event {
                None => return asked,
                Some(Event::Completed {
                    ticket: answered,
                    completion: Completion::Snapshot(_),
                }) if answered == ticket => {}
                // The answer to a request for a round that `rounds` made.
                Some(Event::Completed {
                    completion: Completion::Sync(SyncRequest::Requested),
                    ..
                }) => {}
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { revision, families }) => {
                    self.revisions.push(revision.get());
                    self.announced.push(families);
                }
                Some(Event::Effect { token, effect }) => {
                    let unknown = matches!(&effect, Effect::Http(request)
                    if request.method == Method::Get
                        && request.path.strip_prefix("/keys/v1/profiles/").is_some_and(
                            |id| self.service.profiles.iter().all(|(held, _)| held != id)
                        ));
                    if unknown && lost > 0 {
                        lost -= 1;
                        asked.push(PROFILE_KEY.to_owned());
                        self.answer(token, HttpAnswer::NoResponse);
                    } else {
                        asked.extend(self.does(token, effect));
                    }
                }
                Some(other) => panic!("{other:?}"),
            }
        }
    }

    /// Asks for a round and does what follows, as `tells` does.
    fn rounds(&mut self) -> Vec<String> {
        self.runtime
            .submit(
                self.handle,
                Work::Sync {
                    store: self.store,
                    demand: SyncDemand::User,
                },
            )
            .unwrap();
        self.tells(0)
    }
}

impl Host {
    /// A paired device and a second device that joined and paired with it;
    /// both unlocked and synced, and the second one is mounted with a clock
    /// that only the test moves. The first device then made the Profile
    /// `Profile 1` with this name, which its maintenance registered, made
    /// the Space `Desk` in it, and published both. Returns the second
    /// device, which holds the services, its clock and the first device. The
    /// default Profiles of both devices have the name `Me`.
    fn another_device_added_meanwhile(name: &str) -> (Self, Arc<AtomicU64>, Self) {
        let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
        first.unlocks();
        let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
        second.views();
        assert_eq!(second.pairs(None).1, Pairing::Paired);
        second.unlocks();
        let clock = second.remounts_with_clock();
        second.unlocks();
        second.statuses.clear();
        second.hands_over(&mut first);
        assert_eq!(first.adds(70, name).1, added("Profile 1", name));
        first.tells(0);
        first.makes_space_in("Profile 1", "Desk");
        let round = first.rounds();
        assert!(round.contains(&"commit Space 1".to_owned()), "{round:?}");
        first.hands_over(&mut second);
        (second, clock, first)
    }
}

/// Where `name` was asked for first.
fn first_of(asked: &[String], name: &str) -> usize {
    asked
        .iter()
        .position(|asked| asked == name)
        .unwrap_or_else(|| panic!("{name} in {asked:?}"))
}

#[test]
fn a_profile_that_the_core_made_is_registered_in_the_mount_that_made_it() {
    let (mut host, code) = Host::paired();
    host.unlocks();
    let keys = host.service.profiles.len();
    host.statuses.clear();
    assert_eq!(host.adds(70, "Work").1, added("Profile 1", "Work"));

    // The Profile has no Profile of the account. The maintenance runs a
    // pass at once, without a round and without a request of the host: the
    // key of the new Profile is read, created and read again, and the
    // registration is completed.
    let asked = host.tells(0);
    assert_eq!(
        around_creates(&asked),
        [PROFILE_KEY, CREATE_PROFILE_KEY, PROFILE_KEY]
    );
    assert_eq!(host.service.profiles.len(), keys + 1);
    // The startup stayed `Ready`, and the round that follows by itself
    // publishes the Profile.
    assert!(host.statuses.is_empty(), "{:?}", host.statuses);
    assert!(
        first_of(&asked, CREATE_PROFILE_KEY) < first_of(&asked, "commit Profile 1"),
        "{asked:?}"
    );

    // Another device of the account is shown the Profile under its name.
    let names = host.account_names(&code);
    assert!(names.contains(&Some("Work".to_owned())), "{names:?}");

    // The next startup has nothing to register.
    let asked = host.starts(None);
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert!(!asked.contains(&CREATE_PROFILE_KEY.to_owned()), "{asked:?}");
    assert_eq!(host.service.profiles.len(), keys + 1);
}

#[test]
fn a_registration_that_fails_is_tried_again_when_the_maintenances_timer_is_due() {
    let (mut host, _code) = Host::paired();
    host.unlocks();
    let clock = host.remounts_with_clock();
    host.unlocks();
    let keys = host.service.profiles.len();
    assert_eq!(host.adds(70, "Work").1, added("Profile 1", "Work"));

    // The read of the new Profile's key has no answer: nothing is created,
    // and the review rests.
    let asked = host.tells(1);
    assert!(!asked.contains(&CREATE_PROFILE_KEY.to_owned()), "{asked:?}");
    assert_eq!(host.service.profiles.len(), keys);

    // The Store ends the review after two minutes, and the pass has failed.
    clock.fetch_add(119_999, Ordering::SeqCst);
    assert!(host.tells(0).is_empty());
    clock.fetch_add(1, Ordering::SeqCst);
    let asked = host.tells(0);
    assert!(!asked.contains(&CREATE_PROFILE_KEY.to_owned()), "{asked:?}");

    // The maintenance waits five seconds before its next pass, which
    // registers the Profile under the registration that was reserved; the
    // rounds go on after it.
    clock.fetch_add(4_999, Ordering::SeqCst);
    let asked = host.tells(0);
    assert!(!asked.contains(&CREATE_PROFILE_KEY.to_owned()), "{asked:?}");
    clock.fetch_add(1, Ordering::SeqCst);
    let asked = host.tells(0);
    assert_eq!(
        around_creates(&asked),
        [PROFILE_KEY, CREATE_PROFILE_KEY, PROFILE_KEY]
    );
    assert_eq!(host.service.profiles.len(), keys + 1);
    assert!(asked.contains(&"commit Profile 1".to_owned()), "{asked:?}");
}

#[test]
fn a_profile_that_a_round_brought_is_adopted_between_two_rounds() {
    let (mut second, clock, mut first) = Host::another_device_added_meanwhile("Work");

    // A round brings the Profile of the account. A pass ran with the
    // startup less than thirty seconds ago, so the maintenance runs none.
    let asked = second.rounds();
    assert!(asked.contains(&"pull".to_owned()), "{asked:?}");
    assert!(claim_of(&asked).is_empty(), "{asked:?}");
    clock.fetch_add(29_999, Ordering::SeqCst);
    let asked = second.rounds();
    assert!(claim_of(&asked).is_empty(), "{asked:?}");
    assert_eq!(second.profile_rows(), rows(&[("Default", "Me")]));

    // Thirty seconds after that pass, the end of a round asks the
    // maintenance for another: the Profile is adopted as a startup adopts
    // it, after the round and without a new startup.
    // ABI 1.39: before the adoption the new native Profile has no passphrase.
    let (answer, secret) =
        chromium_passphrase(&second.runtime, second.handle, second.store, "Profile 1");
    assert_eq!(answer, crate::ChromiumPassphrase::Unmapped);
    assert_eq!(secret, None);
    keys_notices();
    clock.fetch_add(1, Ordering::SeqCst);
    let asked = second.rounds();
    assert!(
        first_of(&asked, "pull") < first_of(&asked, COMPARE),
        "{asked:?}"
    );
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(second.made.len(), 1);
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
    assert!(second.statuses.is_empty(), "{:?}", second.statuses);
    // ABI 1.39: the adoption is told, and the adopted Profile's passphrase
    // is handed out: 64 lowercase hexadecimal characters.
    assert!(keys_notices() > 0);
    let (answer, secret) =
        chromium_passphrase(&second.runtime, second.handle, second.store, "Profile 1");
    assert!(
        matches!(answer, crate::ChromiumPassphrase::Ready { .. }),
        "{answer:?}"
    );
    let secret = secret.unwrap();
    assert_eq!(secret.len(), 64);
    assert!(
        secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    // The completed claim told the Store's scheduler of the change: after
    // its window a round follows by itself, and the Space of the Profile
    // has its place. What this device makes in the Profile reaches the
    // first device.
    assert_eq!(second.space_names(), ["Default"]);
    clock.fetch_add(250, Ordering::SeqCst);
    let asked = second.tells(0);
    assert!(asked.contains(&"pull".to_owned()), "{asked:?}");
    assert_eq!(second.space_names(), ["Default", "Desk"]);
    second.makes_space_in("Profile 1", "Shelf");
    second.rounds();
    second.hands_over(&mut first);
    first.rounds();
    assert_eq!(first.space_names(), ["Default", "Desk", "Shelf"]);

    // No later round asks for a pass: the account has no Profile that this
    // device does not have.
    first.hands_over(&mut second);
    clock.fetch_add(60_000, Ordering::SeqCst);
    let asked = second.rounds();
    assert!(!asked.contains(&PROFILES.to_owned()), "{asked:?}");
}

impl Host {
    /// Answers the open of the invalidation stream that this device's
    /// startup asked for, as the service does: the head of an event stream
    /// and `ready`. Returns the stream's token.
    fn streams_ready(&mut self) -> EffectToken {
        let token = stream_events()
            .into_iter()
            .filter_map(|event| match event {
                StreamEvent::Opened(token, _) => Some(token),
                StreamEvent::Closed(_) => None,
            })
            .next_back()
            .expect("an open of the stream");
        self.runtime
            .complete_effect(
                self.handle,
                token,
                EffectResult::StreamOpened(Some(crate::StreamHead {
                    status: 200,
                    content_type: vec!["text/event-stream".into()],
                    date: Vec::new(),
                    retry_after: Vec::new(),
                })),
            )
            .unwrap();
        self.streamed(token, b"event: ready\ndata: {}\n\n");
        token
    }

    /// Hands bytes of the stream to the core, which takes them.
    fn streamed(&mut self, stream: EffectToken, data: &[u8]) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::StreamBytes {
                    store: self.store,
                    stream,
                    data: data.to_vec(),
                },
            )
            .unwrap();
        loop {
            match polled(&self.runtime, self.handle, WAIT).expect("an answer") {
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => {
                    assert!(
                        matches!(completion, Completion::Stream(crate::StreamDelivery::Taken)),
                        "{completion:?}"
                    );
                    return;
                }
                Event::Sync(status) => self.statuses.push(status),
                Event::Changed { revision, families } => {
                    self.revisions.push(revision.get());
                    self.announced.push(families);
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn a_hint_of_a_profile_that_another_device_just_added_brings_its_adoption() {
    // Two devices of one account; the second has its stream open and ready,
    // and its startup's pass ran more than thirty seconds ago.
    let (mut first, code) = Host::paired_with(&[("Default", "Me")]);
    first.unlocks();
    let mut second = Host::joined(&mut first, &code, &[("Default", "Me")]);
    second.views();
    assert_eq!(second.pairs(None).1, Pairing::Paired);
    second.unlocks();
    let clock = second.remounts_with_clock();
    stream_events();
    second.unlocks();
    second.statuses.clear();
    let stream = second.streams_ready();
    clock.fetch_add(250, Ordering::SeqCst);
    let asked = second.tells(0);
    assert!(asked.contains(&"pull".to_owned()), "{asked:?}");
    clock.fetch_add(30_000, Ordering::SeqCst);
    second.streamed(stream, b": heartbeat\n\n");
    let asked = second.tells(0);
    assert!(asked.is_empty(), "{asked:?}");
    routed();

    // The first device adds the Profile `Work` and publishes a Space in it.
    second.hands_over(&mut first);
    let known: Vec<String> = first
        .service
        .profiles
        .iter()
        .map(|(id, _)| id.clone())
        .collect();
    assert_eq!(first.adds(70, "Work").1, added("Profile 1", "Work"));
    first.tells(0);
    first.makes_space_in("Profile 1", "Desk");
    let round = first.rounds();
    assert!(round.contains(&"commit Space 1".to_owned()), "{round:?}");
    first.hands_over(&mut second);
    let added: Vec<String> = second
        .service
        .profiles
        .iter()
        .map(|(id, _)| id.clone())
        .filter(|id| !known.contains(id))
        .collect();
    let [profile] = added.as_slice() else {
        panic!("{added:?}")
    };
    // What the first device's host was told is not this device's.
    routed();

    // The first commit of Chromium's data of that Profile reaches the second
    // device as a hint of its namespace, and nothing else. After the Store's
    // window a round pulls the Profile, and its end has the maintenance
    // adopt it at once: no poll came, and the host asked for nothing.
    let hint = format!(
        "event: invalidate\ndata: {{\"namespace\":\"chromium:{profile}\",\"data_types\":[32904],\"source_client_id\":\"first-device\"}}\n\n"
    );
    second.streamed(stream, hint.as_bytes());
    clock.fetch_add(250, Ordering::SeqCst);
    let asked = second.tells(0);
    assert!(
        first_of(&asked, "pull") < first_of(&asked, COMPARE),
        "{asked:?}"
    );
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
    // The host also passes the hint on to Chromium.
    assert_eq!(
        routed(),
        [crate::ChromiumInvalidation::Profiles(vec![
            crate::ProfileInvalidation {
                profile: profile.clone(),
                data_types: vec![32904],
                excluding_client: "first-device".into(),
            }
        ])]
    );
}

#[test]
fn the_round_after_a_completed_pass_of_the_maintenance_sweeps() {
    let (mut second, clock, _first) = Host::another_device_added_meanwhile("Work");
    // A round brings the Profile, and a pass of the maintenance adopts it.
    clock.fetch_add(30_000, Ordering::SeqCst);
    let asked = second.rounds();
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    // The round that follows sweeps: six commits that removed nothing, of
    // which the host is told the revision and no family. Its pull lands the
    // Spaces of the adopted Profile, which it names; with precise
    // announcements a step that changes nothing names no family, so the
    // sweeps are seen in how far the view moved: the pull's one commit and
    // the six of the sweeps.
    let before = second.view_revision();
    second.revisions.clear();
    second.announced.clear();
    clock.fetch_add(250, Ordering::SeqCst);
    let asked = second.tells(0);
    assert!(asked.contains(&"pull".to_owned()), "{asked:?}");
    // The sweeps work without a word until their end, which can come after
    // the quiet that `tells` waits for.
    for _ in 0..50 {
        if second.revisions.last() == Some(&(before + 7)) {
            break;
        }
        second.tells(0);
    }
    assert_eq!(second.revisions.last(), Some(&(before + 7)));
    assert_eq!(second.announced.last(), Some(&Vec::new()));
    assert_eq!(second.view_revision(), before + 7);
    // The next round does not sweep: its pull is its one commit.
    second.revisions.clear();
    second.announced.clear();
    clock.fetch_add(60_000, Ordering::SeqCst);
    let asked = second.rounds();
    assert!(asked.contains(&"pull".to_owned()), "{asked:?}");
    assert_eq!(second.view_revision(), before + 8);
    assert!(
        second.announced.iter().all(Vec::is_empty),
        "{:?} {:?}",
        second.revisions,
        second.announced
    );
}

#[test]
fn a_creation_whose_answer_never_came_is_asked_about_before_a_pass_between_two_rounds() {
    let (mut second, clock, _first) = Host::another_device_added_meanwhile("Work");
    // The host makes the Profile, and its answer says nothing: the review
    // rests, and the Store ends it after two minutes.
    second.making = Making::MakesInSilence;
    clock.fetch_add(30_000, Ordering::SeqCst);
    let asked = second.rounds();
    assert_eq!(asked.last().map(String::as_str), Some(MAKE));
    assert_eq!(second.made.len(), 1);
    clock.fetch_add(120_000, Ordering::SeqCst);
    second.tells(0);
    assert_eq!(second.profile_rows(), rows(&[("Default", "Me")]));

    // The end of the next round asks for a pass. Before it begins the host
    // is asked what became of the creation, and again before the native
    // list of the discovery; nothing is named or made, and the claim
    // completes.
    let asked = second.rounds();
    let lookups: Vec<usize> = asked
        .iter()
        .enumerate()
        .filter(|(_, name)| *name == LOOKUP)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(lookups.len(), 2, "{asked:?}");
    assert_eq!(claim_of(&asked), [COMPARE, PROFILE_KEY, NATIVES]);
    assert!(lookups[1] < first_of(&asked, COMPARE), "{asked:?}");
    assert_eq!(second.made.len(), 1);
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
}

#[test]
fn a_profile_that_the_first_round_after_a_start_brought_is_adopted_without_another_round() {
    let (mut second, clock, _first) = Host::another_device_added_meanwhile("Work");

    // The first round after the start brings the Profile of the account,
    // less than thirty seconds after the startup's own pass: the Store runs
    // no pass for it.
    let asked = second.rounds();
    assert!(asked.contains(&"pull".to_owned()), "{asked:?}");
    assert!(claim_of(&asked).is_empty(), "{asked:?}");

    // No further round comes. When the thirty seconds are over the driver
    // asks again, and the Profile is adopted without a round and without a
    // request of the host.
    clock.fetch_add(29_999, Ordering::SeqCst);
    let asked = second.tells(0);
    assert!(asked.is_empty(), "{asked:?}");
    clock.fetch_add(1, Ordering::SeqCst);
    let asked = second.tells(0);
    assert!(!asked.contains(&"pull".to_owned()), "{asked:?}");
    assert_eq!(
        claim_of(&asked),
        [COMPARE, PROFILE_KEY, NAMES, MAKE, NATIVES]
    );
    assert_eq!(
        second.profile_rows(),
        rows(&[("Default", "Me"), ("Profile 1", "Work")])
    );
    assert!(second.statuses.is_empty(), "{:?}", second.statuses);

    // Nothing is asked again: the account has no Profile that this device
    // does not have.
    clock.fetch_add(60_000, Ordering::SeqCst);
    let asked = second.tells(0);
    assert!(!asked.contains(&PROFILES.to_owned()), "{asked:?}");
}

#[test]
fn a_profile_that_cannot_be_made_is_asked_about_once_more_and_then_waits_for_a_round() {
    let (mut second, clock, _first) = Host::another_device_added_meanwhile("Work");
    second.making = Making::Refuses;

    // The first round after the start brings the Profile; the ask that the
    // Store declined is made again thirty seconds later, and the host
    // refuses to make the Profile.
    let asked = second.rounds();
    assert!(claim_of(&asked).is_empty(), "{asked:?}");
    clock.fetch_add(30_000, Ordering::SeqCst);
    let asked = second.tells(0);
    assert_eq!(
        asked.iter().filter(|name| *name == MAKE).count(),
        1,
        "{asked:?}"
    );
    assert_eq!(second.profile_rows(), rows(&[("Default", "Me")]));

    // The driver does not ask by itself again: a later pass comes only
    // after a round, here the Store's own poll, whose end asks as before.
    for _ in 0..8 {
        clock.fetch_add(15_000, Ordering::SeqCst);
        let asked = second.tells(0);
        if asked.contains(&COMPARE.to_owned()) {
            assert!(
                first_of(&asked, "pull") < first_of(&asked, COMPARE),
                "{asked:?}"
            );
        }
    }
}
