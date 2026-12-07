//! The registration of a local Profile with the account, through the
//! startup of the runtime: a Profile that the account does not know becomes
//! a Profile of the account in the repair pass, and the startup is `Ready`.
use super::*;

#[path = "profile_claim_tests.rs"]
mod claim;

/// The one answer of a startup that is not the service's.
enum Fault {
    /// The read of the key of a Profile that the service does not hold: the
    /// read of a registration's key before its create.
    NewKeyRead(HttpAnswer),
    /// The create of a Profile key. With `taken` the service takes it first.
    KeyCreate { answer: HttpAnswer, taken: bool },
    /// The host cannot list its Profiles when it is asked the `nth` time.
    /// A startup that registers a Profile asks five times before its rounds:
    /// for the maintenance, for two reviews of the registrations, for the
    /// completion of the registration, and for the review after it.
    List(usize),
    /// The mount ends when the create of a Profile key is asked for.
    EndAtCreate,
    /// No create of a Profile key reaches the service or has an answer.
    NoCreates,
}

/// The requests for Profile keys from the read before the first create to
/// the read after the last one: the key operation of a registration. The
/// reads before and after belong to the review and to the rounds.
fn around_creates(requests: &[String]) -> &[String] {
    let create = |name: &String| name == CREATE_PROFILE_KEY;
    match (
        requests.iter().position(create),
        requests.iter().rposition(create),
    ) {
        (Some(first), Some(last)) => &requests[first - 1..=last + 1],
        _ => &[],
    }
}

impl Host {
    /// A paired device that unlocked and then made a Profile, which the
    /// account does not know. Returns the device, the recovery code and the
    /// number of Profile keys that the account holds.
    fn unregistered() -> (Self, String, usize) {
        let (mut host, code) = Host::paired();
        host.unlocks();
        assert_eq!(host.adds(70, "Work").1, added("Profile 1", "Work"));
        let keys = host.service.profiles.len();
        (host, code, keys)
    }

    /// The view revision of the store, as a read of this moment sees it.
    fn view_revision(&mut self) -> i64 {
        let ticket = self
            .runtime
            .submit(self.handle, Work::Read(Family::Profiles))
            .unwrap();
        loop {
            match next(&self.runtime, self.handle) {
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

    /// Whether the host was told the view revision that the store has now:
    /// by the last change, or by the mount when nothing changed since.
    fn knows_the_revision(&mut self) -> bool {
        let now = self.view_revision();
        self.revisions.last() == Some(&now)
    }

    /// Mounts anew and unlocks. The startup must reach `Ready`.
    fn starts_again(&mut self) -> Vec<String> {
        self.remount();
        self.statuses.clear();
        self.unlocks()
    }

    /// Mounts anew, unlocks and does what the startup asks for until
    /// nothing more comes, with one fault. Returns what the host was asked
    /// for, in its order.
    fn starts_with(&mut self, fault: Fault) -> Vec<String> {
        self.remount();
        self.statuses.clear();
        // The revision that the mount told.
        let mounted = self.view_revision();
        self.revisions.push(mounted);
        let ticket = self
            .runtime
            .submit(self.handle, Work::Unlock { store: self.store })
            .unwrap();
        let mut fault = Some(fault);
        let mut lists = 0;
        let mut keys = Vec::new();
        loop {
            let event = polled(&self.runtime, self.handle, Duration::from_millis(400));
            match event {
                None => return keys,
                Some(Event::Completed {
                    ticket: answered,
                    completion: Completion::Unlock(UnlockStart::Started),
                }) if answered == ticket => {}
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { revision, .. }) => self.revisions.push(revision.get()),
                Some(Event::Effect {
                    token,
                    effect: Effect::ObserveProfiles,
                }) => {
                    lists += 1;
                    keys.push(NATIVES.to_owned());
                    let unreadable = matches!(fault, Some(Fault::List(nth)) if nth == lists);
                    // The list of the fault follows a step of a registration
                    // that the host was told about.
                    if unreadable {
                        assert!(self.knows_the_revision(), "list {lists}");
                    }
                    let list = self.natives.clone().filter(|_| !unreadable);
                    self.runtime
                        .complete_effect(self.handle, token, EffectResult::Profiles(list))
                        .unwrap();
                }
                Some(Event::Effect {
                    token,
                    effect: Effect::Http(request),
                }) => {
                    let (name, dry) = self.served_dry(&request);
                    let unknown = request
                        .path
                        .strip_prefix("/keys/v1/profiles/")
                        .is_some_and(|id| self.service.profiles.iter().all(|(held, _)| held != id));
                    keys.push(name.clone());
                    // The requests of a registration's key operation: each
                    // follows a record of the Store that the host was told
                    // about before it is asked to send.
                    if (name == PROFILE_KEY && unknown) || name == CREATE_PROFILE_KEY {
                        assert!(self.knows_the_revision(), "{keys:?}");
                    }
                    let faulty = match &fault {
                        Some(Fault::NewKeyRead(_)) => name == PROFILE_KEY && unknown,
                        Some(Fault::KeyCreate { .. } | Fault::EndAtCreate | Fault::NoCreates) => {
                            name == CREATE_PROFILE_KEY
                        }
                        _ => false,
                    };
                    if !faulty {
                        let answer = dry.unwrap_or_else(|| self.served(&request).1);
                        self.answer(token, answer);
                        continue;
                    }
                    if matches!(fault, Some(Fault::NoCreates)) {
                        self.answer(token, HttpAnswer::NoResponse);
                        continue;
                    }
                    match fault.take() {
                        Some(Fault::NewKeyRead(answer)) => self.answer(token, answer),
                        Some(Fault::KeyCreate { answer, taken }) => {
                            if taken {
                                self.served(&request);
                            }
                            self.answer(token, answer);
                        }
                        // The request stays unanswered: the mount ends.
                        _ => return keys,
                    }
                }
                Some(Event::Effect { token, effect }) => {
                    keys.extend(self.does(token, effect));
                }
                Some(other) => panic!("{other:?}"),
            }
        }
    }

    /// The names of the Profiles of the account that a new device of the
    /// account is shown, in the order of the view.
    fn account_names(&mut self, code: &str) -> Vec<Option<String>> {
        let mut other = Host::joined(self, code, &[("Default", "Other")]);
        let view = other.views();
        let names = view
            .account_profiles
            .iter()
            .map(|profile| profile.name.clone())
            .collect();
        other.hands_over(self);
        names
    }
}

#[test]
fn a_profile_that_the_core_made_is_registered_with_the_account_at_the_next_startup() {
    // The mount that made the Profile ends before its maintenance has
    // registered it: the host answers nothing after the Profile was made.
    let (mut host, code, keys) = Host::unregistered();

    // The next startup registers it in its repair pass: the account's key
    // for the Profile is read, created and read again, the registration is
    // completed against the native list, and the startup is `Ready`.
    let requests = host.starts_with(Fault::List(usize::MAX));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(host.service.profiles.len(), keys + 1);
    assert_eq!(
        around_creates(&requests),
        [PROFILE_KEY, CREATE_PROFILE_KEY, PROFILE_KEY]
    );
    // The review after the registration asks for the native list, and by
    // then the host was told the revision that the completion left.
    let (mut other, _, keys) = Host::unregistered();
    other.starts_with(Fault::List(5));
    assert_eq!(other.service.profiles.len(), keys + 1);

    // A later startup finds nothing to register and creates no key.
    let requests = host.starts_with(Fault::List(usize::MAX));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert!(!requests.contains(&CREATE_PROFILE_KEY.to_owned()));
    assert_eq!(host.service.profiles.len(), keys + 1);

    // Another device of the account is shown the Profile under its name.
    let names = host.account_names(&code);
    assert!(names.contains(&Some("Work".to_owned())), "{names:?}");
    assert_eq!(names.len(), keys + 1, "{names:?}");
}

#[test]
fn a_registration_that_a_startup_does_not_end_is_continued_by_the_next_one() {
    // The read of the new Profile's key has no answer: the startup stays at
    // `Resolving`, nothing is created, and the next startup registers the
    // Profile under the registration that was reserved, with one key.
    let (mut host, _, keys) = Host::unregistered();
    host.starts_with(Fault::NewKeyRead(HttpAnswer::NoResponse));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Resolving));
    assert_eq!(host.service.profiles.len(), keys);
    // The host was told the revision that the reservation left.
    assert!(host.knows_the_revision());
    host.starts_again();
    assert_eq!(host.service.profiles.len(), keys + 1);

    // The mount ends while the create of the key waits for its answer. The
    // next startup reads what the service holds, which is nothing, creates
    // the key of the same Profile and completes.
    let (mut host, _, keys) = Host::unregistered();
    host.starts_with(Fault::EndAtCreate);
    assert_eq!(host.service.profiles.len(), keys);
    let requests = host.starts_with(Fault::List(usize::MAX));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(host.service.profiles.len(), keys + 1);
    assert_eq!(
        around_creates(&requests),
        [PROFILE_KEY, CREATE_PROFILE_KEY, PROFILE_KEY]
    );

    // The host cannot list its Profiles when the registration is completed:
    // the key exists, the startup stays at `Resolving`, and the next startup
    // completes the registration without another create.
    let (mut host, code, keys) = Host::unregistered();
    let requests = host.starts_with(Fault::List(4));
    assert_eq!(
        host.statuses.last(),
        Some(&SyncStatus::Resolving),
        "{requests:?}"
    );
    assert_eq!(host.service.profiles.len(), keys + 1);
    // The host was told the revision that the key operation left.
    assert!(host.knows_the_revision());
    let requests = host.starts_with(Fault::List(usize::MAX));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert!(!requests.contains(&CREATE_PROFILE_KEY.to_owned()));
    assert_eq!(host.service.profiles.len(), keys + 1);
    let names = host.account_names(&code);
    assert!(names.contains(&Some("Work".to_owned())), "{names:?}");
}

#[test]
fn a_create_of_a_profile_key_without_an_answer_is_settled_by_reading() {
    // The create reached the service and its answer was lost: the read after
    // it finds the key, and the registration is completed in the same pass.
    let (mut host, _, keys) = Host::unregistered();
    let requests = host.starts_with(Fault::KeyCreate {
        answer: HttpAnswer::NoResponse,
        taken: true,
    });
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(host.service.profiles.len(), keys + 1);
    assert_eq!(
        around_creates(&requests),
        [PROFILE_KEY, CREATE_PROFILE_KEY, PROFILE_KEY]
    );

    // The create never reached the service: the read finds no key, and the
    // same key is sent once more.
    let (mut host, _, keys) = Host::unregistered();
    let requests = host.starts_with(Fault::KeyCreate {
        answer: HttpAnswer::NoResponse,
        taken: false,
    });
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(host.service.profiles.len(), keys + 1);
    assert_eq!(
        around_creates(&requests),
        [
            PROFILE_KEY,
            CREATE_PROFILE_KEY,
            PROFILE_KEY,
            CREATE_PROFILE_KEY,
            PROFILE_KEY
        ]
    );

    // No create reaches the service: after two the registration rests. The
    // startup stays at `Resolving`, and the next one goes on with the same
    // registration.
    let (mut host, _, keys) = Host::unregistered();
    let requests = host.starts_with(Fault::NoCreates);
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Resolving));
    assert_eq!(
        around_creates(&requests),
        [
            PROFILE_KEY,
            CREATE_PROFILE_KEY,
            PROFILE_KEY,
            CREATE_PROFILE_KEY,
            PROFILE_KEY
        ]
    );
    assert_eq!(host.service.profiles.len(), keys);
    host.starts_again();
    assert_eq!(host.service.profiles.len(), keys + 1);

    // A token that the service refuses, at the read or at the create, ends
    // the pass: the host is told to sign in.
    let (mut host, _, keys) = Host::unregistered();
    host.starts_with(Fault::NewKeyRead(response(401, b"{}")));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::NotSignedIn));
    assert_eq!(host.service.profiles.len(), keys);
    assert!(host.knows_the_revision());
    let (mut host, _, keys) = Host::unregistered();
    host.starts_with(Fault::KeyCreate {
        answer: response(401, b"{}"),
        taken: false,
    });
    assert_eq!(host.statuses.last(), Some(&SyncStatus::NotSignedIn));
    assert_eq!(host.service.profiles.len(), keys);
    assert!(host.knows_the_revision());
}
