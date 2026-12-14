//! The pairing through the runtime, with the synthetic host, the synthetic
//! key service and the sync service model of the setup witnesses.
use super::*;
use crate::{
    PairingAccountProfile, PairingChoices, PairingLocalProfile, PairingView, ProfileChoice,
};
use phi_core::{
    ids::ProfileUuid,
    keys::{SymmetricKey, profiles},
};
use std::collections::BTreeMap;

#[path = "setup_join_tests.rs"]
mod join;

const PROFILES: &str = "GET /keys/v1/profiles";
const PROFILE_KEY: &str = "GET /keys/v1/profiles/<profile>";
const CREATE_PROFILE_KEY: &str = "PUT /keys/v1/profiles/<profile>";
const REPLACE_PROFILE_KEY: &str = "PATCH /keys/v1/profiles/<profile>";
/// The host is asked for its native Profile list.
const NATIVES: &str = "native Profiles";
/// The host is asked for the device key.
const DEVICE: &str = "device key";
/// The host is asked which names a new native Profile cannot have.
const NAMES: &str = "Profile names";
/// The host is asked to make a native Profile.
const MAKE: &str = "make Profile";
/// The host is asked what became of the making of a native Profile.
const LOOKUP: &str = "look up Profile";
/// The comparison of the name of a Profile of the account with the names of
/// the device's Profiles.
const COMPARE: &str = "compare names";
/// The host is asked to rename a native Profile.
const RENAME: &str = "rename Profile";
/// The host is asked what an earlier rename of a native Profile did.
const LOOK_UP_RENAME: &str = "look up rename";
/// The host is asked to observe a native Profile.
const OBSERVE_PROFILE: &str = "observe Profile";
/// The host is asked to delete a native Profile.
const DELETE: &str = "delete Profile";
/// The host is asked what an earlier deletion of a native Profile did.
const LOOK_UP_DELETE: &str = "look up deletion";
/// The host is asked to observe a Space, and to take the windows off it.
const OBSERVE_SPACE: &str = "observe Space";
const HIDE_SPACE: &str = "hide Space";

/// What a review asks for when the account holds nothing.
fn review_of_nothing() -> Vec<&'static str> {
    vec![DEVICE, PROFILES, "pull", NATIVES]
}

/// What a confirmation asks for when the account held nothing and the device
/// has this many Profiles: the reading that confirms the choice, the key of
/// each Profile (read, created, read again), the reading and the review that
/// show the registered Profiles, the reading that confirms the same
/// decisions, and the keys read twice more, before and after they are
/// prepared again.
fn confirmation_of_nothing(profiles: usize) -> Vec<&'static str> {
    let mut expected = vec![DEVICE, PROFILES, "pull", NATIVES];
    for _ in 0..profiles {
        expected.extend([PROFILE_KEY, CREATE_PROFILE_KEY, PROFILE_KEY]);
    }
    for _reading in 0..2 {
        expected.push(PROFILES);
        expected.extend(std::iter::repeat_n(PROFILE_KEY, profiles));
        expected.extend(["pull", NATIVES]);
    }
    expected.extend(std::iter::repeat_n(PROFILE_KEY, 2 * profiles));
    expected
}

/// The account key, as the recovery code opens it from what the service
/// holds.
fn account_key(host: &Host, code: &str) -> SymmetricKey {
    let standard = base64::engine::general_purpose::STANDARD;
    let account = host.service.account.as_ref().unwrap();
    let key = recovery::derive_key(
        &recovery::decode(code).unwrap(),
        &standard
            .decode(account["recovery_salt"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    open_symmetric_key(
        &standard
            .decode(account["recovery_ark_envelope"].as_str().unwrap())
            .unwrap(),
        &key,
    )
    .unwrap()
}

/// The key of a default Profile that another device registered with the
/// account, as the key service lists it.
fn foreign_default(host: &Host, code: &str) -> (String, String) {
    let sealed = profiles::seal(
        &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
        "Account",
        Some(true),
        &account_key(host, code),
    )
    .unwrap();
    (
        "account-default".to_owned(),
        base64::engine::general_purpose::STANDARD.encode(sealed),
    )
}

/// Whether the closed store has an enrollment that sync can unlock.
fn unlockable(account: &Account) -> bool {
    let mut lock = AccountLock::acquire(&account.directory).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
    let store = Store::open(&mut control, &account.directory.join("data.sqlite")).unwrap();
    store
        .unlockable_enrollment(store.token())
        .unwrap()
        .is_some()
}

impl Host {
    /// An account whose keys this device created and confirmed, and whose
    /// device is registered and checked in this mount.
    fn registered(profiles: &[(&str, &str)]) -> (Self, String) {
        let mut host = Host::with_profiles(profiles);
        let code = host.code();
        let ticket = host.confirm_with_key(&code);
        host.serves_create();
        assert_eq!(host.recovery(ticket), Recovery::Confirmed);
        host.check_device();
        (host, code)
    }

    /// Registers the device, or checks it again.
    fn check_device(&mut self) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::RegisterDevice {
                    store: self.store,
                    name: "Synthetic Mac".into(),
                    platform: "macos".into(),
                },
            )
            .unwrap();
        let (_, completion) = self.runs(ticket);
        assert!(
            matches!(
                completion,
                Completion::DeviceRegistration(DeviceRegistration::Registered)
            ),
            "{completion:?}"
        );
    }

    fn review(&mut self) -> Ticket {
        self.runtime
            .submit(self.handle, Work::ReviewPairing { store: self.store })
            .unwrap()
    }

    /// Confirms the proposal of the review.
    fn confirm_pairing(&mut self) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::ConfirmPairing {
                    store: self.store,
                    choices: None,
                },
            )
            .unwrap()
    }

    /// Confirms the review with the user's choices.
    fn confirm_with(&mut self, choices: PairingChoices) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::ConfirmPairing {
                    store: self.store,
                    choices: Some(choices),
                },
            )
            .unwrap()
    }

    /// Runs one command and returns its outcome, as `run` does, and does
    /// what the worker asks for meanwhile, as a host does (2026-12-01): a
    /// round that an earlier edit asked for starts after the Store's window
    /// of 250 ms on the wall clock, which a step of the test outlasts under
    /// load, and its effects (the native Profiles, the services) then arrive
    /// before the command's answer. Until then such an effect failed the
    /// test in `run`.
    pub(super) fn commands(&mut self, byte: u8, command: Command) -> Outcome {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::Execute(Box::new(Request {
                    operation: operation(byte),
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
                Event::Changed { .. } => {}
                Event::Sync(status) => self.statuses.push(status),
                Event::PinScopeApplied { .. } => {}
                Event::Effect { token, effect } => {
                    if let Some(name) = self.does(token, effect)
                        && (name == "pull" || name.starts_with("commit"))
                    {
                        self.meanwhile.push(name);
                    }
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Answers one effect as a host with the device key, these native
    /// Profiles and the two services does. Returns what it was asked for.
    fn does(&mut self, token: EffectToken, effect: Effect) -> Option<String> {
        match effect {
            // A host whose secret store cannot be read or written now
            // (ABI 1.67).
            Effect::ReadDeviceKey | Effect::CreateDeviceKey
                if self.cleanup.unavailable.contains(DEVICE) =>
            {
                self.key_unavailable(token);
                Some(DEVICE.to_owned())
            }
            // A host whose key is gone has none to read (M6-4).
            Effect::ReadDeviceKey if self.cleanup.missing_key => {
                self.no_key(token);
                Some(DEVICE.to_owned())
            }
            Effect::ReadDeviceKey | Effect::CreateDeviceKey => {
                self.give_key(token, self.key);
                Some(DEVICE.to_owned())
            }
            Effect::ObserveProfiles => {
                self.runtime
                    .complete_effect(
                        self.handle,
                        token,
                        EffectResult::Profiles(self.natives.clone()),
                    )
                    .unwrap();
                Some(NATIVES.to_owned())
            }
            Effect::Http(request) => {
                let (name, answer) = self.served(&request);
                self.answer(token, answer);
                Some(name)
            }
            Effect::CheckProfileNames {
                candidates,
                reserved,
                excluding,
            } => {
                let names = self
                    .natives
                    .clone()
                    .filter(|_| !self.no_names)
                    .map(|native| ProfileNames {
                        native,
                        refused: self.refused_names(&candidates, &reserved, excluding.as_ref()),
                    });
                self.checked.push((candidates, reserved));
                self.excluded.extend(excluding);
                self.runtime
                    .complete_effect(self.handle, token, EffectResult::ProfileNames(names))
                    .unwrap();
                Some(NAMES.to_owned())
            }
            Effect::CreateProfile {
                creation,
                name,
                lookup,
            } => {
                let answer = self.creation(creation, &name, lookup);
                self.runtime
                    .complete_effect(self.handle, token, EffectResult::ProfileCreation(answer))
                    .unwrap();
                Some(if lookup { LOOKUP } else { MAKE }.to_owned())
            }
            Effect::CompareProfileNames { name, names } => {
                // The platform of this host takes two names for the same
                // when they differ in the case of ASCII letters at most, as
                // its creation of a Profile does.
                let compared = self
                    .natives
                    .clone()
                    .filter(|_| !self.no_names)
                    .map(|native| ProfileNamesCompared {
                        native,
                        same: names
                            .iter()
                            .filter(|other| other.eq_ignore_ascii_case(&name))
                            .cloned()
                            .collect(),
                    });
                self.compared.push((name, names));
                self.runtime
                    .complete_effect(
                        self.handle,
                        token,
                        EffectResult::ProfileNamesCompared(compared),
                    )
                    .unwrap();
                Some(COMPARE.to_owned())
            }
            Effect::RenameProfile {
                operation,
                profile,
                name,
                lookup,
                incarnation,
            } => {
                let answer = self.rename(operation, &profile, &name, lookup, incarnation);
                self.renames.push((operation, profile, name, lookup));
                self.bound.push(incarnation);
                self.runtime
                    .complete_effect(self.handle, token, EffectResult::ProfileRenamed(answer))
                    .unwrap();
                Some(if lookup { LOOK_UP_RENAME } else { RENAME }.to_owned())
            }
            Effect::ObserveProfile { profile } => {
                let observation = self.observe_profile(&profile);
                self.runtime
                    .complete_effect(
                        self.handle,
                        token,
                        EffectResult::ProfileObserved(observation),
                    )
                    .unwrap();
                Some(OBSERVE_PROFILE.to_owned())
            }
            Effect::DeleteProfile {
                operation,
                profile,
                incarnation,
                lookup,
            } => {
                let result = self.delete(operation, &profile, incarnation, lookup);
                self.deletions.push((operation, profile, lookup));
                self.runtime
                    .complete_effect(self.handle, token, EffectResult::ProfileDeleted(result))
                    .unwrap();
                Some(if lookup { LOOK_UP_DELETE } else { DELETE }.to_owned())
            }
            Effect::ObserveSpace { space } => {
                let observation = if self.spaces.unobservable {
                    space_deletion::Observation::Unavailable
                } else {
                    space_deletion::Observation::Present {
                        local: space,
                        importing: self.spaces.importing,
                    }
                };
                self.runtime
                    .complete_effect(self.handle, token, EffectResult::SpaceObserved(observation))
                    .unwrap();
                Some(OBSERVE_SPACE.to_owned())
            }
            Effect::HideSpace {
                operation,
                space,
                lookup,
                ..
            } => {
                let outcome = self.hide(operation, space, lookup);
                self.runtime
                    .complete_effect(self.handle, token, EffectResult::SpaceHidden(outcome))
                    .unwrap();
                Some(HIDE_SPACE.to_owned())
            }
            // This host leaves the invalidation stream alone.
            Effect::OpenInvalidationStream { .. } => None,
            Effect::QuiesceSync { .. }
            | Effect::SyncArtifacts { .. }
            | Effect::DeviceKeyRotation { .. }
            | Effect::DeviceKeyRemoval { .. }
            | Effect::RemoveAccountData { .. } => Some(self.does_cleanup(token, &effect)),
        }
    }

    /// Takes the windows off a Space, as the host's hide does, and keeps
    /// it; a lookup of a hide that never ran takes them off now, as the
    /// contract of `HideSpace` asks.
    fn hide(
        &mut self,
        operation: OperationId,
        space: LocalSpaceId,
        lookup: bool,
    ) -> space_deletion::Outcome {
        self.spaces.asked.push((operation, space, lookup));
        if self.spaces.hidden.contains(&operation) || lookup {
            self.spaces.hidden.insert(operation);
            return space_deletion::Outcome::Hidden;
        }
        if self.spaces.declines {
            return space_deletion::Outcome::NotHidden;
        }
        self.spaces.hidden.insert(operation);
        space_deletion::Outcome::Hidden
    }

    /// Does everything that a work asks for until the work ends, and tells
    /// what it was asked for, in order.
    fn runs(&mut self, ticket: Ticket) -> (Vec<String>, Completion) {
        let mut asked = Vec::new();
        loop {
            match self.event() {
                Event::Effect { token, effect } => asked.extend(self.does(token, effect)),
                // A join over an ended enrollment runs a cleanup first, which
                // tells the unlock of this mount that sync stopped.
                Event::Sync(status) => self.statuses.push(status),
                Event::Completed {
                    ticket: answered,
                    completion,
                } if answered == ticket => return (asked, completion),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Does everything that a work asks for up to the request that `stop`
    /// names for the `nth` time, which it hands back unanswered.
    fn runs_until(&mut self, stop: &str, nth: usize) -> (EffectToken, http::Request) {
        let mut seen = 0;
        loop {
            match self.event() {
                Event::Effect {
                    token,
                    effect: Effect::Http(request),
                } => {
                    let (name, answer) = self.served_dry(&request);
                    if name == stop {
                        seen += 1;
                        if seen == nth {
                            return (token, request);
                        }
                    }
                    let answer = answer.unwrap_or_else(|| self.served(&request).1);
                    self.answer(token, answer);
                }
                Event::Effect { token, effect } => {
                    self.does(token, effect);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// The name of a request, without an answer: the caller decides whether
    /// the service takes it.
    fn served_dry(&mut self, request: &http::Request) -> (String, Option<HttpAnswer>) {
        if request.path.starts_with("/chromium-sync/") {
            // A reading of the account changes nothing in the sync service.
            let (name, answer) = self.command(request);
            return (name, Some(answer));
        }
        let mut name = Self::named(request);
        if let Some(id) = request.path.strip_prefix("/keys/v1/profiles/") {
            name = name.replace(id, "<profile>");
        }
        (name, None)
    }

    /// The review of an account that holds nothing.
    fn reviews_nothing(&mut self) {
        let ticket = self.review();
        let (asked, completion) = self.runs(ticket);
        assert_eq!(asked, review_of_nothing());
        assert!(
            matches!(
                completion,
                Completion::PairingReview(PairingReview::NothingToChoose)
            ),
            "{completion:?}"
        );
    }

    /// Does everything that the mount asks for by itself until the worker
    /// rests (`Rest`), and tells the commands of the sync protocol in their
    /// order.
    fn settles(&mut self) -> Vec<String> {
        let mut commands = std::mem::take(&mut self.meanwhile);
        let mut rest = Rest::default();
        loop {
            let event = rest.next(&self.runtime, self.handle, self.store);
            match event {
                None => return commands,
                Some(Event::Sync(status)) => self.statuses.push(status),
                Some(Event::Changed { revision, .. }) => self.revisions.push(revision.get()),
                // Since 2026-11-30 a round that lands another device's choice
                // of the Pin scope wakes the follower, which can apply it
                // before the worker rests.
                Some(Event::PinScopeApplied { .. }) => {}
                Some(Event::Effect { token, effect }) => {
                    if let Some(name) = self.does(token, effect)
                        && (name == "pull" || name.starts_with("commit"))
                    {
                        commands.push(name);
                    }
                }
                Some(other) => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn a_new_account_is_paired_and_syncs_from_its_first_device() {
    let (mut host, code) = Host::registered(&[("Default", "Person 1")]);
    // The review reads what the account holds and writes nothing.
    let before = host.revisions.len();
    host.reviews_nothing();
    assert_eq!(host.revisions.len(), before);
    assert!(host.service.profiles.is_empty());
    host.quiet();

    // The confirmation registers the Profile of the device, sees it in a
    // confirmed reading of the account, and completes the pairing.
    let ticket = host.confirm_pairing();
    let (asked, completion) = host.runs(ticket);
    assert_eq!(asked, confirmation_of_nothing(1));
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Paired)),
        "{completion:?}"
    );
    assert!(host.revisions.len() > before);
    assert!(host.revision_is_current());
    // The account has one Profile now. Its key is sealed with the account
    // key, is named after the device's Profile and is the account's default.
    assert_eq!(host.service.profiles.len(), 1);
    let ark = {
        let account = host.service.account.as_ref().unwrap();
        let standard = base64::engine::general_purpose::STANDARD;
        let key = recovery::derive_key(
            &recovery::decode(&code).unwrap(),
            &standard
                .decode(account["recovery_salt"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        open_symmetric_key(
            &standard
                .decode(account["recovery_ark_envelope"].as_str().unwrap())
                .unwrap(),
            &key,
        )
        .unwrap()
    };
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(&host.service.profiles[0].1)
        .unwrap();
    let payload = profiles::Payload::open(&sealed, &ark).unwrap();
    assert_eq!(
        (payload.name(), payload.is_default()),
        ("Person 1", Some(true))
    );
    let profile_key = *payload.key().expose();
    // Both works answer that the device is paired, and ask for nothing.
    for confirm in [false, true] {
        let ticket = if confirm {
            host.confirm_pairing()
        } else {
            host.review()
        };
        let (asked, completion) = host.runs(ticket);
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

    // Sync has something to unlock now. The startup reaches `Ready`, and the
    // first round publishes the account's settings, its Profile and its
    // default Space through the sync service.
    let ticket = host
        .runtime
        .submit(host.handle, Work::Unlock { store: host.store })
        .unwrap();
    let commands = loop {
        match next(&host.runtime, host.handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::Unlock(start),
            } if answered == ticket => {
                assert_eq!(start, UnlockStart::Started);
                break host.settles();
            }
            Event::Effect { token, effect } => {
                host.does(token, effect);
            }
            Event::Sync(status) => host.statuses.push(status),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(
        commands,
        [
            "pull",
            "commit Settings 1",
            "commit Profile 1",
            "commit Space 1"
        ]
    );
    // ABI 1.39: the host was told that passphrases are held, and the
    // Profile's passphrase is the key that the pairing sealed for the
    // account, as 64 lowercase hexadecimal characters.
    assert!(keys_notices() > 0);
    let (answer, secret) = chromium_passphrase(&host.runtime, host.handle, host.store, "Default");
    assert!(
        matches!(answer, crate::ChromiumPassphrase::Ready { .. }),
        "{answer:?}"
    );
    assert_eq!(
        secret.as_deref(),
        Some(
            profile_key
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
                .as_str()
        )
    );
    // The Profile that the sync service holds is the one that the pairing
    // registered, sealed with the data key that the account got at the
    // registration of the device.
    let data_key = {
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(host.service.domain.as_ref().unwrap())
            .unwrap();
        *profiles::Payload::open(&sealed, &ark)
            .unwrap()
            .key()
            .expose()
    };
    let published: Vec<phi_core::wire::PhiEntity> = host
        .sync
        .rows
        .values()
        .filter(|row| row.kind == phi_core::wire::commits::Kind::Profile && !row.deleted)
        .map(|row| {
            use phi_core::wire::Message;
            let sealed = phi_core::wire::commits::encrypted_payload(&row.specifics).unwrap();
            let opened = phi_core::keys::open_symmetric(
                sealed,
                &SymmetricKey::from_bytes(&data_key).unwrap(),
            )
            .unwrap();
            phi_core::wire::PhiEntity::decode(opened.expose()).unwrap()
        })
        .collect();
    assert_eq!(published.len(), 1);
    let Some(phi_core::wire::EntityKind::Profile(profile)) = &published[0].kind else {
        panic!("{published:?}")
    };
    assert_eq!(profile.profile_uuid, host.service.profiles[0].0);

    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert!(unlockable(&host.account));
    // No key reached a file of the store.
    for name in ["data.sqlite", "data.sqlite-wal"] {
        if let Ok(bytes) = fs::read(host.account.directory.join(name)) {
            for secret in [&DEVICE_KEY, ark.expose(), &profile_key, &data_key] {
                assert!(!contains(&bytes, secret), "{name}");
            }
        }
    }
}

#[test]
fn every_profile_of_the_device_becomes_a_profile_of_the_account() {
    let (mut host, _) = Host::registered(&[("Default", "Person 1"), ("Profile 1", "Work")]);
    host.reviews_nothing();
    let ticket = host.confirm_pairing();
    let (asked, completion) = host.runs(ticket);
    assert_eq!(asked, confirmation_of_nothing(2));
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Paired)),
        "{completion:?}"
    );
    assert_eq!(host.service.profiles.len(), 2);
    assert_ne!(host.service.profiles[0].0, host.service.profiles[1].0);
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert!(unlockable(&host.account));
}

#[test]
fn a_pairing_needs_a_check_of_the_device_and_a_review_of_this_mount() {
    // Before the device is registered: both works ask for the registration.
    let mut host = Host::new();
    let code = host.code();
    let ticket = host.confirm_with_key(&code);
    host.serves_create();
    assert_eq!(host.recovery(ticket), Recovery::Confirmed);
    for confirm in [false, true] {
        let ticket = if confirm {
            host.confirm_pairing()
        } else {
            host.review()
        };
        let (asked, completion) = host.runs(ticket);
        assert!(asked.is_empty());
        assert!(
            matches!(
                completion,
                Completion::PairingReview(PairingReview::RegisterDevice)
                    | Completion::Pairing(Pairing::RegisterDevice)
            ),
            "{completion:?}"
        );
    }
    // With the device checked and nothing reviewed, a confirmation has
    // nothing to confirm.
    host.check_device();
    let ticket = host.confirm_pairing();
    let (asked, completion) = host.runs(ticket);
    assert!(asked.is_empty());
    assert!(matches!(
        completion,
        Completion::Pairing(Pairing::NothingReviewed)
    ));
    // A new check of the device withdraws a review that waited.
    host.reviews_nothing();
    host.check_device();
    let ticket = host.confirm_pairing();
    let (asked, completion) = host.runs(ticket);
    assert!(asked.is_empty());
    assert!(matches!(
        completion,
        Completion::Pairing(Pairing::NothingReviewed)
    ));
    // A new mount has no check: the review asks for the registration.
    host.reviews_nothing();
    host.remount();
    let ticket = host.review();
    let (asked, completion) = host.runs(ticket);
    assert!(asked.is_empty());
    assert!(matches!(
        completion,
        Completion::PairingReview(PairingReview::RegisterDevice)
    ));
    // A work for another store is refused, and one step runs at a time.
    host.check_device();
    for work in [
        Work::ReviewPairing {
            store: StoreId::from_bytes([7; 16]),
        },
        Work::ConfirmPairing {
            store: StoreId::from_bytes([7; 16]),
            choices: None,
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
    let second = host.review();
    let third = host.confirm_pairing();
    for (ticket, expected) in [(second, false), (third, true)] {
        match host.event() {
            Event::Completed {
                ticket: answered,
                completion,
            } if answered == ticket => assert!(
                matches!(
                    (expected, completion),
                    (false, Completion::PairingReview(PairingReview::Busy))
                        | (true, Completion::Pairing(Pairing::Busy))
                ),
                "{expected}"
            ),
            other => panic!("{other:?}"),
        }
    }
    // The step that waits goes on when its device key arrives.
    host.give_key(key, DEVICE_KEY);
    let (asked, completion) = host.runs(waiting);
    assert_eq!(asked, review_of_nothing()[1..]);
    assert!(matches!(
        completion,
        Completion::PairingReview(PairingReview::NothingToChoose)
    ));
}

#[test]
fn an_account_that_holds_a_profile_of_another_device_is_shown_and_its_default_is_adopted() {
    let (mut host, code) = Host::registered(&[("Default", "Person 1")]);
    // Another device registered a Profile of the account.
    let foreign = foreign_default(&host, &code);
    host.service.profiles.push(foreign.clone());
    let before = host.revisions.len();
    let ticket = host.review();
    let (asked, completion) = host.runs(ticket);
    assert_eq!(asked, [DEVICE, PROFILES, PROFILE_KEY, "pull", NATIVES]);
    // The view shows the account's Profile beside the device's. The
    // device's default Profile stands for the account's default one, and no
    // choice changes that.
    let Completion::PairingReview(PairingReview::ChoicesRequired(view)) = completion else {
        panic!("{completion:?}")
    };
    let account_default = ProfileUuid::new("account-default".into()).unwrap();
    assert_eq!(
        *view,
        PairingView {
            profiles: vec![PairingLocalProfile {
                id: LocalProfileId::new("Default".into()).unwrap(),
                name: "Person 1".into(),
                is_default: true,
                proposal: ProfileChoice::Remote(account_default.clone()),
                fixed: true,
            }],
            account_profiles: vec![PairingAccountProfile {
                id: account_default.clone(),
                name: Some("Account".into()),
                is_default: Some(true),
                creatable: false,
            }],
            spaces: Vec::new(),
            account_spaces: Vec::new(),
            skipped_entities: 0,
        }
    );
    // The review wrote nothing and waits.
    assert_eq!(host.revisions.len(), before);
    assert_eq!(host.service.profiles, std::slice::from_ref(&foreign));
    host.quiet();

    // A choice that would make the default Profile a new one is refused,
    // and the review still waits.
    let ticket = host.confirm_with(PairingChoices {
        profiles: BTreeMap::from([(
            LocalProfileId::new("Default".into()).unwrap(),
            ProfileChoice::RegisterNew,
        )]),
        ..PairingChoices::default()
    });
    let (asked, completion) = host.runs(ticket);
    assert_eq!(asked, [DEVICE]);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::ChoicesRefused)),
        "{completion:?}"
    );
    // The confirmation of the proposal adopts the account's Profile. Its
    // key is read and none is created.
    let ticket = host.confirm_pairing();
    let (asked, completion) = host.runs(ticket);
    assert_eq!(
        asked,
        [DEVICE, PROFILES, PROFILE_KEY, "pull", NATIVES, PROFILE_KEY]
    );
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Paired)),
        "{completion:?}"
    );
    assert_eq!(host.service.profiles, std::slice::from_ref(&foreign));
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert!(unlockable(&host.account));

    // The other device registers its Profile after the review of an
    // account that held nothing: the confirmation registers this device's
    // Profile, and the reading that follows shows a Profile that is not its
    // own. The choices that the user confirmed are no plan any more, and
    // the pairing stops.
    let (mut host, code) = Host::registered(&[("Default", "Person 1")]);
    let foreign = foreign_default(&host, &code);
    host.reviews_nothing();
    let ticket = host.confirm_pairing();
    let (token, create) = host.runs_until(CREATE_PROFILE_KEY, 1);
    let answer = host.service.answer(&create);
    host.service.profiles.push(foreign.clone());
    host.answer(token, answer);
    let (_, completion) = host.runs(ticket);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::ChoicesRequired)),
        "{completion:?}"
    );
    // No review waits after that.
    let ticket = host.confirm_pairing();
    let (asked, completion) = host.runs(ticket);
    assert!(asked.is_empty());
    assert!(matches!(
        completion,
        Completion::Pairing(Pairing::NothingReviewed)
    ));
    // A new review shows both Profiles of the account, each a default one.
    // The device's default Profile stands for one of them, and no choice
    // changes that, so the other has no Profile of the device: the proposal
    // is incomplete, the adoption of the other one by the default Profile
    // is refused, and the review still waits.
    let ticket = host.review();
    let (_, completion) = host.runs(ticket);
    let Completion::PairingReview(PairingReview::ChoicesRequired(view)) = completion else {
        panic!("{completion:?}")
    };
    let mut names: Vec<_> = view
        .account_profiles
        .iter()
        .map(|profile| (profile.name.as_deref(), profile.is_default))
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            (Some("Account"), Some(true)),
            (Some("Person 1"), Some(true))
        ]
    );
    assert!(view.profiles[0].fixed);
    let ProfileChoice::Remote(adopted) = &view.profiles[0].proposal else {
        panic!("{view:?}")
    };
    let other = view
        .account_profiles
        .iter()
        .find(|profile| &profile.id != adopted)
        .unwrap()
        .id
        .clone();
    for (choices, expected) in [
        (None, Pairing::ChoicesIncomplete),
        (
            Some(PairingChoices {
                account_profiles: BTreeMap::from([(
                    other,
                    LocalProfileId::new("Default".into()).unwrap(),
                )]),
                ..PairingChoices::default()
            }),
            Pairing::ChoicesRefused,
        ),
    ] {
        let ticket = host
            .runtime
            .submit(
                host.handle,
                Work::ConfirmPairing {
                    store: host.store,
                    choices,
                },
            )
            .unwrap();
        let (asked, completion) = host.runs(ticket);
        assert_eq!(asked, [DEVICE]);
        assert!(
            matches!(completion, Completion::Pairing(outcome) if outcome == expected),
            "{completion:?}"
        );
    }
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert!(!unlockable(&host.account));
}

#[test]
fn a_pairing_that_an_answer_or_the_end_of_the_mount_interrupted_goes_on() {
    // The create of the Profile key has no answer, and the service did not
    // take it: the same key is sent once more, and after two the work ends.
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    host.reviews_nothing();
    let ticket = host.confirm_pairing();
    let (token, first) = host.runs_until(CREATE_PROFILE_KEY, 1);
    host.answer(token, HttpAnswer::NoResponse);
    let (token, second) = host.runs_until(CREATE_PROFILE_KEY, 1);
    assert_eq!(first, second);
    host.answer(token, response(503, b""));
    let (_, completion) = host.runs(ticket);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Unavailable)),
        "{completion:?}"
    );
    assert!(host.service.profiles.is_empty());
    // The review that waited is gone with the work. A new review still
    // finds nothing to choose, and the confirmation sends the same key.
    let ticket = host.confirm_pairing();
    let (asked, completion) = host.runs(ticket);
    assert!(asked.is_empty());
    assert!(matches!(
        completion,
        Completion::Pairing(Pairing::NothingReviewed)
    ));
    host.reviews_nothing();
    let ticket = host.confirm_pairing();
    let (token, third) = host.runs_until(CREATE_PROFILE_KEY, 1);
    assert_eq!(first, third);
    let answer = host.service.answer(&third);
    host.answer(token, answer);
    let (_, completion) = host.runs(ticket);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Paired)),
        "{completion:?}"
    );
    assert_eq!(host.service.profiles.len(), 1);

    // The mount closes while the create has no answer. The service took it.
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    host.reviews_nothing();
    let waiting = host.confirm_pairing();
    let (_token, create) = host.runs_until(CREATE_PROFILE_KEY, 1);
    host.service.answer(&create);
    let undelivered = host.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket,
                completion: Completion::Pairing(Pairing::Unavailable),
            } if *ticket == waiting
        )),
        "{undelivered:?}"
    );
    // The next mount checks the device again. Its review finds the Profile
    // that the pairing itself registered and nothing else, so nothing is to
    // choose; the confirmation creates no key and completes.
    host.check_device();
    let ticket = host.review();
    let (asked, completion) = host.runs(ticket);
    assert_eq!(asked, [DEVICE, PROFILES, PROFILE_KEY, "pull", NATIVES]);
    assert!(
        matches!(
            completion,
            Completion::PairingReview(PairingReview::NothingToChoose)
        ),
        "{completion:?}"
    );
    let ticket = host.confirm_pairing();
    let (asked, completion) = host.runs(ticket);
    assert!(!asked.iter().any(|name| name == CREATE_PROFILE_KEY));
    assert_eq!(
        asked,
        [
            DEVICE,
            PROFILES,
            PROFILE_KEY,
            "pull",
            NATIVES,
            PROFILE_KEY,
            PROFILE_KEY
        ]
    );
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Paired)),
        "{completion:?}"
    );
    assert_eq!(host.service.profiles.len(), 1);
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert!(unlockable(&host.account));
}

#[test]
fn answers_that_settle_nothing_end_a_review_or_a_pairing() {
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    // The account's Profile list.
    for (answer, expected) in [
        (response(401, b"{}"), PairingReview::NotSignedIn),
        (response(500, b"{}"), PairingReview::Unavailable),
        (HttpAnswer::NoResponse, PairingReview::Unavailable),
    ] {
        if expected == PairingReview::Unavailable {
            // A refused token withdrew the check of the device.
            host.check_device();
        }
        let ticket = host.review();
        let key = host.key_effect(false);
        host.give_key(key, DEVICE_KEY);
        let (token, request) = host.request();
        assert_eq!(Host::named(&request), PROFILES);
        host.answer(token, answer);
        match host.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::PairingReview(state),
            } if answered == ticket => assert_eq!(state, expected),
            other => panic!("{other:?}"),
        }
    }
    // After the refused token, the review asks for the registration.
    let ticket = host.review();
    let key = host.key_effect(false);
    host.give_key(key, DEVICE_KEY);
    let (token, _) = host.request();
    host.answer(token, response(403, b"{}"));
    assert!(matches!(
        host.event(),
        Event::Completed {
            completion: Completion::PairingReview(PairingReview::NotSignedIn),
            ..
        }
    ));
    let ticket_again = host.review();
    let (asked, completion) = host.runs(ticket_again);
    assert!(asked.is_empty());
    assert!(matches!(
        completion,
        Completion::PairingReview(PairingReview::RegisterDevice)
    ));
    let _ = ticket;
    // A host that cannot list its native Profiles.
    host.check_device();
    host.natives = None;
    let ticket = host.review();
    let (asked, completion) = host.runs(ticket);
    assert_eq!(asked, review_of_nothing());
    assert!(matches!(
        completion,
        Completion::PairingReview(PairingReview::ProfilesUnavailable)
    ));
    // A Profile list that the Store cannot read fails the work.
    let ticket = host.review();
    let key = host.key_effect(false);
    host.give_key(key, DEVICE_KEY);
    let (token, request) = host.request();
    assert_eq!(Host::named(&request), PROFILES);
    host.answer(token, response(200, b"<html>"));
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(_),
        } if answered == ticket
    ));
    // A page of the account's Spaces without an answer.
    host.natives = Some(vec![NativeProfileName {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Person 1".into(),
        device_only: false,
    }]);
    let ticket = host.review();
    let key = host.key_effect(false);
    host.give_key(key, DEVICE_KEY);
    assert_eq!(host.serve(), PROFILES);
    let (token, page) = host.request();
    assert!(page.path.starts_with("/chromium-sync/"));
    host.answer(token, HttpAnswer::NoResponse);
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::PairingReview(PairingReview::Unavailable),
        } if answered == ticket
    ));
    // The device key; a secret store that cannot be read now (ABI 1.67)
    // has its own answer.
    for (key, expected) in [
        (None, PairingReview::DeviceKeyMissing),
        (Some(None), PairingReview::DeviceKeyUnavailable),
        (
            Some(Some(OTHER_DEVICE_KEY)),
            PairingReview::DeviceKeyChanged,
        ),
    ] {
        let ticket = host.review();
        let token = host.key_effect(false);
        match key {
            Some(Some(key)) => host.give_key(token, key),
            Some(None) => host.key_unavailable(token),
            None => host.no_key(token),
        }
        match host.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::PairingReview(state),
            } if answered == ticket => assert_eq!(state, expected),
            other => panic!("{other:?}"),
        }
    }
    host.quiet();
    assert!(host.service.profiles.is_empty());

    // In a confirmation: a host that cannot list its native Profiles, and a
    // refused token on the create of a Profile key.
    host.reviews_nothing();
    host.natives = None;
    let ticket = host.confirm_pairing();
    let (_, completion) = host.runs(ticket);
    assert!(matches!(
        completion,
        Completion::Pairing(Pairing::ProfilesUnavailable)
    ));
    host.natives = Some(vec![NativeProfileName {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Person 1".into(),
        device_only: false,
    }]);
    host.reviews_nothing();
    let ticket = host.confirm_pairing();
    let (token, _) = host.runs_until(CREATE_PROFILE_KEY, 1);
    host.answer(token, response(401, b"{}"));
    let (_, completion) = host.runs(ticket);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::NotSignedIn)),
        "{completion:?}"
    );
    assert!(host.service.profiles.is_empty());
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert!(!unlockable(&host.account));
}

#[test]
fn a_close_ends_a_review_as_cancelled_and_a_confirmation_as_unavailable() {
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    let waiting = host.review();
    let key = host.key_effect(false);
    host.give_key(key, DEVICE_KEY);
    let (_token, request) = host.request();
    assert_eq!(Host::named(&request), PROFILES);
    let undelivered = host.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket,
                completion: Completion::Cancelled,
            } if *ticket == waiting
        )),
        "{undelivered:?}"
    );
    host.check_device();
    host.reviews_nothing();
    let waiting = host.confirm_pairing();
    let _key = host.key_effect(false);
    let undelivered = host.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket,
                completion: Completion::Cancelled,
            } if *ticket == waiting
        )),
        "{undelivered:?}"
    );
    assert_eq!(close(&host.runtime, host.handle).report, CloseReport::Clean);
    assert!(!unlockable(&host.account));
}

#[test]
fn a_service_that_keeps_losing_a_profile_key_cannot_keep_a_pairing_going() {
    let (mut host, _) = Host::registered(&[("Default", "Person 1")]);
    host.reviews_nothing();
    let ticket = host.confirm_pairing();
    // The first round registers the Profile, and the second one sees it:
    // five reads of its key have been answered when the keys are prepared
    // again. The sixth read is answered as if the key were gone. The create
    // that follows is refused, because the service holds the key, the read
    // after it shows the key, and the pairing reviews once more.
    let (token, _) = host.runs_until(PROFILE_KEY, 6);
    host.answer(token, response(404, b"{}"));
    // The third round ends the same way, and the work gives up: one
    // confirmation runs three rounds at most.
    let (token, _) = host.runs_until(PROFILE_KEY, 5);
    host.answer(token, response(404, b"{}"));
    let (asked, completion) = host.runs(ticket);
    assert_eq!(asked, [CREATE_PROFILE_KEY, PROFILE_KEY]);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Unavailable)),
        "{completion:?}"
    );
    // Nothing was created twice, and a new review and confirmation with an
    // honest service complete the pairing.
    assert_eq!(host.service.profiles.len(), 1);
    let ticket = host.review();
    let (_, completion) = host.runs(ticket);
    assert!(matches!(
        completion,
        Completion::PairingReview(PairingReview::NothingToChoose)
    ));
    let ticket = host.confirm_pairing();
    let (asked, completion) = host.runs(ticket);
    assert!(!asked.iter().any(|name| name == CREATE_PROFILE_KEY));
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Paired)),
        "{completion:?}"
    );
    assert_eq!(host.service.profiles.len(), 1);
}
