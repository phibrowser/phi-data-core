//! The startup of the account's sync, driven on the account worker: the
//! unlock of the device and the domain key, then the resolution of the
//! Profiles, up to `Ready`. While the startup is `Ready`, the rounds run
//! (`round.rs`).
//!
//! The Store's startup owns every decision: which step comes next, what an
//! answer means, when a pass failed and when the next one may start. This
//! module carries its steps to the host as effects and its answers back, and
//! fires its timers. It keeps the device private key for the life of the
//! startup and nowhere else.
//!
//! Resolving the Profiles is a repair pass of the Store's Profile
//! maintenance. This module connects the native Profile list, the reviews
//! that read the account's Profile list and Profile keys, and the
//! registration of a local Profile that the account does not know: the
//! Store reserves it, its Profile key is read and, when the account has
//! none, created and read again, and the Store completes it against the
//! native Profile list. A registration that an earlier mount reserved is
//! continued under its operation. A Profile of the account that this device
//! does not have is adopted (`profile_claim.rs`). A registration or a claim
//! that the service, the host or the Store does not let go on is left alone,
//! and the Store ends its review at its deadline. The default backfill that
//! a completed pass offers runs beside the rounds (`profile_backfill.rs`).
//! After `Ready` the Store's maintenance asks for further passes, which run
//! between two rounds (`profile_maintenance.rs`).
use super::Session;
use crate::{Answer, Completion, Effect, EffectResult, HttpAnswer, SyncStatus, UnlockStart};
use phi_core::{
    commands::NativeProfileName,
    ids::{OperationId, ProfileUuid, StoreId},
    keys::{DevicePrivateKey, http},
};
use phi_store::data::{
    self, key_effects, pairing_review,
    read::Family,
    registration, space_deletion,
    sync::{
        self,
        metadata::initial_profiles,
        profile_backfill,
        profile_maintenance::{self, repair},
        profiles::{self, register},
        publish,
        startup::{self, Attempt},
    },
};
use std::{collections::BTreeMap, time::Instant};

#[path = "profile_backfill.rs"]
mod backfill;
#[path = "profile_claim.rs"]
mod claim;
#[path = "profile_deletions.rs"]
mod deleting;
#[path = "key_state_naming.rs"]
mod key_states;
#[path = "profile_maintenance.rs"]
mod maintain;
#[path = "profile_names.rs"]
mod naming;
#[path = "sync_report.rs"]
mod report;
#[path = "retention.rs"]
mod retention;
#[path = "round.rs"]
mod round;
#[path = "invalidation_routing.rs"]
mod routing;
#[path = "invalidation_stream.rs"]
mod stream;

/// The creates of a Profile key that one registration sends at most: the
/// first one, and one more when the service still holds no key after a
/// create without an answer.
const KEY_CREATES: u8 = 2;

#[derive(Default)]
pub(super) struct State {
    active: Option<Active>,
    /// The status that the host was told last.
    announced: Option<SyncStatus>,
    /// What the reduced status of this mount knows (ABI 1.40).
    report: report::Tracker,
    /// The host asked for the unlock in this mount. A cleanup stops the
    /// unlock before it asks the service; when the service refuses the
    /// cleanup, the enrollment stands and the unlock starts again.
    wanted: bool,
}

struct Active {
    handle: startup::Handle,
    /// The operation of the Phi domain key that the startup unlocks. A round
    /// reads the key under the same operation.
    domain: OperationId,
    /// The device private key, once the host has answered with it. It is
    /// wiped when the startup ends.
    key: Option<DevicePrivateKey>,
    /// The key state that this device's envelope was named with, as the
    /// last read of it in this startup answered (`key_state_id`), or as this
    /// startup named it. Memory only; the approval of a join and the create
    /// of the `phi` key name it.
    key_state: Option<phi_core::keys::key_state::KeyStateId>,
    /// This device's envelope as the last read of it in this startup
    /// answered: the account key that a naming seals again.
    device_envelope: Option<Vec<u8>>,
    /// The naming and the vouching that a read of the `phi` key left.
    key_states: key_states::Work,
    /// The effects that the startup waits for, by serial. The unlock has one
    /// at most; a review reads several Profile keys side by side.
    flights: BTreeMap<u64, Flight>,
    retry: Option<startup::Timer>,
    /// When the Store gives up on the request of the unlock in flight.
    effect_deadline: Option<u64>,
    /// The review of the repair pass in progress.
    review: Option<Review>,
    /// When the Store asked to be asked again.
    wait_until: Option<u64>,
    /// The creations of earlier claims that the host is asked about before
    /// a native Profile list of the Profile resolution goes out.
    lookups: Option<claim::Lookups>,
    /// The default backfill that the last repair pass offered, until the
    /// startup is `Ready`.
    backfill_offer: Option<profile_backfill::InventoryAttempt>,
    /// The default backfill in progress.
    backfill: Option<backfill::Backfill>,
    /// The Profile maintenance of a startup that is `Ready`.
    maintenance: Option<maintain::Maintenance>,
    /// The rounds, which run while the startup is `Ready`.
    rounds: round::Rounds,
    /// The invalidation stream, a lane beside the rounds.
    stream: stream::Lane,
    /// The routing of the stream's hints to Chromium's own sync.
    routing: routing::Routing,
    /// The retention sweeps after `Ready`.
    sweeps: retention::Sweeps,
}

struct Review {
    child: Child,
    /// When the Store gives up on this review.
    deadline: Option<u64>,
    /// The review asked for work that is not connected, or its list has no
    /// answer. Nothing more is taken from it; the Store ends it at its
    /// deadline.
    abandoned: bool,
}

enum Child {
    Registration(profiles::Handle),
    Discovery(profiles::Handle),
}

/// A registration of a local Profile with the account that a review
/// carries: the Store's record of it, and the proof of this pass under which
/// its Profile key operation runs.
struct Registering {
    operation: OperationId,
    key_operation: OperationId,
    /// The Profile of the account that the registration makes.
    profile: ProfileUuid,
    proof: registration::DeviceAuthorization,
    /// The creates of the Profile key that this registration sent.
    creates: u8,
}

enum Flight {
    Key,
    Status(Attempt<registration::StatusAttempt>),
    Envelope(Attempt<registration::EnvelopeAttempt>),
    DomainRead(Attempt<key_effects::ReadAttempt>),
    DomainWrite(Attempt<key_effects::WriteAttempt>),
    /// The create of the `phi` key bound to the key state of this device.
    BoundDomainWrite(Attempt<key_effects::WriteAttempt>),
    /// The naming of this device's envelope with a key state, by the
    /// generation of the owed work.
    KeyStateNaming(u64, phi_core::keys::key_state::KeyStateId),
    /// The vouch for the `phi` key, by the generation of the owed work.
    KeyStateVouch(u64),
    /// The native Profile list for the maintenance.
    Profiles(profile_maintenance::InventoryAttempt),
    RegistrationProfiles(register::InventoryAttempt),
    RegistrationList(register::ListAttempt),
    RegistrationKey(register::KeyAttempt),
    /// The read of the Profile key of a registration.
    RegisteredKeyRead(key_effects::ReadAttempt, Registering),
    /// The create of the Profile key of a registration.
    RegisteredKeyWrite(key_effects::WriteAttempt, Registering),
    /// The native Profile list against which a registration is completed.
    RegistrationCompletion(register::CompletionAttempt),
    DiscoveryProfiles(profiles::InventoryAttempt),
    DiscoveryList(profiles::ListAttempt),
    DiscoveryKey(profiles::KeyAttempt),
    /// The question what became of the creation of an earlier claim.
    ClaimLookup(profiles::claims::native::Attempt),
    /// The comparison of the name of a Profile of the account with the
    /// names of the Profiles of the device.
    ClaimCompare(profiles::NamesAttempt),
    /// The read of the Profile key of a claim.
    ClaimKey(key_effects::ReadAttempt, claim::Claiming),
    /// The names that the creation of a claim's native Profile would refuse.
    ClaimNames(profiles::claims::native::NamesAttempt, claim::Claiming),
    /// The creation of a claim's native Profile.
    ClaimCreate(profiles::claims::native::Attempt, claim::Claiming),
    /// The native Profile list against which a claim is completed.
    ClaimCompletion(profiles::claims::completion::Attempt),
    /// The native Profile list of the default backfill.
    BackfillProfiles(profile_backfill::InventoryAttempt),
    /// The read of a Profile key for the default backfill.
    BackfillRead(profile_backfill::ReadAttempt),
    /// The replacement of a Profile key envelope by the default backfill.
    BackfillWrite(profile_backfill::WriteAttempt),
    /// The native Profile list of a round.
    RoundProfiles(sync::InventoryAttempt),
    /// One page of a round's pull.
    Pull(sync::PullAttempt),
    /// The native Profile list that a round's publication asked for.
    PublicationProfiles(initial_profiles::Attempt),
    /// One commit of a round's publication.
    Commit(publish::Attempt),
    /// The observation of a Space that the account deleted.
    SpaceHideReview(space_deletion::Review),
    /// The hide of a Space that the account deleted, or the question what an
    /// earlier hide did.
    SpaceHide(space_deletion::Attempt),
    /// Whether the host would refuse the name that a native Profile lost to
    /// a suffix.
    NameCheck(sync::metadata::names::reclaim::Check),
    /// The rename of a native Profile in a round, or the question what an
    /// earlier rename did.
    ProfileRename(sync::metadata::names::Attempt, naming::After),
    /// The observation of a native Profile that the account deleted.
    ProfileReview(data::profile_deletion::remote::Review),
    /// The deletion of a native Profile in a round, or the question what an
    /// earlier deletion did.
    ProfileDelete(data::profile_deletion::NativeAttempt),
    /// The open of the invalidation stream, a lane beside the rounds.
    StreamOpen,
}
impl Flight {
    /// A request of the unlock, which the Store gives two minutes.
    fn of_unlock(&self) -> bool {
        matches!(
            self,
            Self::Status(_)
                | Self::Envelope(_)
                | Self::DomainRead(_)
                | Self::DomainWrite(_)
                | Self::BoundDomainWrite(_)
        )
    }
    /// The naming of this device or the vouch for the `phi` key, which run
    /// beside the startup and the rounds and change no status.
    fn of_key_state(&self) -> bool {
        matches!(self, Self::KeyStateNaming(..) | Self::KeyStateVouch(_))
    }
    /// An effect of a review, which ends with the review.
    fn of_review(&self) -> bool {
        matches!(
            self,
            Self::RegistrationProfiles(_)
                | Self::RegistrationList(_)
                | Self::RegistrationKey(_)
                | Self::RegisteredKeyRead(..)
                | Self::RegisteredKeyWrite(..)
                | Self::RegistrationCompletion(_)
                | Self::DiscoveryProfiles(_)
                | Self::DiscoveryList(_)
                | Self::DiscoveryKey(_)
                | Self::ClaimCompare(_)
                | Self::ClaimKey(..)
                | Self::ClaimNames(..)
                | Self::ClaimCreate(..)
                | Self::ClaimCompletion(_)
        )
    }
    /// An effect of a round, which ends with the round.
    fn of_round(&self) -> bool {
        matches!(
            self,
            Self::RoundProfiles(_)
                | Self::Pull(_)
                | Self::PublicationProfiles(_)
                | Self::Commit(_)
                | Self::SpaceHideReview(_)
                | Self::SpaceHide(_)
                | Self::NameCheck(_)
                | Self::ProfileRename(..)
                | Self::ProfileReview(_)
                | Self::ProfileDelete(_)
        )
    }
    /// An effect of the default backfill, which ends with the backfill.
    fn of_backfill(&self) -> bool {
        matches!(
            self,
            Self::BackfillProfiles(_) | Self::BackfillRead(_) | Self::BackfillWrite(_)
        )
    }
    /// Whether the next step waits for this answer. The key reads of a
    /// review run side by side, and the default backfill runs beside the
    /// startup and the rounds.
    fn blocks(&self) -> bool {
        !matches!(
            self,
            Self::RegistrationKey(_) | Self::DiscoveryKey(_) | Self::StreamOpen
        ) && !self.of_backfill()
            && !self.of_key_state()
    }
}

/// What a review does next.
enum Next {
    /// A key read went out; there can be more.
    Sent,
    /// The review waits for answers, or until the given time.
    Wait(Option<u64>),
    /// The review asks for work that is not connected.
    Abandon,
    Over,
}

fn sync_status(status: startup::Status) -> SyncStatus {
    match status {
        startup::Status::Unlocking => SyncStatus::Unlocking,
        startup::Status::Resolving => SyncStatus::Resolving,
        startup::Status::Ready => SyncStatus::Ready,
        startup::Status::Waiting => SyncStatus::Waiting,
        startup::Status::NeedsJoin => SyncStatus::NeedsJoin,
        startup::Status::NotSignedIn => SyncStatus::NotSignedIn,
    }
}

fn inventory(list: Option<Vec<NativeProfileName>>) -> pairing_review::InventoryResult {
    match list {
        Some(list) => pairing_review::InventoryResult::Observed(
            list.into_iter()
                .map(|profile| pairing_review::NativeProfile {
                    id: profile.id,
                    name: profile.name,
                    device_only: profile.device_only,
                })
                .collect(),
        ),
        None => pairing_review::InventoryResult::Unavailable,
    }
}

/// A read whose path the Store names and whose answer the Store reads.
fn get(path: impl Into<String>) -> http::Request {
    http::Request {
        method: http::Method::Get,
        path: path.into(),
        body: None,
    }
}

impl Session<'_, '_, '_> {
    /// Starts the unlock, or asks the running one for another pass.
    pub(super) fn start_unlock(&mut self, store: StoreId) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        self.unlock.wanted = true;
        let now = self.now();
        if let Some(active) = &self.unlock.active {
            let handle = active.handle.clone();
            match self.store.request_sync_startup(self.token, &handle, now) {
                Ok(update) => {
                    self.apply_unlock(update);
                    self.pump_unlock();
                    return Completion::Unlock(UnlockStart::Started);
                }
                // The startup takes no demand any more (it ended for good,
                // or the Store withdrew it): decide anew below.
                Err(_) => self.end_unlock(),
            }
        }
        let enrollment = match self.store.unlockable_enrollment(self.token) {
            Ok(Some(enrollment)) => enrollment,
            Ok(None) => return Completion::Unlock(UnlockStart::NotEnrolled),
            Err(error) => return Completion::Failed(error),
        };
        let domain = match enrollment.domain {
            Some(domain) => domain,
            None => {
                let mut id = [0; 16];
                if getrandom::fill(&mut id).is_err() {
                    return Completion::Failed(data::Error::Key(
                        phi_core::keys::Error::RandomUnavailable,
                    ));
                }
                OperationId::from_bytes(id)
            }
        };
        match self
            .store
            .begin_sync_startup(self.token, enrollment.registration, domain, now)
        {
            Ok(handle) => {
                self.announce_startup();
                let serial = self.mount.request(Effect::ReadDeviceKey);
                self.unlock.active = Some(Active {
                    handle,
                    domain,
                    key: None,
                    key_state: None,
                    device_envelope: None,
                    key_states: key_states::Work::default(),
                    flights: BTreeMap::from([(serial, Flight::Key)]),
                    retry: None,
                    effect_deadline: None,
                    review: None,
                    wait_until: None,
                    lookups: None,
                    backfill_offer: None,
                    backfill: None,
                    maintenance: None,
                    rounds: round::Rounds::default(),
                    stream: stream::Lane::default(),
                    routing: routing::Routing::default(),
                    sweeps: retention::Sweeps::default(),
                });
                self.refresh_unlock();
                Completion::Unlock(UnlockStart::Started)
            }
            Err(error) => Completion::Failed(error),
        }
    }

    /// Takes an answer when it belongs to the startup or to a round;
    /// otherwise hands it back. `received_ms` is the wall-clock time at
    /// which the host handed the answer over.
    pub(super) fn unlock_answer(
        &mut self,
        serial: u64,
        answer: Answer,
        received_ms: i64,
    ) -> Option<Answer> {
        let flight = match &mut self.unlock.active {
            Some(active) => active.flights.remove(&serial),
            None => None,
        };
        let Some(flight) = flight else {
            return Some(answer);
        };
        // The reduced status names the problem of a pass that fails by the
        // answers of the service that the pass saw (ABI 1.40).
        if !flight.of_round()
            && !flight.of_key_state()
            && let Answer::Result(EffectResult::Http(http)) = &answer
        {
            self.unlock.report.pass_answer(http);
        }
        match (flight, answer) {
            (Flight::Key, Answer::DeviceKey(key)) => {
                if let Some(active) = &mut self.unlock.active {
                    active.key = Some(key);
                }
            }
            // The host's secret store cannot be read now (ABI 1.67): whether
            // the key exists is not known. The unlock ends as for a missing
            // key, with its own status, and nothing of the key is created,
            // changed or sent; a new request reads the key again. It is never
            // taken for a missing key.
            (Flight::Key, Answer::Result(EffectResult::DeviceKeyUnavailable)) => {
                self.end_unlock();
                self.announce_startup();
                self.announce_sync(SyncStatus::DeviceKeyUnavailable);
                return None;
            }
            // The registry admits only an answer of the device key's kind:
            // the key, its absence, or the store's unavailability above.
            (Flight::Key, _) => {
                // Without its key the device cannot be checked at all.
                self.end_unlock();
                self.announce_startup();
                self.announce_sync(SyncStatus::DeviceKeyMissing);
                return None;
            }
            (
                Flight::SpaceHideReview(review),
                Answer::Result(EffectResult::SpaceObserved(observation)),
            ) => {
                self.with_device_key(|session, key| {
                    session.space_hide_reviewed(review, observation, received_ms, key);
                });
            }
            (Flight::SpaceHide(attempt), Answer::Result(EffectResult::SpaceHidden(outcome))) => {
                self.with_device_key(|session, key| {
                    session.space_hidden(attempt, outcome, received_ms, key);
                });
            }
            (Flight::NameCheck(check), Answer::Result(EffectResult::ProfileNames(names))) => {
                self.with_device_key(|session, key| {
                    session.round_name_checked(check, names, key);
                });
            }
            (
                Flight::ProfileRename(attempt, after),
                Answer::Result(EffectResult::ProfileRenamed(answer)),
            ) => {
                self.with_device_key(|session, key| {
                    session.profile_renamed(attempt, answer, after, key);
                });
            }
            (Flight::KeyStateNaming(generation, state), answer) => {
                self.key_state_named(generation, state, answer);
            }
            (Flight::KeyStateVouch(generation), answer) => {
                self.key_state_vouched(generation, answer);
            }
            (Flight::StreamOpen, Answer::Result(EffectResult::StreamOpened(head))) => {
                self.stream_opened(head, received_ms);
            }
            (
                Flight::ProfileReview(review),
                Answer::Result(EffectResult::ProfileObserved(observation)),
            ) => {
                self.with_device_key(|session, key| {
                    session.profile_observed(review, observation, received_ms, key);
                });
            }
            (
                Flight::ProfileDelete(attempt),
                Answer::Result(EffectResult::ProfileDeleted(result)),
            ) => {
                self.with_device_key(|session, key| {
                    session.profile_deleted(attempt, result, received_ms, key);
                });
            }
            (
                Flight::ClaimLookup(attempt),
                Answer::Result(EffectResult::ProfileCreation(creation)),
            ) => self.creation_looked_up(attempt, creation),
            (
                Flight::ClaimCompare(attempt),
                Answer::Result(EffectResult::ProfileNamesCompared(compared)),
            ) => self.names_compared(attempt, compared),
            (
                Flight::ClaimNames(attempt, claiming),
                Answer::Result(EffectResult::ProfileNames(names)),
            ) => {
                self.with_device_key(|session, key| {
                    session.claim_names_checked(attempt, claiming, names, key);
                });
            }
            (
                Flight::ClaimCreate(attempt, claiming),
                Answer::Result(EffectResult::ProfileCreation(creation)),
            ) => {
                self.with_device_key(|session, key| {
                    session.claim_created(attempt, &claiming, creation, key);
                });
            }
            (flight, answer) => {
                if flight.of_unlock()
                    && let Some(active) = &mut self.unlock.active
                {
                    active.effect_deadline = None;
                }
                // The registry admits only an answer of the effect's kind.
                // Anything else reads as no answer.
                let (response, list) = match answer {
                    Answer::Result(EffectResult::Http(response)) => (response, None),
                    Answer::Result(EffectResult::Profiles(list)) => (HttpAnswer::NoResponse, list),
                    _ => (HttpAnswer::NoResponse, None),
                };
                self.with_device_key(|session, key| {
                    session.finish_startup_step(flight, &response, list, received_ms, key);
                });
            }
        }
        self.pump_unlock();
        None
    }

    /// Runs `step` with the device key. The key leaves the startup's state
    /// for the call and returns to it, unless the startup ended: then it is
    /// wiped.
    fn with_device_key(&mut self, step: impl FnOnce(&mut Self, &DevicePrivateKey)) {
        let Some(key) = self
            .unlock
            .active
            .as_mut()
            .and_then(|active| active.key.take())
        else {
            return;
        };
        step(self, &key);
        if let Some(active) = &mut self.unlock.active {
            active.key = Some(key);
        }
    }

    /// Gives one answer of the host to the Store's step that asked for it.
    fn finish_startup_step(
        &mut self,
        flight: Flight,
        response: &HttpAnswer,
        list: Option<Vec<NativeProfileName>>,
        received_ms: i64,
        key: &DevicePrivateKey,
    ) {
        let now = self.now();
        let answer = response.as_answer();
        let finished = match flight {
            Flight::Status(attempt) => {
                let read = http::read_devices(answer);
                let result = match &read {
                    http::Devices::Listed(devices) => registration::StatusResult::Devices(devices),
                    http::Devices::Unauthorized => registration::StatusResult::Unauthorized,
                    http::Devices::Unavailable => registration::StatusResult::Unavailable,
                };
                self.store.finish_sync_startup_status(attempt, result, now)
            }
            Flight::Envelope(attempt) => {
                let (read, key_state) = http::read_device_envelope_named(answer);
                if let Some(active) = &mut self.unlock.active {
                    active.key_state = key_state;
                    active.device_envelope = match &read {
                        http::Envelope::Found(bytes) => Some(bytes.clone()),
                        _ => None,
                    };
                }
                let result = match &read {
                    http::Envelope::Found(bytes) => registration::EnvelopeResult::Envelope(bytes),
                    http::Envelope::Missing => registration::EnvelopeResult::Missing,
                    http::Envelope::Unauthorized => registration::EnvelopeResult::Unauthorized,
                    http::Envelope::Unavailable => registration::EnvelopeResult::Unavailable,
                };
                self.store
                    .finish_sync_startup_envelope(attempt, result, key, now)
            }
            Flight::DomainRead(attempt) => {
                let (read, states) = http::read_domain_key_named(answer);
                let result = match &read {
                    http::Envelope::Found(bytes) => key_effects::ReadResult::Envelope(bytes),
                    http::Envelope::Missing => key_effects::ReadResult::Missing,
                    http::Envelope::Unauthorized => key_effects::ReadResult::Unauthorized,
                    http::Envelope::Unavailable => key_effects::ReadResult::Unavailable,
                };
                let finished = self
                    .store
                    .finish_sync_startup_domain_read(attempt, result, key, now);
                // The Store opened the key with this device's account key:
                // the read is evidence of its key state.
                if let (http::Envelope::Found(bytes), Ok(update)) = (&read, &finished)
                    && matches!(
                        update.status,
                        startup::Status::Resolving | startup::Status::Ready
                    )
                {
                    self.key_state_evidence(bytes, states);
                }
                finished
            }
            Flight::DomainWrite(attempt) => {
                let result = match http::read_put_domain_key(answer) {
                    http::Written::Applied => key_effects::WriteResult::Applied,
                    http::Written::Conflict => key_effects::WriteResult::Conflict,
                    http::Written::Unauthorized => key_effects::WriteResult::Unauthorized,
                    http::Written::Unavailable => key_effects::WriteResult::Unavailable,
                };
                if result != key_effects::WriteResult::Conflict {
                    self.key_state_created();
                }
                self.store
                    .finish_sync_startup_domain_write(attempt, result, now)
            }
            // The conditional create writes nothing on a 404 (an instance
            // without the route) or on `key_state_changed`: the Store waits
            // and tries again later, and nothing falls back to the
            // unconditional create.
            Flight::BoundDomainWrite(attempt) => {
                let result = match http::read_put_bound_domain_key(answer) {
                    http::BoundWritten::Written => key_effects::WriteResult::Applied,
                    http::BoundWritten::Conflict => key_effects::WriteResult::Conflict,
                    http::BoundWritten::Unauthorized => key_effects::WriteResult::Unauthorized,
                    http::BoundWritten::RouteMissing
                    | http::BoundWritten::KeyStateChanged
                    | http::BoundWritten::Unavailable => key_effects::WriteResult::Unavailable,
                };
                if result != key_effects::WriteResult::Conflict {
                    self.key_state_created();
                }
                self.store
                    .finish_sync_startup_domain_write(attempt, result, now)
            }
            // The answers below belong to the Profile maintenance and its
            // reviews, which keep their own state: the startup's status is
            // read again afterwards.
            Flight::Profiles(attempt) => {
                // A list that cannot be read leaves the maintenance without
                // a pass; the Store says so through its next step. The Store
                // follows a list that it can read first, and the host
                // learns what that moved.
                let before = list.is_some().then(|| self.profile_marks()).flatten();
                let _ =
                    self.store
                        .finish_profile_maintenance_inventory(attempt, inventory(list), now);
                self.followed_natives(before, None);
                return self.refresh_unlock();
            }
            Flight::RegistrationProfiles(attempt) => {
                match self.store.finish_profile_registration_inventory(
                    attempt,
                    inventory(list),
                    now,
                ) {
                    Ok(list) => {
                        let request = get(list.path());
                        self.send_unlock_request(request, Flight::RegistrationList(list));
                    }
                    Err(_) => self.end_review(),
                }
                return;
            }
            Flight::DiscoveryProfiles(attempt) => {
                match self
                    .store
                    .finish_profile_discovery_inventory(attempt, inventory(list), now)
                {
                    Ok(list) => {
                        let request = get(list.path());
                        self.send_unlock_request(request, Flight::DiscoveryList(list));
                    }
                    Err(_) => self.end_review(),
                }
                return;
            }
            Flight::RegistrationList(attempt) => {
                match response {
                    HttpAnswer::Response { status, body, .. } => {
                        if self
                            .store
                            .finish_profile_registration_list(attempt, *status, body, now)
                            .is_err()
                        {
                            self.end_review();
                        }
                    }
                    HttpAnswer::NoResponse => self.abandon_review(),
                }
                return self.refresh_unlock();
            }
            Flight::DiscoveryList(attempt) => {
                match response {
                    HttpAnswer::Response { status, body, .. } => {
                        if self
                            .store
                            .finish_profile_discovery_list(attempt, *status, body, now)
                            .is_err()
                        {
                            self.end_review();
                        }
                    }
                    HttpAnswer::NoResponse => self.abandon_review(),
                }
                return self.refresh_unlock();
            }
            // A key read without an answer stays open in the review, which
            // then ends at its deadline. What a refused answer means is the
            // review's to say at its next step.
            Flight::RegistrationKey(attempt) => {
                if let HttpAnswer::Response { status, body, .. } = response {
                    let _ = self
                        .store
                        .finish_profile_registration_key(attempt, *status, body, key, now);
                }
                return self.refresh_unlock();
            }
            Flight::DiscoveryKey(attempt) => {
                if let HttpAnswer::Response { status, body, .. } = response {
                    let _ = self
                        .store
                        .finish_profile_discovery_key(attempt, *status, body, key, now);
                }
                return self.refresh_unlock();
            }
            Flight::RegisteredKeyRead(attempt, registering) => {
                let read = http::read_profile_key(&registering.profile, answer);
                let result = match &read {
                    http::Envelope::Found(bytes) => key_effects::ReadResult::Envelope(bytes),
                    http::Envelope::Missing => key_effects::ReadResult::Missing,
                    http::Envelope::Unauthorized => key_effects::ReadResult::Unauthorized,
                    http::Envelope::Unavailable => key_effects::ReadResult::Unavailable,
                };
                let finished = self.store.finish_key_read(attempt, result, key);
                self.announce(&[Family::Profiles]);
                if read == http::Envelope::Unauthorized {
                    return self.token_refused();
                }
                match finished {
                    Ok(operation) => self.registered_key_read(operation.phase, registering, key),
                    Err(_) => self.abandon_review(),
                }
                return self.refresh_unlock();
            }
            Flight::RegisteredKeyWrite(attempt, registering) => {
                let result = match http::read_put_profile_key(answer) {
                    http::Written::Applied => key_effects::WriteResult::Applied,
                    http::Written::Conflict => key_effects::WriteResult::Conflict,
                    http::Written::Unauthorized => key_effects::WriteResult::Unauthorized,
                    http::Written::Unavailable => key_effects::WriteResult::Unavailable,
                };
                let finished = self.store.finish_key_write(attempt, result);
                if result == key_effects::WriteResult::Unauthorized {
                    return self.token_refused();
                }
                // What the service holds now is read: only that makes the
                // key usable.
                if finished.is_err() || !self.read_registered_key(registering) {
                    self.announce(&[Family::Profiles]);
                    self.abandon_review();
                }
                return self.refresh_unlock();
            }
            Flight::RegistrationCompletion(attempt) => {
                let completed = self.store.finish_profile_registration_completion(
                    attempt,
                    inventory(list),
                    key,
                    now,
                );
                self.announce(&[Family::Profiles]);
                if completed.is_err() {
                    self.abandon_review();
                }
                return self.refresh_unlock();
            }
            Flight::ClaimKey(attempt, claiming) => {
                self.claim_key_read(attempt, claiming, response, key);
                return self.refresh_unlock();
            }
            Flight::ClaimCompletion(attempt) => {
                self.claim_completed(attempt, list, key);
                return self.refresh_unlock();
            }
            Flight::BackfillProfiles(attempt) => return self.backfill_listed(attempt, list, key),
            Flight::BackfillRead(attempt) => return self.backfill_read(attempt, response, key),
            Flight::BackfillWrite(attempt) => {
                return self.backfill_written(attempt, response, key);
            }
            Flight::RoundProfiles(attempt) => return self.round_profiles(attempt, list),
            Flight::Pull(attempt) => {
                return self.round_page(attempt, response, received_ms, key);
            }
            Flight::PublicationProfiles(attempt) => {
                return self.publication_profiles(attempt, list, key);
            }
            Flight::Commit(attempt) => {
                return self.round_commit(attempt, response, received_ms, key);
            }
            // The registry admits only an answer of the effect's kind, so
            // these have their own answers and never arrive here.
            Flight::SpaceHideReview(_)
            | Flight::SpaceHide(_)
            | Flight::NameCheck(_)
            | Flight::ProfileRename(..)
            | Flight::ProfileReview(_)
            | Flight::ProfileDelete(_)
            | Flight::StreamOpen
            | Flight::KeyStateNaming(..)
            | Flight::KeyStateVouch(_)
            | Flight::ClaimLookup(_)
            | Flight::ClaimCompare(_)
            | Flight::ClaimNames(..)
            | Flight::ClaimCreate(..) => return,
            Flight::Key => Err(data::Error::InvalidData),
        };
        match finished {
            Ok(update) => self.apply_unlock(update),
            // The Store ended the pass itself: read where it stands.
            Err(_) => self.refresh_unlock(),
        }
    }

    /// Takes the Store's next steps until one waits for the host or the pass
    /// ends. Once the startup is ready, the next round starts when it is due.
    pub(super) fn pump_unlock(&mut self) {
        self.with_device_key(Self::pump_unlock_with);
        // The startup rests: it waits for the host, for a timer, or it ended.
        self.announce_startup();
    }

    /// Tells the host the view revision that the steps of the startup left.
    /// They change no family, so the change names none. It is told at two
    /// kinds of places: before the host is asked for something, and when the
    /// driver rests. While a round runs nothing is told here: a round
    /// announces its own steps.
    fn announce_startup(&mut self) {
        if !self.round_runs() {
            self.announce_revision();
        }
    }

    fn pump_unlock_with(&mut self, key: &DevicePrivateKey) {
        loop {
            let Some(active) = &self.unlock.active else {
                return;
            };
            if active.flights.values().any(Flight::blocks) {
                return;
            }
            let handle = active.handle.clone();
            let now = self.now();
            if let Some(review) = &active.review {
                if review.abandoned {
                    return;
                }
                match self.review_step(now, key) {
                    Next::Sent => {}
                    Next::Wait(until) => {
                        if let Some(active) = &mut self.unlock.active {
                            active.wait_until = until;
                        }
                        return;
                    }
                    Next::Abandon => {
                        self.abandon_review();
                        return;
                    }
                    Next::Over => self.end_review(),
                }
                continue;
            }
            // The startup rests at `Ready`, and the rounds run.
            match self.store.sync_startup_update(self.token, &handle) {
                Ok(update)
                    if update.status == startup::Status::Ready && self.rounds_authorized() =>
                {
                    self.apply_unlock(update);
                    // The rounds take over: what the startup left is told
                    // before the first step of a round.
                    self.announce_startup();
                    // The stream is a lane of its own beside them, and so is
                    // the naming of this device's key state.
                    self.stream_pump();
                    self.key_state_pump(key);
                    // Between two rounds the Profile maintenance has its
                    // turn: a pass that it asks for comes before a round.
                    match self.maintain_profiles(key) {
                        maintain::Maintained::Nothing => {}
                        maintain::Maintained::Again => continue,
                        maintain::Maintained::Hold => return,
                    }
                    self.schedule_round(key);
                    return;
                }
                Ok(_) => {}
                Err(_) => {
                    self.stop_unlock();
                    return;
                }
            }
            let work = self
                .store
                .advance_sync_startup(self.token, &handle, key, now);
            let finished = match work {
                Ok(startup::Work::Status(attempt)) => {
                    // A new pass begins with the check of the device. The
                    // default backfill of the pass before, or its offer,
                    // belongs to the authorization of that pass and ends.
                    // So does the maintenance that the pass before left.
                    self.end_backfill();
                    self.end_maintenance();
                    self.send_unlock_request(http::list_devices(), Flight::Status(attempt));
                    return;
                }
                Ok(startup::Work::Envelope(attempt)) => {
                    match http::device_envelope(attempt.device_id()) {
                        Some(request) => {
                            self.send_unlock_request(request, Flight::Envelope(attempt));
                            return;
                        }
                        // No request can name this device: the answer is
                        // that none is available.
                        None => self.store.finish_sync_startup_envelope(
                            attempt,
                            registration::EnvelopeResult::Unavailable,
                            key,
                            now,
                        ),
                    }
                }
                Ok(startup::Work::DomainRead(attempt))
                    if *attempt.target() == key_effects::Target::PhiDomain =>
                {
                    self.send_unlock_request(http::domain_key(), Flight::DomainRead(attempt));
                    return;
                }
                Ok(startup::Work::DomainRead(attempt)) => {
                    self.store.finish_sync_startup_domain_read(
                        attempt,
                        key_effects::ReadResult::Unavailable,
                        key,
                        now,
                    )
                }
                // The domain key is created, never replaced. With the key
                // state of this device's envelope it is created only on the
                // conditional route bound to it, as the Mac client does; the
                // key state is read here, right before the create.
                Ok(startup::Work::DomainWrite(attempt))
                    if *attempt.target() == key_effects::Target::PhiDomain
                        && attempt.expected().is_none() =>
                {
                    let key_state = self.ready_key_state();
                    match key_state {
                        None => {
                            let request = http::put_domain_key(attempt.envelope());
                            self.send_unlock_request(request, Flight::DomainWrite(attempt));
                            return;
                        }
                        Some(state) => {
                            match http::put_bound_domain_key(&state, attempt.envelope()) {
                                Some(request) => {
                                    self.send_unlock_request(
                                        request,
                                        Flight::BoundDomainWrite(attempt),
                                    );
                                    return;
                                }
                                // No request can carry this key state:
                                // nothing is written.
                                None => self.store.finish_sync_startup_domain_write(
                                    attempt,
                                    key_effects::WriteResult::Unavailable,
                                    now,
                                ),
                            }
                        }
                    }
                }
                Ok(startup::Work::DomainWrite(attempt)) => {
                    self.store.finish_sync_startup_domain_write(
                        attempt,
                        key_effects::WriteResult::Unavailable,
                        now,
                    )
                }
                Ok(startup::Work::Wait(update)) => {
                    self.apply_unlock(update);
                    return;
                }
                Ok(startup::Work::ObserveProfiles(attempt)) => {
                    self.ask_after_lookups(claim::Then::Maintenance(attempt));
                    return;
                }
                Ok(startup::Work::Repair { work, update }) => {
                    let deadline = update.repair_deadline_ms;
                    match *work {
                        repair::Work::Register(attempt) => {
                            self.begin_review(
                                Child::Registration(attempt.handle().clone()),
                                deadline,
                            );
                            self.ask_profiles(Flight::RegistrationProfiles(attempt));
                            return;
                        }
                        repair::Work::Discover(attempt) => {
                            self.begin_review(Child::Discovery(attempt.handle().clone()), deadline);
                            self.ask_after_lookups(claim::Then::Discovery(attempt));
                            return;
                        }
                        // The pass ended. The default backfill that it
                        // offers begins when the startup is `Ready`.
                        repair::Work::Complete { backfill, .. } => {
                            self.end_backfill();
                            if let Some(active) = &mut self.unlock.active {
                                active.backfill_offer = backfill;
                            }
                            self.refresh_unlock();
                            continue;
                        }
                        repair::Work::Wait { deadline_ms } => {
                            if let Some(active) = &mut self.unlock.active {
                                active.wait_until = deadline_ms.or(deadline);
                            }
                            self.refresh_unlock();
                            return;
                        }
                        // No pass runs: the maintenance waits for a native
                        // Profile list, which nothing asks for again yet.
                        repair::Work::Idle => {
                            self.refresh_unlock();
                            return;
                        }
                    }
                }
                // The pass ended: the rounds take over its authorization.
                Ok(startup::Work::Ready(ready)) => {
                    self.begin_maintenance(ready.maintenance);
                    self.authorize_rounds(ready.authorization);
                    self.refresh_unlock();
                    if self.unlock.announced == Some(SyncStatus::Ready) {
                        // The default backfill runs beside the rounds.
                        self.begin_backfill();
                        self.announce_startup();
                        self.schedule_round(key);
                        self.stream_pump();
                        self.key_state_pump(key);
                    }
                    return;
                }
                Err(_) => {
                    self.refresh_unlock();
                    return;
                }
            };
            match finished {
                Ok(update) => self.apply_unlock(update),
                Err(_) => self.refresh_unlock(),
            }
        }
    }

    /// Takes the next step of the review in progress.
    fn review_step(&mut self, now: u64, key: &DevicePrivateKey) -> Next {
        let Some(review) = self
            .unlock
            .active
            .as_ref()
            .and_then(|active| active.review.as_ref())
        else {
            return Next::Over;
        };
        match &review.child {
            Child::Registration(child) => {
                let child = child.clone();
                match self
                    .store
                    .next_profile_registration_review(self.token, &child, now)
                {
                    Ok(register::Work::Read(attempt)) => {
                        let request = get(attempt.path());
                        self.send_unlock_request(request, Flight::RegistrationKey(attempt));
                        Next::Sent
                    }
                    Ok(register::Work::Wait) => Next::Wait(None),
                    Ok(register::Work::Eligible(selection)) => {
                        self.register_profile(selection, now, key)
                    }
                    Ok(register::Work::Blocked | register::Work::Done) | Err(_) => Next::Over,
                }
            }
            Child::Discovery(child) => {
                let child = child.clone();
                match self.store.next_profile_discovery(self.token, &child, now) {
                    Ok(profiles::Work::Read(attempt)) => {
                        let request = get(attempt.path());
                        self.send_unlock_request(request, Flight::DiscoveryKey(attempt));
                        Next::Sent
                    }
                    Ok(profiles::Work::Wait(until)) => Next::Wait(until),
                    // A Profile of the account that this device does not
                    // have: the host compares the names.
                    Ok(profiles::Work::Compare(attempt)) => {
                        self.compare_names(attempt);
                        Next::Sent
                    }
                    Ok(profiles::Work::Done) | Err(_) => Next::Over,
                }
            }
        }
    }

    /// The review found a local Profile that the account does not know:
    /// the Store reserves its registration, and its Profile key is read.
    fn register_profile(
        &mut self,
        selection: register::Selection,
        now: u64,
        key: &DevicePrivateKey,
    ) -> Next {
        let Some(handle) = self
            .unlock
            .active
            .as_ref()
            .map(|active| active.handle.clone())
        else {
            return Next::Over;
        };
        // The Profile key operation runs under the proof of this pass.
        let Ok(Some(proof)) = self.store.sync_startup_authorization(&handle) else {
            return Next::Abandon;
        };
        // A registration that an earlier mount reserved is continued under
        // its operation: the Store reserves no second one for the Profile.
        let operation = match self
            .store
            .reserved_profile_registration(self.token, selection.local())
        {
            Ok(Some(reserved)) => reserved.operation,
            Ok(None) => {
                let mut id = [0; 16];
                if getrandom::fill(&mut id).is_err() {
                    return Next::Abandon;
                }
                OperationId::from_bytes(id)
            }
            Err(_) => return Next::Abandon,
        };
        let reserved = self
            .store
            .reserve_profile_registration(selection, operation, key, now);
        match reserved {
            Ok(reserved) => {
                let registering = Registering {
                    operation,
                    key_operation: reserved.key_operation,
                    profile: reserved.profile,
                    proof,
                    creates: 0,
                };
                if self.read_registered_key(registering) {
                    Next::Sent
                } else {
                    // The reservation stands without a read.
                    self.announce(&[Family::Profiles]);
                    Next::Abandon
                }
            }
            // The reservation was made for another enrollment or another
            // state of the Profile. The Store stops it, which ends this
            // review, and a later pass reserves anew.
            Err(data::Error::OperationIdConflict) => {
                let _ = self.store.stop_profile_registration(self.token, operation);
                self.announce(&[Family::Profiles]);
                Next::Over
            }
            Err(_) => Next::Abandon,
        }
    }

    /// The service refused the account's token at a request of a
    /// registration, which the startup does not carry itself. The Store
    /// withdrew the device's authorization with that answer, so the pass is
    /// over: the host is told to sign in, and a new request starts anew.
    fn token_refused(&mut self) {
        self.announce(&[Family::Profiles]);
        self.end_unlock();
        self.announce_sync(SyncStatus::NotSignedIn);
    }

    /// Reads the Profile key of a registration. `false` when the Store
    /// issues no read.
    fn read_registered_key(&mut self, registering: Registering) -> bool {
        match self
            .store
            .issue_key_read(self.token, registering.key_operation, &registering.proof)
        {
            Ok(attempt) => {
                // The Store recorded the read: the host knows the revision
                // before it is asked to send.
                self.announce(&[Family::Profiles]);
                let request = http::profile_key(&registering.profile);
                self.send_unlock_request(request, Flight::RegisteredKeyRead(attempt, registering));
                true
            }
            Err(_) => false,
        }
    }

    /// The service said what it holds for the Profile key of a
    /// registration.
    fn registered_key_read(
        &mut self,
        phase: key_effects::Phase,
        mut registering: Registering,
        key: &DevicePrivateKey,
    ) {
        match phase {
            // The service holds the key that this registration made: the
            // Store completes the registration against the native list.
            key_effects::Phase::Ready => {
                let Some(child) = self.registration_child() else {
                    return;
                };
                let now = self.now();
                match self.store.issue_profile_registration_completion(
                    self.token,
                    &child,
                    registering.operation,
                    key,
                    now,
                ) {
                    Ok(register::CompletionWork::Observe(attempt)) => {
                        self.announce(&[Family::Profiles]);
                        self.ask_profiles(Flight::RegistrationCompletion(attempt));
                    }
                    // It is completed already: the review goes on.
                    Ok(register::CompletionWork::Completed(_)) => {}
                    Err(_) => self.abandon_review(),
                }
            }
            key_effects::Phase::NeedsWrite if registering.creates < KEY_CREATES => {
                registering.creates += 1;
                match self.store.issue_key_write(
                    self.token,
                    registering.key_operation,
                    &registering.proof,
                ) {
                    Ok(attempt) => {
                        self.announce(&[Family::Profiles]);
                        let request =
                            http::put_profile_key(&registering.profile, attempt.envelope());
                        self.send_unlock_request(
                            request,
                            Flight::RegisteredKeyWrite(attempt, registering),
                        );
                    }
                    Err(_) => self.abandon_review(),
                }
            }
            // No answer settles the key in this pass. The registration stays
            // reserved, and a later pass continues it.
            _ => self.abandon_review(),
        }
    }

    /// The handle of the registration review in progress.
    fn registration_child(&self) -> Option<profiles::Handle> {
        match &self.unlock.active.as_ref()?.review.as_ref()?.child {
            Child::Registration(child) => Some(child.clone()),
            Child::Discovery(_) => None,
        }
    }

    fn begin_review(&mut self, child: Child, deadline: Option<u64>) {
        if let Some(active) = &mut self.unlock.active {
            active.review = Some(Review {
                child,
                deadline,
                abandoned: false,
            });
        }
    }

    /// Leaves the review alone: nothing more is taken from it, and the
    /// Store ends it at its deadline.
    fn abandon_review(&mut self) {
        if let Some(review) = self
            .unlock
            .active
            .as_mut()
            .and_then(|active| active.review.as_mut())
        {
            review.abandoned = true;
        }
    }

    /// The review is over: what it still waits for is withdrawn.
    fn end_review(&mut self) {
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        active.review = None;
        active.wait_until = None;
        // The questions before the list of a discovery end with its review.
        if active
            .lookups
            .as_ref()
            .is_some_and(claim::Lookups::of_review)
        {
            active.lookups = None;
        }
        let serials: Vec<u64> = active
            .flights
            .iter()
            .filter(|(_, flight)| flight.of_review())
            .map(|(serial, _)| *serial)
            .collect();
        for serial in serials {
            active.flights.remove(&serial);
            self.mount.withdraw(serial);
        }
    }

    /// Asks the host for the native Profile list.
    fn ask_profiles(&mut self, flight: Flight) {
        // A step of the startup advanced the view and changed no family: the
        // host knows the revision before it is asked for anything.
        self.announce_startup();
        let serial = self.mount.request(Effect::ObserveProfiles);
        if let Some(active) = &mut self.unlock.active {
            active.flights.insert(serial, flight);
        }
        self.refresh_unlock();
    }

    /// Asks the host for one request of the service.
    fn send_unlock_request(&mut self, request: http::Request, flight: Flight) {
        self.announce_startup();
        let serial = self.mount.request(Effect::Http(request));
        if let Some(active) = &mut self.unlock.active {
            active.flights.insert(serial, flight);
        }
        // The Store set the deadline of this request when it issued the step.
        self.refresh_unlock();
    }

    /// A timer of the startup or of the rounds is due.
    pub(super) fn unlock_tick(&mut self) {
        let now = self.now();
        // Both look at their own deadline: one tick serves the two.
        let round = self.round_tick(now);
        let backfill = self.backfill_tick(now);
        let maintenance = self.maintenance_tick(now);
        let stream = self.stream_tick(now);
        let routing = self.routing_tick(now);
        let sweeps = self.sweeps_tick();
        if round || backfill || maintenance || stream || routing || sweeps {
            self.pump_unlock();
            return;
        }
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        // The host did not answer a request of the unlock in time. The late
        // answer names nothing, and the Store ends the pass at its next step.
        if active
            .effect_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            active.effect_deadline = None;
            let serials: Vec<u64> = active
                .flights
                .iter()
                .filter(|(_, flight)| flight.of_unlock())
                .map(|(serial, _)| *serial)
                .collect();
            if !serials.is_empty() {
                for serial in serials {
                    active.flights.remove(&serial);
                    self.mount.withdraw(serial);
                }
                self.pump_unlock();
                return;
            }
        }
        // The Store gives up on the review: its next step ends it.
        if active
            .review
            .as_ref()
            .is_some_and(|review| review.deadline.is_some_and(|deadline| now >= deadline))
        {
            self.end_review();
            self.pump_unlock();
            return;
        }
        if active.wait_until.is_some_and(|until| now >= until) {
            active.wait_until = None;
            self.pump_unlock();
            return;
        }
        let Some(timer) = active.retry.take_if(|timer| now >= timer.deadline_ms()) else {
            return;
        };
        match self.store.fire_sync_startup_timer(timer, now) {
            Ok(update) => self.apply_unlock(update),
            Err(_) => {
                self.refresh_unlock();
                // A timer that the Store refused must not wake the worker
                // again and again.
                if let Some(active) = &mut self.unlock.active {
                    active.retry.take_if(|timer| now >= timer.deadline_ms());
                }
            }
        }
        self.pump_unlock();
    }

    /// The earliest timer of the startup and of the rounds.
    pub(super) fn unlock_wake(&self) -> Option<Instant> {
        let active = self.unlock.active.as_ref()?;
        let effect = active
            .effect_deadline
            .filter(|_| active.flights.values().any(Flight::of_unlock));
        let review = active.review.as_ref().and_then(|review| review.deadline);
        let retry = active.retry.as_ref().map(startup::Timer::deadline_ms);
        [
            effect,
            review,
            active.wait_until,
            retry,
            active.rounds.wake(),
            active.backfill.as_ref().and_then(backfill::Backfill::wake),
            active.stream.wake(),
            self.routing_wake(),
            self.sweeps_wake(),
            active
                .maintenance
                .as_ref()
                .and_then(maintain::Maintenance::wake),
        ]
        .into_iter()
        .flatten()
        .min()
        .and_then(|deadline| self.instant(deadline))
    }

    /// Takes over what the Store says about the startup.
    fn apply_unlock(&mut self, update: startup::Update) {
        // A new pass of the unlock withdrew the keys: what the resolution of
        // the Profiles still waits for belongs to the pass before.
        if !matches!(
            update.status,
            startup::Status::Resolving | startup::Status::Ready
        ) {
            self.end_resolution();
        }
        // A round uses the authorization of the pass that reached `Ready`.
        if update.status != startup::Status::Ready {
            self.end_rounds();
            self.end_stream();
        }
        // A pass that failed, a device that must join again and a refused
        // token hold no key: no passphrase is handed out, and the host is
        // told (ABI 1.39).
        if matches!(
            update.status,
            startup::Status::Waiting | startup::Status::NeedsJoin | startup::Status::NotSignedIn
        ) {
            self.end_maintenance();
        }
        if let Some(active) = &mut self.unlock.active {
            active.retry = update.retry;
            active.effect_deadline = update.effect_deadline_ms;
        }
        self.announce_sync(sync_status(update.status));
    }

    /// Withdraws everything that the resolution of the Profiles waits for.
    fn end_resolution(&mut self) {
        self.end_review();
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        let serials: Vec<u64> = active
            .flights
            .iter()
            .filter(|(_, flight)| matches!(flight, Flight::Profiles(_)))
            .map(|(serial, _)| *serial)
            .collect();
        for serial in serials {
            active.flights.remove(&serial);
            self.mount.withdraw(serial);
        }
    }

    /// Reads where the Store's startup stands.
    fn refresh_unlock(&mut self) {
        let Some(active) = &self.unlock.active else {
            return;
        };
        let handle = active.handle.clone();
        match self.store.sync_startup_update(self.token, &handle) {
            Ok(update) => self.apply_unlock(update),
            Err(_) => self.stop_unlock(),
        }
    }

    fn announce_sync(&mut self, status: SyncStatus) {
        if self.unlock.announced != Some(status) {
            self.unlock.announced = Some(status);
            self.mount.status(status);
        }
        self.report_sync();
    }

    /// A cleanup of the sync setup begins (ABI 1.43): the startup and every
    /// round of the old enrollment end, and the host is told.
    pub(super) fn stop_unlock_for_cleanup(&mut self) {
        if self.unlock.active.is_some() {
            self.stop_unlock();
        }
    }

    /// The service refused a cleanup, so the enrollment is as it was: the
    /// unlock that the cleanup stopped, or that the host asked for while the
    /// cleanup was pending, starts again (finding V7 of the first real-device
    /// run, 2026-11-24: a refused reset left the sync stopped until the host
    /// unlocked anew). A host that never asked for the unlock is asked
    /// nothing. What the start answers reaches the host as the status does.
    pub(super) fn resume_unlock_after_refusal(&mut self) {
        if self.unlock.wanted && self.unlock.active.is_none() {
            let store = self.token.store();
            let _ = self.start_unlock(store);
        }
    }

    /// The Store no longer knows the startup: the enrollment changed under
    /// it. The host is told, so that no earlier status stands for ever.
    fn stop_unlock(&mut self) {
        self.end_unlock();
        self.announce_sync(SyncStatus::Stopped);
    }

    /// Ends the startup and the round in progress: their effects are
    /// withdrawn, the key is wiped and the Store's startup, if it still
    /// stands, is cancelled with its key use.
    pub(super) fn end_unlock(&mut self) {
        self.round_outcome(report::Outcome::Continued);
        self.end_round();
        self.end_backfill();
        self.end_stream();
        // No passphrase is handed out from here on; the host is told.
        self.end_maintenance();
        if let Some(active) = self.unlock.active.take() {
            for serial in active.flights.keys() {
                self.mount.withdraw(*serial);
            }
            let _ = self.store.cancel_sync_startup(self.token, &active.handle);
        }
    }
}
