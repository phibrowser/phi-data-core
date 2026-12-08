//! Adopting a Profile of the account in the startup: part of the discovery
//! of a repair pass. The Store's discovery finds a Profile of the account
//! that this device does not have, and the Store decides what stands for it:
//! a Profile of the device with the same name, a native Profile that an
//! earlier claim made, or a new native Profile. This module carries the
//! steps to the host and the answers back.
//!
//! The host compares names as its platform does and makes a native Profile
//! when it is asked to; it chooses no target and no name. The Store reserves
//! the claim, its Profile key is read (a claim never creates a key), a new
//! native Profile is named and made through the effects of a pairing, and
//! the Store completes the claim against the native Profile list. A claim
//! that an earlier mount reserved is continued under its operation.
//!
//! Before a native list of the Profile resolution goes out, and before a
//! repair pass of a ready startup begins, the host is asked what became of
//! the creations of earlier claims: one whose answer
//! never came before the list of the maintenance, since that answer is a
//! write and a write ends a discovery that runs; one that was made and is
//! not mapped yet before the list of the discovery, so that the Store counts
//! its Profile as the one of its claim.
//!
//! A claim that cannot go on in a pass is left alone, as a registration is:
//! the Store ends the review at its deadline, and a later pass goes on.
use super::{Child, Flight, Session, inventory};
use crate::{Effect, HttpAnswer, ProfileCreation, ProfileNames, ProfileNamesCompared};
use phi_core::{
    commands::NativeProfileName,
    ids::{OperationId, ProfileUuid},
    keys::{DevicePrivateKey, http},
    sync::profiles::Target,
};
use phi_store::data::{
    self, key_effects,
    pairing::native_profiles,
    pairing_review,
    read::Family,
    registration,
    sync::{
        profile_maintenance,
        profiles::{
            self,
            claims::{completion, native},
        },
    },
};
use std::collections::VecDeque;

/// A claim that a discovery carries: the Store's record of it, and the proof
/// of this pass under which its Profile key is read.
pub(super) struct Claiming {
    operation: OperationId,
    key_operation: OperationId,
    /// The Profile of the account.
    profile: ProfileUuid,
    /// The name of the Profile of the account, after which a new native
    /// Profile is named.
    name: String,
    /// Whether a native Profile is made for the claim.
    create: bool,
    proof: registration::DeviceAuthorization,
}

/// What follows the questions about creations: a native Profile list, or
/// the repair pass of a ready startup, which asks for its own.
pub(super) enum Then {
    Maintenance(profile_maintenance::InventoryAttempt),
    Discovery(profiles::InventoryAttempt),
    Repair,
}

/// The creations of claims that the host is asked about before a native
/// Profile list of the Profile resolution goes out.
pub(super) struct Lookups {
    rest: VecDeque<OperationId>,
    then: Then,
}
impl Lookups {
    /// Whether these questions belong to the discovery of a review.
    pub(super) fn of_review(&self) -> bool {
        matches!(self.then, Then::Discovery(_))
    }
}

/// The host's answer as the Store reads it.
fn outcome(creation: ProfileCreation) -> native::Outcome {
    match creation {
        ProfileCreation::Created { local, incarnation } => {
            native::Outcome::CreatedIncarnation { local, incarnation }
        }
        ProfileCreation::Gone { local, .. } => native::Outcome::Gone(local),
        ProfileCreation::NotCreated => native::Outcome::NotCreated,
        ProfileCreation::Unresolved => native::Outcome::Unresolved,
    }
}

impl Session<'_, '_, '_> {
    /// Asks for a native Profile list of the Profile resolution, after the
    /// questions about the creations of earlier claims that come before it.
    /// Returns whether the host was asked for anything.
    pub(super) fn ask_after_lookups(&mut self, then: Then) -> bool {
        let maintenance = !matches!(then, Then::Discovery(_));
        let asked = if maintenance {
            native::Stage::Unknown
        } else {
            native::Stage::Created
        };
        let mut rest = VecDeque::new();
        for creation in self
            .store
            .profile_claim_creations(self.token)
            .unwrap_or_default()
        {
            if creation.stage == asked {
                rest.push_back(creation.operation);
            } else if maintenance && creation.stage == native::Stage::NotCreated {
                // The host made no Profile and will make none: the claim is
                // over, and a later discovery claims anew.
                let _ = self
                    .store
                    .stop_profile_claim(self.token, creation.operation);
            }
        }
        self.next_lookup(Lookups { rest, then })
    }

    /// Asks about the next creation, or for the list when none is left.
    /// Returns whether the host was asked for anything.
    fn next_lookup(&mut self, mut lookups: Lookups) -> bool {
        while let Some(operation) = lookups.rest.pop_front() {
            let Ok(attempt) = self
                .store
                .lookup_profile_claim_create(self.token, operation)
            else {
                continue;
            };
            let effect = Effect::CreateProfile {
                creation: attempt.request().effect,
                name: attempt.request().name.clone().unwrap_or_default(),
                lookup: true,
            };
            self.ask_claim(effect, Flight::ClaimLookup(attempt));
            if let Some(active) = &mut self.unlock.active {
                active.lookups = Some(lookups);
            }
            return true;
        }
        match lookups.then {
            Then::Maintenance(attempt) => self.ask_profiles(Flight::Profiles(attempt)),
            Then::Discovery(attempt) => self.ask_profiles(Flight::DiscoveryProfiles(attempt)),
            // The pass goes on with the next step of the driver.
            Then::Repair => return false,
        }
        true
    }

    /// The host said what became of a creation of an earlier claim.
    pub(super) fn creation_looked_up(
        &mut self,
        attempt: native::Attempt,
        creation: ProfileCreation,
    ) {
        let operation = attempt.request().operation;
        let settled = self
            .store
            .finish_profile_claim_create(attempt, outcome(creation));
        // A creation that made nothing ends its claim. This answer comes
        // only before the list of the maintenance: no discovery runs.
        if settled.is_ok_and(|effect| effect.stage == native::Stage::NotCreated) {
            let _ = self.store.stop_profile_claim(self.token, operation);
        }
        let lookups = self
            .unlock
            .active
            .as_mut()
            .and_then(|active| active.lookups.take());
        if let Some(lookups) = lookups {
            let _ = self.next_lookup(lookups);
        }
    }

    /// Hands one effect of a claim to the host.
    fn ask_claim(&mut self, effect: Effect, flight: Flight) {
        // The steps before it advanced the view and changed no family.
        self.announce_startup();
        let serial = self.mount.request(effect);
        if let Some(active) = &mut self.unlock.active {
            active.flights.insert(serial, flight);
        }
    }

    /// The handle of the discovery in progress.
    fn discovery_child(&self) -> Option<profiles::Handle> {
        match &self.unlock.active.as_ref()?.review.as_ref()?.child {
            Child::Discovery(child) => Some(child.clone()),
            Child::Registration(_) => None,
        }
    }

    /// The discovery found a Profile of the account that this device does
    /// not have: the host compares its name with the names of the Profiles
    /// of the device that could stand for it.
    pub(super) fn compare_names(&mut self, attempt: profiles::NamesAttempt) {
        let effect = Effect::CompareProfileNames {
            name: attempt.name().to_owned(),
            names: attempt
                .locals()
                .iter()
                .map(|local| local.name.clone())
                .collect(),
        };
        self.ask_claim(effect, Flight::ClaimCompare(attempt));
    }

    /// The host compared the names: the Store chooses what stands for the
    /// Profile of the account, and the claim is reserved.
    pub(super) fn names_compared(
        &mut self,
        attempt: profiles::NamesAttempt,
        compared: Option<ProfileNamesCompared>,
    ) {
        let Some(compared) = compared else {
            return self.abandon_review();
        };
        let same: Vec<bool> = attempt
            .locals()
            .iter()
            .map(|local| compared.same.contains(&local.name))
            .collect();
        let now = self.now();
        match self.store.finish_profile_discovery_names(
            attempt,
            &same,
            inventory(Some(compared.native)),
            now,
        ) {
            Ok(claim) => self.claim_profile(claim),
            Err(_) => self.abandon_review(),
        }
    }

    /// Reserves the claim that the Store proposed, and reads its Profile key.
    fn claim_profile(&mut self, claim: profiles::Claim) {
        let now = self.now();
        let create = matches!(claim.target(), Target::Create);
        // A new native Profile is named after the Profile of the account.
        // One whose name is blank waits: nothing names a new Profile in the
        // user's language in a startup. The discovery goes on without it.
        if create && native_profiles::blank_name(claim.name()) {
            if self
                .store
                .defer_profile_discovery_claim(claim, now)
                .is_err()
            {
                self.abandon_review();
            }
            return;
        }
        let Some(handle) = self
            .unlock
            .active
            .as_ref()
            .map(|active| active.handle.clone())
        else {
            return;
        };
        // The key of the claim is read under the proof of this pass.
        let Ok(Some(proof)) = self.store.sync_startup_authorization(&handle) else {
            return self.abandon_review();
        };
        let profile = claim.profile().clone();
        let name = claim.name().to_owned();
        // A claim that an earlier mount reserved is continued under its
        // operation: the Store reserves no second one for the Profile.
        let operation = match self.store.profile_claim_for_remote(self.token, &profile) {
            Ok(Some(open)) => open.operation,
            Ok(None) => {
                let mut id = [0; 16];
                if getrandom::fill(&mut id).is_err() {
                    return self.abandon_review();
                }
                OperationId::from_bytes(id)
            }
            Err(_) => return self.abandon_review(),
        };
        match self.store.reserve_profile_claim(claim, operation, now) {
            Ok(reserved) => {
                let claiming = Claiming {
                    operation,
                    key_operation: reserved.key_operation,
                    profile,
                    name,
                    create,
                    proof,
                };
                if !self.read_claim_key(claiming) {
                    self.abandon_review();
                }
            }
            // The claim of an earlier mount was made for other facts. The
            // Store stops it when its creation was never sent, which ends
            // this review, and a later pass claims anew.
            Err(data::Error::OperationIdConflict) => {
                if self.store.stop_profile_claim(self.token, operation).is_ok() {
                    self.end_review();
                } else {
                    self.abandon_review();
                }
            }
            Err(_) => self.abandon_review(),
        }
    }

    /// Reads the Profile key of a claim. `false` when the Store issues no
    /// read.
    fn read_claim_key(&mut self, claiming: Claiming) -> bool {
        match self
            .store
            .issue_key_read(self.token, claiming.key_operation, &claiming.proof)
        {
            Ok(attempt) => {
                let request = http::profile_key(&claiming.profile);
                self.send_unlock_request(request, Flight::ClaimKey(attempt, claiming));
                true
            }
            Err(_) => false,
        }
    }

    /// The service said what it holds for the Profile key of a claim.
    pub(super) fn claim_key_read(
        &mut self,
        attempt: key_effects::ReadAttempt,
        claiming: Claiming,
        response: &HttpAnswer,
        key: &DevicePrivateKey,
    ) {
        let read = http::read_profile_key(&claiming.profile, response.as_answer());
        let result = match &read {
            http::Envelope::Found(bytes) => key_effects::ReadResult::Envelope(bytes),
            http::Envelope::Missing => key_effects::ReadResult::Missing,
            http::Envelope::Unauthorized => key_effects::ReadResult::Unauthorized,
            http::Envelope::Unavailable => key_effects::ReadResult::Unavailable,
        };
        let finished = self.store.finish_key_read(attempt, result, key);
        if read == http::Envelope::Unauthorized {
            return self.token_refused();
        }
        match finished {
            Ok(operation) if operation.phase == key_effects::Phase::Ready => {
                if claiming.create {
                    self.check_claim_names(claiming, key);
                } else {
                    self.complete_claim(&claiming, key);
                }
            }
            // The claim has no key that this device can use in this pass.
            _ => self.abandon_review(),
        }
    }

    /// Asks the host which of the candidate names its creation of a native
    /// Profile would refuse.
    fn check_claim_names(&mut self, claiming: Claiming, key: &DevicePrivateKey) {
        let Some(child) = self.discovery_child() else {
            return;
        };
        let now = self.now();
        match self.store.issue_profile_claim_names(
            &child,
            claiming.operation,
            &claiming.name,
            key,
            now,
        ) {
            Ok(attempt) => {
                let effect = Effect::CheckProfileNames {
                    candidates: attempt.candidates().to_vec(),
                    reserved: attempt.reserved_names().to_vec(),
                    excluding: None,
                };
                self.ask_claim(effect, Flight::ClaimNames(attempt, claiming));
            }
            Err(_) => self.abandon_review(),
        }
    }

    /// The host said which names it would refuse: the Store chooses the
    /// name, records the one dispatch of the creation, and the host is asked
    /// to make the Profile.
    pub(super) fn claim_names_checked(
        &mut self,
        attempt: native::NamesAttempt,
        claiming: Claiming,
        names: Option<ProfileNames>,
        key: &DevicePrivateKey,
    ) {
        let Some(names) = names else {
            return self.abandon_review();
        };
        // A refused name that is no candidate changes nothing.
        let unavailable = attempt
            .candidates()
            .iter()
            .map(|candidate| names.refused.contains(candidate))
            .collect();
        let native = names
            .native
            .into_iter()
            .map(|profile| pairing_review::NativeProfile {
                id: profile.id,
                name: profile.name,
                device_only: profile.device_only,
            })
            .collect();
        let now = self.now();
        let prepared = self.store.finish_profile_claim_names(
            attempt,
            native_profiles::Names {
                native,
                unavailable,
            },
            key,
            now,
        );
        let Some(child) = self.discovery_child() else {
            return;
        };
        if prepared.is_err() {
            return self.abandon_review();
        }
        match self
            .store
            .issue_profile_claim_create(&child, claiming.operation, key, now)
        {
            Ok(attempt) => {
                let effect = Effect::CreateProfile {
                    creation: attempt.request().effect,
                    name: attempt.request().name.clone().unwrap_or_default(),
                    lookup: false,
                };
                self.ask_claim(effect, Flight::ClaimCreate(attempt, claiming));
            }
            Err(_) => self.abandon_review(),
        }
    }

    /// The host said what became of the creation of a claim's Profile.
    pub(super) fn claim_created(
        &mut self,
        attempt: native::Attempt,
        claiming: &Claiming,
        creation: ProfileCreation,
        key: &DevicePrivateKey,
    ) {
        let stage = self
            .store
            .finish_profile_claim_create(attempt, outcome(creation))
            .map(|effect| effect.stage);
        match stage {
            Ok(native::Stage::Created) => self.complete_claim(claiming, key),
            // The host made no Profile and will make none: the claim is
            // over, which ends this review, and a later pass claims anew.
            Ok(native::Stage::NotCreated) => {
                let _ = self
                    .store
                    .stop_profile_claim(self.token, claiming.operation);
                self.end_review();
            }
            // The host could not say: the next startup asks again.
            _ => self.abandon_review(),
        }
    }

    /// Asks for the native Profile list against which the Store completes
    /// the claim.
    fn complete_claim(&mut self, claiming: &Claiming, key: &DevicePrivateKey) {
        let Some(child) = self.discovery_child() else {
            return;
        };
        let now = self.now();
        match self.store.issue_profile_claim_completion(
            self.token,
            &child,
            claiming.operation,
            key,
            now,
        ) {
            Ok(completion::Work::Observe(attempt)) => {
                self.ask_profiles(Flight::ClaimCompletion(attempt));
            }
            // It is completed already: the discovery goes on.
            Ok(completion::Work::Completed(_)) => {}
            Err(_) => self.abandon_review(),
        }
    }

    /// The native Profile list of a completion arrived: the Profile of the
    /// account has a Profile of this device.
    pub(super) fn claim_completed(
        &mut self,
        attempt: completion::Attempt,
        list: Option<Vec<NativeProfileName>>,
        key: &DevicePrivateKey,
    ) {
        let now = self.now();
        let completed =
            self.store
                .finish_profile_claim_completion(attempt, inventory(list), key, now);
        // A Profile that was made for the claim has its row now.
        self.announce(&[Family::Profiles]);
        match completed {
            // What the account holds for the Profile gets its place with a
            // round: the Store's scheduler hears of the change.
            Ok(_) => self.local_edit(),
            Err(_) => self.abandon_review(),
        }
    }
}
