//! The default backfill of the Profile resolution: best-effort upkeep of the
//! default flag in the key envelopes of the account's Profiles.
//!
//! The Store offers it with the end of a repair pass, the driver begins it
//! when the startup is `Ready`, and the Store owns every decision: which Profile comes next, whether its envelope needs the flag,
//! and what an answer means. This module asks the host for the native Profile
//! list, reads the key of each mapped Profile and, when the Store asks for
//! it, replaces the envelope that was read (a compare-and-swap of the key
//! service). It runs beside the startup and the rounds and blocks neither:
//! its effects are no step of a pass, and a failure ends the backfill and
//! nothing else. Its steps change no family; beside a round the host is told
//! their revision alone, so that the round names no family for them. A token that the service refuses ends the pass, as it does
//! at every request.
use super::{Flight, Session, inventory};
use crate::{Effect, HttpAnswer};
use phi_core::{
    commands::NativeProfileName,
    ids::OperationId,
    keys::{DevicePrivateKey, http},
};
use phi_store::data::{key_effects, sync::profile_backfill};

/// How long the backfill waits for one answer of the host. The Store sets
/// no deadline for it; this is the driver's own, as for a round.
const EFFECT_TIMEOUT_MS: u64 = 120_000;

/// The backfill in progress.
pub(super) struct Backfill {
    handle: profile_backfill::Handle,
    /// When the backfill gives up on the effect that it waits for.
    deadline: Option<u64>,
}
impl Backfill {
    pub(super) fn wake(&self) -> Option<u64> {
        self.deadline
    }
}

impl Session<'_, '_, '_> {
    /// The startup is `Ready`: the backfill that the pass offered begins
    /// with the native Profile list.
    pub(super) fn begin_backfill(&mut self) {
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        let Some(attempt) = active.backfill_offer.take() else {
            return;
        };
        active.backfill = Some(Backfill {
            handle: attempt.handle().clone(),
            deadline: None,
        });
        self.ask_backfill(Effect::ObserveProfiles, Flight::BackfillProfiles(attempt));
    }

    /// Hands one effect of the backfill to the host and sets its deadline.
    fn ask_backfill(&mut self, effect: Effect, flight: Flight) {
        // The steps before it advanced the view and changed no family.
        self.announce_startup();
        let deadline = self.now().saturating_add(EFFECT_TIMEOUT_MS);
        let serial = self.mount.request(effect);
        if let Some(active) = &mut self.unlock.active {
            active.flights.insert(serial, flight);
            if let Some(backfill) = &mut active.backfill {
                backfill.deadline = Some(deadline);
            }
        }
    }

    /// The effect that the backfill waited for has its answer.
    fn backfill_answered(&mut self) {
        if let Some(backfill) = self
            .unlock
            .active
            .as_mut()
            .and_then(|active| active.backfill.as_mut())
        {
            backfill.deadline = None;
        }
    }

    /// The native Profile list of the backfill arrived.
    pub(super) fn backfill_listed(
        &mut self,
        attempt: profile_backfill::InventoryAttempt,
        list: Option<Vec<NativeProfileName>>,
        key: &DevicePrivateKey,
    ) {
        self.backfill_answered();
        let before = self.view();
        match self
            .store
            .finish_profile_default_inventory(attempt, inventory(list))
        {
            Ok(()) => self.backfill_step(key),
            Err(_) => self.end_backfill(),
        }
        self.told_beside_round(before);
    }

    /// Takes the Store's next step of the backfill.
    fn backfill_step(&mut self, key: &DevicePrivateKey) {
        let Some(handle) = self
            .unlock
            .active
            .as_ref()
            .and_then(|active| active.backfill.as_ref())
            .map(|backfill| backfill.handle.clone())
        else {
            return;
        };
        // The operation names a key operation only when the Store has none
        // to go on with for the Profile.
        let mut id = [0; 16];
        if getrandom::fill(&mut id).is_err() {
            return self.end_backfill();
        }
        match self.store.next_profile_default_backfill(
            self.token,
            &handle,
            OperationId::from_bytes(id),
            key,
        ) {
            Ok(profile_backfill::Work::Read(attempt)) => {
                let key_effects::Target::Profile(profile) = attempt.target().clone() else {
                    return self.end_backfill();
                };
                let request = http::profile_key(&profile);
                self.ask_backfill(Effect::Http(request), Flight::BackfillRead(attempt));
            }
            Ok(profile_backfill::Work::Write(attempt)) => {
                let key_effects::Target::Profile(profile) = attempt.target().clone() else {
                    return self.end_backfill();
                };
                let request =
                    http::replace_profile_key(&profile, attempt.expected(), attempt.envelope());
                self.ask_backfill(Effect::Http(request), Flight::BackfillWrite(attempt));
            }
            // An answer is still on its way.
            Ok(profile_backfill::Work::Wait) => {}
            // Every Profile was looked at: the Store's backfill is over.
            Ok(profile_backfill::Work::Done) => {
                if let Some(active) = &mut self.unlock.active {
                    active.backfill = None;
                }
            }
            Err(_) => self.end_backfill(),
        }
    }

    /// The service said what it holds for the key of a Profile.
    pub(super) fn backfill_read(
        &mut self,
        attempt: profile_backfill::ReadAttempt,
        response: &HttpAnswer,
        key: &DevicePrivateKey,
    ) {
        self.backfill_answered();
        let key_effects::Target::Profile(profile) = attempt.target().clone() else {
            return self.end_backfill();
        };
        let read = http::read_profile_key(&profile, response.as_answer());
        let result = match &read {
            http::Envelope::Found(bytes) => key_effects::ReadResult::Envelope(bytes),
            http::Envelope::Missing => key_effects::ReadResult::Missing,
            http::Envelope::Unauthorized => key_effects::ReadResult::Unauthorized,
            http::Envelope::Unavailable => key_effects::ReadResult::Unavailable,
        };
        let before = self.view();
        let finished = self.store.finish_profile_default_read(attempt, result, key);
        if read == http::Envelope::Unauthorized {
            return self.token_refused();
        }
        match finished {
            Ok(()) => self.backfill_step(key),
            Err(_) => self.end_backfill(),
        }
        self.told_beside_round(before);
    }

    /// The service answered the replacement of a Profile key envelope.
    pub(super) fn backfill_written(
        &mut self,
        attempt: profile_backfill::WriteAttempt,
        response: &HttpAnswer,
        key: &DevicePrivateKey,
    ) {
        self.backfill_answered();
        let written = http::read_replace_profile_key(response.as_answer());
        let result = match written {
            http::Written::Applied => key_effects::WriteResult::Applied,
            http::Written::Conflict => key_effects::WriteResult::Conflict,
            http::Written::Unauthorized => key_effects::WriteResult::Unauthorized,
            http::Written::Unavailable => key_effects::WriteResult::Unavailable,
        };
        let before = self.view();
        let finished = self.store.finish_profile_default_write(attempt, result);
        if written == http::Written::Unauthorized {
            return self.token_refused();
        }
        match finished {
            // What the service holds now is read before the Profile counts.
            Ok(()) => self.backfill_step(key),
            Err(_) => self.end_backfill(),
        }
        self.told_beside_round(before);
    }

    /// Ends the backfill: what it waits for is withdrawn, and the Store's
    /// backfill is given back, also one that was offered and has not begun.
    /// A later pass offers it anew.
    pub(super) fn end_backfill(&mut self) {
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        if let Some(offer) = active.backfill_offer.take() {
            let _ = self
                .store
                .cancel_profile_default_backfill(self.token, offer.handle());
        }
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        let Some(backfill) = active.backfill.take() else {
            return;
        };
        let serials: Vec<u64> = active
            .flights
            .iter()
            .filter(|(_, flight)| flight.of_backfill())
            .map(|(serial, _)| *serial)
            .collect();
        for serial in serials {
            active.flights.remove(&serial);
            self.mount.withdraw(serial);
        }
        let _ = self
            .store
            .cancel_profile_default_backfill(self.token, &backfill.handle);
    }

    /// The host did not answer an effect of the backfill in time: the late
    /// answer names nothing, and the backfill is over. Returns whether it
    /// did anything.
    pub(super) fn backfill_tick(&mut self, now: u64) -> bool {
        let due = self
            .unlock
            .active
            .as_ref()
            .and_then(|active| active.backfill.as_ref())
            .is_some_and(|backfill| backfill.deadline.is_some_and(|deadline| now >= deadline));
        if due {
            self.end_backfill();
        }
        due
    }
}
