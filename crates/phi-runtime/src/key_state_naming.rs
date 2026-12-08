//! The naming of this device's key state and the vouching for the account's
//! `phi` key, from the evidence of a read of that key, as the Mac client at
//! `3d5863f2` does them (`PhiDomainKeyManager.useKeyStateEvidence` and its
//! owed work, `AccountKeyManager.nameKeyState`).
//!
//! The evidence is a read of an existing `phi` key that this device's account
//! key opened, never the read after a create of this startup. With it:
//!
//! - a key bound to K names this device K when its envelope is unnamed;
//! - an unbound key is vouched for when this device is named K: the same key
//!   bytes go to the conditional create under K, which binds them;
//! - an unbound key read with the account's key state K
//!   (`account_key_state_id`, which the service reports only for an account
//!   with no recorded reset) names an unnamed device K, which then vouches.
//!
//! Naming seals the account key again for this device's own key and replaces
//! the device's envelope under the name; the service checks that K is the
//! account's current key state. The work runs beside the startup and the
//! rounds, never delays or fails them, and changes no status. A failure that
//! may pass (no answer, a 5xx, a refused token, a 404 of the vouch) is owed
//! and tried again when the startup is `Ready` and the retry is due: 30
//! seconds after the first failure in a row, doubling to 15 minutes, and
//! counted from the start again when the owed work changes. A final answer
//! (`key_state_changed`, a conflict of the vouch), an account key that the
//! registration no longer opens, a newer read and the end of the startup drop
//! it. Nothing of it is persisted.
use super::{Flight, Session};
use crate::{Answer, Effect, EffectResult};
use phi_core::keys::{DevicePrivateKey, http, key_state::KeyStateId};

/// The first retry of owed work after a failure, in milliseconds.
const RETRY_FIRST_MS: u64 = 30_000;
/// The longest wait between two tries.
const RETRY_MAX_MS: u64 = 15 * 60_000;

/// The wait after the `failures`-th failure in a row: 30, 60, 120 seconds and
/// so on, at most 15 minutes.
pub(super) fn retry_delay_ms(failures: u32) -> u64 {
    let doubled = RETRY_FIRST_MS.saturating_mul(1 << failures.saturating_sub(1).min(16));
    doubled.min(RETRY_MAX_MS)
}

/// What one read of the `phi` key leaves to do.
pub(super) struct Owed {
    generation: u64,
    /// This device's envelope as the startup read it: the account key that
    /// opened the `phi` key.
    device_envelope: Vec<u8>,
    /// The `phi` key's envelope, submitted again to vouch for it.
    domain_envelope: Vec<u8>,
    /// The key state to name this device with.
    naming: Option<KeyStateId>,
    vouch: bool,
}

/// The owed work of one startup.
#[derive(Default)]
pub(super) struct Work {
    owed: Option<Owed>,
    generation: u64,
    failures: u32,
    next_attempt_ms: u64,
    in_flight: bool,
    /// This startup created the `phi` key: a read after it is no evidence.
    created: bool,
}

impl Work {
    /// Waits after a failure that may pass.
    fn failed(&mut self, now: u64) {
        self.failures = self.failures.saturating_add(1);
        self.next_attempt_ms = now.saturating_add(retry_delay_ms(self.failures));
    }
}

impl Session<'_, '_, '_> {
    /// This startup sent a create of the `phi` key that the service did not
    /// refuse as a conflict: what it reads afterwards may be its own key.
    pub(super) fn key_state_created(&mut self) {
        if let Some(active) = &mut self.unlock.active {
            active.key_states.created = true;
        }
    }

    /// The startup read an existing `phi` key that this device's account key
    /// opened. The work it calls for replaces any that an earlier read left.
    pub(super) fn key_state_evidence(
        &mut self,
        domain_envelope: &[u8],
        states: http::DomainKeyStates,
    ) {
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        let work = &mut active.key_states;
        if work.created {
            return;
        }
        work.generation += 1;
        work.failures = 0;
        work.next_attempt_ms = 0;
        work.owed = None;
        let Some(device_envelope) = active.device_envelope.clone() else {
            return;
        };
        let (naming, vouch) = match (states.key, &active.key_state, states.account) {
            (Some(binding), None, _) => (Some(binding), false),
            (Some(_), Some(_), _) => (None, false),
            (None, Some(_), _) => (None, true),
            (None, None, Some(account)) => (Some(account), true),
            (None, None, None) => (None, false),
        };
        if naming.is_some() || vouch {
            work.owed = Some(Owed {
                generation: work.generation,
                device_envelope,
                domain_envelope: domain_envelope.to_vec(),
                naming,
                vouch,
            });
        }
    }

    /// Starts one try of the owed work when the startup is `Ready`, the try
    /// is due and none is in flight. Nothing is awaited.
    pub(super) fn key_state_pump(&mut self, key: &DevicePrivateKey) {
        let now = self.now();
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        let work = &mut active.key_states;
        if work.in_flight || now < work.next_attempt_ms {
            return;
        }
        let Some(owed) = &mut work.owed else {
            return;
        };
        // A device that is named never names again.
        if owed.naming.is_some() && active.key_state.is_some() {
            owed.naming = None;
            if !owed.vouch {
                work.owed = None;
                return;
            }
        }
        let generation = owed.generation;
        let Some(proof) = self.round_authorization() else {
            return;
        };
        let Some(active) = &self.unlock.active else {
            return;
        };
        let Some(owed) = &active.key_states.owed else {
            return;
        };
        let (request, flight) = match owed.naming.clone() {
            Some(state) => {
                let sealed = self.store.reseal_own_account_key(
                    self.token,
                    &proof,
                    key,
                    &owed.device_envelope,
                );
                let request = sealed.ok().and_then(|(envelope, device)| {
                    http::put_device_envelope(&device, &envelope, Some(&state))
                });
                (request, Flight::KeyStateNaming(generation, state))
            }
            // The vouch names the key state that this device holds now.
            None => {
                let request = active
                    .key_state
                    .as_ref()
                    .and_then(|state| http::put_bound_domain_key(state, &owed.domain_envelope));
                (request, Flight::KeyStateVouch(generation))
            }
        };
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        // The registration no longer opens the account key, or no request
        // can carry the work: it is dropped.
        let Some(request) = request else {
            active.key_states.owed = None;
            return;
        };
        active.key_states.in_flight = true;
        let serial = self.mount.request(Effect::Http(request));
        if let Some(active) = &mut self.unlock.active {
            active.flights.insert(serial, flight);
        }
    }

    /// The service answered the naming of this device's envelope.
    pub(super) fn key_state_named(&mut self, generation: u64, state: KeyStateId, answer: Answer) {
        let read = match &answer {
            Answer::Result(EffectResult::Http(response)) => {
                http::read_put_device_envelope(response.as_answer())
            }
            _ => http::EnvelopeWritten::Unavailable,
        };
        let now = self.now();
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        active.key_states.in_flight = false;
        // A naming that the service applied names this device, whatever
        // became of the work meanwhile.
        if read == http::EnvelopeWritten::Applied && active.key_state.is_none() {
            active.key_state = Some(state);
            // The notice (the Mac client's `onKeyStateNamed`) on which the
            // shared device item will write itself again.
            self.probe.key_state_named();
        }
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        let work = &mut active.key_states;
        let Some(owed) = work
            .owed
            .as_mut()
            .filter(|owed| owed.generation == generation)
        else {
            return;
        };
        match read {
            http::EnvelopeWritten::Applied => {
                owed.naming = None;
                if owed.vouch {
                    // The vouch is the work now, and it goes at once.
                    work.failures = 0;
                    work.next_attempt_ms = 0;
                } else {
                    work.owed = None;
                }
            }
            http::EnvelopeWritten::KeyStateChanged => work.owed = None,
            http::EnvelopeWritten::Unauthorized | http::EnvelopeWritten::Unavailable => {
                work.failed(now);
            }
        }
    }

    /// The service answered the vouch for the `phi` key.
    pub(super) fn key_state_vouched(&mut self, generation: u64, answer: Answer) {
        let read = match &answer {
            Answer::Result(EffectResult::Http(response)) => {
                http::read_put_bound_domain_key(response.as_answer())
            }
            _ => http::BoundWritten::Unavailable,
        };
        let now = self.now();
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        let work = &mut active.key_states;
        work.in_flight = false;
        if work
            .owed
            .as_ref()
            .is_none_or(|owed| owed.generation != generation)
        {
            return;
        }
        match read {
            http::BoundWritten::Written
            | http::BoundWritten::Conflict
            | http::BoundWritten::KeyStateChanged => work.owed = None,
            http::BoundWritten::RouteMissing
            | http::BoundWritten::Unauthorized
            | http::BoundWritten::Unavailable => work.failed(now),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn owed_work_waits_30_seconds_doubling_to_15_minutes() {
        let delays: Vec<u64> = (1..=8).map(super::retry_delay_ms).collect();
        assert_eq!(
            delays,
            [
                30_000, 60_000, 120_000, 240_000, 480_000, 900_000, 900_000, 900_000
            ]
        );
        assert_eq!(super::retry_delay_ms(u32::MAX), 900_000);
    }
}
