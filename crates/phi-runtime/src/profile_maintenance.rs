//! The Profile maintenance after `Ready`: the passes that the Store's
//! maintenance asks for while the account syncs.
//!
//! The startup resolves the Profiles once, before `Ready`. Afterwards the
//! Store's maintenance decides when another repair pass is due: at once when
//! a Profile of this device has no Profile of the account (one that was
//! made through the core), by its timers when such a pass failed, and when
//! it is asked because a round brought a Profile of the account that this
//! device does not have. A round's end that asks while a pass ran less than
//! thirty seconds before gets no pass from the Store; the driver then asks
//! once more when those thirty seconds are over, since no further round may
//! come for minutes. This module reads the maintenance when the driver
//! rests between two rounds, fires its timers, asks for the native Profile
//! list when the maintenance wants a new one, and carries a repair pass
//! through the same reviews as the startup does. A pass and a round never
//! run together: the Store runs no repair beside a round and admits no
//! round beside a discovery, and the driver starts neither while the other
//! is in progress.
//!
//! The maintenance also holds the Profile keys that a host may hand to
//! Chromium (ABI 1.39): a passphrase is handed out only while it stands,
//! and the host is told when what it may hold changed.
use super::{Child, Flight, Session, claim};
use crate::{ChromiumPassphrase, Completion, Ticket};
use phi_core::sync::profile_pause::{HINT_INTERVAL_MS, Status};
use phi_core::{
    ids::{LocalProfileId, StoreId},
    keys::DevicePrivateKey,
};
use phi_store::data::{
    self,
    sync::profile_maintenance::{self, ProfileSyncInfo, SyncInfoRefusal, repair},
};

/// How many timers one tick fires at most. A timer that the Store hands out
/// again and again must not keep the worker busy.
const TIMERS_PER_TICK: usize = 8;

/// The maintenance of a startup that is `Ready`.
pub(super) struct Maintenance {
    handle: profile_maintenance::Handle,
    /// The Store's timers of the maintenance.
    timers: Vec<profile_maintenance::Timer>,
    /// A repair pass that began after `Ready` is in progress, and the host
    /// was asked about the creations that come before it.
    repairing: bool,
    /// A round ended since the maintenance was last read, or the ask that
    /// the Store declined is due again.
    pub(super) round_ended: bool,
    /// The end of a round asked for a pass and the Store ran none, because
    /// a pass ran less than thirty seconds before (the startup's own pass
    /// counts). The driver asks again at this time, as the end of a round
    /// does. It is asked once for each declined ask, so a Profile that
    /// cannot be adopted costs one more pass, not a pass every thirty
    /// seconds.
    ask_again_at: Option<u64>,
    /// The Store withdrew every key, as it said last.
    withdrawn: bool,
}
impl Maintenance {
    fn new(handle: profile_maintenance::Handle) -> Self {
        Self {
            handle,
            timers: Vec::new(),
            repairing: false,
            round_ended: false,
            ask_again_at: None,
            withdrawn: false,
        }
    }

    /// The earliest timer of the maintenance.
    pub(super) fn wake(&self) -> Option<u64> {
        self.timers
            .iter()
            .map(profile_maintenance::Timer::deadline_ms)
            .chain(self.ask_again_at)
            .min()
    }
}

/// What the maintenance left for the driver to do.
pub(super) enum Maintained {
    /// Nothing: a round may start.
    Nothing,
    /// A step was taken, and the driver looks again.
    Again,
    /// The maintenance waits for the host or for a time. No round starts.
    Hold,
}

impl Session<'_, '_, '_> {
    /// Keeps what the Store says about the maintenance, and tells the host
    /// when the keys that it may hold changed.
    fn keep_maintenance(&mut self, update: profile_maintenance::Update) {
        if let Some(maintenance) = self
            .unlock
            .active
            .as_mut()
            .and_then(|active| active.maintenance.as_mut())
        {
            maintenance.timers = update.timers;
            let flipped = maintenance.withdrawn != update.keys_withdrawn;
            maintenance.withdrawn = update.keys_withdrawn;
            if update.keys_changed || flipped {
                self.mount.chromium_keys_changed();
            }
        }
    }

    /// The startup reached `Ready` and hands over its maintenance: from now
    /// on the keys that it holds may be handed out.
    pub(super) fn begin_maintenance(&mut self, handle: profile_maintenance::Handle) {
        if let Some(active) = &mut self.unlock.active {
            active.maintenance = Some(Maintenance::new(handle));
            self.mount.chromium_keys_changed();
        }
    }

    /// The Store no longer knows the maintenance: nothing more is read from
    /// it, and no passphrase is handed out. The next `Ready` hands out
    /// another.
    pub(super) fn end_maintenance(&mut self) {
        if let Some(active) = &mut self.unlock.active
            && active.maintenance.take().is_some()
        {
            self.mount.chromium_keys_changed();
        }
    }

    /// Answers [`crate::Work::ChromiumPassphrase`]. The passphrase is the
    /// Store's to hand out ([`profile_maintenance`]): this asks it while the
    /// maintenance of a `Ready` unlock stands, and announces the secret with
    /// the answer, once.
    pub(crate) fn chromium_passphrase(
        &mut self,
        ticket: Ticket,
        store: StoreId,
        profile: &LocalProfileId,
    ) {
        if store != self.token.store() {
            self.mount
                .completed(ticket, Completion::Failed(data::Error::StaleSession));
            return;
        }
        match self.passphrase(profile) {
            Ok(Ok(info)) => self.mount.completed_with_secret(
                ticket,
                Completion::ChromiumPassphrase(ChromiumPassphrase::Ready {
                    profile: info.profile,
                }),
                info.passphrase,
            ),
            Ok(Err(refusal)) => self
                .mount
                .completed(ticket, Completion::ChromiumPassphrase(refusal)),
            Err(error) => self.mount.completed(ticket, Completion::Failed(error)),
        }
    }

    fn passphrase(
        &mut self,
        profile: &LocalProfileId,
    ) -> Result<Result<ProfileSyncInfo, ChromiumPassphrase>, data::Error> {
        let now = self.now();
        let Some(key) = self
            .unlock
            .active
            .as_ref()
            .filter(|active| active.maintenance.is_some())
            .and_then(|active| active.key.as_ref())
        else {
            return Ok(Err(ChromiumPassphrase::Locked));
        };
        match self.store.profile_sync_info(self.token, profile, key, now) {
            Ok(Some(info)) => Ok(Ok(info)),
            Ok(None) => Ok(Err(
                match self.store.profile_sync_refusal(self.token, profile)? {
                    SyncInfoRefusal::NotRunning => ChromiumPassphrase::Locked,
                    SyncInfoRefusal::Withdrawn => ChromiumPassphrase::Withdrawn,
                    SyncInfoRefusal::Unmapped => ChromiumPassphrase::Unmapped,
                    SyncInfoRefusal::NotEligible => ChromiumPassphrase::NotEligible,
                },
            )),
            // The maintenance or its authorization ended under the ask, or
            // the store must be set up again: no key is held.
            Err(data::Error::StaleSession | data::Error::RecoveryRequired) => {
                Ok(Err(ChromiumPassphrase::Locked))
            }
            Err(error) => Err(error),
        }
    }

    fn set_repairing(&mut self, repairing: bool) {
        if let Some(maintenance) = self
            .unlock
            .active
            .as_mut()
            .and_then(|active| active.maintenance.as_mut())
        {
            maintenance.repairing = repairing;
        }
    }

    /// Reads the maintenance while the startup rests at `Ready` and no round
    /// runs, and takes the step that it asks for.
    pub(super) fn maintain_profiles(&mut self, key: &DevicePrivateKey) -> Maintained {
        if self.round_runs() {
            return Maintained::Nothing;
        }
        let Some(maintenance) = self
            .unlock
            .active
            .as_mut()
            .and_then(|active| active.maintenance.as_mut())
        else {
            return Maintained::Nothing;
        };
        let handle = maintenance.handle.clone();
        let repairing = maintenance.repairing;
        let round_ended = std::mem::take(&mut maintenance.round_ended);
        let now = self.now();
        // A round can have brought a Profile of the account that this device
        // does not have. The maintenance is asked for a pass, which it runs
        // when none ran lately; the discovery of that pass decides anew.
        if round_ended
            && self
                .store
                .account_profile_unmapped(self.token)
                .unwrap_or(false)
            && let Ok(update) = self
                .store
                .kick_profile_maintenance(self.token, &handle, now)
            // No pass began and no pause runs passes of its own: a pass ran
            // too recently. The round that brought the Profile may be the
            // last for minutes (the first round after a start comes just
            // after the startup's pass), so the ask is made again when the
            // Store takes one.
            && !update.repair_pending
            && update.status == Status::None
            && let Some(maintenance) = self
                .unlock
                .active
                .as_mut()
                .and_then(|active| active.maintenance.as_mut())
        {
            maintenance
                .ask_again_at
                .get_or_insert(now.saturating_add(HINT_INTERVAL_MS));
        }
        let Ok(update) = self
            .store
            .profile_maintenance_update(self.token, &handle, now)
        else {
            self.end_maintenance();
            return Maintained::Nothing;
        };
        let inventory = update.inventory.clone();
        let pending = update.repair_pending;
        self.keep_maintenance(update);
        // The maintenance wants the native Profile list anew.
        if let Some(attempt) = inventory {
            let asked = self.unlock.active.as_ref().is_some_and(|active| {
                active
                    .flights
                    .values()
                    .any(|flight| matches!(flight, Flight::Profiles(_)))
            });
            if !asked {
                self.ask_after_lookups(claim::Then::Maintenance(attempt));
            }
            return Maintained::Hold;
        }
        if !pending {
            self.set_repairing(false);
            return Maintained::Nothing;
        }
        // A pass begins: the host is asked first what became of the
        // creations whose answer never came, since that answer is a write
        // and a write ends a discovery that runs.
        if !repairing {
            self.set_repairing(true);
            if self.ask_after_lookups(claim::Then::Repair) {
                return Maintained::Hold;
            }
        }
        match self
            .store
            .advance_profile_maintenance(self.token, &handle, key, now)
        {
            Ok(repair::Work::Discover(attempt)) => {
                let deadline = self.repair_deadline(&handle, now);
                self.begin_review(Child::Discovery(attempt.handle().clone()), deadline);
                self.ask_after_lookups(claim::Then::Discovery(attempt));
                Maintained::Hold
            }
            Ok(repair::Work::Register(attempt)) => {
                let deadline = self.repair_deadline(&handle, now);
                self.begin_review(Child::Registration(attempt.handle().clone()), deadline);
                self.ask_profiles(Flight::RegistrationProfiles(attempt));
                Maintained::Hold
            }
            // The pass ended. The default backfill that it offers begins at
            // once: the startup is `Ready`.
            Ok(repair::Work::Complete { update, backfill }) => {
                self.set_repairing(false);
                // The next round sweeps, as after the end of a mapping
                // pause.
                self.sweeps_after_maintenance();
                self.keep_maintenance(*update);
                self.end_backfill();
                if let Some(active) = &mut self.unlock.active {
                    active.backfill_offer = backfill;
                }
                self.begin_backfill();
                // The pass can have let the rounds go on.
                self.ask_schedule_anew();
                Maintained::Again
            }
            Ok(repair::Work::Wait { deadline_ms }) => {
                if let Some(active) = &mut self.unlock.active {
                    active.wait_until = deadline_ms;
                }
                Maintained::Hold
            }
            Ok(repair::Work::Idle) | Err(_) => {
                self.set_repairing(false);
                Maintained::Nothing
            }
        }
    }

    /// When the Store gives up on the review that a pass just began.
    fn repair_deadline(&mut self, handle: &profile_maintenance::Handle, now: u64) -> Option<u64> {
        let update = self
            .store
            .profile_maintenance_update(self.token, handle, now)
            .ok()?;
        let deadline = update.repair_deadline_ms;
        self.keep_maintenance(update);
        deadline
    }

    /// Fires the timers of the maintenance that are due. Returns whether it
    /// fired one.
    pub(super) fn maintenance_tick(&mut self, now: u64) -> bool {
        let mut fired = false;
        // A declined ask is due: it is made as the end of a round makes it,
        // when the driver next rests with no round running.
        if let Some(maintenance) = self
            .unlock
            .active
            .as_mut()
            .and_then(|active| active.maintenance.as_mut())
            && maintenance.ask_again_at.take_if(|at| now >= *at).is_some()
        {
            maintenance.round_ended = true;
            fired = true;
        }
        for _ in 0..TIMERS_PER_TICK {
            let Some(maintenance) = self
                .unlock
                .active
                .as_mut()
                .and_then(|active| active.maintenance.as_mut())
            else {
                break;
            };
            let Some(due) = maintenance
                .timers
                .iter()
                .position(|timer| now >= timer.deadline_ms())
            else {
                break;
            };
            let timer = maintenance.timers.remove(due);
            fired = true;
            // A timer that the Store refuses is no timer of this
            // maintenance any more; what it says next names the current ones.
            if let Ok(update) = self.store.fire_profile_maintenance_timer(timer, now) {
                self.keep_maintenance(update);
            }
        }
        fired
    }
}
