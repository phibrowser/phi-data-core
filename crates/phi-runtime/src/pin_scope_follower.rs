//! The Pin scope follower, a lane of the mount: the Store needs only a
//! mounted store, not the unlock of sync.
//!
//! The Store owns the follower: it decides whether a pending choice of the
//! Pin scope is applied, keeps its own retry state and names the time of the
//! next attempt. The driver only wakes it on the Store's triggers: after the
//! mount, after a command that changed the desired choice, at the start of a
//! round, after a round whose pull landed another device's choice
//! (`take_sync_pin_scope_landing`, 2026-11-30), and when the time that the
//! Store named is due. The time is the
//! worker's monotonic clock. A choice that the follower applied is announced
//! as a command of the host is, then named by `PinScopeApplied` with the
//! operation under which the host reads the changed Pin IDs (ABI 1.35), and
//! published by the next round. A repair
//! case that the follower opens is the Store's: the repair read model is not
//! connected, and the driver waits for the next trigger.
use super::Session;
use phi_store::data::{
    pin_scope::follower::{Progress, Trigger},
    read::Family,
};

/// What the follower keeps between two turns of the worker.
pub(super) struct Follower {
    /// A trigger asked for a wake.
    due: bool,
    /// The time that the Store named for the next attempt.
    retry_at: Option<u64>,
}
impl Default for Follower {
    /// A mount wakes the follower once.
    fn default() -> Self {
        Self {
            due: true,
            retry_at: None,
        }
    }
}

impl Session<'_, '_, '_> {
    /// A trigger of the Store's: the follower wakes at the next turn.
    pub(super) fn follow_pins_soon(&mut self) {
        self.pins.due = true;
    }

    /// A trigger that is taken at once: the start of a round. The follower
    /// looks before the round's first effect goes to the host, so what the
    /// round's pull lands waits for the next trigger, however fast the host
    /// answers. A wake left for the next turn loses to answers and work that
    /// wait, which the worker takes first.
    pub(super) fn follow_pins_now(&mut self) {
        self.pins.due = true;
        self.pins_tick();
    }

    /// When the follower wants to be woken.
    pub(super) fn pins_wake(&self) -> Option<u64> {
        if self.pins.due {
            Some(self.now())
        } else {
            self.pins.retry_at
        }
    }

    /// The earliest timer of the worker: the unlock's lanes, this one, and
    /// the lane of the Profile renames.
    pub(super) fn wake(&self) -> Option<std::time::Instant> {
        let pins = self.pins_wake().and_then(|at| self.instant(at));
        let renames = self.renames_wake().and_then(|at| self.instant(at));
        [self.unlock_wake(), pins, renames]
            .into_iter()
            .flatten()
            .min()
    }

    /// Wakes the follower when a trigger or its time is due.
    pub(super) fn pins_tick(&mut self) {
        let now = self.now();
        let due =
            std::mem::take(&mut self.pins.due) || self.pins.retry_at.is_some_and(|at| now >= at);
        if !due {
            return;
        }
        self.pins.retry_at = None;
        match self.store.follow_pin_scope(self.token, now, Trigger::Wake) {
            Ok(Progress::Applied {
                operation,
                revision,
            }) => {
                self.announce(&[Family::Pins]);
                // The host learns the operation, under which it reads the
                // Pin IDs that the conversion changed, after the change, as a
                // command's completion follows its change. It is told even
                // when no change event was due.
                self.mount.pin_scope_applied(operation, revision);
                // Published by the next round, as a command of the host.
                self.local_edit();
            }
            Ok(Progress::Waiting(waiting)) => self.pins.retry_at = Some(waiting.retry_at_ms),
            Ok(Progress::Stable | Progress::RepairRequired { .. }) | Err(_) => {}
        }
    }
}
