//! The retention sweeps of the account, driven by the account driver.
//!
//! The Store gives the six sweeps of the account's data (Spaces, Profiles,
//! rules, and the cursors of rules, bookmarks and Pins) to a drained,
//! authorized round: each takes the handle of the round, is admitted only
//! when the publication has nothing in flight, examines 25 rows per call and
//! keeps its continuation in the round. Every call commits, also one that
//! removes nothing. So a round sweeps only when it is asked to: the first
//! round that reaches the end of its publication after each `Ready`, and
//! after each completed pass of the Profile maintenance, as the reviewed Mac
//! client sweeps at the start of its engine and at the end of a mapping
//! pause. The sweeps run after the publication, before the round ends, every
//! kind to its end, one Store call per turn of the worker, so that answers
//! and submissions are taken between two steps. A round that ends before the
//! last step leaves the request in place: the next round sweeps from the
//! start, as the Store's continuation does.
//!
//! The local sweep of never-mapped Spaces that this device deleted needs no
//! round: it runs once after each `Ready`, one call per turn, and the driver
//! keeps its continuation. It ends with the pass.
//!
//! Every sweep gets the earlier of the local wall time and that time
//! corrected by the Store's last measurement of the service's clock: a
//! sweep deletes early only when both clocks are ahead.
use super::Session;
use phi_core::ids::OperationId;
use phi_store::data::read::Family;

/// The six sweeps of a round, in their order.
const ROUND_SWEEPS: usize = 6;

/// What the sweeps keep between two turns of the worker.
#[derive(Default)]
pub(super) struct Sweeps {
    /// The next round that reaches the end of its publication sweeps.
    wanted: bool,
    /// The sweeps of the round in progress.
    running: Option<Running>,
    /// The local sweep after `Ready`, with its continuation.
    local: Option<Option<OperationId>>,
}

struct Running {
    /// The next of the six sweeps.
    kind: usize,
    /// A sweep of this round removed something.
    removed: bool,
}

impl Session<'_, '_, '_> {
    fn sweeps(&mut self) -> Option<&mut Sweeps> {
        self.unlock.active.as_mut().map(|active| &mut active.sweeps)
    }

    /// The startup reached `Ready`: the next round sweeps, and the local
    /// sweep begins.
    pub(super) fn sweeps_after_ready(&mut self) {
        if let Some(sweeps) = self.sweeps() {
            sweeps.wanted = true;
            sweeps.local = Some(None);
        }
    }

    /// A pass of the Profile maintenance completed: the next round sweeps.
    pub(super) fn sweeps_after_maintenance(&mut self) {
        if let Some(sweeps) = self.sweeps() {
            sweeps.wanted = true;
        }
    }

    /// The publication of the round has nothing more to send. Returns
    /// whether the round sweeps before it ends.
    pub(super) fn begin_round_sweeps(&mut self) -> bool {
        let Some(sweeps) = self.sweeps() else {
            return false;
        };
        if !sweeps.wanted {
            return false;
        }
        sweeps.running = Some(Running {
            kind: 0,
            removed: false,
        });
        true
    }

    /// The round ended: its sweeps end with it. A request that its sweeps
    /// did not finish stays for the next round. Returns whether sweeps were
    /// running, and if so whether they removed something.
    pub(super) fn end_round_sweeps(&mut self) -> Option<bool> {
        self.sweeps()
            .and_then(|sweeps| sweeps.running.take())
            .map(|running| running.removed)
    }

    /// The startup left `Ready`: nothing more is swept in this pass.
    pub(super) fn end_sweeps(&mut self) {
        if let Some(sweeps) = self.sweeps() {
            *sweeps = Sweeps::default();
        }
    }

    /// A step waits for the next turn of the worker.
    pub(super) fn sweeps_wake(&self) -> Option<u64> {
        let sweeps = &self.unlock.active.as_ref()?.sweeps;
        (sweeps.running.is_some() || sweeps.local.is_some()).then(|| self.now())
    }

    /// The time that a sweep gets: the earlier of the local wall time and
    /// that time corrected by the Store's last measurement of the service's
    /// clock.
    fn retention_wall(&self) -> i64 {
        let local = self.probe.wall_ms().unwrap_or_else(crate::wall_ms);
        self.store
            .corrected_wall_ms(self.token, local)
            .map_or(local, |corrected| corrected.min(local))
    }

    /// Takes one step of a sweep. Returns whether it did anything.
    pub(super) fn sweeps_tick(&mut self) -> bool {
        let Some(sweeps) = self.sweeps() else {
            return false;
        };
        if sweeps.running.is_some() {
            self.round_sweep_step();
            return true;
        }
        if let Some(after) = sweeps.local {
            self.local_sweep_step(after);
            return true;
        }
        false
    }

    fn round_sweep_step(&mut self) {
        let Some(handle) = self.round() else {
            self.end_round_sweeps();
            return;
        };
        let Some(kind) = self
            .sweeps()
            .and_then(|sweeps| sweeps.running.as_ref())
            .map(|running| running.kind)
        else {
            return;
        };
        let wall = self.retention_wall();
        let (store, token) = (&mut self.store, self.token);
        let step = match kind {
            0 => store
                .sweep_sync_space_retention(token, &handle, wall)
                .map(|p| (p.purged, p.more)),
            1 => store
                .sweep_sync_profile_retention(token, &handle, wall)
                .map(|p| (p.purged, p.more)),
            2 => store
                .sweep_sync_rule_retention(token, &handle, wall)
                .map(|p| (p.purged, p.more)),
            3 => store
                .sweep_sync_rule_cursor_retention(token, &handle, wall)
                .map(|p| (p.expired, p.more)),
            4 => store
                .sweep_sync_bookmark_cursor_retention(token, &handle, wall)
                .map(|p| (p.expired, p.more)),
            _ => store
                .sweep_sync_pin_cursor_retention(token, &handle, wall)
                .map(|p| (p.expired, p.more)),
        };
        let Some(sweeps) = self.sweeps() else {
            return;
        };
        let Some(running) = sweeps.running.as_mut() else {
            return;
        };
        let finished = match step {
            Ok((removed, more)) => {
                running.removed |= removed > 0;
                if !more {
                    running.kind += 1;
                }
                running.kind == ROUND_SWEEPS
            }
            // The Store does not admit the sweep: the round ends, and the
            // next one sweeps again.
            Err(_) => false,
        };
        if step.is_ok() && !finished {
            return;
        }
        let removed = running.removed;
        sweeps.running = None;
        if finished {
            sweeps.wanted = false;
        }
        // What the sweeps removed is announced with the round's end, by the
        // round's rule. Sweeps that removed nothing still committed: the
        // host learns the revision, and no family.
        if removed {
            self.announce_round();
        } else {
            self.announce_revision();
            self.round_seen();
        }
        self.end_round();
    }

    fn local_sweep_step(&mut self, after: Option<OperationId>) {
        let wall = self.retention_wall();
        let step = self
            .store
            .sweep_local_space_retention(self.token, after, wall);
        let next = match &step {
            Ok(retention) if retention.more => Some(retention.after),
            _ => None,
        };
        if let Some(sweeps) = self.sweeps() {
            sweeps.local = next;
        }
        if step.is_ok_and(|retention| retention.purged > 0) {
            self.announce(&Family::ALL);
        }
    }
}
