//! The reduced status of the account's sync (ABI 1.40): the time of the
//! last round that published everything, whether a round runs, the category
//! of the current problem, how many rounds failed in a row, and whether the
//! device must be set up again.
//!
//! Every category is one that the driver can tell from what it saw: the
//! status of the unlock, the HTTP answers of a pass and of a round, and the
//! Store's reconfiguration latch. A round is a success when its publication
//! has nothing more to send; a page budget and the new round after a moved
//! native list are neither success nor failure; every other end of a round
//! is a failure, named when its cause was an answer of the service and
//! `UnnamedFailure` otherwise. The time is the host's wall time and lives in
//! this mount only: the Store records none.
use super::Session;
use crate::{HttpAnswer, SyncProblem, SyncReport, SyncStatus};

/// How the round in progress ends, as far as its steps said.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    /// The publication had nothing more to send.
    Published,
    /// The round stopped without failing: a page budget, a new round after
    /// a moved native list, or the end of the unlock.
    Continued,
    /// The round failed with a named problem.
    Failed(SyncProblem),
}

#[derive(Default)]
pub(super) struct Tracker {
    last_success_ms: Option<i64>,
    failed_rounds: u32,
    /// The problem of the last round that failed, until one succeeds.
    round_problem: Option<SyncProblem>,
    /// The problem that the answers of the current pass of the unlock
    /// showed, if any.
    pass_problem: Option<SyncProblem>,
    /// What the steps of the round in progress said about its end.
    outcome: Option<Outcome>,
    /// The report that the host was told last.
    told: Option<SyncReport>,
}

/// The problem that one answer of the service shows, if it shows one. 401
/// is the status's `NotSignedIn`; 404 and 409 are answers that a pass reads
/// as absence or a lost create.
fn classify(answer: &HttpAnswer) -> Option<SyncProblem> {
    match answer {
        HttpAnswer::NoResponse => Some(SyncProblem::Offline),
        HttpAnswer::Response { status, .. } => match status {
            403 | 408 | 429 | 500..=599 => Some(SyncProblem::ServiceError),
            _ => None,
        },
    }
}

impl Tracker {
    /// An answer of the service to a request of a pass of the unlock.
    pub(super) fn pass_answer(&mut self, answer: &HttpAnswer) {
        self.pass_problem = classify(answer);
    }
}

impl Session<'_, '_, '_> {
    /// A step of the round in progress says how the round ends. The first
    /// word stands.
    pub(super) fn round_outcome(&mut self, outcome: Outcome) {
        if self.round_runs() && self.unlock.report.outcome.is_none() {
            self.unlock.report.outcome = Some(outcome);
        }
    }

    /// A round that failed on an answer with this status.
    pub(super) fn round_failed_with(&mut self, status: u16) {
        let problem = match status {
            401 => SyncProblem::NotSignedIn,
            403 | 408 | 429 | 500..=599 => SyncProblem::ServiceError,
            _ => SyncProblem::UnnamedFailure,
        };
        self.round_outcome(Outcome::Failed(problem));
    }

    /// The round in progress ended: its outcome is counted.
    pub(super) fn round_counted(&mut self) {
        let wall = self.probe.wall_ms().unwrap_or_else(crate::wall_ms);
        let tracker = &mut self.unlock.report;
        match tracker.outcome.take() {
            Some(Outcome::Published) => {
                tracker.last_success_ms = Some(wall);
                tracker.failed_rounds = 0;
                tracker.round_problem = None;
            }
            Some(Outcome::Continued) => {}
            Some(Outcome::Failed(problem)) => {
                tracker.failed_rounds = tracker.failed_rounds.saturating_add(1);
                tracker.round_problem = Some(problem);
            }
            None => {
                tracker.failed_rounds = tracker.failed_rounds.saturating_add(1);
                tracker.round_problem = Some(SyncProblem::UnnamedFailure);
            }
        }
    }

    /// Tells the host at the start of a mount that a setup is required,
    /// when a cleanup of the sync setup says so; nothing otherwise.
    pub(in super::super) fn report_setup_at_mount(&mut self) {
        if self.cleanup_requires_setup() {
            self.report_sync();
        }
    }

    fn cleanup_requires_setup(&self) -> bool {
        self.store
            .pending_sync_cleanup(self.token)
            .ok()
            .flatten()
            .is_some()
            || (self
                .store
                .completed_sync_cleanup_epoch(self.token)
                .ok()
                .flatten()
                .is_some()
                && self
                    .store
                    .unlockable_enrollment(self.token)
                    .is_ok_and(|enrollment| enrollment.is_none()))
    }

    /// Tells the host the reduced status when it changed.
    pub(in super::super) fn report_sync(&mut self) {
        let reset = self
            .store
            .sync_state(self.token)
            .ok()
            .flatten()
            .is_some_and(|state| state.reconfiguration_required);
        // A cleanup of the sync setup that waits, or one that completed with
        // no enrollment since, needs a new setup (ABI 1.43).
        let cleaned = self.cleanup_requires_setup();
        let status = self.unlock.announced;
        let tracker = &self.unlock.report;
        let problem = if reset {
            Some(SyncProblem::ResetRequired)
        } else {
            match status {
                Some(SyncStatus::NeedsJoin) => Some(SyncProblem::DeviceRemoved),
                Some(SyncStatus::NotSignedIn) => Some(SyncProblem::NotSignedIn),
                Some(SyncStatus::DeviceKeyMissing) => Some(SyncProblem::DeviceKeyMissing),
                Some(SyncStatus::DeviceKeyUnavailable) => Some(SyncProblem::DeviceKeyUnavailable),
                Some(SyncStatus::Waiting) => {
                    Some(tracker.pass_problem.unwrap_or(SyncProblem::UnnamedFailure))
                }
                _ => tracker.round_problem,
            }
        };
        let report = SyncReport {
            last_success_ms: tracker.last_success_ms,
            round_running: self.round_runs(),
            problem,
            failed_rounds: tracker.failed_rounds,
            setup_required: reset || cleaned || status == Some(SyncStatus::NeedsJoin),
        };
        if self.unlock.report.told != Some(report) {
            self.unlock.report.told = Some(report);
            self.mount.report(report);
        }
    }
}
