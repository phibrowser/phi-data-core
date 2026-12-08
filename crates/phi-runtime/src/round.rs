//! The rounds of the account's sync, driven on the account worker while the
//! startup is `Ready`. A round observes the native Profile list anew, pulls
//! the account's changes page by page until the service has no more, takes
//! the windows off the Spaces that the account deleted, deletes the native
//! Profiles that the account deleted (`profile_deletions.rs`), renames the
//! native Profiles whose account names changed (`profile_names.rs`), and then
//! publishes what the Store prepared from the local state, one commit after
//! the other. The publication can stop at the rename of a native Profile or
//! at a check of a Profile name, which the round carries to the host and
//! then goes on.
//!
//! The Store owns every decision: when a round may start, whether it is
//! admitted, what a page means, what is published in which order, what an
//! answer to a commit means and how a round ended. This module asks the
//! Store's scheduler for the time, tells it of a local edit, carries the
//! round's steps to the host as effects and its answers back, and gives up on
//! an effect that the host does not answer. A round uses the device private
//! key and the device authorization of the startup, so it ends when the
//! startup starts a new pass.
use super::{Flight, Session, inventory, report::Outcome};
use crate::{Completion, Effect, HttpAnswer, SyncDemand, SyncRequest, SyncStatus};
use phi_core::{
    commands::NativeProfileName,
    ids::{LocalProfileId, LocalSpaceId, OperationId, SpaceUuid, StoreId, StoreRevision},
    keys::DevicePrivateKey,
    sync::{http as transport, schedule},
};
use phi_store::data::{
    self,
    read::{Content, Family},
    registration, space_deletion,
    sync::{
        self, HttpResponse, ReceivedAt,
        metadata::initial_profiles,
        publish::{self, Preparation},
    },
};

/// How long a round waits for one answer of the host. The Store sets no
/// deadline for a round's effects.
const EFFECT_TIMEOUT_MS: u64 = 120_000;

/// How often in a row the Store may answer that bounded work remains before
/// the round ends. Each such answer did a bounded part of the work, and the
/// next round goes on from there.
const PREPARATION_STEPS: usize = 128;

/// How many Space hides one round asks the host for. What is left waits for
/// the next round.
const HIDES_PER_ROUND: usize = 25;

/// One Space hide that a pull left for the host.
enum Hide {
    /// A hide whose dispatch has no answer: the host is asked what it did.
    Lookup(OperationId),
    /// A Space that the account deleted and that still has its windows.
    Begin(SpaceUuid),
}

/// What the rounds keep between two steps.
#[derive(Default)]
pub(super) struct Rounds {
    /// The device authorization of the pass that reached `Ready`. Without it
    /// no round starts.
    authorization: Option<registration::DeviceAuthorization>,
    /// The round in progress.
    round: Option<sync::Handle>,
    /// When the round in progress gives up on the effect that it waits for.
    deadline: Option<u64>,
    /// When the next round may start. `None` while a round runs, and until
    /// the scheduler was asked.
    next_at: Option<u64>,
    /// The view revision that the round in progress last saw. A later one is
    /// announced.
    seen: Option<StoreRevision>,
    /// The Space hides that the round in progress still asks the host for.
    hides: std::collections::VecDeque<Hide>,
    /// Whether the host answered an effect of the round in progress. Only
    /// then does the end of the round announce what the round wrote.
    answered: bool,
    /// The renames of native Profiles that the round in progress still
    /// asks the host for.
    pub(super) renames: std::collections::VecDeque<super::naming::Rename>,
    /// The deletions of native Profiles that the round in progress still
    /// asks the host for.
    pub(super) deletions: std::collections::VecDeque<super::deleting::Deletion>,
    /// The next round to begin is the one new round of a round whose native
    /// list differed from the rows and moved them.
    restart: bool,
    /// The round in progress is such a new round: a list that differs again
    /// ends it as any other, and no further round begins at once.
    restarted: bool,
}
impl Rounds {
    /// The earliest timer of the rounds.
    pub(super) fn wake(&self) -> Option<u64> {
        [self.deadline, self.next_at].into_iter().flatten().min()
    }
}

/// The answer of the host as the Store reads it.
fn headers<'a>(date: &'a [String], retry_after: &'a [String]) -> Vec<transport::Header<'a>> {
    date.iter()
        .map(|value| (crate::DATE, value.as_str()))
        .chain(
            retry_after
                .iter()
                .map(|value| (crate::RETRY_AFTER, value.as_str())),
        )
        .collect()
}

impl Session<'_, '_, '_> {
    pub(super) fn rounds(&mut self) -> Option<&mut Rounds> {
        self.unlock.active.as_mut().map(|active| &mut active.rounds)
    }

    pub(super) fn round(&mut self) -> Option<sync::Handle> {
        self.rounds().and_then(|rounds| rounds.round.clone())
    }

    /// Whether a round is in progress. It announces its own steps, with the
    /// families that they can change, and not each of them at once.
    pub(in crate::worker) fn round_runs(&self) -> bool {
        self.unlock
            .active
            .as_ref()
            .is_some_and(|active| active.rounds.round.is_some())
    }

    /// A step beside the rounds, which changed no family, advanced the view
    /// from `before`. When the round in progress has announced everything
    /// that it wrote, the round takes the new view for seen and the host is
    /// told the revision alone: the round does not name every family for a
    /// step that is not its own. When the round has written and not
    /// announced yet, nothing is told here, and the round's next
    /// announcement covers the step.
    pub(super) fn told_beside_round(&mut self, before: Option<StoreRevision>) {
        let view = self.view();
        let Some(rounds) = self.rounds() else {
            return;
        };
        if rounds.round.is_some() && rounds.seen == before && view != before {
            rounds.seen = view;
            self.announce_revision();
        }
    }

    /// Forgets the time that was kept for the next round, so that the
    /// Store's scheduler is asked anew: the Store can have raised demand of
    /// its own, as its Profile maintenance does when a pass lets the rounds
    /// go on.
    pub(super) fn ask_schedule_anew(&mut self) {
        if let Some(rounds) = self.rounds() {
            rounds.next_at = None;
        }
    }

    /// The authorization of the pass that reached `Ready` and the device key
    /// that the startup holds: what the approval of another device's join
    /// opens the account key with (ABI 1.60). `None` while the sync of this
    /// mount is not ready.
    /// The key state of this device's envelope, as the startup read it.
    pub(crate) fn ready_key_state(&self) -> Option<phi_core::keys::key_state::KeyStateId> {
        self.unlock.active.as_ref()?.key_state.clone()
    }

    pub(crate) fn ready_device_key(
        &self,
    ) -> Option<(&registration::DeviceAuthorization, &DevicePrivateKey)> {
        let active = self.unlock.active.as_ref()?;
        Some((active.rounds.authorization.as_ref()?, active.key.as_ref()?))
    }

    /// The device authorization of the pass that reached `Ready`.
    pub(super) fn round_authorization(&self) -> Option<registration::DeviceAuthorization> {
        self.unlock
            .active
            .as_ref()
            .and_then(|active| active.rounds.authorization.clone())
    }

    /// Whether the startup handed over what a round needs.
    pub(super) fn rounds_authorized(&self) -> bool {
        self.unlock
            .active
            .as_ref()
            .is_some_and(|active| active.rounds.authorization.is_some())
    }

    /// Takes over the device authorization of the pass that reached `Ready`.
    pub(super) fn authorize_rounds(&mut self, authorization: registration::DeviceAuthorization) {
        if let Some(rounds) = self.rounds() {
            rounds.authorization = Some(authorization);
        }
        self.sweeps_after_ready();
    }

    /// The host was told the view as it is now: the end of the round does
    /// not announce it again.
    pub(super) fn round_seen(&mut self) {
        let view = self.view();
        if let Some(rounds) = self.rounds() {
            rounds.seen = view;
        }
    }

    /// A local writer advanced the view. The Store's scheduler hears of it
    /// and gathers such demand for its window; the next round moves forward
    /// to the time that it names. Nothing is asked of the host here.
    pub(in super::super) fn local_edit(&mut self) {
        let now = self.now();
        let Ok(wake) = self
            .store
            .request_sync(self.token, now, schedule::Demand::LocalEdit)
        else {
            return;
        };
        // While a round runs, the scheduler keeps the demand for the time
        // after it.
        if let schedule::Wake::At(at) = wake
            && let Some(rounds) = self.rounds()
            && rounds.authorization.is_some()
            && rounds.round.is_none()
        {
            rounds.next_at = Some(rounds.next_at.map_or(at, |next| next.min(at)));
        }
    }

    /// The host asks for a round now. The Store's scheduler takes the
    /// demand; a round in progress goes on, and a time that the service
    /// asked for is kept.
    pub(in super::super) fn request_round(
        &mut self,
        store: StoreId,
        demand: SyncDemand,
    ) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        let now = self.now();
        // An app that came to the foreground lets a startup that holds no
        // key try again at once; the Store decides whether it does.
        if demand == SyncDemand::Foreground
            && let Some(active) = &self.unlock.active
        {
            let handle = active.handle.clone();
            match self
                .store
                .kick_sync_startup_if_locked(self.token, &handle, now)
            {
                Ok(update) => self.apply_unlock(update),
                Err(_) => self.refresh_unlock(),
            }
            self.pump_unlock();
        }
        if !self.rounds_authorized() || self.unlock.announced != Some(SyncStatus::Ready) {
            return Completion::Sync(SyncRequest::NotReady);
        }
        let demand = match demand {
            SyncDemand::User => schedule::Demand::User,
            SyncDemand::Foreground => schedule::Demand::Foreground,
        };
        // The clock is read again: the pump above can have asked the Store's
        // scheduler with a later time (a round that had just become due, or
        // one that it started), and the scheduler refuses a time before the
        // last one that it saw (finding V9 of the device run, 2026-11-25).
        let now = self.now();
        if let Err(error) = self.store.request_sync(self.token, now, demand) {
            return Completion::Failed(error);
        }
        // The Store keeps a catch-up for Chromium for its window; one that
        // the user asked for says so.
        if demand == schedule::Demand::User {
            self.routing_requested();
        }
        // The foreground ends the Store's stream; the lane follows.
        self.stream_check();
        // The scheduler is asked anew for the time of the next round.
        if let Some(rounds) = self.rounds()
            && rounds.round.is_none()
        {
            rounds.next_at = None;
        }
        self.pump_unlock();
        Completion::Sync(SyncRequest::Requested)
    }

    /// Starts the next round when the Store's scheduler says that it is due,
    /// or keeps the time at which to ask again. A round in progress and a
    /// time that is kept already are left alone.
    pub(super) fn schedule_round(&mut self, key: &DevicePrivateKey) {
        let Some(active) = &self.unlock.active else {
            return;
        };
        if active.rounds.round.is_some() || active.rounds.next_at.is_some() {
            return;
        }
        let Some(authorization) = active.rounds.authorization.clone() else {
            return;
        };
        let domain = active.domain;
        let now = self.now();
        let at = match self.store.sync_wake(self.token, now) {
            Ok(schedule::Wake::At(at)) => at,
            // No round of this driver runs, so the scheduler has nothing to
            // wait for: ask again after its own interval.
            Ok(schedule::Wake::Running { .. }) | Err(_) => {
                now.saturating_add(schedule::FALLBACK_POLL_MS)
            }
        };
        if at > now {
            if let Some(rounds) = self.rounds() {
                rounds.next_at = Some(at);
            }
            return;
        }
        let seen = self.view();
        self.forget_round_changes();
        let begun = self
            .store
            .begin_sync_round(self.token, domain, &authorization, key, now);
        let restarted = self
            .rounds()
            .is_some_and(|rounds| std::mem::take(&mut rounds.restart));
        match begun {
            Ok(attempt) => {
                if let Some(rounds) = self.rounds() {
                    rounds.round = Some(attempt.handle().clone());
                    rounds.seen = seen;
                    rounds.restarted = restarted;
                }
                self.report_sync();
                // The start of a round wakes the Pin scope follower at once,
                // before the round's first effect: what the round's pull
                // lands waits for the next trigger, whatever the order in
                // which the worker takes the host's answers. The lane of the
                // Profile renames takes the open renames forward at once:
                // its effect goes to the host beside the round's first one,
                // so that a host that answers in order settles it before the
                // round's name work.
                self.follow_pins_now();
                self.ask_round(Effect::ObserveProfiles, Flight::RoundProfiles(attempt));
                self.settle_renames_now();
            }
            Err(error) => {
                // The scheduler names the time when it is too early. A gate
                // or a review in progress names none: such a round is asked
                // for again after the scheduler's own interval, never at
                // once.
                let at = match error {
                    data::Error::SyncSchedule(schedule::Error::TooEarly(at)) => at,
                    _ => now.saturating_add(schedule::FALLBACK_POLL_MS),
                };
                if let Some(rounds) = self.rounds() {
                    rounds.next_at = Some(at);
                }
                // The refusal can mean that the enrollment changed under
                // the startup.
                self.refresh_unlock();
            }
        }
    }

    /// Hands one effect of the round to the host and sets its deadline.
    pub(super) fn ask_round(&mut self, effect: Effect, flight: Flight) {
        let deadline = self.now().saturating_add(EFFECT_TIMEOUT_MS);
        let serial = self.mount.request(effect);
        if let Some(active) = &mut self.unlock.active {
            active.flights.insert(serial, flight);
            active.rounds.deadline = Some(deadline);
        }
    }

    /// The view revision of the Store.
    pub(super) fn view(&self) -> Option<StoreRevision> {
        self.store.revision(self.token).ok()
    }

    /// Tells the host that the round advanced the view since it last looked,
    /// with the families that the round's steps changed since its last
    /// announcement, as the Store counted them (a superset; never fewer). A
    /// move that changed no family tells the revision alone. The event comes
    /// before the next effect of the round. A step that only prepares or
    /// sends a commit is not announced by itself: the answer to that commit,
    /// or the end of the round, is. When a step beside the round told this
    /// revision first, the families are still named, at that revision.
    pub(super) fn announce_round(&mut self) {
        let view = self.view();
        let Some(rounds) = self.rounds() else {
            return;
        };
        if rounds.seen == view {
            return;
        }
        rounds.seen = view;
        // A Store that cannot say names every family.
        let families = self
            .store
            .take_round_changes(self.token)
            .map_or(Family::ALL.to_vec(), |changed| changed.to_vec());
        if families.is_empty() {
            return self.announce_revision();
        }
        match view {
            Some(revision) if revision > self.announced => self.announce(&families),
            _ => self.mount.changed(self.announced, &families),
        }
    }

    /// Forgets what steps of rounds counted before this round begins: what
    /// they changed was announced already, and what steps beside the rounds
    /// count is announced by those steps.
    fn forget_round_changes(&mut self) {
        let _ = self.store.take_round_changes(self.token);
    }

    /// The native Profile list of the round arrived: the Store admits the
    /// round with it, or ends it.
    ///
    /// When the list differs from the rows, the Store follows it at the
    /// round's boundary and does not admit the round (open point 21). When
    /// that moved the view, the move is announced, and one new round begins
    /// at once with a fresh list. A new round whose list differs again ends
    /// as any other, and its pause stays until the next round that the
    /// scheduler names.
    pub(super) fn round_profiles(
        &mut self,
        attempt: sync::InventoryAttempt,
        list: Option<Vec<NativeProfileName>>,
    ) {
        self.round_answered();
        let before = self.view();
        let admitted = self.store.finish_sync_inventory(attempt, inventory(list));
        let followed = admitted.is_err() && self.view() != before;
        // Admitting a round can initialize the roles of the account.
        self.announce_round();
        match admitted {
            Ok(()) => self.pull(),
            Err(_) => {
                let again = followed
                    && self
                        .rounds()
                        .is_some_and(|rounds| !std::mem::take(&mut rounds.restarted));
                if again {
                    self.round_outcome(Outcome::Continued);
                }
                self.end_round();
                if again {
                    self.restart_round();
                }
            }
        }
    }

    /// Asks the Store's scheduler for one new round now: the next step of
    /// the driver begins it, unless the service asked for a later time. It
    /// is no demand of the user: no catch-up for Chromium is armed.
    fn restart_round(&mut self) {
        let now = self.now();
        if self.store.request_sync_round_now(self.token, now).is_err() {
            return;
        }
        if let Some(rounds) = self.rounds() {
            rounds.restart = true;
            rounds.next_at = None;
        }
    }

    /// Asks the host for the next page.
    fn pull(&mut self) {
        let Some(handle) = self.round() else {
            return;
        };
        let Ok(attempt) = self.store.issue_sync_pull(self.token, &handle) else {
            return self.end_round();
        };
        // No request can name a device whose ID the service refuses.
        let Some(request) = transport::command(attempt.device_id(), attempt.body()) else {
            let _ = self.store.fail_sync_pull(attempt);
            return self.end_round();
        };
        self.ask_round(Effect::Http(request), Flight::Pull(attempt));
    }

    /// The answer to a pull arrived. `received_ms` is the wall-clock time at
    /// which the host handed it over.
    pub(super) fn round_page(
        &mut self,
        attempt: sync::PullAttempt,
        answer: &HttpAnswer,
        received_ms: i64,
        key: &DevicePrivateKey,
    ) {
        self.round_answered();
        let HttpAnswer::Response {
            status,
            body,
            date,
            retry_after,
        } = answer
        else {
            self.round_outcome(Outcome::Failed(crate::SyncProblem::Offline));
            let _ = self.store.fail_sync_pull(attempt);
            return self.end_round();
        };
        let progress = self.store.finish_sync_pull(
            attempt,
            HttpResponse {
                status: *status,
                body,
                headers: &headers(date, retry_after),
                received: ReceivedAt {
                    wall_ms: received_ms,
                    monotonic_ms: self.now(),
                },
            },
            key,
        );
        if matches!(progress, Ok(sync::Progress::Drained { .. })) {
            self.sweep_spaces(received_ms);
        }
        // A page that failed can still have written: a reset of the account
        // is recorded with the page that shows it.
        self.announce_round();
        match progress {
            Ok(sync::Progress::More) => self.pull(),
            Ok(sync::Progress::Drained { .. }) => self.hide_spaces(key),
            // The Store keeps the reason, and its scheduler lets the next
            // round follow at once.
            Ok(sync::Progress::PageBudget) => {
                self.round_outcome(Outcome::Continued);
                self.end_round();
            }
            Err(_) => self.fail_round(*status),
        }
    }

    /// The Store's bounded sweep of the Spaces that the pull brought, to its
    /// end. The Store owns the continuation and stops by itself.
    fn sweep_spaces(&mut self, observed_ms: i64) {
        let Some(handle) = self.round() else {
            return;
        };
        while self
            .store
            .materialize_sync_spaces(self.token, &handle, observed_ms)
            .is_ok_and(|progress| progress.more)
        {}
    }

    /// What the pull left for the host about Spaces: the Spaces that the
    /// account deleted lose their windows before anything is published.
    fn hide_spaces(&mut self, key: &DevicePrivateKey) {
        let hides = self
            .store
            .pending_sync_space_hides(self.token)
            .map(|pending| {
                pending
                    .unanswered
                    .into_iter()
                    .map(Hide::Lookup)
                    .chain(pending.spaces.into_iter().map(Hide::Begin))
                    .take(HIDES_PER_ROUND)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(rounds) = self.rounds() {
            rounds.hides = hides;
        }
        self.next_hide(key);
    }

    /// Asks the host for the next Space hide of the round, or goes on to the
    /// deletions of native Profiles when none is left. A hide that the Store
    /// does not admit now is left for a later round.
    fn next_hide(&mut self, key: &DevicePrivateKey) {
        loop {
            let Some(hide) = self.rounds().and_then(|rounds| rounds.hides.pop_front()) else {
                return self.delete_profiles(key);
            };
            let Some(handle) = self.round() else {
                return;
            };
            let now = self.now();
            match hide {
                Hide::Lookup(operation) => {
                    if let Ok(space_deletion::Work::Lookup(attempt)) = self
                        .store
                        .lookup_sync_space_hide(self.token, operation, now)
                        && self.ask_hide(attempt)
                    {
                        return;
                    }
                }
                Hide::Begin(space) => {
                    let mut operation = [0; 16];
                    if getrandom::fill(&mut operation).is_err() {
                        continue;
                    }
                    if let Ok(review) = self.store.begin_sync_space_hide(
                        self.token,
                        &handle,
                        OperationId::from_bytes(operation),
                        space,
                        now,
                    ) {
                        let space = review.local().clone();
                        return self.ask_round(
                            Effect::ObserveSpace { space },
                            Flight::SpaceHideReview(review),
                        );
                    }
                }
            }
        }
    }

    /// The Profile that a Space of the strip is bound to.
    fn space_profile(&self, space: &LocalSpaceId) -> Option<LocalProfileId> {
        match self.store.read(self.token, Family::Spaces).ok()?.content {
            Content::Spaces { strip, .. } => strip
                .into_iter()
                .find(|row| &row.id == space)
                .map(|row| row.profile),
            _ => None,
        }
    }

    /// Asks the host to take the windows off the Space of this hide, or
    /// what an earlier hide did. `false`: the Space has no row in the strip,
    /// so the host cannot be told its Profile, and nothing is asked.
    fn ask_hide(&mut self, attempt: space_deletion::Attempt) -> bool {
        let request = attempt.request();
        let Some(profile) = self.space_profile(&request.local) else {
            return false;
        };
        let effect = Effect::HideSpace {
            operation: request.operation,
            space: request.local.clone(),
            profile,
            lookup: attempt.is_lookup(),
        };
        self.ask_round(effect, Flight::SpaceHide(attempt));
        true
    }

    /// The host observed a Space that the account deleted: the Store
    /// records the hide and the host is asked to do it, or the hide waits
    /// for a later round (an import runs, or it is the last Space).
    pub(super) fn space_hide_reviewed(
        &mut self,
        review: space_deletion::Review,
        observation: space_deletion::Observation,
        received_ms: i64,
        key: &DevicePrivateKey,
    ) {
        self.round_answered();
        let now = self.now();
        // A Space without a row in the strip has no Profile to tell the
        // host. Its hide is left alone before anything is recorded.
        if self.space_profile(review.local()).is_some()
            && let Ok(space_deletion::Decision::Dispatch(attempt)) = self
                .store
                .finish_sync_space_hide_review(review, observation, now, received_ms.max(0))
            && self.ask_hide(attempt)
        {
            return;
        }
        self.next_hide(key);
    }

    /// The host answered a hide. With `Hidden` the Space leaves the strip.
    pub(super) fn space_hidden(
        &mut self,
        attempt: space_deletion::Attempt,
        outcome: space_deletion::Outcome,
        received_ms: i64,
        key: &DevicePrivateKey,
    ) {
        self.round_answered();
        let now = self.now();
        let _ = self
            .store
            .finish_sync_space_hide(attempt, outcome, now, received_ms.max(0));
        self.announce_round();
        self.next_hide(key);
    }

    /// Takes the Store's next step of the publication: a commit to send, the
    /// native Profile list that the first publication of the Profiles needs,
    /// the rename of a native Profile, a check of a Profile name, or the end
    /// of the round.
    pub(super) fn publish(&mut self, key: &DevicePrivateKey) {
        let Some(handle) = self.round() else {
            return;
        };
        // The publication has nothing more to send.
        let mut done = false;
        for _ in 0..PREPARATION_STEPS {
            // A new operation names the commit when the Store prepares one;
            // a commit that it prepared before keeps its own.
            let mut operation = [0; 16];
            if getrandom::fill(&mut operation).is_err() {
                break;
            }
            let prepared = self.store.prepare_sync_next(
                self.token,
                &handle,
                OperationId::from_bytes(operation),
                key,
            );
            match prepared {
                Ok(Preparation::Ready(prepared)) => {
                    let Ok(attempt) = self.store.issue_sync_commit(self.token, prepared, key)
                    else {
                        break;
                    };
                    let Some(request) = transport::command(attempt.device_id(), attempt.body())
                    else {
                        let _ = self.store.fail_sync_commit(attempt);
                        break;
                    };
                    return self.ask_round(Effect::Http(request), Flight::Commit(attempt));
                }
                // A bounded part of the work is done, and more remains.
                Ok(Preparation::Blocked(publish::Block::MetadataPending)) => {}
                Ok(Preparation::ObserveProfiles(attempt)) => {
                    return self.ask_round(
                        Effect::ObserveProfiles,
                        Flight::PublicationProfiles(attempt),
                    );
                }
                // A rename that the Store does not let go out ends the
                // round; a later round prepares it again.
                Ok(Preparation::RenameProfile(effect)) => {
                    if self.publish_rename(effect) {
                        return;
                    }
                    break;
                }
                Ok(Preparation::CheckProfileName(check)) => return self.check_name(check),
                Ok(Preparation::NoChange) => {
                    done = true;
                    break;
                }
                // The Pin section waits only for the Pin context (a pending
                // scope choice, or its setting not yet accepted): the round is
                // neither finished nor failed, and the round that the
                // follower's application or the Store's follow-up asks for
                // sends the Pins (2026-11-30).
                Ok(Preparation::Blocked(publish::Block::PinScope)) => {
                    self.round_outcome(Outcome::Continued);
                    break;
                }
                // A visible item that no round can send (M6-4a) names the
                // round's problem.
                Ok(Preparation::Blocked(publish::Block::LocalStateMissing)) => {
                    self.round_outcome(Outcome::Failed(crate::SyncProblem::LocalStateMissing));
                    break;
                }
                Ok(Preparation::Blocked(_)) | Err(_) => break,
            }
        }
        // Preparing can have written without a commit to answer.
        self.announce_round();
        // A round that is asked to sweep does so when its publication has
        // nothing more to send, before it ends, one step per turn of the
        // worker. A sweep that the Store does not admit takes the round
        // with it, as a failed round: a publication that stopped early
        // does not sweep.
        if done {
            self.round_outcome(Outcome::Published);
        }
        if done && self.begin_round_sweeps() {
            return;
        }
        self.end_round();
    }

    /// The native Profile list that the publication asked for arrived.
    pub(super) fn publication_profiles(
        &mut self,
        attempt: initial_profiles::Attempt,
        list: Option<Vec<NativeProfileName>>,
        key: &DevicePrivateKey,
    ) {
        self.round_answered();
        match self
            .store
            .finish_sync_profile_inventory(attempt, inventory(list))
        {
            Ok(()) => self.publish(key),
            Err(_) => self.end_round(),
        }
    }

    /// The answer to a commit arrived.
    pub(super) fn round_commit(
        &mut self,
        attempt: publish::Attempt,
        answer: &HttpAnswer,
        received_ms: i64,
        key: &DevicePrivateKey,
    ) {
        self.round_answered();
        let HttpAnswer::Response {
            status,
            body,
            date,
            retry_after,
        } = answer
        else {
            // Nothing came back. The Store recorded before the commit went
            // out that its outcome is unknown, and settles it in a later
            // round.
            self.round_outcome(Outcome::Failed(crate::SyncProblem::Offline));
            let _ = self.store.fail_sync_commit(attempt);
            return self.end_round();
        };
        let progress = self.store.finish_sync_commit(
            attempt,
            HttpResponse {
                status: *status,
                body,
                headers: &headers(date, retry_after),
                received: ReceivedAt {
                    wall_ms: received_ms,
                    monotonic_ms: self.now(),
                },
            },
        );
        self.announce_round();
        match progress {
            Ok(publish::Progress::Accepted) => self.publish(key),
            // The service holds something newer: the Store wants it first.
            Ok(publish::Progress::PullRequired) => self.pull(),
            // The Store reads a status other than 200 as a commit to try
            // again later.
            Ok(publish::Progress::RetryLater | publish::Progress::Blocked(_)) | Err(_) => {
                self.fail_round(*status);
            }
        }
    }

    /// A step of the round failed with this HTTP status: the round is over.
    /// A 401 means that the service refused the account's token, and a new
    /// pass of the startup finds out whether it is still good.
    fn fail_round(&mut self, status: u16) {
        self.round_failed_with(status);
        self.end_round();
        if status == 401 {
            self.reauthenticate();
        }
    }

    /// Asks the startup for a new pass.
    pub(super) fn reauthenticate(&mut self) {
        let Some(handle) = self
            .unlock
            .active
            .as_ref()
            .map(|active| active.handle.clone())
        else {
            return;
        };
        let now = self.now();
        match self.store.request_sync_startup(self.token, &handle, now) {
            Ok(update) => self.apply_unlock(update),
            Err(_) => self.refresh_unlock(),
        }
    }

    /// The effect that the round waited for has its answer.
    pub(super) fn round_answered(&mut self) {
        if let Some(rounds) = self.rounds() {
            rounds.deadline = None;
            rounds.answered = true;
        }
    }

    /// A timer of the rounds is due. Returns whether it did anything.
    pub(super) fn round_tick(&mut self, now: u64) -> bool {
        let Some(rounds) = self.rounds() else {
            return false;
        };
        if rounds.deadline.is_some_and(|deadline| now >= deadline) {
            // The host did not answer in time: the late answer names
            // nothing, and the round is over.
            self.end_round();
            return true;
        }
        rounds.next_at.take_if(|at| now >= *at).is_some()
    }

    /// The round is over, however it ended: what it still waits for is
    /// withdrawn, and the Store's scheduler is told. A pull or a commit
    /// without an answer is reported to the Store first.
    pub(super) fn end_round(&mut self) {
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        active.rounds.deadline = None;
        let serials: Vec<u64> = active
            .flights
            .iter()
            .filter(|(_, flight)| flight.of_round())
            .map(|(serial, _)| *serial)
            .collect();
        let mut unanswered = Vec::new();
        for serial in serials {
            unanswered.extend(active.flights.remove(&serial));
            self.mount.withdraw(serial);
        }
        let Some(handle) = active.rounds.round.take() else {
            return;
        };
        active.rounds.restarted = false;
        // A round no longer holds the store's Profile set: a reconciliation
        // that it held asks again.
        self.natives_after_round();
        // The reduced status counts how the round ended (ABI 1.40).
        self.round_counted();
        let interrupted = self.end_round_sweeps();
        let Some(active) = &mut self.unlock.active else {
            return;
        };
        let answered = std::mem::take(&mut active.rounds.answered);
        // A round that the host answered can have brought something for the
        // Profile maintenance, which looks when the driver rests.
        if answered && let Some(maintenance) = &mut active.maintenance {
            maintenance.round_ended = true;
        }
        for flight in unanswered {
            match flight {
                Flight::Pull(attempt) => {
                    let _ = self.store.fail_sync_pull(attempt);
                }
                Flight::Commit(attempt) => {
                    let _ = self.store.fail_sync_commit(attempt);
                }
                _ => {}
            }
        }
        let now = self.now();
        // The Store knows how the round ended. A round that it dropped
        // already counts as failed there.
        let _ = self.store.end_sync_round(self.token, &handle, now);
        // A round that drained and left an edit of this device that only the
        // next round can publish (a bookmark that its pull held back, finding
        // 4 of the replica witnesses, fixed 2026-11-23; the converted Pins of
        // a change of the Pin scope, 2026-11-30) asks for one more round after
        // the local edit's window, as the edit itself would; the scheduler
        // keeps a back-off.
        if self.store.take_sync_follow_up(self.token).unwrap_or(false) {
            self.local_edit();
        }
        // A round whose pull landed another device's choice of the Pin scope
        // wakes the follower at the next turn, as the command that makes a
        // choice does; its application asks for the round that publishes
        // what it converted (2026-11-30).
        if self
            .store
            .take_sync_pin_scope_landing(self.token)
            .unwrap_or(false)
        {
            self.follow_pins_soon();
        }
        // What the round wrote after its last announcement is announced with
        // its end: a commit or a Space hide without an answer left a record.
        // A round that the host never answered announces nothing here, so
        // these events follow an answer of the host and do not add up for a
        // host that does not poll.
        if answered {
            // Sweeps that the end of the round interrupted committed, as
            // finished ones do: when they removed nothing, the host is told
            // the revision and no family, by the sweeps' rule.
            if interrupted == Some(false) {
                self.announce_revision();
                self.round_seen();
            }
            self.announce_round();
        }
        self.report_sync();
    }

    /// The startup left `Ready`: the round in progress ends, and no round
    /// starts before the startup is ready again with a new authorization.
    pub(super) fn end_rounds(&mut self) {
        self.round_outcome(Outcome::Continued);
        self.end_round();
        self.end_sweeps();
        if let Some(rounds) = self.rounds() {
            *rounds = Rounds::default();
        }
    }
}
