//! The account worker. Everything that touches the store runs on this thread.
use crate::{
    Answer, CloseReport, Completion, Config, Effect, EffectResult, EffectToken, Event,
    MigrationAnswer, MigrationOutcome, MigrationWork, Mount, MountError, MountStatus, Phase,
    Policy, Probe, SpaceDeletion, SyncStatus, Ticket, Work,
};
use phi_core::{ids::StoreRevision, keys::SecretText, timestamp::LocalTimestamp};
use phi_store::{
    activation,
    control::{self, ControlStore},
    data::{
        self, MountToken, Store,
        read::{self, Family},
        space_deletion::{self, local},
    },
    locking::AccountLock,
    migration, migration_activate, migration_export, migration_import, snapshot,
};
use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::PoisonError,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[path = "profile_addition.rs"]
mod addition;
#[path = "local_profile_deletion.rs"]
mod deleting;
#[path = "guest_transfer.rs"]
pub(crate) mod guest_transfer;
#[path = "native_profiles.rs"]
mod natives;
#[path = "pin_scope_follower.rs"]
mod pin_follow;
#[path = "local_profile_rename.rs"]
mod renaming;
#[path = "setup.rs"]
mod setup;
#[path = "unlock.rs"]
mod unlock;
#[cfg(test)]
#[path = "announcement_witness.rs"]
mod witness;

/// What the worker leaves behind: the close report and the close error, if any.
type End = (CloseReport, Option<data::Error>);

pub(crate) fn run(mount: &Mount, config: Config) {
    // A panic drops the store without a close checkpoint, which is an unclean
    // close by contract. The in-memory state of this mount is never used again.
    let end = catch_unwind(AssertUnwindSafe(|| serve(mount, config)));
    let mut shared = mount.guard();
    let (report, error) = match end {
        Ok(end) => {
            shared.phase = Phase::Finished;
            end
        }
        Err(_) => {
            shared.phase = Phase::Poisoned;
            // The work in flight and every work that waited for the host have
            // an unknown outcome.
            let mut interrupted: Vec<u64> =
                std::mem::take(&mut shared.suspended).into_iter().collect();
            interrupted.extend(shared.running.take().map(Ticket::get));
            interrupted.sort_unstable();
            interrupted.dedup();
            for ticket in interrupted {
                shared.events.push_back(Event::Completed {
                    ticket: Ticket(ticket),
                    completion: Completion::Interrupted,
                });
            }
            (CloseReport::Poisoned, None)
        }
    };
    // No effect of this mount can be answered any more, and its secrets are
    // wiped.
    shared.effects.clear();
    shared.answers.clear();
    shared.secrets.clear();
    // The two notices ask the host to send work to this mount, which takes
    // none any more: they end with it.
    shared.keys_changed = false;
    shared.start_over_notice = false;
    // Work that never started is reported, whatever ended the worker.
    while let Some((ticket, _)) = shared.queue.pop_front() {
        shared.events.push_back(Event::Completed {
            ticket,
            completion: Completion::Retired,
        });
    }
    shared.scan = None;
    shared.progress = None;
    // `Closed` is the last event of the mount. The latest status and report
    // that no poll took are handed out before it, in the order of `poll`, so
    // that the host keeps the last word; the worker has ended, so nothing
    // enters a slot after this.
    if let Some(status) = shared.status.take() {
        shared.events.push_back(Event::Sync(status));
    }
    if let Some(report) = shared.sync_report.take() {
        shared.events.push_back(Event::SyncReport(report));
    }
    shared.events.push_back(Event::Closed { report, error });
    shared.report = Some(report);
    drop(shared);
    mount.poller.notify_all();
}

impl Mount {
    fn emit(&self, event: Event) {
        self.guard().events.push_back(event);
        self.poller.notify_all();
    }

    fn progress(&self, event: Event) {
        self.guard().progress = Some(event);
        self.poller.notify_all();
    }

    fn unavailable(&self, error: MountError) -> End {
        self.emit(Event::Mount(MountStatus::Unavailable(error)));
        (CloseReport::NotMounted, None)
    }

    /// Register a fresh scan control, unless the mount was closed or cancelled.
    fn begin_scan(&self, deadline: Duration) -> Result<snapshot::Control, MountError> {
        let mut shared = self.guard();
        if let Some(error) = interruption(&shared) {
            return Err(error);
        }
        let control = match Instant::now().checked_add(deadline) {
            Some(deadline) => snapshot::Control::with_deadline(deadline),
            None => snapshot::Control::default(),
        };
        shared.scan = Some(control.clone());
        Ok(control)
    }

    /// Wait before a retry. A close or a cancellation ends the wait at once.
    fn wait_retry(&self, delay: Duration) -> Result<(), MountError> {
        let deadline = Instant::now().checked_add(delay);
        let mut shared = self.guard();
        loop {
            if let Some(error) = interruption(&shared) {
                return Err(error);
            }
            let Some(remaining) = deadline
                .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
                .filter(|remaining| !remaining.is_zero())
            else {
                return Ok(());
            };
            shared = self
                .worker
                .wait_timeout(shared, remaining)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The next step: an answer of the host first, then accepted work, then
    /// a timer that is due, or `None` once close was requested and no answer
    /// or work is left. Accepted work and accepted answers always run before
    /// the close. Work that still waits for the host, and a timer that is not
    /// due, do not hold the close back. `wake` is the earliest timer.
    fn next(&self, wake: Option<Instant>) -> Option<Step> {
        let mut shared = self.guard();
        loop {
            if let Some((serial, answer, received_ms)) = shared.answers.pop_front() {
                return Some(Step::Answer(serial, answer, received_ms));
            }
            if let Some((ticket, work)) = shared.queue.pop_front() {
                shared.running = Some(ticket);
                return Some(Step::Work(ticket, work));
            }
            // A poll took the hints for Chromium that waited: the next ones
            // may be taken from the Store.
            if std::mem::take(&mut shared.chromium_taken) && !shared.stopping {
                return Some(Step::Tick);
            }
            if shared.stopping {
                return None;
            }
            let Some(wake) = wake else {
                shared = self
                    .worker
                    .wait(shared)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let Some(remaining) = wake
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
            else {
                return Some(Step::Tick);
            };
            shared = self
                .worker
                .wait_timeout(shared, remaining)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Replaces the status of the unlock that a host has not taken yet.
    fn status(&self, status: SyncStatus) {
        self.guard().status = Some(status);
        self.poller.notify_all();
    }

    /// Replaces the reduced status that a host has not taken yet.
    fn report(&self, report: crate::SyncReport) {
        self.guard().sync_report = Some(report);
        self.poller.notify_all();
    }

    /// Tells the host that the Chromium passphrases that it may hold
    /// changed. A notice that no poll has taken stands for this one too.
    fn chromium_keys_changed(&self) {
        self.guard().keys_changed = true;
        self.poller.notify_all();
    }

    /// Tells the host that the account may hold a request to start over
    /// that is new or that ended. A notice that no poll has taken stands for
    /// this one too.
    fn start_over_notice(&self) {
        self.guard().start_over_notice = true;
        self.poller.notify_all();
    }

    /// Hands an effect of the unlock to the host. No ticket waits for it.
    fn request(&self, effect: Effect) -> u64 {
        let mut shared = self.guard();
        let serial = shared.next_effect;
        shared.next_effect = serial.wrapping_add(1);
        shared.effects.insert(serial, effect.kind());
        let token = EffectToken {
            mount: shared.effect_mount,
            serial,
        };
        shared.events.push_back(Event::Effect { token, effect });
        drop(shared);
        self.poller.notify_all();
        serial
    }

    /// Ends one effect of the unlock: a later answer to it names nothing,
    /// and its event leaves the queue when no `poll` has taken it. The
    /// unlock has one effect in flight at most, so its events never add up,
    /// however long a host does not poll.
    fn withdraw(&self, serial: u64) {
        let mut shared = self.guard();
        shared.effects.remove(&serial);
        shared.events.retain(
            |event| !matches!(event, Event::Effect { token, .. } if token.serial == serial),
        );
    }

    /// Ends the invalidation stream that the effect `serial` opened. When no
    /// `poll` has taken that effect, it leaves the queue and nothing is said;
    /// otherwise the host is told to close the stream. The host takes a close
    /// before the next open, so at most one open and one close wait, however
    /// long a host does not poll.
    fn close_stream(&self, serial: u64) {
        let mut shared = self.guard();
        shared.effects.remove(&serial);
        if let Some(queued) = shared.events.iter().position(
            |event| matches!(event, Event::Effect { token, .. } if token.serial == serial),
        ) {
            shared.events.remove(queued);
            return;
        }
        let stream = EffectToken {
            mount: shared.effect_mount,
            serial,
        };
        shared.events.push_back(Event::StreamClosed { stream });
        drop(shared);
        self.poller.notify_all();
    }

    /// Hands hints for Chromium's own sync to the host.
    fn invalidate_chromium(&self, invalidation: crate::ChromiumInvalidation) {
        self.emit(Event::ChromiumInvalidation(invalidation));
    }

    /// Whether hints for Chromium wait for a poll.
    fn chromium_waits(&self) -> bool {
        self.guard()
            .events
            .iter()
            .any(|event| matches!(event, Event::ChromiumInvalidation(_)))
    }

    /// The token of an effect of this mount with this serial.
    fn effect_token(&self, serial: u64) -> EffectToken {
        EffectToken {
            mount: self.guard().effect_mount,
            serial,
        }
    }

    /// Names the families that a writer can have changed. For a command the
    /// event stays in order before that command's completion.
    fn changed(&self, revision: StoreRevision, families: &[Family]) {
        if families.is_empty() {
            return;
        }
        #[cfg(test)]
        self.guard()
            .told
            .insert(phi_store::data::read::Families::of(families));
        self.emit(Event::Changed {
            revision,
            families: families.to_vec(),
        });
    }

    /// Tells the host that the Pin scope follower applied a choice under
    /// `operation`. Ordered after the change of that application and never
    /// folded: one event for each application.
    fn pin_scope_applied(&self, operation: phi_core::ids::OperationId, revision: StoreRevision) {
        self.emit(Event::PinScopeApplied {
            operation,
            revision,
        });
    }

    /// Takes back the change of exactly `families` at `revision` when no
    /// poll has taken it, and says whether it did: a later change that names
    /// these families stands for it.
    fn withdraw_change(&self, revision: StoreRevision, families: &[Family]) -> bool {
        let mut shared = self.guard();
        let before = shared.events.len();
        shared.events.retain(|event| {
            !matches!(event, Event::Changed { revision: told, families: named }
                if *told == revision && named.as_slice() == families)
        });
        shared.events.len() != before
    }

    /// Says that a writer advanced the view to `revision` and changed no
    /// family: the host learns the revision that its next command is checked
    /// against, and reads nothing again. One such event waits at most: a
    /// later one takes the place of one that no `poll` has taken, at the end
    /// of the queue. So the revisions of the queue never go back, and these
    /// events never add up, however long a host does not poll.
    fn advanced(&self, revision: StoreRevision) {
        let mut shared = self.guard();
        shared.events.retain(
            |event| !matches!(event, Event::Changed { families, .. } if families.is_empty()),
        );
        shared.events.push_back(Event::Changed {
            revision,
            families: Vec::new(),
        });
        drop(shared);
        self.poller.notify_all();
    }

    fn completed(&self, ticket: Ticket, completion: Completion) {
        let mut shared = self.guard();
        shared.running = None;
        shared.suspended.remove(&ticket.get());
        shared
            .events
            .push_back(Event::Completed { ticket, completion });
        drop(shared);
        self.poller.notify_all();
    }

    /// Completes `ticket` with an answer that announces a secret. The secret
    /// waits before the host can see the answer. A recovery code replaces
    /// one that waits; when [`crate::SECRETS_WAITING`] wait already, the
    /// oldest is dropped and wiped.
    fn completed_with_secret(&self, ticket: Ticket, completion: Completion, secret: SecretText) {
        {
            let mut shared = self.guard();
            // One recovery code waits at most, as before ABI 1.39: a later
            // one replaces one that no one took.
            let kind = if matches!(completion, Completion::AccountKeys(_)) {
                crate::SecretKind::RecoveryCode
            } else {
                crate::SecretKind::Passphrase
            };
            if kind == crate::SecretKind::RecoveryCode {
                shared
                    .secrets
                    .retain(|(_, held, _)| *held != crate::SecretKind::RecoveryCode);
            }
            Self::make_room(&mut shared.secrets);
            shared.secrets.push_back((ticket.get(), kind, secret));
        }
        self.completed(ticket, completion);
    }

    /// Drops the oldest secret that is no device key while the bound is
    /// reached. A device key is never dropped for another secret: it waits
    /// only while its stage effect waits.
    pub(crate) fn make_room(
        secrets: &mut std::collections::VecDeque<(u64, crate::SecretKind, SecretText)>,
    ) {
        while secrets.len() >= crate::SECRETS_WAITING {
            let Some(oldest) = secrets
                .iter()
                .position(|(_, kind, _)| *kind != crate::SecretKind::DeviceKey)
            else {
                return;
            };
            secrets.remove(oldest);
        }
    }

    /// Lets a new device private key wait for the host under a ticket of its
    /// own, which no work bears (ABI 1.43). A key that waits replaces an
    /// earlier one, which is wiped: one stage runs at a time.
    pub(crate) fn effect_secret(&self, secret: SecretText) -> Ticket {
        let mut shared = self.guard();
        let ticket = shared.next_ticket;
        // A mount cannot hand out 2^64 tickets.
        shared.next_ticket = ticket.wrapping_add(1);
        shared
            .secrets
            .retain(|(_, kind, _)| *kind != crate::SecretKind::DeviceKey);
        Self::make_room(&mut shared.secrets);
        shared
            .secrets
            .push_back((ticket, crate::SecretKind::DeviceKey, secret));
        Ticket(ticket)
    }

    /// Wipes the device key under `ticket` when the host has not taken it.
    pub(crate) fn drop_effect_secret(&self, ticket: Ticket) {
        self.guard().secrets.retain(|(owner, kind, _)| {
            *owner != ticket.get() || *kind != crate::SecretKind::DeviceKey
        });
    }

    /// Hands an effect to the host and lets the work of `ticket` wait for its
    /// answer. Returns the serial of the effect.
    fn suspend(&self, ticket: Ticket, effect: Effect) -> u64 {
        let mut shared = self.guard();
        shared.running = None;
        shared.suspended.insert(ticket.get());
        let serial = shared.next_effect;
        // A mount cannot issue 2^64 effects.
        shared.next_effect = serial.wrapping_add(1);
        shared.effects.insert(serial, effect.kind());
        let token = EffectToken {
            mount: shared.effect_mount,
            serial,
        };
        shared.events.push_back(Event::Effect { token, effect });
        drop(shared);
        self.poller.notify_all();
        serial
    }

    /// Lets the work of `ticket` wait for an effect that the worker hands
    /// to the host by itself.
    fn park(&self, ticket: Ticket) {
        let mut shared = self.guard();
        shared.running = None;
        shared.suspended.insert(ticket.get());
    }

    /// Ends every effect of the mount: a later answer names nothing.
    fn abandon_effects(&self) {
        let mut shared = self.guard();
        shared.effects.clear();
        shared.answers.clear();
    }
}

/// What the worker does next.
enum Step {
    Work(Ticket, Work),
    /// An answer of the host, with the wall-clock time at which it was
    /// handed over.
    Answer(u64, Answer, i64),
    /// A timer of the startup or of the rounds is due, or a poll took the
    /// hints for Chromium that waited.
    Tick,
}

/// Work that waits for the host, with what the store needs to continue it.
enum Waiting {
    /// Nothing is written yet.
    SpaceReview {
        ticket: Ticket,
        review: local::Review,
    },
    /// The store holds the durable record of a dispatch without an answer.
    SpaceDispatch {
        ticket: Ticket,
        attempt: local::Attempt,
    },
    /// A step of the creation of a Profile.
    Profile {
        ticket: Ticket,
        step: addition::Step,
    },
}

fn wall_date() -> Result<LocalTimestamp, data::Error> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| data::Error::Clock)?;
    LocalTimestamp::from_unix_seconds_and_nanoseconds(
        i64::try_from(duration.as_secs()).map_err(|_| data::Error::Clock)?,
        duration.subsec_nanos(),
    )
    .map_err(|_| data::Error::Clock)
}

fn deletion(operation: &local::Operation) -> Completion {
    match (operation.stage, operation.completed_revision) {
        (space_deletion::Stage::Applied, Some(revision)) => match StoreRevision::new(revision) {
            Ok(revision) => Completion::SpaceDeletion(SpaceDeletion::Deleted(revision)),
            Err(_) => Completion::Failed(data::Error::InvalidData),
        },
        (space_deletion::Stage::Applied, None) => Completion::Failed(data::Error::InvalidData),
        (space_deletion::Stage::Refused, _) => Completion::SpaceDeletion(SpaceDeletion::NotDeleted),
        (space_deletion::Stage::Unknown, _) => Completion::SpaceDeletion(SpaceDeletion::Unknown),
    }
}

/// The effect that asks the host to take the windows off a Space, or what an
/// earlier effect of the operation did.
fn hide(attempt: &local::Attempt) -> Effect {
    let request = attempt.request();
    Effect::HideSpace {
        operation: request.operation,
        space: request.local.clone(),
        profile: request.profile.clone(),
        lookup: attempt.is_lookup(),
    }
}

/// The mounted store with what the lifecycle steps share.
struct Session<'a, 'owner, 'lock> {
    mount: &'a Mount,
    store: Store<'owner, 'lock>,
    token: MountToken,
    /// The highest view revision that this mount has told the host about.
    announced: StoreRevision,
    /// Monotonic time of the mount in milliseconds, for observations that
    /// expire.
    clock: Instant,
    probe: &'a Probe,
    waiting: BTreeMap<u64, Waiting>,
    unlock: unlock::State,
    /// The Pin scope follower, a lane of the mount.
    pins: pin_follow::Follower,
    /// The change that the last mark of a row as seen told, until a later
    /// mark replaces it.
    seen_change: Option<(StoreRevision, Vec<Family>)>,
    /// The user's renames of Profiles, and the lane that takes the open
    /// ones forward.
    renames: renaming::Renames,
    setup: setup::State,
    /// The lane that has the store follow the device's native Profiles.
    natives: natives::Natives,
    /// The user's deletions of Profiles (ABI 1.45).
    deletions: deleting::Deletions,
    /// The host offers what the routes of a request to start over serve
    /// (`Policy::start_over_requests`).
    start_over: bool,
    /// Where the mounted store is, for a guest's transfer.
    place: guest_transfer::Place,
}

impl Session<'_, '_, '_> {
    /// The earliest timer of the worker: the lanes of `wake` and the lane of
    /// the native Profiles.
    fn next_wake(&self) -> Option<Instant> {
        let natives = self.natives_wake().and_then(|at| self.instant(at));
        let deletions = self.deletions_wake().and_then(|at| self.instant(at));
        [self.wake(), natives, deletions]
            .into_iter()
            .flatten()
            .min()
    }

    fn now(&self) -> u64 {
        self.probe
            .clock_ms()
            .unwrap_or_else(|| u64::try_from(self.clock.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// The instant at which the mount's clock reads `deadline_ms`. Under a
    /// test clock a deadline is due or it is not: time moves only when the
    /// test moves it, and the test wakes the worker.
    fn instant(&self, deadline_ms: u64) -> Option<Instant> {
        match self.probe.clock_ms() {
            Some(now) => (now >= deadline_ms).then(Instant::now),
            None => self.clock.checked_add(Duration::from_millis(deadline_ms)),
        }
    }

    /// Announces the families of a writer when it advanced the view.
    fn announce(&mut self, families: &[Family]) {
        if let Ok(revision) = self.store.revision(self.token)
            && revision > self.announced
        {
            self.announced = revision;
            self.mount.changed(revision, families);
        }
    }

    /// Tells the host the view revision when a step advanced it and changed
    /// no family. A step that can have changed a family announces that
    /// first, with [`Self::announce`]: this one names none.
    fn announce_revision(&mut self) {
        if let Ok(revision) = self.store.revision(self.token)
            && revision > self.announced
        {
            self.announced = revision;
            self.mount.advanced(revision);
        }
    }

    fn wait(&mut self, waiting: Waiting, effect: Effect) {
        let ticket = match &waiting {
            Waiting::SpaceReview { ticket, .. }
            | Waiting::SpaceDispatch { ticket, .. }
            | Waiting::Profile { ticket, .. } => *ticket,
        };
        let serial = self.mount.suspend(ticket, effect);
        self.waiting.insert(serial, waiting);
    }

    /// Marks a bookmark or a Pin seen. A mark that changed the row is told
    /// with its family, as a local-only edit of the row is. It asks for no
    /// round: nothing of it is published. The change of an earlier mark that
    /// no poll has taken leaves the queue, so a host that marks rows and
    /// does not poll gets one change, not one per mark.
    fn mark_row_seen(
        &mut self,
        store: phi_core::ids::StoreId,
        row: &phi_core::ids::LocalTabId,
        seen_ms: i64,
    ) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        match self.store.mark_seen(self.token, row, seen_ms) {
            Ok(data::last_seen::Seen::Marked { revision, pin }) => {
                let family = if pin { Family::Pins } else { Family::Bookmarks };
                self.announce_local(revision, &[family]);
                Completion::RowSeen(crate::RowSeen::Marked(revision))
            }
            Ok(data::last_seen::Seen::Unchanged(revision)) => {
                Completion::RowSeen(crate::RowSeen::Unchanged(revision))
            }
            Ok(data::last_seen::Seen::Refused(revision, reason)) => {
                Completion::RowSeen(crate::RowSeen::Refused(revision, reason))
            }
            Err(error) => Completion::Failed(error),
        }
    }

    /// Tells a device-local write (a mark, images) that moved the view to
    /// `revision` and changed `changed`. The change of an earlier such write
    /// that no poll took is taken back, and this change names its families
    /// too, so a host that writes and does not poll holds one change.
    fn announce_local(&mut self, revision: StoreRevision, changed: &[Family]) {
        if revision <= self.announced {
            return;
        }
        self.announced = revision;
        let mut families = changed.to_vec();
        if let Some((earlier, named)) = self.seen_change.take()
            && self.mount.withdraw_change(earlier, &named)
        {
            families = named;
            for family in changed {
                if !families.contains(family) {
                    families.push(*family);
                }
            }
        }
        self.mount.changed(revision, &families);
        self.seen_change = Some((revision, families));
    }

    /// Sets a Pin's custom icon; see [`Work::SetPinIcon`]. A change is told
    /// with the Pins family, as a mark is; it asks for no round.
    fn set_pin_icon(
        &mut self,
        store: phi_core::ids::StoreId,
        pin: &phi_core::ids::LocalTabId,
        icon: Option<&str>,
    ) -> Completion {
        use data::pin_icon::PinIcon;
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        match self.store.set_pin_icon(self.token, pin, icon) {
            Ok(PinIcon::Set(revision)) => {
                self.announce_local(revision, &[Family::Pins]);
                Completion::PinIconSet(crate::PinIconSet::Set(revision))
            }
            Ok(PinIcon::Unchanged(revision)) => {
                Completion::PinIconSet(crate::PinIconSet::Unchanged(revision))
            }
            Ok(PinIcon::Refused(revision, reason)) => {
                Completion::PinIconSet(crate::PinIconSet::Refused(revision, reason))
            }
            Err(error) => Completion::Failed(error),
        }
    }

    /// Sets the custom icons of a folder, a bookmark or a pinned split; see
    /// [`Work::SetRowIcons`]. A change is told as a Pin's icon is.
    fn set_row_icons(
        &mut self,
        store: phi_core::ids::StoreId,
        row: &phi_core::ids::LocalTabId,
        icons: &data::row_icons::Icons,
    ) -> Completion {
        use data::row_icons::IconsSet;
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        match self.store.set_row_icons(self.token, row, icons) {
            Ok(IconsSet::Set { revision, pins }) => {
                let family = if pins {
                    Family::Pins
                } else {
                    Family::Bookmarks
                };
                self.announce_local(revision, &[family]);
                Completion::RowIconsSet(crate::RowIconsSet::Set(revision))
            }
            Ok(IconsSet::Unchanged(revision)) => {
                Completion::RowIconsSet(crate::RowIconsSet::Unchanged(revision))
            }
            Ok(IconsSet::Refused(revision, reason)) => {
                Completion::RowIconsSet(crate::RowIconsSet::Refused(revision, reason))
            }
            Err(error) => Completion::Failed(error),
        }
    }

    /// Writes images of rows' panes; see [`Work::SetRowImages`].
    fn set_row_images(
        &mut self,
        store: phi_core::ids::StoreId,
        writes: &[data::images::ImageWrite],
    ) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        match self.store.set_row_images(self.token, writes) {
            Ok(written) => {
                let mut families = Vec::new();
                if written.bookmarks {
                    families.push(Family::Bookmarks);
                }
                if written.pins {
                    families.push(Family::Pins);
                }
                if !families.is_empty() {
                    self.announce_local(written.revision, &families);
                }
                Completion::RowImagesWritten(written)
            }
            Err(error) => Completion::Failed(error),
        }
    }

    /// Reads images of rows' panes; see [`Work::ReadRowImages`].
    fn read_row_images(
        &mut self,
        store: phi_core::ids::StoreId,
        rows: &[phi_core::ids::LocalTabId],
    ) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        match self.store.read_row_images(self.token, rows) {
            Ok(read) => Completion::RowImages(read),
            Err(error) => Completion::Failed(error),
        }
    }

    fn finish(&mut self, ticket: Ticket, completion: Completion) {
        let announced = self.announced;
        self.announce(&read::SPACE_DELETION_FAMILIES);
        // What the deletion changed is published by the next round.
        if self.announced > announced {
            self.local_edit();
        }
        self.mount.completed(ticket, completion);
    }

    fn delete_space(
        &mut self,
        ticket: Ticket,
        operation: phi_core::ids::OperationId,
        store: phi_core::ids::StoreId,
        space: phi_core::ids::LocalSpaceId,
    ) {
        if store != self.token.store() {
            return self
                .mount
                .completed(ticket, Completion::Failed(data::Error::StaleSession));
        }
        let now = self.now();
        match self
            .store
            .request_local_space_deletion(self.token, operation, space.clone(), now)
        {
            Ok(local::Start::Review(review)) => self.wait(
                Waiting::SpaceReview { ticket, review },
                Effect::ObserveSpace { space },
            ),
            // The operation has a record: answer from it, or ask the host what
            // a dispatch without an answer did.
            Ok(local::Start::Existing(known)) => {
                if known.stage != space_deletion::Stage::Unknown {
                    return self.mount.completed(ticket, deletion(&known));
                }
                match self
                    .store
                    .lookup_local_space_deletion(self.token, operation, now)
                {
                    Ok(local::Work::Lookup(attempt)) => {
                        let effect = hide(&attempt);
                        self.wait(Waiting::SpaceDispatch { ticket, attempt }, effect);
                    }
                    Ok(local::Work::Done(known)) => self.mount.completed(ticket, deletion(&known)),
                    Err(error) => self.mount.completed(ticket, Completion::Failed(error)),
                }
            }
            Err(error) => self.mount.completed(ticket, Completion::Failed(error)),
        }
    }

    fn answer(&mut self, serial: u64, answer: Answer, received_ms: i64) {
        let received_ms = self.probe.wall_ms().unwrap_or(received_ms);
        let Some(answer) = self.unlock_answer(serial, answer, received_ms) else {
            return;
        };
        let Some(answer) = self.setup_answer(serial, answer) else {
            return;
        };
        let Some(answer) = self.renames_answer(serial, answer) else {
            return;
        };
        let Some(answer) = self.natives_answer(serial, answer) else {
            return;
        };
        let Some(answer) = self.deletions_answer(serial, answer) else {
            return;
        };
        // Only the unlock and the setup ask for a device key.
        let Answer::Result(result) = answer else {
            return;
        };
        let now = self.now();
        match (self.waiting.remove(&serial), result) {
            (
                Some(Waiting::SpaceReview { ticket, review }),
                EffectResult::SpaceObserved(observation),
            ) => match self
                .store
                .finish_local_space_deletion_review(review, observation, now)
            {
                Ok(local::Decision::Dispatch(attempt)) => {
                    // The record of the dispatch is durable before the host
                    // is asked to act.
                    self.announce(&read::SPACE_DELETION_FAMILIES);
                    let effect = hide(&attempt);
                    self.wait(Waiting::SpaceDispatch { ticket, attempt }, effect);
                }
                Ok(local::Decision::Importing) => self
                    .mount
                    .completed(ticket, Completion::SpaceDeletion(SpaceDeletion::Importing)),
                Ok(local::Decision::LastUserSpace) => self
                    .mount
                    .completed(ticket, Completion::SpaceDeletion(SpaceDeletion::LastSpace)),
                Err(error) => self.mount.completed(ticket, Completion::Failed(error)),
            },
            (
                Some(Waiting::SpaceDispatch { ticket, attempt }),
                EffectResult::SpaceHidden(outcome),
            ) => {
                let completion = match wall_date().and_then(|date| {
                    self.store
                        .finish_local_space_deletion(attempt, outcome, now, date)
                }) {
                    Ok(operation) => deletion(&operation),
                    Err(error) => Completion::Failed(error),
                };
                self.finish(ticket, completion);
            }
            (Some(Waiting::Profile { ticket, step }), result) => {
                self.addition_answer(ticket, step, result);
            }
            // The registry admits only an answer of the effect's kind, and
            // only for an effect that waits.
            (Some(Waiting::SpaceReview { ticket, .. }), _)
            | (Some(Waiting::SpaceDispatch { ticket, .. }), _) => self
                .mount
                .completed(ticket, Completion::Failed(data::Error::InvalidData)),
            (None, _) => {}
        }
    }

    /// The mount closes while work waits for the host. Work that wrote
    /// nothing ends as cancelled; a dispatch without an answer stays open in
    /// the store and is resolved by the same operation after a new mount.
    fn abandon(&mut self) {
        // The host closes the stream of a mount that closes by itself.
        self.forget_stream();
        self.end_unlock();
        self.end_setup();
        self.abandon_renames();
        self.abandon_natives();
        self.abandon_deletions();
        self.mount.abandon_effects();
        for waiting in std::mem::take(&mut self.waiting).into_values() {
            match waiting {
                Waiting::SpaceReview { ticket, .. } => {
                    self.mount.completed(ticket, Completion::Cancelled)
                }
                Waiting::SpaceDispatch { ticket, .. } => self
                    .mount
                    .completed(ticket, Completion::SpaceDeletion(SpaceDeletion::Unknown)),
                Waiting::Profile { ticket, step } => self.mount.completed(ticket, step.closing()),
            }
        }
    }
}

/// Why a mount that is not ready must stop now, if it must.
fn interruption(shared: &crate::Shared) -> Option<MountError> {
    if shared.stopping {
        Some(MountError::Closed)
    } else if shared.mount_cancelled {
        Some(MountError::Cancelled)
    } else {
        None
    }
}

fn serve(mount: &Mount, config: Config) -> End {
    let Config {
        identity,
        directory,
        data_file,
        no_legacy_source,
        migration: migration_session,
        guest,
        policy,
        probe,
    } = config;
    let path = directory.join(&data_file);
    let mut lock = match AccountLock::acquire(&directory) {
        Ok(lock) => lock,
        Err(error) => return mount.unavailable(MountError::Lock(error)),
    };
    if migration_session {
        return serve_migration(
            mount,
            lock,
            &identity,
            &path,
            &probe,
            policy.verification_deadline,
        );
    }
    if let Some(evidence) = no_legacy_source {
        let mut store_uuid = [0; 16];
        if getrandom::fill(&mut store_uuid).is_err() || store_uuid == [0; 16] {
            return mount.unavailable(MountError::Entropy);
        }
        let scan = match mount.begin_scan(policy.verification_deadline) {
            Ok(scan) => scan,
            Err(error) => return mount.unavailable(error),
        };
        match activation::activate_empty_account(
            &mut lock, &identity, &path, store_uuid, evidence, &scan,
        ) {
            Ok(_) => {}
            Err(activation::Error::LegacySource) => {
                let status = migration::status(&mut lock, &identity, &path).ok();
                return mount.unavailable(MountError::MigrationRequired(status.map(Box::new)));
            }
            // A scan stopped by close or cancel is reported as that request.
            Err(error) => {
                let requested = interruption(&mount.guard());
                return mount.unavailable(match (error, requested) {
                    (
                        activation::Error::Verification(snapshot::Error::Incomplete(
                            snapshot::Incomplete::Cancelled,
                        )),
                        Some(requested),
                    ) => requested,
                    (error, _) => MountError::Activation(error),
                });
            }
        }
    }
    let mut attempt: u8 = 0;
    loop {
        attempt += 1;
        let scan = match mount.begin_scan(policy.verification_deadline) {
            Ok(scan) => scan,
            Err(error) => return mount.unavailable(error),
        };
        // Every attempt uses a new control connection and a new snapshot.
        let mut control = match ControlStore::open(&mut lock, &identity) {
            Ok(control) => control,
            Err(control::Error::Missing) => return mount.unavailable(MountError::NotActivated),
            Err(error) => return mount.unavailable(MountError::Control(error)),
        };
        // A legacy source: no store is opened before the import activates
        // one (M6-1). The answer carries the journal's status.
        match migration::legacy_status(&control, &directory, &path) {
            Ok(Some(status)) => {
                return mount.unavailable(MountError::MigrationRequired(Some(Box::new(status))));
            }
            Ok(None) => {}
            Err(error) => return mount.unavailable(MountError::Migration(error)),
        }
        let opened = Store::open_with_verification(&mut control, &path, &scan, |progress| {
            mount.progress(Event::Verification { attempt, progress });
        });
        match opened {
            Ok(store) => {
                let place = guest_transfer::Place {
                    path,
                    guest,
                    deadline: probe.guest_scan(policy.verification_deadline),
                };
                return session(mount, store, &policy, &probe, place);
            }
            Err(data::Error::VerificationIncomplete(cause))
                if retryable(cause) && usize::from(attempt) <= policy.retry_delays.len() =>
            {
                let delay = policy.retry_delays[usize::from(attempt) - 1];
                mount.emit(Event::Mount(MountStatus::Retrying {
                    attempt,
                    delay,
                    cause,
                }));
                if let Err(error) = mount.wait_retry(delay) {
                    return mount.unavailable(error);
                }
            }
            // A scan stopped by close or cancel is reported as that request.
            Err(error) => {
                let requested = interruption(&mount.guard());
                return mount.unavailable(match (error, requested) {
                    (
                        data::Error::VerificationIncomplete(snapshot::Incomplete::Cancelled),
                        Some(requested),
                    ) => requested,
                    (error, _) => MountError::Store(error),
                });
            }
        }
    }
}

/// A migration session (M6-1): the account lock is held for the session, no
/// store is opened, and each [`Work::Migration`] runs one step of the journal
/// under that lock. A guest's transfer and its finish are refused, and other
/// work is answered `Failed(StaleSession)`. The close
/// reports `NotMounted`: no store was mounted.
fn serve_migration(
    mount: &Mount,
    mut lock: AccountLock,
    identity: &control::Identity,
    path: &std::path::Path,
    probe: &Probe,
    deadline: Duration,
) -> End {
    let status = match migration::status(&mut lock, identity, path) {
        Ok(status) => status,
        Err(error) => return mount.unavailable(MountError::Migration(error)),
    };
    {
        let mut shared = mount.guard();
        shared.phase = Phase::Ready;
        shared
            .events
            .push_back(Event::Mount(MountStatus::Migration(Box::new(status))));
    }
    mount.poller.notify_all();
    while let Some(step) = mount.next(None) {
        let Step::Work(ticket, work) = step else {
            continue;
        };
        probe.before(&work);
        let completion = match work {
            Work::Migration(request) => {
                Completion::Migration(migration_step(&mut lock, identity, path, request, deadline))
            }
            Work::TransferGuest { .. } => Completion::GuestTransferred(
                crate::GuestTransferred::Refused(crate::GuestRefusal::MigrationSession),
            ),
            Work::FinishGuestTransfer { .. } => Completion::GuestTransferFinished(
                crate::GuestTransferFinish::Refused(crate::GuestRefusal::MigrationSession),
            ),
            _ => Completion::Failed(data::Error::StaleSession),
        };
        mount.completed(ticket, completion);
    }
    (CloseReport::NotMounted, None)
}

fn migration_step(
    lock: &mut AccountLock,
    identity: &control::Identity,
    path: &std::path::Path,
    request: MigrationWork,
    deadline: Duration,
) -> MigrationAnswer {
    // A verification and an activation scan the target under the mount's
    // verification deadline.
    let scan = Instant::now()
        .checked_add(deadline)
        .map_or_else(snapshot::Control::default, snapshot::Control::with_deadline);
    let result = match request {
        MigrationWork::Begin { migration, source } => {
            migration::begin(lock, identity, path, migration, source)
        }
        MigrationWork::Status => migration::status(lock, identity, path),
        MigrationWork::Abort { migration } => migration::abort(lock, identity, path, migration),
        // The export's bytes are decoded by the host schema's codec, the one
        // byte form that the host and the core share.
        MigrationWork::SubmitManifest {
            migration,
            manifest,
        } => migration_export::submit_manifest(
            lock,
            identity,
            migration,
            &manifest,
            &crate::host::export::Codec,
        ),
        MigrationWork::BuildTarget {
            migration,
            export_digest,
        } => {
            // Fresh entropy for the target's UUID; the Store uses it only when
            // this call records the build.
            let mut target = [0; 16];
            if getrandom::fill(&mut target).is_err() || target == [0; 16] {
                Err(migration::Error::Target)
            } else {
                migration_import::build(
                    lock,
                    identity,
                    path,
                    migration,
                    export_digest,
                    target,
                    &crate::host::export::Codec,
                )
            }
        }
        MigrationWork::VerifyTarget {
            migration,
            export_digest,
        } => migration_activate::verify(
            lock,
            identity,
            path,
            migration,
            export_digest,
            &crate::host::export::Codec,
            &scan,
        ),
        MigrationWork::ActivateTarget {
            migration,
            verification_digest,
        } => migration_activate::activate(
            lock,
            identity,
            path,
            migration,
            verification_digest,
            &scan,
        ),
        MigrationWork::ImportChunk {
            migration,
            export_digest,
            index,
            chunk,
        } => migration_export::submit_chunk(
            lock,
            identity,
            migration,
            export_digest,
            index,
            &chunk,
            &crate::host::export::Codec,
        ),
    };
    match result {
        Ok(status) => MigrationAnswer {
            outcome: MigrationOutcome::Done,
            status: Some(status),
            mismatches: Vec::new(),
        },
        Err(migration::Error::Unverified(mismatches)) => MigrationAnswer {
            outcome: MigrationOutcome::VerificationFailed,
            status: migration::status(lock, identity, path).ok(),
            mismatches,
        },
        Err(error) => MigrationAnswer {
            mismatches: Vec::new(),
            outcome: match error {
                migration::Error::Refused(refusal) => MigrationOutcome::Refused(refusal),
                migration::Error::InvalidRequest => MigrationOutcome::Invalid,
                migration::Error::RecoveryRequired => MigrationOutcome::RecoveryRequired,
                migration::Error::InvalidExport(invalid) => {
                    MigrationOutcome::InvalidExport(invalid)
                }
                migration::Error::StagingCorrupt => MigrationOutcome::StagingCorrupt,
                migration::Error::Target => MigrationOutcome::TargetFailed,
                migration::Error::NotMountable(class) => {
                    MigrationOutcome::TargetNotMountable(class)
                }
                _ => MigrationOutcome::Failed,
            },
            // The status after a refusal; none when control cannot be read.
            status: migration::status(lock, identity, path).ok(),
        },
    }
}

/// R-44: only these transient causes retry. A user cancellation never does.
fn retryable(cause: snapshot::Incomplete) -> bool {
    matches!(
        cause,
        snapshot::Incomplete::Busy
            | snapshot::Incomplete::Read
            | snapshot::Incomplete::Interrupted
            | snapshot::Incomplete::Deadline
    )
}

fn session(
    mount: &Mount,
    store: Store<'_, '_>,
    policy: &Policy,
    probe: &Probe,
    place: guest_transfer::Place,
) -> End {
    let token = store.token();
    let revision = match store.revision(token) {
        Ok(revision) => revision,
        // Dropped without a checkpoint; the next mount verifies from data.
        Err(error) => return mount.unavailable(MountError::Store(error)),
    };
    {
        let mut shared = mount.guard();
        shared.phase = Phase::Ready;
        shared.scan = None;
        shared.progress = None;
        // A mount generation is never negative.
        shared.effect_mount = u64::try_from(token.generation()).unwrap_or(0);
        shared.events.push_back(Event::Mount(MountStatus::Ready {
            store: token.store(),
            revision,
        }));
    }
    mount.poller.notify_all();
    let mut session = Session {
        mount,
        store,
        token,
        announced: revision,
        clock: Instant::now(),
        probe,
        waiting: BTreeMap::new(),
        unlock: unlock::State::default(),
        pins: pin_follow::Follower::default(),
        seen_change: None,
        renames: renaming::Renames::default(),
        setup: setup::State::default(),
        natives: natives::Natives::default(),
        deletions: deleting::Deletions::default(),
        start_over: policy.start_over_requests,
        place,
    };
    // The store follows the device's native Profiles: the first effect of
    // the mount asks for the list, and the mount does not wait for it.
    session.ask_natives();
    // The lane of the Profile renames takes what an earlier mount left
    // forward before any work of the host runs.
    session.renames_tick();
    // A cleanup of the sync setup that an earlier mount left pending, or one
    // that completed with no enrollment since, needs a new setup: the host
    // is told at once (ABI 1.43).
    session.report_setup_at_mount();
    #[cfg(test)]
    let mut witness = witness::Witness::default();
    while let Some(step) = mount.next(session.next_wake()) {
        // The witness looks at the step before this one.
        #[cfg(test)]
        witness.step(&session);
        let (ticket, work) = match step {
            Step::Answer(serial, answer, received_ms) => {
                session.answer(serial, answer, received_ms);
                continue;
            }
            Step::Tick => {
                session.unlock_tick();
                session.pins_tick();
                session.renames_tick();
                session.natives_tick();
                session.deletions_tick();
                continue;
            }
            Step::Work(ticket, work) => (ticket, work),
        };
        probe.before(&work);
        let completion = match work {
            Work::Execute(request) => match session.store.execute(token, &request) {
                Ok(outcome) => {
                    // A receipt of an earlier commit and a rejection do not
                    // advance the view, so they announce nothing.
                    if outcome.revision() > session.announced {
                        session.announced = outcome.revision();
                        mount.changed(session.announced, read::families(&request.command));
                        // What the command changed is published by the next
                        // round.
                        session.local_edit();
                        // A new desired choice of the Pin scope wakes the
                        // follower.
                        if matches!(
                            request.command,
                            phi_core::commands::Command::ChangePinScope(_)
                                | phi_core::commands::Command::CancelPinScope(_)
                        ) {
                            session.follow_pins_soon();
                        }
                    }
                    match &request.command {
                        phi_core::commands::Command::ImportBookmarks(command) => {
                            Completion::BookmarksImported(crate::BookmarksImported::of(
                                command, outcome,
                            ))
                        }
                        phi_core::commands::Command::ImportPins(command) => {
                            Completion::PinsImported(crate::PinsImported::of(command, outcome))
                        }
                        _ => Completion::Outcome(outcome),
                    }
                }
                Err(error) => Completion::Failed(error),
            },
            Work::Read(family) => match session.store.read(token, family) {
                Ok(snapshot) => Completion::Snapshot(Box::new(snapshot)),
                Err(error) => Completion::Failed(error),
            },
            Work::Receipt(operation) => match session.store.receipt(token, operation) {
                Ok(receipt) => Completion::Receipt(receipt),
                Err(error) => Completion::Failed(error),
            },
            Work::PinIdChanges(operation) => {
                match session.store.pin_scope_id_changes(token, operation) {
                    Ok(changes) => Completion::PinIdChanges(changes),
                    Err(error) => Completion::Failed(error),
                }
            }
            Work::LastPinScopeConversion { store } if store != token.store() => {
                Completion::Failed(data::Error::StaleSession)
            }
            Work::LastPinScopeConversion { .. } => {
                match session.store.last_pin_scope_conversion(token) {
                    Ok(operation) => Completion::LastPinScopeConversion(operation),
                    Err(error) => Completion::Failed(error),
                }
            }
            Work::FollowNativeProfiles { store } => {
                session.follow_natives_now(ticket, store);
                continue;
            }
            Work::ChromiumPassphrase { store, profile } => {
                session.chromium_passphrase(ticket, store, &profile);
                continue;
            }
            Work::DeleteSpace {
                operation,
                store,
                space,
            } => {
                session.delete_space(ticket, operation, store, space);
                continue;
            }
            Work::Unlock { store } => session.start_unlock(store),
            Work::Sync { store, demand } => session.request_round(store, demand),
            Work::StreamBytes {
                store,
                stream,
                data,
            } => Completion::Stream(session.stream_bytes(store, stream, &data)),
            Work::StreamEnded { store, stream } => {
                Completion::Stream(session.stream_ended(store, stream))
            }
            // Only a migration session takes the journal's steps.
            Work::Migration(_) => Completion::Failed(data::Error::StaleSession),
            Work::CreateAccountKeys { store } => {
                session.create_account_keys(ticket, store);
                continue;
            }
            Work::ConfirmRecovery { store, code } => {
                session.confirm_recovery(ticket, store, code);
                continue;
            }
            Work::RegisterDevice {
                store,
                name,
                platform,
            } => {
                session.register_device(ticket, store, name, platform);
                continue;
            }
            Work::ListDevices { store } => {
                session.list_devices(ticket, store);
                continue;
            }
            Work::SyncCleanup { store, mode } => {
                session.sync_cleanup(ticket, store, mode);
                continue;
            }
            Work::DeleteAccountData { store } => {
                session.delete_account_data(ticket, store);
                continue;
            }
            Work::ReviewPairing { store } => {
                session.review_pairing(ticket, store);
                continue;
            }
            Work::ConfirmPairing { store, choices } => {
                session.confirm_pairing(ticket, store, choices);
                continue;
            }
            Work::JoinWithRecovery {
                store,
                name,
                platform,
                code,
            } => {
                session.join_with_recovery(ticket, store, name, platform, code);
                continue;
            }
            Work::CancelPairing { store } => {
                session.cancel_pairing(ticket, store);
                continue;
            }
            Work::EvaluatePairing { store, choices } => {
                session.evaluate_pairing(ticket, store, &choices);
                continue;
            }
            Work::PreviewReplace { store } => {
                session.preview_replace(ticket, store);
                continue;
            }
            Work::ReplaceLocalData {
                store,
                operation,
                profiles,
            } => {
                session.replace_local_data(ticket, store, operation, &profiles);
                continue;
            }
            Work::InspectSetup { store } => {
                session.inspect_setup(ticket, store);
                continue;
            }
            Work::CancelJoin { store } => {
                session.cancel_join(ticket, store);
                continue;
            }
            Work::JoinByApproval {
                store,
                name,
                platform,
            } => {
                session.join_by_approval(ticket, store, name, platform);
                continue;
            }
            Work::CheckJoinApproval { store } => {
                session.check_join_approval(ticket, store);
                continue;
            }
            Work::ListJoinRequests { store } => {
                session.list_join_requests(ticket, store);
                continue;
            }
            Work::ApproveJoinRequest {
                store,
                request_id,
                code,
            } => {
                session.decide_join_request(ticket, store, request_id, Some(code));
                continue;
            }
            Work::DenyJoinRequest { store, request_id } => {
                session.decide_join_request(ticket, store, request_id, None);
                continue;
            }
            Work::StartOver {
                store,
                name,
                platform,
            } => {
                session.start_over(ticket, store, name, platform);
                continue;
            }
            Work::ReadStartOver { store } => {
                session.read_start_over(ticket, store);
                continue;
            }
            Work::CancelStartOver { store } => {
                session.cancel_start_over(ticket, store);
                continue;
            }
            Work::FinishStartOver { store } => {
                session.finish_start_over(ticket, store);
                continue;
            }
            Work::AddProfile {
                operation,
                store,
                name,
            } => {
                session.add_profile(ticket, operation, store, name);
                continue;
            }
            Work::PendingProfileAdditions { store } => {
                session.pending_profile_additions(ticket, store);
                continue;
            }
            Work::RenameLocalProfile {
                operation,
                store,
                profile,
                name,
            } => {
                session.rename_local_profile(ticket, operation, store, profile, name);
                continue;
            }
            Work::PreviewProfileDeletion { store, profile } => {
                session.preview_profile_deletion(store, &profile)
            }
            Work::DeleteLocalProfile {
                operation,
                store,
                profile,
                spaces,
            } => {
                session.delete_local_profile(ticket, operation, store, profile, spaces);
                continue;
            }
            Work::CancelLocalProfileDeletion {
                operation,
                store,
                profile,
            } => session.cancel_local_profile_deletion(operation, store, &profile),
            Work::MakeProfileDeviceOnly {
                store,
                profile,
                remove_from_account,
            } => session.make_profile_device_only(store, &profile, remove_from_account),
            Work::TransferGuest { store, transfer } => session.transfer_guest(store, &transfer),
            Work::GuestTransferStatus { store, transfer } => {
                session.guest_transfer_status(store, transfer)
            }
            Work::GuestTransferMappings {
                store,
                transfer,
                offset,
                limit,
            } => session.guest_transfer_mappings(store, transfer, offset, limit),
            Work::FinishGuestTransfer { store, transfer } => {
                session.finish_guest_transfer(store, transfer)
            }
            Work::ListProfileDeletions { store } => session.list_profile_deletions(store),
            Work::ReadHeldInput { store } if store != token.store() => {
                Completion::Failed(phi_store::data::Error::StaleSession)
            }
            Work::ReadHeldInput { .. } => match session.store.held_input(token) {
                Ok(held) => Completion::HeldInput(Box::new(held)),
                Err(error) => Completion::Failed(error),
            },
            Work::ReadPinRepairCases { store } if store != token.store() => {
                Completion::Failed(phi_store::data::Error::StaleSession)
            }
            Work::ReadPinRepairCases { .. } => match session.store.pin_repair_cases(token) {
                Ok(cases) => Completion::PinRepairCases(Box::new(cases)),
                Err(error) => Completion::Failed(error),
            },
            Work::PreviewBookmarkDeletion { store, .. }
            | Work::ReadBookmarkDeletionWarnings { store, .. }
                if store != token.store() =>
            {
                Completion::Failed(phi_store::data::Error::StaleSession)
            }
            Work::PreviewBookmarkDeletion { request, .. } => {
                match session.store.preview_bookmark_deletion(token, &request) {
                    Ok(preview) => Completion::BookmarkDeletionPreview(Box::new(preview)),
                    Err(error) => Completion::Failed(error),
                }
            }
            Work::ReadBookmarkDeletionWarnings { after, .. } => {
                match session.store.bookmark_deletion_warnings(token, after) {
                    Ok(page) => Completion::BookmarkDeletionWarnings(Box::new(page)),
                    Err(error) => Completion::Failed(error),
                }
            }
            Work::MarkRowSeen {
                store,
                row,
                seen_ms,
            } => session.mark_row_seen(store, &row, seen_ms),
            Work::SetRowImages { store, writes } => session.set_row_images(store, &writes),
            Work::SetPinIcon { store, pin, icon } => {
                session.set_pin_icon(store, &pin, icon.as_deref())
            }
            Work::SetRowIcons { store, row, icons } => session.set_row_icons(store, &row, &icons),
            Work::ReadRowImages { store, rows } => session.read_row_images(store, &rows),
        };
        mount.completed(ticket, completion);
    }
    #[cfg(test)]
    witness.step(&session);
    session.abandon();
    let store = session.store;
    let scan = {
        let mut shared = mount.guard();
        shared.phase = Phase::Closing;
        let deadline = shared.close_deadline.unwrap_or(policy.close_deadline);
        let scan = match Instant::now().checked_add(deadline) {
            Some(deadline) => snapshot::Control::with_deadline(deadline),
            None => snapshot::Control::default(),
        };
        shared.scan = Some(scan.clone());
        scan
    };
    match store.close(&scan, |progress| mount.progress(Event::Closing(progress))) {
        Ok(()) => (CloseReport::Clean, None),
        Err(error) => (CloseReport::Unclean, Some(error)),
    }
}
