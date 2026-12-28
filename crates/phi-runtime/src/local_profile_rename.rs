//! The user's rename of a Profile of this device, and a lane of the mount
//! that takes the renames that are not finished forward by itself. The
//! Store needs only a mounted store for a rename, not the unlock of sync.
//!
//! The Store's local rename owns every durable decision: whether the
//! Profile may be renamed now, which record precedes the one dispatch, which
//! physical Profile the dispatch is bound to, and what counts as proof that
//! it ran. This module carries its steps to the host and the answers back:
//! whether the native Profile is there and which physical Profile it is
//! (`ObserveProfile`), whether the host would refuse the name for it
//! (`CheckProfileNames` with the Profile as `excluding`), and the rename
//! itself bound to the observed incarnation, or the question what became of
//! it (`RenameProfile`). The model GUID of the observation is the Store's
//! own, passed back as the deletions of a round do.
//!
//! One rename runs at a time, so one effect of this module waits for the
//! host at most, and it is given up after the time that a round gives its
//! effects. A work of the host that names the operation in flight joins it.
//! A rename that the Store keeps open blocks the round's name work, the Pin
//! cascade, publication, mapping, deletion and cleanup for its Profile, so
//! the lane does not wait for a host to send its operation again: once after
//! the mount and whenever a round starts, it lists the open renames and
//! takes each one forward. One whose dispatch has no answer is looked up;
//! one that is prepared and not dispatched is checked afresh and dispatched,
//! because the Store has no cancel for it. The Store never dispatches twice.
//!
//! A rename that ran is announced and published by the next round, as a
//! command of the host is.
//!
//! A rename of a Profile that the store does not hold as available (one
//! that the store has not followed yet, M5 slice K3, ABI 1.36) follows the
//! device's native list first: the host is asked for its list
//! (`ObserveProfiles`), the Store reconciles it as the mount's lane does,
//! and the rename begins again. A Profile that the list does not hold ends
//! the rename as `Gone`; a reconciliation that the Store holds as
//! `NotNow`; a list that the host cannot read as `Unavailable`.
use super::Session;
use crate::{
    Answer, Completion, Effect, EffectResult, LocalProfileRename, NativeProfileName,
    NativeProfilesFollowed, ProfileNames, ProfileObservation, ProfileRename, Ticket,
};
use phi_core::ids::{LocalProfileId, OperationId, StoreId};
use phi_store::data::{
    self, pairing_review,
    profile_rename::{self as rename, Stage},
    read::Family,
};
use std::collections::VecDeque;

/// How long one effect of a rename waits for the host: the deadline that a
/// round gives each of its effects.
const EFFECT_TIMEOUT_MS: u64 = 120_000;

/// A work of the host that waits for the rename in flight.
struct Request {
    ticket: Ticket,
    operation: OperationId,
    profile: LocalProfileId,
    name: String,
}

/// The step of the rename in flight that waits for the host.
enum Step {
    /// Nothing is written for this step: the store does not hold the
    /// Profile as available, and the host lists its native Profiles so that
    /// the store follows them before the rename begins again.
    Follow,
    /// Nothing is written for this check: the host says whether the
    /// Profile is there and which physical Profile it is.
    Observe(rename::Check),
    /// The host says whether it would refuse the name for the Profile.
    Names(rename::Check, [u8; 32]),
    /// The store holds the record of the one dispatch, or asks what became
    /// of it.
    Dispatch(rename::Attempt),
}

/// What the rename in flight keeps from one step to the next.
struct Head {
    operation: OperationId,
    profile: LocalProfileId,
    /// The name as it was asked for: a work that joins with exactly this
    /// name and Profile shares the answer.
    name: String,
    /// The work of the host that waits for this rename. A rename of the
    /// lane has none.
    ticket: Option<Ticket>,
    /// Works with the same operation that came while it ran.
    joined: Vec<Request>,
}

/// The rename in flight.
struct Drive {
    head: Head,
    serial: u64,
    deadline: u64,
    step: Step,
}

/// How a rename ended: an answer, or an error of the Store.
type Ended = Result<LocalProfileRename, data::Error>;

/// Where a step goes on: the next effect, or the end.
type Next = Result<(Step, Effect), Ended>;

/// What the lane keeps between two turns of the worker.
pub(super) struct Renames {
    /// A trigger asked for a pass over the open renames.
    due: bool,
    /// The open renames of the pass in progress, the dispatched ones first.
    pass: VecDeque<rename::Operation>,
    /// The listing of the pass goes on after this operation.
    after: Option<OperationId>,
    drive: Option<Drive>,
    /// Works of the host that wait for the rename in flight to end.
    queued: VecDeque<Request>,
}
impl Default for Renames {
    /// A mount wakes the lane once.
    fn default() -> Self {
        Self {
            due: true,
            pass: VecDeque::new(),
            after: None,
            drive: None,
            queued: VecDeque::new(),
        }
    }
}

fn natives(list: Vec<NativeProfileName>) -> Vec<pairing_review::NativeProfile> {
    list.into_iter()
        .map(|profile| pairing_review::NativeProfile {
            id: profile.id,
            name: profile.name,
            device_only: profile.device_only,
        })
        .collect()
}

/// What a record of the store says, once the rename needs no further step.
fn recorded(known: &rename::Operation) -> LocalProfileRename {
    match known.stage {
        Stage::Applied => match &known.actual_name {
            Some(name) => LocalProfileRename::Renamed { name: name.clone() },
            None => LocalProfileRename::Unresolved,
        },
        Stage::Refused => LocalProfileRename::NotRenamed,
        Stage::Unchanged => LocalProfileRename::Unchanged,
        // A dispatch without an answer stays open.
        Stage::Unknown => LocalProfileRename::Unresolved,
        // A prepared rename whose check ended without a dispatch.
        Stage::Prepared => LocalProfileRename::Unavailable,
    }
}

/// The answer for an error of the Store. The refusals that a host can act
/// on have an answer of their own.
fn failed(error: data::Error) -> Ended {
    match error {
        data::Error::OperationIdConflict => Ok(LocalProfileRename::OperationReused),
        // A pairing or a cleanup is in progress, or another rename of the
        // Profile waits for the host.
        data::Error::Busy | data::Error::RecoveryRequired => Ok(LocalProfileRename::NotNow),
        error => Err(error),
    }
}

fn completion(ended: Ended) -> Completion {
    match ended {
        Ok(answer) => Completion::LocalProfileRename(answer),
        Err(error) => Completion::Failed(error),
    }
}

/// The effect that renames the Profile of an attempt bound to its physical
/// Profile, or asks what that rename did.
fn dispatch(attempt: &rename::Attempt) -> Effect {
    let request = attempt.request();
    Effect::RenameProfile {
        operation: request.operation,
        profile: request.local.clone(),
        name: request.name.clone(),
        lookup: attempt.is_lookup(),
        incarnation: Some(request.incarnation),
    }
}

impl Session<'_, '_, '_> {
    /// A trigger that is taken at once: the start of a round. A rename in
    /// flight goes on, and the pass starts when it ends.
    pub(super) fn settle_renames_now(&mut self) {
        self.renames.due = true;
        self.renames_tick();
    }

    /// When the lane wants to be woken: at the deadline of its effect, or at
    /// once for a trigger.
    pub(super) fn renames_wake(&self) -> Option<u64> {
        match &self.renames.drive {
            Some(drive) => Some(drive.deadline),
            None => self.renames.due.then(|| self.now()),
        }
    }

    /// Gives up an effect whose deadline passed, or starts a pass that a
    /// trigger asked for.
    pub(super) fn renames_tick(&mut self) {
        let now = self.now();
        if let Some(deadline) = self.renames.drive.as_ref().map(|drive| drive.deadline) {
            if now < deadline {
                return;
            }
            let Some(drive) = self.renames.drive.take() else {
                return;
            };
            self.mount.withdraw(drive.serial);
            let answer = match drive.step {
                Step::Follow | Step::Observe(_) | Step::Names(..) => {
                    LocalProfileRename::Unavailable
                }
                Step::Dispatch(_) => LocalProfileRename::Unresolved,
            };
            // A host that does not answer is asked again at the next
            // trigger, not now.
            self.renames.pass.clear();
            self.renames.after = None;
            self.drive_ended(drive.head, Ok(answer));
            return self.next_rename_drive();
        }
        if std::mem::take(&mut self.renames.due) {
            self.renames.pass.clear();
            self.renames.after = None;
            self.list_open_renames(None);
            self.next_rename_drive();
        }
    }

    /// Reads one page of the open renames into the pass, the dispatched ones
    /// first: a rename that waits for the host makes the Profile busy for
    /// the check of another.
    fn list_open_renames(&mut self, after: Option<OperationId>) {
        let Ok(page) = self.store.pending_profile_renames(self.token, after) else {
            return;
        };
        let (unknown, prepared): (Vec<_>, Vec<_>) = page
            .operations
            .into_iter()
            .partition(|known| known.stage == Stage::Unknown);
        self.renames.pass.extend(unknown);
        self.renames.pass.extend(prepared);
        self.renames.after = page.next;
    }

    /// Starts the next rename when none is in flight: a work of the host
    /// first, then the pass of the lane.
    fn next_rename_drive(&mut self) {
        while self.renames.drive.is_none() {
            if let Some(request) = self.renames.queued.pop_front() {
                self.begin_rename(
                    request.operation,
                    request.profile,
                    request.name,
                    Some(request.ticket),
                );
                continue;
            }
            if let Some(known) = self.renames.pass.pop_front() {
                let request = known.request;
                self.begin_rename(request.operation, request.local, request.name, None);
                continue;
            }
            match self.renames.after.take() {
                Some(after) => self.list_open_renames(Some(after)),
                None => return,
            }
        }
    }

    /// The user renames a Profile of this device, or asks again what
    /// became of the rename that the operation names.
    pub(super) fn rename_local_profile(
        &mut self,
        ticket: Ticket,
        operation: OperationId,
        store: StoreId,
        profile: LocalProfileId,
        name: String,
    ) {
        if store != self.token.store() {
            return self
                .mount
                .completed(ticket, Completion::Failed(data::Error::StaleSession));
        }
        let request = Request {
            ticket,
            operation,
            profile,
            name,
        };
        match &mut self.renames.drive {
            // The operation is in flight: the work joins it.
            Some(drive) if drive.head.operation == operation => {
                if drive.head.profile != request.profile {
                    return self.mount.completed(
                        ticket,
                        Completion::LocalProfileRename(LocalProfileRename::OperationReused),
                    );
                }
                self.mount.park(ticket);
                drive.head.joined.push(request);
            }
            Some(_) => {
                self.mount.park(ticket);
                self.renames.queued.push_back(request);
            }
            None => self.begin_rename(operation, request.profile, request.name, Some(ticket)),
        }
    }

    /// Takes one rename forward from the store's record, or begins it.
    fn begin_rename(
        &mut self,
        operation: OperationId,
        profile: LocalProfileId,
        name: String,
        ticket: Option<Ticket>,
    ) {
        let head = Head {
            operation,
            profile,
            name,
            ticket,
            joined: Vec::new(),
        };
        let next = self.start_rename(&head, false);
        self.go_on(head, next);
    }

    /// Whether the store holds the Profile as an available row.
    fn profile_available(&self, profile: &LocalProfileId) -> bool {
        self.profile_marks()
            .is_some_and(|marks| marks.get(profile).is_some_and(|row| row.0))
    }

    /// The first step of a rename from the Store's begin. A Profile that the
    /// store does not hold as available is followed first, once.
    fn start_rename(&mut self, head: &Head, followed: bool) -> Next {
        let operation = head.operation;
        let started = self.store.begin_profile_rename(
            self.token,
            operation,
            head.profile.clone(),
            head.name.clone(),
        );
        match started {
            Err(data::Error::StaleSession)
                if !followed && !self.profile_available(&head.profile) =>
            {
                Ok((Step::Follow, Effect::ObserveProfiles))
            }
            Ok(rename::Start::Check(check)) => {
                let effect = Effect::ObserveProfile {
                    profile: check.local().clone(),
                };
                Ok((Step::Observe(check), effect))
            }
            // A dispatch without an answer is asked about; the store is
            // never asked to dispatch it again.
            Ok(rename::Start::Existing(known)) if known.stage == Stage::Unknown => {
                match self.store.lookup_profile_rename(self.token, operation) {
                    Ok(attempt) => {
                        let effect = dispatch(&attempt);
                        Ok((Step::Dispatch(attempt), effect))
                    }
                    Err(error) => Err(failed(error)),
                }
            }
            Ok(rename::Start::Existing(known)) => Err(Ok(recorded(&known))),
            Err(error) => Err(failed(error)),
        }
    }

    /// The host listed its native Profiles for a rename of a Profile that the
    /// store did not hold as available: the store follows the list, and the
    /// rename begins again when the Profile is available now.
    fn rename_followed(&mut self, head: &Head, answer: Answer) -> Next {
        match self.follow_answer(answer) {
            Ok(NativeProfilesFollowed::Unavailable) => Err(Ok(LocalProfileRename::Unavailable)),
            Ok(NativeProfilesFollowed::Held(_)) => Err(Ok(LocalProfileRename::NotNow)),
            // The list does not hold the Profile: it is not there.
            Ok(_) if !self.profile_available(&head.profile) => Err(Ok(LocalProfileRename::Gone)),
            Ok(_) => self.start_rename(head, true),
            Err(error) => Err(failed(error)),
        }
    }

    /// Hands the effect of the next step to the host and keeps the rename
    /// in flight with its deadline, or answers the works of a rename that
    /// ended.
    fn go_on(&mut self, head: Head, next: Next) {
        match next {
            Ok((step, effect)) => {
                if let Some(ticket) = head.ticket {
                    self.mount.park(ticket);
                }
                let serial = self.mount.request(effect);
                let deadline = self.now().saturating_add(EFFECT_TIMEOUT_MS);
                self.renames.drive = Some(Drive {
                    head,
                    serial,
                    deadline,
                    step,
                });
            }
            Err(completion) => self.drive_ended(head, completion),
        }
    }

    /// A step of the rename advanced the view: the host learns it before the
    /// next effect or the answer.
    fn announce_rename(&mut self) {
        self.announce(&[Family::Profiles]);
    }

    /// Takes an answer when it belongs to the rename in flight; otherwise
    /// hands it back.
    pub(super) fn renames_answer(&mut self, serial: u64, answer: Answer) -> Option<Answer> {
        if self
            .renames
            .drive
            .as_ref()
            .is_none_or(|drive| drive.serial != serial)
        {
            return Some(answer);
        }
        let drive = self.renames.drive.take()?;
        if let Step::Follow = drive.step {
            let next = self.rename_followed(&drive.head, answer);
            let ended = next.is_err();
            self.go_on(drive.head, next);
            if ended {
                self.next_rename_drive();
            }
            return None;
        }
        // The registry admits only an answer of the effect's kind; anything
        // else reads as no answer.
        let result = match answer {
            Answer::Result(result) => Some(result),
            _ => None,
        };
        let next = match drive.step {
            Step::Follow => return None,
            Step::Observe(check) => self.rename_observed(check, result),
            Step::Names(check, incarnation) => self.rename_checked(check, incarnation, result),
            Step::Dispatch(attempt) => Err(self.rename_dispatched(attempt, result)),
        };
        let ended = next.is_err();
        self.go_on(drive.head, next);
        if ended {
            self.next_rename_drive();
        }
        None
    }

    /// The host observed the Profile: a Profile that is there is checked for
    /// the name; one that is not ends the rename without a write.
    fn rename_observed(&mut self, check: rename::Check, result: Option<EffectResult>) -> Next {
        let answer = match result {
            Some(EffectResult::ProfileObserved(ProfileObservation::Present {
                profile,
                incarnation,
                ..
            })) if &profile == check.local() => {
                let effect = Effect::CheckProfileNames {
                    candidates: vec![check.name().to_owned()],
                    reserved: Vec::new(),
                    excluding: Some(profile),
                };
                return Ok((Step::Names(check, incarnation), effect));
            }
            Some(EffectResult::ProfileObserved(ProfileObservation::Absent { .. })) => {
                LocalProfileRename::Gone
            }
            _ => LocalProfileRename::Unavailable,
        };
        // The Store ends the check without a write.
        Err(match self.store.finish_profile_rename_check(check, None) {
            Ok(_) => Ok(answer),
            Err(error) => failed(error),
        })
    }

    /// The host said whether it would refuse the name: the Store records
    /// the rename and its one dispatch, or ends it without a write.
    fn rename_checked(
        &mut self,
        check: rename::Check,
        incarnation: [u8; 32],
        result: Option<EffectResult>,
    ) -> Next {
        let names: Option<ProfileNames> = match result {
            Some(EffectResult::ProfileNames(names)) => names,
            _ => None,
        };
        let answered = names.is_some();
        let observation = names.map(|names| rename::Observation {
            local: check.local().clone(),
            guid: check.guid().to_owned(),
            incarnation,
            // A refused name that is not the one asked about changes nothing.
            unavailable: names.refused.iter().any(|refused| refused == check.name()),
            native: natives(names.native),
        });
        let operation = check.operation();
        // The Store follows the host's native list before it checks it: the
        // host learns what that moved before anything else.
        let before = answered.then(|| self.profile_marks()).flatten();
        let checked = self.store.finish_profile_rename_check(check, observation);
        self.followed_natives(before, None);
        let known = match checked {
            Ok(Some(known)) => known,
            Ok(None) if answered => {
                return Err(Ok(LocalProfileRename::NameTaken));
            }
            Ok(None) => {
                return Err(Ok(LocalProfileRename::Unavailable));
            }
            Err(error) => return Err(failed(error)),
        };
        if known.stage != Stage::Prepared {
            // A genuine no-op keeps a terminal record without a stamp.
            self.announce_rename();
            return Err(Ok(recorded(&known)));
        }
        let issued = self.store.issue_profile_rename(self.token, operation);
        // The record of the dispatch is durable before the host is asked to
        // act.
        self.announce_rename();
        match issued {
            Ok(attempt) => {
                let effect = dispatch(&attempt);
                Ok((Step::Dispatch(attempt), effect))
            }
            Err(error) => Err(failed(error)),
        }
    }

    /// The host said what the rename did: renamed proves the physical
    /// Profile of the incarnation that the effect named.
    fn rename_dispatched(
        &mut self,
        attempt: rename::Attempt,
        result: Option<EffectResult>,
    ) -> Ended {
        let request = attempt.request().clone();
        let outcome = match result {
            Some(EffectResult::ProfileRenamed(ProfileRename::Renamed { profile, name })) => {
                rename::Outcome::Applied {
                    local: profile,
                    guid: request.guid,
                    incarnation: request.incarnation,
                    name,
                }
            }
            Some(EffectResult::ProfileRenamed(ProfileRename::NotRenamed)) => {
                rename::Outcome::Refused
            }
            _ => rename::Outcome::Unresolved,
        };
        let finished = self.store.finish_profile_rename(attempt, outcome);
        self.announce_rename();
        match finished {
            Ok(known) => {
                if known.stage == Stage::Applied {
                    // Published by the next round, as a command of the host.
                    self.local_edit();
                }
                Ok(recorded(&known))
            }
            Err(error) => failed(error),
        }
    }

    /// Answers the works that waited for a rename that ended. A work that
    /// joined with the same Profile and name shares the answer; one with
    /// another name, or one that joined a rename that failed, is taken
    /// forward by itself next, against the store's record.
    fn drive_ended(&mut self, head: Head, ended: Ended) {
        let shared = ended.as_ref().ok().cloned();
        if let Some(ticket) = head.ticket {
            self.mount.completed(ticket, completion(ended));
        }
        let mut again = Vec::new();
        for request in head.joined {
            match &shared {
                Some(answer) if request.name == head.name => self.mount.completed(
                    request.ticket,
                    Completion::LocalProfileRename(answer.clone()),
                ),
                _ => again.push(request),
            }
        }
        for request in again.into_iter().rev() {
            self.renames.queued.push_front(request);
        }
    }

    /// The mount closes: the works that wait end. Nothing was written for a
    /// check; a dispatch without an answer stays open in the store, and the
    /// lane of a later mount asks the host about it.
    pub(super) fn abandon_renames(&mut self) {
        if let Some(drive) = self.renames.drive.take() {
            let dispatched = matches!(drive.step, Step::Dispatch(_));
            let tickets = drive
                .head
                .ticket
                .into_iter()
                .chain(drive.head.joined.into_iter().map(|request| request.ticket));
            for ticket in tickets {
                let completion = if dispatched {
                    Completion::LocalProfileRename(LocalProfileRename::Unresolved)
                } else {
                    Completion::Cancelled
                };
                self.mount.completed(ticket, completion);
            }
        }
        for request in std::mem::take(&mut self.renames.queued) {
            self.mount.completed(request.ticket, Completion::Cancelled);
        }
    }
}
