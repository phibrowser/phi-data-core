//! The user's deletion of a Profile of this device (M5 slice K5, ABI 1.45;
//! the owner's decision of 2026-11-19 on open point 43): after the app's one
//! confirmation of the preflight, the core deletes the Profile's Spaces on
//! the user's behalf, each through the accepted Space deletion with its host
//! effects, and then runs the accepted Profile deletion. The Store owns
//! every decision and every record; this module carries the steps to the
//! host and the answers back.
//!
//! The steps of one deletion: the Store's refusal (nothing changed); an
//! observation of the Profile, which says whether an import or an agent
//! runs (nothing written; the coordinator's choice Q8); for each Space the
//! accepted `ObserveSpace`, the durable record of the dispatch, and
//! `HideSpace`; then the accepted review of the Profile with its
//! observation, the durable prepared record, the second observation, the
//! durable record of the dispatch and `DeleteProfile`. Each durable step is
//! resumable: the same operation again, also after a new mount, goes on
//! from the Store's records (the Spaces' deletions are found under
//! operations that the Store derives from the Profile, and an open Space
//! deletion is looked up first), and never asks the host to do an effect
//! twice. `ListProfileDeletions` lists what is open, and
//! `CancelLocalProfileDeletion` (ABI 1.52) ends a prepared one with the
//! Store's accepted cancel: the Profile is available again, and the Spaces
//! that the deletion removed stay deleted.
//!
//! One deletion runs at a time, so one effect of this module waits for the
//! host at most, and it is given up after the time that a round gives its
//! effects. A work that names the operation in flight with the same Profile
//! joins it; another waits for it to end. What a step wrote is announced
//! before the next effect, and published by the next round.
use super::Session;
use crate::{
    Answer, Completion, Effect, EffectResult, LocalProfileDeletion, ProfileObservation, Ticket,
};
use phi_core::ids::{LocalProfileId, LocalSpaceId, OperationId, StoreId};
use phi_store::data::{
    self,
    profile_deletion::{
        self as deletion, NativeBlockers, NativeResult, Observation, Stage,
        user::{self, Refusal},
    },
    read::{self, Family},
    space_deletion::{self, local},
};
use std::collections::VecDeque;

/// How long one effect of a deletion waits for the host: the deadline that
/// a round gives each of its effects.
const EFFECT_TIMEOUT_MS: u64 = 120_000;

/// A work of the host that waits for the deletion in flight.
struct Request {
    ticket: Ticket,
    operation: OperationId,
    profile: LocalProfileId,
    spaces: Vec<LocalSpaceId>,
}

/// The step of the deletion in flight that waits for the host.
enum Step {
    /// Nothing is written for this step: the host says whether the Profile
    /// is there and whether an import or an agent runs.
    Observe,
    /// Nothing is written for the Space yet.
    SpaceReview(local::Review),
    /// The store holds the record of the Space's one dispatch, or asks what
    /// became of it.
    SpaceHide(local::Attempt),
    /// Nothing is written for the Profile yet.
    ProfileReview(deletion::ReviewAttempt),
    /// The Profile's deletion is prepared: its second observation.
    ProfileCheck(deletion::CheckAttempt),
    /// The store holds the record of the Profile's one dispatch, or asks
    /// what became of it.
    ProfileDelete(deletion::NativeAttempt),
}

impl Step {
    /// Whether the deletion is open in the Store at this step whatever the
    /// host answers: a dispatch, or a prepared Profile.
    fn holds(&self) -> bool {
        matches!(
            self,
            Self::SpaceHide(_) | Self::ProfileCheck(_) | Self::ProfileDelete(_)
        )
    }
}

/// What the deletion in flight keeps from one step to the next.
struct Head {
    operation: OperationId,
    profile: LocalProfileId,
    spaces: Vec<LocalSpaceId>,
    ticket: Option<Ticket>,
    /// Works with the same operation and Profile that came while it ran.
    joined: Vec<Ticket>,
    /// A step of this drive wrote.
    wrote: bool,
}

struct Drive {
    head: Head,
    serial: u64,
    deadline: u64,
    step: Step,
}

/// How a deletion ended: an answer, or an error of the Store.
type Ended = Result<LocalProfileDeletion, data::Error>;

/// Where a step goes on: the next effect, or the end.
type Next = Result<(Step, Effect), Ended>;

#[derive(Default)]
pub(super) struct Deletions {
    drive: Option<Drive>,
    queued: VecDeque<Request>,
}

fn completion(ended: Ended) -> Completion {
    match ended {
        Ok(answer) => Completion::LocalProfileDeletion(answer),
        Err(error) => Completion::Failed(error),
    }
}

/// The answer for a record of a local Profile deletion that needs no
/// further step.
fn recorded(known: &deletion::Operation) -> Ended {
    match known.stage {
        Stage::Completed => match known
            .completed_revision
            .map(phi_core::ids::StoreRevision::new)
        {
            Some(Ok(revision)) => Ok(LocalProfileDeletion::Deleted(revision)),
            _ => Err(data::Error::InvalidData),
        },
        Stage::Refused | Stage::Cancelled => Ok(LocalProfileDeletion::NotDeleted { space: None }),
        // A record of the account's deletion is never one of this flow.
        Stage::Deferred | Stage::Protected => Ok(LocalProfileDeletion::OperationReused),
        Stage::Prepared | Stage::Unknown => Ok(LocalProfileDeletion::Unresolved),
    }
}

/// The effect that takes the windows off a Space, or asks what an earlier
/// effect of the operation did.
fn hide(attempt: &local::Attempt) -> Effect {
    let request = attempt.request();
    Effect::HideSpace {
        operation: request.operation,
        space: request.local.clone(),
        profile: request.profile.clone(),
        lookup: attempt.is_lookup(),
    }
}

/// The effect that deletes the native Profile bound to its incarnation, or
/// asks what that deletion did.
fn delete(attempt: &deletion::NativeAttempt) -> Effect {
    let request = attempt.request();
    Effect::DeleteProfile {
        operation: request.operation,
        profile: request.local.clone(),
        incarnation: request.incarnation,
        lookup: attempt.is_lookup(),
    }
}

/// The host's observation of the Profile for the Store, with the agent of
/// the observation (Q8). `guid` is the Store's own model GUID.
fn observation(observed: Option<ProfileObservation>, guid: &str) -> Observation {
    match observed {
        Some(ProfileObservation::Present {
            profile,
            incarnation,
            importing,
            agent,
        }) => Observation::Present {
            local: profile,
            incarnation,
            blockers: NativeBlockers {
                importing,
                running_agent: agent,
                persistent_agent: false,
            },
        },
        Some(ProfileObservation::Absent {
            profile,
            incarnation,
        }) => Observation::Absent {
            local: profile,
            guid: guid.to_owned(),
            incarnation,
        },
        Some(ProfileObservation::Unavailable) | None => Observation::Unavailable,
    }
}

/// What an observation that the Store did not take says to the host: an
/// import or an agent, or that the host could not observe.
fn blocked(observed: &Observation) -> Option<LocalProfileDeletion> {
    match observed {
        Observation::Present { blockers, .. } if blockers.importing => {
            Some(LocalProfileDeletion::Refused(Refusal::Importing))
        }
        Observation::Present { blockers, .. }
            if blockers.running_agent || blockers.persistent_agent =>
        {
            Some(LocalProfileDeletion::Refused(Refusal::AgentRunning))
        }
        Observation::Unavailable => Some(LocalProfileDeletion::Unavailable),
        _ => None,
    }
}

fn observed(result: Option<EffectResult>) -> Option<ProfileObservation> {
    match result {
        Some(EffectResult::ProfileObserved(observation)) => Some(observation),
        _ => None,
    }
}

impl Session<'_, '_, '_> {
    /// When the lane wants to be woken: at the deadline of its effect.
    pub(super) fn deletions_wake(&self) -> Option<u64> {
        self.deletions.drive.as_ref().map(|drive| drive.deadline)
    }

    /// Gives up an effect whose deadline passed.
    pub(super) fn deletions_tick(&mut self) {
        let now = self.now();
        if self
            .deletions
            .drive
            .as_ref()
            .is_none_or(|drive| now < drive.deadline)
        {
            return;
        }
        let Some(drive) = self.deletions.drive.take() else {
            return;
        };
        self.mount.withdraw(drive.serial);
        let answer = if drive.step.holds() || drive.head.wrote {
            LocalProfileDeletion::Unresolved
        } else {
            LocalProfileDeletion::Unavailable
        };
        self.deletion_ended(drive.head, Ok(answer));
        self.next_deletion_drive();
    }

    /// Reads what the user's deletion of a Profile would remove.
    pub(super) fn preview_profile_deletion(
        &mut self,
        store: StoreId,
        profile: &LocalProfileId,
    ) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        match self
            .store
            .user_profile_deletion_preflight(self.token, profile)
        {
            Ok(preflight) => Completion::ProfileDeletionPreview(Box::new(preflight)),
            Err(error) => Completion::Failed(error),
        }
    }

    /// Lists the user's deletions of Profiles that are not finished.
    pub(super) fn list_profile_deletions(&mut self, store: StoreId) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        match self.store.pending_user_profile_deletions(self.token) {
            Ok(open) => Completion::ProfileDeletions(open),
            Err(error) => Completion::Failed(error),
        }
    }

    /// Makes a Profile of this device device-only (ABI 1.71): the Store's
    /// command, refused while this runtime drives the user's deletion of the
    /// Profile. A Profile that left the account withdraws its Chromium
    /// passphrase (the notice follows) and the next round publishes its
    /// tombstone.
    pub(super) fn make_profile_device_only(
        &mut self,
        store: StoreId,
        profile: &LocalProfileId,
        remove_from_account: bool,
    ) -> Completion {
        use phi_store::data::profile_deletion::removal::{Outcome, Refusal};
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        if self
            .deletions
            .drive
            .as_ref()
            .is_some_and(|drive| drive.head.profile == *profile)
        {
            return Completion::ProfileDeviceOnly(Outcome::Refused(Refusal::DeletionOpen));
        }
        match self
            .store
            .make_profile_device_only(self.token, profile, remove_from_account)
        {
            Ok(outcome) => {
                match outcome {
                    Outcome::Marked(_) => self.announce(&[Family::Profiles, Family::Spaces]),
                    Outcome::Removed(_) => {
                        self.announce(&[Family::Profiles, Family::Spaces, Family::Pins]);
                        self.mount.chromium_keys_changed();
                        self.local_edit();
                    }
                    Outcome::Already | Outcome::Refused(_) => {}
                }
                Completion::ProfileDeviceOnly(outcome)
            }
            Err(error) => Completion::Failed(error),
        }
    }

    /// The user gives up the prepared deletion of a Profile. A deletion in
    /// flight is not cancelled under its host: its step answers first. A
    /// dispatched one cannot be cancelled: the host may have deleted the
    /// native Profile. Without a record of a Profile deletion under the
    /// operation, the Store's refusal says when another operation, or the
    /// account, holds the Profile's deletion; otherwise nothing holds the
    /// Profile, and the answer is the same as for a cancelled one.
    pub(super) fn cancel_local_profile_deletion(
        &mut self,
        operation: OperationId,
        store: StoreId,
        profile: &LocalProfileId,
    ) -> Completion {
        if store != self.token.store() {
            return Completion::Failed(data::Error::StaleSession);
        }
        if let Some(drive) = &self.deletions.drive
            && drive.head.operation == operation
        {
            return Completion::LocalProfileDeletion(if drive.head.profile == *profile {
                LocalProfileDeletion::Unresolved
            } else {
                LocalProfileDeletion::OperationReused
            });
        }
        let known =
            match self
                .store
                .user_profile_deletion_start(self.token, operation, profile, &[])
            {
                Ok(user::Start::Existing(known)) => known,
                Ok(user::Start::Refused(Refusal::DeletionOpen)) => {
                    return Completion::LocalProfileDeletion(LocalProfileDeletion::Refused(
                        Refusal::DeletionOpen,
                    ));
                }
                Ok(user::Start::Refused(_) | user::Start::Begin) => {
                    return Completion::LocalProfileDeletion(LocalProfileDeletion::NotDeleted {
                        space: None,
                    });
                }
                Err(data::Error::OperationIdConflict) => {
                    return Completion::LocalProfileDeletion(LocalProfileDeletion::OperationReused);
                }
                Err(error) => return Completion::Failed(error),
            };
        if known.stage != Stage::Prepared {
            return completion(recorded(&known));
        }
        match self.store.cancel_profile_deletion(self.token, operation) {
            Ok(known) => {
                // The Profile and what it owns show again.
                self.announce(&Family::ALL);
                self.local_edit();
                completion(recorded(&known))
            }
            Err(error) => Completion::Failed(error),
        }
    }

    /// The user deletes a Profile of this device, or the same operation
    /// asks again for the deletion that it names.
    pub(super) fn delete_local_profile(
        &mut self,
        ticket: Ticket,
        operation: OperationId,
        store: StoreId,
        profile: LocalProfileId,
        spaces: Vec<LocalSpaceId>,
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
            spaces,
        };
        match &mut self.deletions.drive {
            Some(drive) if drive.head.operation == operation => {
                if drive.head.profile != request.profile {
                    return self.mount.completed(
                        ticket,
                        Completion::LocalProfileDeletion(LocalProfileDeletion::OperationReused),
                    );
                }
                self.mount.park(ticket);
                drive.head.joined.push(ticket);
            }
            Some(_) => {
                self.mount.park(ticket);
                self.deletions.queued.push_back(request);
            }
            None => self.begin_deletion(request),
        }
    }

    /// Starts the next queued deletion when none is in flight.
    fn next_deletion_drive(&mut self) {
        while self.deletions.drive.is_none() {
            let Some(request) = self.deletions.queued.pop_front() else {
                return;
            };
            self.begin_deletion(request);
        }
    }

    fn begin_deletion(&mut self, request: Request) {
        let head = Head {
            operation: request.operation,
            profile: request.profile,
            spaces: request.spaces,
            ticket: Some(request.ticket),
            joined: Vec::new(),
            wrote: false,
        };
        let next = self.start_deletion(&head);
        self.deletion_go_on(head, next);
    }

    /// The first step: from the record of the operation's Profile deletion,
    /// or the Store's refusal, or the observation of the Profile.
    fn start_deletion(&mut self, head: &Head) -> Next {
        match self.store.user_profile_deletion_start(
            self.token,
            head.operation,
            &head.profile,
            &head.spaces,
        ) {
            Ok(user::Start::Existing(known)) => self.resume_profile(head, &known),
            Ok(user::Start::Refused(refusal)) => Err(Ok(LocalProfileDeletion::Refused(refusal))),
            Ok(user::Start::Begin) => Ok((
                Step::Observe,
                Effect::ObserveProfile {
                    profile: head.profile.clone(),
                },
            )),
            Err(error) => Err(self.deletion_failed(head, error)),
        }
    }

    /// An error of the Store for a step: a refusal of the accepted checks is
    /// named, an operation of another work is said so.
    fn deletion_failed(&mut self, head: &Head, error: data::Error) -> Ended {
        match error {
            data::Error::OperationIdConflict => Ok(LocalProfileDeletion::OperationReused),
            data::Error::RecoveryRequired => self
                .store
                .user_profile_deletion_refusal(self.token, &head.profile)
                .map(LocalProfileDeletion::Refused),
            error => Err(error),
        }
    }

    /// Goes on from the record of the Profile's deletion under the
    /// operation: a prepared one is observed again, a dispatched one is
    /// looked up, a finished one answers.
    fn resume_profile(&mut self, head: &Head, known: &deletion::Operation) -> Next {
        if !matches!(known.stage, Stage::Prepared | Stage::Unknown) {
            return Err(recorded(known));
        }
        let now = self.now();
        match self
            .store
            .issue_profile_deletion(self.token, head.operation, now)
        {
            Ok(deletion::Work::Observe(check)) => Ok((
                Step::ProfileCheck(check),
                Effect::ObserveProfile {
                    profile: head.profile.clone(),
                },
            )),
            Ok(deletion::Work::Lookup(attempt)) => {
                let effect = delete(&attempt);
                Ok((Step::ProfileDelete(attempt), effect))
            }
            Ok(deletion::Work::Done(known)) => Err(recorded(&known)),
            Err(error) => Err(self.deletion_failed(head, error)),
        }
    }

    /// The next step after the observation or a Space: the next Space of
    /// the Profile, or the Profile's own deletion.
    fn next_deletion_step(&mut self, head: &Head) -> Next {
        let now = self.now();
        match self
            .store
            .user_profile_deletion_step(self.token, &head.profile)
        {
            Ok(user::Step::Space {
                operation,
                open: true,
                ..
            }) => match self
                .store
                .lookup_local_space_deletion(self.token, operation, now)
            {
                Ok(local::Work::Lookup(attempt)) => {
                    let effect = hide(&attempt);
                    Ok((Step::SpaceHide(attempt), effect))
                }
                Ok(local::Work::Done(_)) => Err(Err(data::Error::StaleSession)),
                Err(error) => Err(self.deletion_failed(head, error)),
            },
            Ok(user::Step::Space {
                space, operation, ..
            }) => match self.store.request_local_space_deletion(
                self.token,
                operation,
                space.clone(),
                now,
            ) {
                Ok(local::Start::Review(review)) => {
                    Ok((Step::SpaceReview(review), Effect::ObserveSpace { space }))
                }
                Ok(local::Start::Existing(_)) => Err(Err(data::Error::StaleSession)),
                Err(error) => Err(self.deletion_failed(head, error)),
            },
            Ok(user::Step::Profile) => match self.store.request_local_profile_deletion(
                self.token,
                head.operation,
                &head.profile,
                now,
            ) {
                Ok(deletion::Start::Review(review)) => Ok((
                    Step::ProfileReview(review),
                    Effect::ObserveProfile {
                        profile: head.profile.clone(),
                    },
                )),
                Ok(deletion::Start::Existing(known)) => self.resume_profile(head, &known),
                Err(error) => Err(self.deletion_failed(head, error)),
            },
            Err(error) => Err(self.deletion_failed(head, error)),
        }
    }

    /// Hands the effect of the next step to the host and keeps the deletion
    /// in flight with its deadline, or answers the works of a deletion that
    /// ended.
    fn deletion_go_on(&mut self, head: Head, next: Next) {
        match next {
            Ok((step, effect)) => {
                if let Some(ticket) = head.ticket {
                    self.mount.park(ticket);
                }
                let serial = self.mount.request(effect);
                let deadline = self.now().saturating_add(EFFECT_TIMEOUT_MS);
                self.deletions.drive = Some(Drive {
                    head,
                    serial,
                    deadline,
                    step,
                });
            }
            Err(ended) => self.deletion_ended(head, ended),
        }
    }

    /// A step wrote: the host learns it before the next effect or the
    /// answer. The round that publishes it is asked for when the deletion
    /// ends, so that the deletion does not race its own publication.
    fn deletion_wrote(&mut self, head: &mut Head, families: &[Family]) {
        head.wrote = true;
        self.announce(families);
    }

    /// Takes an answer when it belongs to the deletion in flight; otherwise
    /// hands it back.
    pub(super) fn deletions_answer(&mut self, serial: u64, answer: Answer) -> Option<Answer> {
        if self
            .deletions
            .drive
            .as_ref()
            .is_none_or(|drive| drive.serial != serial)
        {
            return Some(answer);
        }
        let drive = self.deletions.drive.take()?;
        // The registry admits only an answer of the effect's kind; anything
        // else reads as no answer.
        let result = match answer {
            Answer::Result(result) => Some(result),
            _ => None,
        };
        let mut head = drive.head;
        let next = match drive.step {
            Step::Observe => self.deletion_observed(&head, result),
            Step::SpaceReview(review) => self.space_observed(&mut head, review, result),
            Step::SpaceHide(attempt) => self.user_space_hidden(&mut head, attempt, result),
            Step::ProfileReview(review) => self.profile_reviewed(&mut head, review, result),
            Step::ProfileCheck(check) => self.profile_checked(&mut head, check, result),
            Step::ProfileDelete(attempt) => {
                Err(self.user_profile_deleted(&mut head, attempt, result))
            }
        };
        let ended = next.is_err();
        self.deletion_go_on(head, next);
        if ended {
            self.next_deletion_drive();
        }
        None
    }

    /// The host observed the Profile before any Space: an import or an
    /// agent refuses the deletion with nothing changed.
    fn deletion_observed(&mut self, head: &Head, result: Option<EffectResult>) -> Next {
        match observed(result) {
            Some(ProfileObservation::Present {
                profile,
                importing,
                agent,
                ..
            }) if profile == head.profile => {
                if importing {
                    Err(Ok(LocalProfileDeletion::Refused(Refusal::Importing)))
                } else if agent {
                    Err(Ok(LocalProfileDeletion::Refused(Refusal::AgentRunning)))
                } else {
                    self.next_deletion_step(head)
                }
            }
            Some(ProfileObservation::Absent { .. }) => {
                Err(Ok(LocalProfileDeletion::Refused(Refusal::Absent)))
            }
            _ => Err(Ok(LocalProfileDeletion::Unavailable)),
        }
    }

    /// The host observed a Space: the Store records its one dispatch, or
    /// refuses it.
    fn space_observed(
        &mut self,
        head: &mut Head,
        review: local::Review,
        result: Option<EffectResult>,
    ) -> Next {
        let observation = match result {
            Some(EffectResult::SpaceObserved(observation)) => observation,
            _ => space_deletion::Observation::Unavailable,
        };
        let unavailable = observation == space_deletion::Observation::Unavailable;
        let now = self.now();
        match self
            .store
            .finish_local_space_deletion_review(review, observation, now)
        {
            Ok(local::Decision::Dispatch(attempt)) => {
                // The record of the dispatch is durable before the host is
                // asked to act.
                self.deletion_wrote(head, &read::SPACE_DELETION_FAMILIES);
                let effect = hide(&attempt);
                Ok((Step::SpaceHide(attempt), effect))
            }
            Ok(local::Decision::Importing) => {
                Err(Ok(LocalProfileDeletion::Refused(Refusal::Importing)))
            }
            Ok(local::Decision::LastUserSpace) => {
                Err(Ok(LocalProfileDeletion::Refused(Refusal::NoOtherSpace)))
            }
            Err(data::Error::RecoveryRequired) if unavailable => {
                Err(Ok(LocalProfileDeletion::Unavailable))
            }
            Err(error) => Err(self.deletion_failed(head, error)),
        }
    }

    /// The host said what the hide of a Space did: a hidden Space is gone,
    /// and the deletion goes on with the next step.
    fn user_space_hidden(
        &mut self,
        head: &mut Head,
        attempt: local::Attempt,
        result: Option<EffectResult>,
    ) -> Next {
        let space = attempt.request().local.clone();
        let outcome = match result {
            Some(EffectResult::SpaceHidden(outcome)) => outcome,
            _ => space_deletion::Outcome::Unknown,
        };
        let now = self.now();
        let finished = super::wall_date().and_then(|date| {
            self.store
                .finish_local_space_deletion(attempt, outcome, now, date)
        });
        match finished {
            Ok(known) => match known.stage {
                space_deletion::Stage::Applied => {
                    self.deletion_wrote(head, &read::SPACE_DELETION_FAMILIES);
                    self.next_deletion_step(head)
                }
                space_deletion::Stage::Refused => {
                    self.deletion_wrote(head, &read::SPACE_DELETION_FAMILIES);
                    Err(Ok(LocalProfileDeletion::NotDeleted { space: Some(space) }))
                }
                space_deletion::Stage::Unknown => Err(Ok(LocalProfileDeletion::Unresolved)),
            },
            Err(error) => Err(Err(error)),
        }
    }

    /// The host observed the Profile for its review: the Store prepares the
    /// deletion, or completes it for a Profile that is gone, or refuses it.
    fn profile_reviewed(
        &mut self,
        head: &mut Head,
        review: deletion::ReviewAttempt,
        result: Option<EffectResult>,
    ) -> Next {
        let observation = observation(observed(result), review.guid());
        let refused = blocked(&observation);
        let now = self.now();
        let wall = self.probe.wall_ms().unwrap_or_else(crate::wall_ms).max(0);
        match self
            .store
            .finish_profile_deletion_review_at(review, observation, now, wall)
        {
            Ok(known) if known.stage == Stage::Prepared => {
                self.deletion_wrote(head, &Family::ALL);
                self.resume_profile(head, &known)
            }
            Ok(known) => {
                self.deletion_wrote(head, &Family::ALL);
                Err(recorded(&known))
            }
            Err(data::Error::RecoveryRequired) if refused.is_some() => {
                Err(Ok(refused.unwrap_or(LocalProfileDeletion::Unavailable)))
            }
            Err(error) => Err(self.deletion_failed(head, error)),
        }
    }

    /// The host observed the prepared Profile again: the Store records the
    /// one dispatch, or completes the deletion of a Profile that is gone.
    /// A refused check leaves the deletion prepared.
    fn profile_checked(
        &mut self,
        head: &mut Head,
        check: deletion::CheckAttempt,
        result: Option<EffectResult>,
    ) -> Next {
        let observation = observation(observed(result), &check.request().guid);
        let now = self.now();
        if let Observation::Absent { .. } = observation {
            let wall = self.probe.wall_ms().unwrap_or_else(crate::wall_ms).max(0);
            let finished = self.store.finish_profile_deletion_absence(
                deletion::Work::Observe(check),
                observation,
                now,
                wall,
            );
            return match finished {
                Ok(known) => {
                    self.deletion_wrote(head, &Family::ALL);
                    Err(recorded(&known))
                }
                Err(error) => Err(Err(error)),
            };
        }
        let refused = blocked(&observation);
        match self
            .store
            .finish_profile_deletion_check(check, observation, now)
        {
            Ok(attempt) => {
                // The record of the dispatch is durable before the host is
                // asked to act.
                self.deletion_wrote(head, &[Family::Profiles]);
                let effect = delete(&attempt);
                Ok((Step::ProfileDelete(attempt), effect))
            }
            Err(data::Error::RecoveryRequired) => {
                Err(Ok(refused.unwrap_or(LocalProfileDeletion::Unavailable)))
            }
            Err(error) => Err(Err(error)),
        }
    }

    /// The host said what the deletion of the native Profile did.
    fn user_profile_deleted(
        &mut self,
        head: &mut Head,
        attempt: deletion::NativeAttempt,
        result: Option<EffectResult>,
    ) -> Ended {
        let result = match result {
            Some(EffectResult::ProfileDeleted(result)) => result,
            _ => NativeResult::Unknown,
        };
        let now = self.now();
        let wall = self.probe.wall_ms().unwrap_or_else(crate::wall_ms).max(0);
        let finished = self
            .store
            .finish_profile_deletion_at(attempt, result, now, wall);
        match finished {
            Ok(known) => {
                if known.stage != Stage::Unknown {
                    self.deletion_wrote(head, &Family::ALL);
                }
                recorded(&known)
            }
            Err(error) => Err(error),
        }
    }

    /// Answers the works that waited for a deletion that ended.
    fn deletion_ended(&mut self, head: Head, ended: Ended) {
        if head.wrote {
            self.local_edit();
        }
        let shared = ended.as_ref().ok().cloned();
        if let Some(ticket) = head.ticket {
            self.mount.completed(ticket, completion(ended));
        }
        for ticket in head.joined {
            let answer = match &shared {
                Some(answer) => Completion::LocalProfileDeletion(answer.clone()),
                None => Completion::LocalProfileDeletion(LocalProfileDeletion::Unresolved),
            };
            self.mount.completed(ticket, answer);
        }
    }

    /// The mount closes: the works that wait end. A deletion that wrote, or
    /// whose step holds a record, is open in the store, and the same
    /// operation takes it forward after a new mount.
    pub(super) fn abandon_deletions(&mut self) {
        if let Some(drive) = self.deletions.drive.take() {
            let open = drive.step.holds() || drive.head.wrote;
            let tickets = drive.head.ticket.into_iter().chain(drive.head.joined);
            for ticket in tickets {
                let completion = if open {
                    Completion::LocalProfileDeletion(LocalProfileDeletion::Unresolved)
                } else {
                    Completion::Cancelled
                };
                self.mount.completed(ticket, completion);
            }
        }
        for request in std::mem::take(&mut self.deletions.queued) {
            self.mount.completed(request.ticket, Completion::Cancelled);
        }
    }
}
