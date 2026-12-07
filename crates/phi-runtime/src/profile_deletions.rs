//! The deletions of native Profiles in a round, driven on the account
//! worker. A pull can leave for the host a Profile of this device that
//! another device deleted. After the Space hides a round asks the host what
//! the deletions of earlier rounds did that never had an answer, and then
//! has it observe each such Profile; the Store decides whether the Profile
//! is deleted, deferred or kept, and the host deletes it.
//!
//! The step comes after the Space hides, because a Space of the Profile that
//! is still live keeps the Profile and the hides take the deleted Spaces out
//! of that count, and before the renames, so that no Profile is renamed that
//! is about to go (the pending renames leave out a Profile that the account
//! deleted).
//!
//! A Profile that is absent on this device (the store followed a native list
//! without it) is not observed: the Store completes its deletion at once,
//! without a host effect (M5 slice K3, the coordinator's decision Q5), when
//! its Spaces were deleted before; one that still owns a Space here waits.
//!
//! The Store owns every decision: what the host's observation means (an
//! import defers the deletion, the default Profile and a Profile with live
//! Spaces are kept, a Profile that is absent is done at once), whether a
//! Profile that the host did not delete three times is kept, and what an
//! answer means. Its record of a deletion says before the host is asked that
//! the deletion may have run, so a deletion without an answer is asked about
//! again as a lookup by a later round. Like every effect of a round, an
//! observation and a deletion have the round's deadline, and the round has
//! one effect in flight.
use super::{Flight, Session};
use crate::{Effect, ProfileObservation};
use phi_core::{
    ids::{OperationId, ProfileUuid},
    keys::DevicePrivateKey,
};
use phi_store::data::profile_deletion::{
    self, NativeBlockers, NativeResult, Observation, Work, remote,
};

/// How many deletions that a pull left one round asks the host for. What is
/// left waits for the next round.
const DELETIONS_PER_ROUND: usize = 25;

/// One deletion that a pull left for the host.
pub(super) enum Deletion {
    /// A deletion whose dispatch has no answer: the host is asked what it
    /// did.
    Lookup(OperationId),
    /// A Profile of this device that another device deleted.
    Review(ProfileUuid),
}

impl Session<'_, '_, '_> {
    /// What the pull left for the host about Profiles that the account
    /// deleted: the deletions without an answer are asked about first, then
    /// each such Profile is observed and, when the Store decides so,
    /// deleted. The renames follow.
    pub(super) fn delete_profiles(&mut self, key: &DevicePrivateKey) {
        let deletions = self
            .store
            .pending_sync_profile_deletions(self.token)
            .map(|pending| {
                pending
                    .unanswered
                    .into_iter()
                    .map(Deletion::Lookup)
                    .chain(pending.profiles.into_iter().map(Deletion::Review))
                    .take(DELETIONS_PER_ROUND)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(rounds) = self.rounds() {
            rounds.deletions = deletions;
        }
        self.next_deletion(key);
    }

    /// Asks the host for the next deletion that the pull left, or goes on
    /// to the renames when none is left. A deletion that the Store does not
    /// admit now is left for a later round.
    fn next_deletion(&mut self, key: &DevicePrivateKey) {
        loop {
            let Some(deletion) = self
                .rounds()
                .and_then(|rounds| rounds.deletions.pop_front())
            else {
                return self.rename_profiles(key);
            };
            let Some(handle) = self.round() else {
                return;
            };
            let now = self.now();
            match deletion {
                Deletion::Lookup(operation) => {
                    if let Ok(Work::Lookup(attempt)) = self
                        .store
                        .issue_profile_deletion(self.token, operation, now)
                    {
                        return self.ask_deletion(attempt);
                    }
                }
                Deletion::Review(profile) => {
                    let mut operation = [0; 16];
                    if getrandom::fill(&mut operation).is_err() {
                        continue;
                    }
                    let begun = self.store.begin_sync_profile_deletion(
                        self.token,
                        &handle,
                        OperationId::from_bytes(operation),
                        profile,
                        now,
                    );
                    // A Profile that is absent on this device has no native
                    // Profile to observe or delete: the Store completes its
                    // deletion at once, without a host effect (M5 slice K3,
                    // the coordinator's decision Q5), and the round goes on.
                    if let Ok(review) = &begun
                        && review.absent()
                    {
                        let Ok(review) = begun else { continue };
                        let wall = self.probe.wall_ms().unwrap_or_else(crate::wall_ms);
                        let _ = self.store.finish_sync_profile_deletion_followed(
                            review,
                            now,
                            wall.max(0),
                        );
                        self.announce_round();
                        continue;
                    }
                    if let Ok(review) = begun {
                        let profile = review.local().clone();
                        return self.ask_round(
                            Effect::ObserveProfile { profile },
                            Flight::ProfileReview(review),
                        );
                    }
                }
            }
        }
    }

    /// Asks the host to delete the native Profile of this attempt, or what
    /// an earlier deletion of its operation did.
    fn ask_deletion(&mut self, attempt: profile_deletion::NativeAttempt) {
        let request = attempt.request();
        let effect = Effect::DeleteProfile {
            operation: request.operation,
            profile: request.local.clone(),
            incarnation: request.incarnation,
            lookup: attempt.is_lookup(),
        };
        self.ask_round(effect, Flight::ProfileDelete(attempt));
    }

    /// The host observed a Profile that the account deleted: the Store
    /// decides, and the host is asked to delete the Profile, or the round
    /// goes on. What the decision wrote is announced first.
    pub(super) fn profile_observed(
        &mut self,
        review: remote::Review,
        observation: ProfileObservation,
        received_ms: i64,
        key: &DevicePrivateKey,
    ) {
        self.round_answered();
        let observation = match observation {
            ProfileObservation::Present {
                profile,
                incarnation,
                importing,
                // The round reads the agent Spaces from the store's rows,
                // not from the host (ABI 1.45 adds the field for the user's
                // deletion only).
                agent: _,
            } => Observation::Present {
                local: profile,
                incarnation,
                // The Store reads the Agent Spaces from its own rows.
                blockers: NativeBlockers {
                    importing,
                    ..NativeBlockers::default()
                },
            },
            ProfileObservation::Absent {
                profile,
                incarnation,
            } => Observation::Absent {
                local: profile,
                guid: review.guid().to_owned(),
                incarnation,
            },
            ProfileObservation::Unavailable => Observation::Unavailable,
        };
        let now = self.now();
        let decided = self.store.finish_sync_profile_deletion_review(
            review,
            observation,
            now,
            received_ms.max(0),
        );
        self.announce_round();
        match decided {
            Ok(remote::Work::Delete(attempt)) => self.ask_deletion(attempt),
            // Done, deferred or kept: nothing more is asked of the host. A
            // review that the Store refuses waits for a later round.
            _ => self.next_deletion(key),
        }
    }

    /// The host answered a deletion. A deletion that ran removes the Profile
    /// and what it owned, and the round announces it before it asks for
    /// anything else.
    pub(super) fn profile_deleted(
        &mut self,
        attempt: profile_deletion::NativeAttempt,
        result: NativeResult,
        received_ms: i64,
        key: &DevicePrivateKey,
    ) {
        self.round_answered();
        let now = self.now();
        // An answer that the Store does not take leaves its record as it
        // was: a deletion without an answer is asked about by a later round.
        let _ = self
            .store
            .finish_profile_deletion_at(attempt, result, now, received_ms.max(0));
        self.announce_round();
        self.next_deletion(key);
    }
}
