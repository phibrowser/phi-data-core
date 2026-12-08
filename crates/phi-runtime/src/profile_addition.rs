//! A new Profile of this device: a native Profile that the host makes, and
//! the store's row of it. Every new Profile is made this way, so that the
//! store knows it from the start.
//!
//! The Store's creation owns every durable decision: whether a Profile may
//! be made now, which record precedes the one dispatch, and what counts as
//! proof that the Profile exists. This module carries its steps to the host
//! and the answers back: whether the host's creation takes the name, the
//! creation itself or the question what became of it, and the host's
//! Profile list, with which the row is written under the name that the
//! Profile has.
//!
//! One creation makes one Profile at most. The same operation again answers
//! from the store's record, or asks the host what became of a dispatch
//! whose answer never came; it never dispatches a second time. A Profile
//! that exists is proven by the host afresh in every mount before its row
//! is written.
//!
//! The Profile is no Profile of the account yet: its registration belongs
//! to the Profile maintenance.
use super::{Session, Waiting};
use crate::{
    Completion, Effect, EffectResult, PendingProfileAddition, PendingProfileAdditions,
    ProfileAddition, ProfileCreation, ProfileNames, Ticket,
};
use phi_core::{
    commands::NativeProfileName,
    ids::{EffectId, LocalProfileId, OperationId, StoreId},
};
use phi_store::data::{
    self, pairing_review,
    profile_creation::{self as creation, Stage},
    read::Family,
};

/// The step of a creation that waits for the host.
pub(super) enum Step {
    /// Nothing is written yet: the host says whether its creation takes the
    /// name.
    Check(creation::Check),
    /// The store holds the record of the one dispatch, or asks what became
    /// of it.
    Dispatch(creation::Attempt),
    /// The host proved the Profile: it lists its Profiles, and the row is
    /// written.
    Observe {
        completion: creation::Completion,
        local: LocalProfileId,
        incarnation: [u8; 32],
    },
}
impl Step {
    /// How the step ends when the mount closes before the host answered.
    pub(super) fn closing(&self) -> Completion {
        match self {
            // Nothing was written.
            Self::Check(_) => Completion::Cancelled,
            // The creation stays open in the store.
            Self::Dispatch(_) | Self::Observe { .. } => {
                Completion::ProfileAddition(ProfileAddition::Unresolved)
            }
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

/// What a record of the store says to the host that asks about its
/// creation again, when the record needs no further step.
fn recorded(known: creation::Operation) -> Option<ProfileAddition> {
    match known.stage {
        Stage::Completed => Some(ProfileAddition::Added {
            local: known.local?,
            name: known.actual_name?,
        }),
        Stage::NotCreated => Some(ProfileAddition::NotCreated),
        Stage::Gone => Some(ProfileAddition::Gone),
        Stage::Prepared | Stage::Unknown | Stage::Created => None,
    }
}

impl Session<'_, '_, '_> {
    fn added(&mut self, ticket: Ticket, answer: ProfileAddition) {
        self.mount
            .completed(ticket, Completion::ProfileAddition(answer));
        // A new Profile has no Profile of the account yet: the Profile
        // maintenance of a ready startup registers it without waiting for a
        // round.
        self.pump_unlock();
    }

    /// Ends a creation at an error of the Store. The Store's refusals that a
    /// host can act on have an answer of their own.
    fn addition_failed(&mut self, ticket: Ticket, error: data::Error) {
        let answer = match error {
            data::Error::OperationIdConflict => ProfileAddition::OperationReused,
            // A pairing is in progress, or a cleanup is.
            data::Error::Busy | data::Error::RecoveryRequired => ProfileAddition::NotNow,
            error => return self.mount.completed(ticket, Completion::Failed(error)),
        };
        self.added(ticket, answer);
    }

    /// A step of the creation advanced the view. It changed no family
    /// before the row is written, but a host must know the revision that
    /// its next command is checked against.
    fn announce_addition(&mut self) {
        self.announce(&[Family::Profiles]);
    }

    fn wait_addition(&mut self, ticket: Ticket, step: Step, effect: Effect) {
        self.wait(Waiting::Profile { ticket, step }, effect);
    }

    /// Makes a new Profile, or says what became of the creation that the
    /// operation names.
    pub(super) fn add_profile(
        &mut self,
        ticket: Ticket,
        operation: OperationId,
        store: StoreId,
        name: String,
    ) {
        if store != self.token.store() {
            return self
                .mount
                .completed(ticket, Completion::Failed(data::Error::StaleSession));
        }
        match self
            .store
            .begin_profile_creation(self.token, operation, name)
        {
            Ok(creation::Start::Check(check)) => {
                let effect = Effect::CheckProfileNames {
                    candidates: vec![check.name().to_owned()],
                    reserved: Vec::new(),
                    excluding: None,
                };
                self.wait_addition(ticket, Step::Check(check), effect);
            }
            // The operation has a record. One that was dispatched is asked
            // about; one that the host proved in another mount is proven
            // again.
            Ok(creation::Start::Existing(known)) => match known.stage {
                Stage::Unknown | Stage::Created => {
                    match self.store.lookup_profile_creation(self.token, operation) {
                        Ok(attempt) => self.ask_addition(ticket, attempt),
                        Err(error) => self.addition_failed(ticket, error),
                    }
                }
                _ => match recorded(known) {
                    Some(answer) => self.added(ticket, answer),
                    None => self.addition_failed(ticket, data::Error::InvalidData),
                },
            },
            Err(error) => self.addition_failed(ticket, error),
        }
    }

    /// Asks the host to make the Profile, or what became of the creation.
    fn ask_addition(&mut self, ticket: Ticket, attempt: creation::Attempt) {
        let request = attempt.request();
        let effect = Effect::CreateProfile {
            creation: EffectId::from_bytes(*request.operation.as_bytes()),
            name: request.name.clone(),
            lookup: attempt.is_lookup(),
        };
        self.wait_addition(ticket, Step::Dispatch(attempt), effect);
    }

    /// Takes an answer of the host for a step of a creation.
    pub(super) fn addition_answer(&mut self, ticket: Ticket, step: Step, result: EffectResult) {
        match (step, result) {
            (Step::Check(check), EffectResult::ProfileNames(names)) => {
                self.name_checked(ticket, check, names);
            }
            (Step::Dispatch(attempt), EffectResult::ProfileCreation(creation)) => {
                self.addition_dispatched(ticket, attempt, creation);
            }
            (
                Step::Observe {
                    completion,
                    local,
                    incarnation,
                },
                EffectResult::Profiles(list),
            ) => self.addition_observed(ticket, completion, local, incarnation, list),
            // The registry admits only an answer of the effect's kind.
            _ => self
                .mount
                .completed(ticket, Completion::Failed(data::Error::InvalidData)),
        }
    }

    /// The host said whether its creation takes the name: the Store records
    /// the creation and its one dispatch, and the host is asked to make the
    /// Profile.
    fn name_checked(
        &mut self,
        ticket: Ticket,
        check: creation::Check,
        names: Option<ProfileNames>,
    ) {
        let operation = check.operation();
        let answered = names.is_some();
        let names = names.map(|names| creation::Names {
            // A refused name that is not the one asked about changes nothing.
            unavailable: names.refused.iter().any(|refused| refused == check.name()),
            native: natives(names.native),
        });
        // The Store follows the host's native list before it checks it: the
        // host learns what that moved before anything else.
        let before = answered.then(|| self.profile_marks()).flatten();
        let checked = self.store.finish_profile_creation_check(check, names);
        self.followed_natives(before, None);
        match checked {
            Ok(Some(_)) => {
                let issued = self.store.issue_profile_creation(self.token, operation);
                // The record of the dispatch is durable before the host is
                // asked to act.
                self.announce_addition();
                match issued {
                    Ok(attempt) => self.ask_addition(ticket, attempt),
                    Err(error) => self.addition_failed(ticket, error),
                }
            }
            Ok(None) if answered => self.added(ticket, ProfileAddition::NameTaken),
            Ok(None) => self.added(ticket, ProfileAddition::Unavailable),
            Err(error) => self.addition_failed(ticket, error),
        }
    }

    /// The host said what became of the creation.
    fn addition_dispatched(
        &mut self,
        ticket: Ticket,
        attempt: creation::Attempt,
        answer: ProfileCreation,
    ) {
        let operation = attempt.request().operation;
        let outcome = match answer {
            ProfileCreation::Created { local, incarnation } => {
                creation::Outcome::Created { local, incarnation }
            }
            ProfileCreation::Gone { local, incarnation } => {
                creation::Outcome::Gone { local, incarnation }
            }
            ProfileCreation::NotCreated => creation::Outcome::NotCreated,
            ProfileCreation::Unresolved => creation::Outcome::Unresolved,
        };
        let finished = self.store.finish_profile_creation(attempt, outcome);
        self.announce_addition();
        let known = match finished {
            Ok(known) => known,
            Err(error) => return self.addition_failed(ticket, error),
        };
        match known.stage {
            Stage::Created => self.observe_addition(ticket, operation),
            Stage::Unknown => self.added(ticket, ProfileAddition::Unresolved),
            _ => match recorded(known) {
                Some(answer) => self.added(ticket, answer),
                None => self.addition_failed(ticket, data::Error::InvalidData),
            },
        }
    }

    /// The Profile is proven: the host lists its Profiles.
    fn observe_addition(&mut self, ticket: Ticket, operation: OperationId) {
        match self.store.observe_profile_creation(self.token, operation) {
            Ok(completion) => {
                let known = completion.operation();
                match (known.local.clone(), known.incarnation) {
                    (Some(local), Some(incarnation)) => self.wait_addition(
                        ticket,
                        Step::Observe {
                            completion,
                            local,
                            incarnation,
                        },
                        Effect::ObserveProfiles,
                    ),
                    _ => self.addition_failed(ticket, data::Error::InvalidData),
                }
            }
            // The record says that the Profile was made, and the host's
            // answer of this mount was no proof of it.
            Err(data::Error::RecoveryRequired) => self.added(ticket, ProfileAddition::Unresolved),
            Err(error) => self.addition_failed(ticket, error),
        }
    }

    /// The host listed its Profiles: the row is written under the name that
    /// the Profile has.
    fn addition_observed(
        &mut self,
        ticket: Ticket,
        completion: creation::Completion,
        local: LocalProfileId,
        incarnation: [u8; 32],
        list: Option<Vec<NativeProfileName>>,
    ) {
        let Some(list) = list else {
            return self.added(ticket, ProfileAddition::Unresolved);
        };
        // The Store follows the list before it writes the row: what that
        // moved besides the new row is announced with the Spaces.
        let before = self.profile_marks();
        let completed = self.store.complete_profile_creation(
            completion,
            creation::Observation {
                local: local.clone(),
                incarnation,
                native: natives(list),
            },
        );
        self.followed_natives(before, Some(&local));
        self.announce_addition();
        match completed.map(recorded) {
            Ok(Some(answer)) => self.added(ticket, answer),
            Ok(None) => self.addition_failed(ticket, data::Error::InvalidData),
            // The list does not hold the Profile, or the store changed
            // while the host listed. The creation stays open.
            Err(data::Error::StaleSession) => self.added(ticket, ProfileAddition::Unresolved),
            Err(error) => self.addition_failed(ticket, error),
        }
    }

    /// The creations that are not finished, for a host that starts again.
    pub(super) fn pending_profile_additions(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self
                .mount
                .completed(ticket, Completion::Failed(data::Error::StaleSession));
        }
        let completion = match self.store.pending_profile_creations(self.token, None) {
            Ok(pending) => Completion::PendingProfileAdditions(PendingProfileAdditions {
                more: pending.next.is_some(),
                additions: pending
                    .operations
                    .into_iter()
                    .map(|known| PendingProfileAddition {
                        operation: known.request.operation,
                        name: known.request.name,
                    })
                    .collect(),
            }),
            Err(error) => Completion::Failed(error),
        };
        self.mount.completed(ticket, completion);
    }
}
