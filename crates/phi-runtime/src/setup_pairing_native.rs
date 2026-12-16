//! The native Profiles that a pairing makes on this device: one for each
//! Profile of the account that the user chose to have here and that no
//! Profile of the device stands for.
//!
//! The Store owns the creation: it chooses the name from the candidates that
//! the host does not refuse, records the one dispatch before the host is
//! asked, and takes only the host's exact answer for that creation as proof.
//! This module carries its steps to the host and the answers back.
//!
//! A creation changes the host's Profile list, which the user's confirmation
//! was made for. So a round first reads every key and chooses every name
//! against the confirmed list, then makes the Profiles one after the other,
//! and after the last one the account is read and reviewed again, once, with
//! each new Profile adopting the Profile of the account that it was made for.
//! A reading of the account is one request for each of its Profiles: a round
//! for each creation made the requests grow with the square of the Profiles.
//! The Store wants a fresh answer of the host for every Profile that the
//! pairing made before it prepares the keys again. A creation whose answer
//! never came is asked about before anything else, because the host's list
//! can hold a Profile that the Store has no proof of.
//!
//! A pairing that is cancelled leaves its creations behind: one without an
//! answer is still asked about, and a Profile that it made is a Profile of
//! the device like another, which a new pairing can use when the host
//! proves it.
use super::super::{Session, Step as SetupStep};
use super::{Asked, Children, Run, Step};
use crate::{Completion, Effect, Pairing, PairingReview, ProfileCreation, ProfileNames, Ticket};
use phi_core::{
    ids::{EffectId, LocalProfileId, OperationId, ProfileUuid},
    keys::DevicePrivateKey,
};
use phi_store::data::{
    self,
    pairing::native_profiles::{self, Stage},
    pairing_preview, pairing_review,
    registration::DeviceAuthorization,
};

/// Where a work goes on when the host said what became of a creation.
pub(in super::super) enum Then {
    /// The work begins: creations of an earlier work had no answer.
    Begin {
        asked: Asked,
        key: DevicePrivateKey,
        proof: DeviceAuthorization,
        domain: OperationId,
        rest: Vec<EffectId>,
    },
    /// The Profiles that pairings made and that this confirmation uses are
    /// proven, before the keys are prepared or the pairing is completed.
    Prove {
        run: Run,
        next: Box<Proven>,
        rest: Vec<EffectId>,
    },
    /// A creation that had no answer is settled during a round.
    Settle { run: Run },
    /// The Profiles of the round are made, one after the other.
    Create { run: Run, rest: Vec<EffectId> },
}
/// What follows the proof of the Profiles that pairings made.
pub(in super::super) enum Proven {
    /// The keys of the pairing are prepared under this confirmation.
    Prepare {
        operation: OperationId,
        confirmation: pairing_review::Confirmation,
    },
    /// Every key is read: the pairing is completed.
    Complete(Children),
}

impl Then {
    pub(super) fn confirming(&self) -> bool {
        match self {
            Self::Begin { asked, .. } => matches!(asked, Asked::Confirm(_)),
            Self::Prove { .. } | Self::Settle { .. } | Self::Create { .. } => true,
        }
    }

    /// The reading of the account that the work holds.
    pub(super) fn preview(&self) -> Option<&pairing_preview::Handle> {
        match self {
            Self::Begin { .. } => None,
            Self::Prove { run, .. } | Self::Settle { run } | Self::Create { run, .. } => {
                Some(&run.preview)
            }
        }
    }
}

impl Session<'_, '_, '_> {
    /// The Profiles that the staged pairing made on this device, each with
    /// the Profile of the account that it was made for. A pairing that was
    /// cancelled binds no Profile.
    pub(super) fn created_profiles(
        &self,
    ) -> Result<Vec<(ProfileUuid, LocalProfileId)>, data::Error> {
        let Some(parent) = self.store.current_pairing(self.token)? else {
            return Ok(Vec::new());
        };
        let mut made = Vec::new();
        for ordinal in 0..parent.profiles.len() {
            let Some(effect) = parent
                .profile_step(ordinal)
                .and_then(|step| step.native_effect)
            else {
                continue;
            };
            if let Some(effect) = self.store.inspect_pairing_profile(self.token, effect)?
                && effect.stage == Stage::Created
                && let Some(local) = effect.local
            {
                made.push((effect.remote, local));
            }
        }
        Ok(made)
    }

    /// Begins a work of the pairing. A creation of an earlier work that has
    /// no answer is asked about first.
    pub(super) fn settle_creations(
        &mut self,
        ticket: Ticket,
        asked: Asked,
        key: DevicePrivateKey,
        proof: DeviceAuthorization,
        domain: OperationId,
    ) {
        // Also the creations of a pairing that was cancelled.
        let pending = self.store.open_pairing_profiles(self.token).map(|open| {
            open.into_iter()
                .rev()
                .filter(|effect| effect.stage == Stage::Pending)
                .map(|effect| effect.effect)
                .collect()
        });
        match pending {
            Ok(rest) => self.settle_next(ticket, asked, key, proof, domain, rest),
            Err(error) => {
                self.drop_pairing(None);
                self.setup_failed(ticket, error);
            }
        }
    }

    fn settle_next(
        &mut self,
        ticket: Ticket,
        asked: Asked,
        key: DevicePrivateKey,
        proof: DeviceAuthorization,
        domain: OperationId,
        mut rest: Vec<EffectId>,
    ) {
        match rest.pop() {
            Some(effect) => self.look_up(
                ticket,
                effect,
                Then::Begin {
                    asked,
                    key,
                    proof,
                    domain,
                    rest,
                },
            ),
            None => self.begin_work(ticket, asked, key, proof, domain),
        }
    }

    /// Every Profile that a pairing made, and that is in the host's list
    /// which this confirmation was made for, is proven by a fresh answer of
    /// the host, twice in a round: when the confirmation stands, before the
    /// keys are prepared, and when every key is read, before the pairing is
    /// completed. A read of a key retires the proof, so the first one does
    /// not serve the second time. The Profile can be one that a cancelled
    /// pairing made.
    pub(super) fn prove_creations(&mut self, ticket: Ticket, run: Run, next: Proven) {
        let made = self.store.open_pairing_profiles(self.token).map(|open| {
            open.into_iter()
                .rev()
                .filter(|effect| {
                    effect.stage == Stage::Created
                        && effect
                            .local
                            .as_ref()
                            .is_some_and(|local| run.natives.contains(local))
                })
                .map(|effect| effect.effect)
                .collect()
        });
        match made {
            Ok(rest) => self.prove_next(ticket, run, next, rest),
            Err(error) => self.pairing_failed(ticket, &run, error),
        }
    }

    fn prove_next(&mut self, ticket: Ticket, run: Run, next: Proven, mut rest: Vec<EffectId>) {
        if let Some(effect) = rest.pop() {
            return self.look_up(
                ticket,
                effect,
                Then::Prove {
                    run,
                    next: Box::new(next),
                    rest,
                },
            );
        }
        match next {
            Proven::Prepare {
                operation,
                confirmation,
            } => self.prepare_keys(ticket, run, operation, &confirmation),
            Proven::Complete(children) => self.complete(ticket, run, &children),
        }
    }

    /// Asks the host what became of a creation. Nothing is made.
    fn look_up(&mut self, ticket: Ticket, effect: EffectId, then: Then) {
        match self.store.issue_pairing_profile_lookup(self.token, effect) {
            Ok(attempt) => self.ask_native(ticket, attempt, then),
            Err(error) => self.native_failed(ticket, &then, error),
        }
    }

    fn ask_native(&mut self, ticket: Ticket, attempt: native_profiles::Attempt, then: Then) {
        let request = attempt.request();
        let effect = Effect::CreateProfile {
            creation: request.effect,
            name: request.display_name.clone(),
            lookup: attempt.is_lookup(),
        };
        self.setup_wait(
            ticket,
            effect,
            SetupStep::from(Step::Native { attempt, then }),
        );
    }

    /// The key of a Profile of the account that the user chose to have on
    /// this device was read: the name of its native Profile is chosen, unless
    /// an earlier round did. It is made after the last key is read.
    pub(super) fn native_child(
        &mut self,
        ticket: Ticket,
        run: Run,
        mut children: Children,
        effect: EffectId,
    ) {
        let stage = match self.store.inspect_pairing_profile(self.token, effect) {
            Ok(found) => found.map(|effect| effect.stage),
            Err(error) => return self.pairing_failed(ticket, &run, error),
        };
        match stage {
            None => {
                let fallback = run
                    .choices
                    .as_ref()
                    .map(|choices| choices.new_profile_name.clone())
                    .unwrap_or_default();
                match self.store.issue_pairing_profile_names(
                    self.token,
                    children.parent.operation,
                    children.ordinal,
                    &fallback,
                ) {
                    Ok(attempt) => {
                        let effect = Effect::CheckProfileNames {
                            candidates: attempt.candidates().to_vec(),
                            reserved: attempt.reserved_names().to_vec(),
                            excluding: None,
                        };
                        self.setup_wait(
                            ticket,
                            effect,
                            SetupStep::from(Step::Names {
                                attempt,
                                run,
                                children,
                            }),
                        );
                    }
                    Err(error) => self.pairing_failed(ticket, &run, error),
                }
            }
            Some(Stage::Prepared) => {
                children.natives.push(effect);
                self.child_done(ticket, run, children);
            }
            Some(Stage::Pending) => self.look_up(ticket, effect, Then::Settle { run }),
            Some(Stage::Created) => self.child_done(ticket, run, children),
            Some(Stage::NotCreated) => {
                self.confirmation_ended(ticket, &run, Pairing::ProfileNotCreated);
            }
        }
    }

    /// The host said which names it would refuse: the Store chooses the
    /// name. Its list is the confirmed one, because no Profile of the round
    /// is made before the last name is chosen.
    pub(super) fn names_answered(
        &mut self,
        ticket: Ticket,
        attempt: native_profiles::NamesAttempt,
        run: Run,
        mut children: Children,
        names: Option<ProfileNames>,
    ) {
        let Some(names) = names else {
            return self.confirmation_ended(ticket, &run, Pairing::ProfilesUnavailable);
        };
        // A refused name that is no candidate changes nothing.
        let unavailable = attempt
            .candidates()
            .iter()
            .map(|candidate| names.refused.contains(candidate))
            .collect();
        let native = names
            .native
            .into_iter()
            .map(|profile| pairing_review::NativeProfile {
                id: profile.id,
                name: profile.name,
                device_only: profile.device_only,
            })
            .collect();
        let prepared = self.store.finish_pairing_profile_names(
            attempt,
            native_profiles::Names {
                native,
                unavailable,
            },
        );
        self.announce_setup();
        match prepared {
            Ok(effect) => {
                children.natives.push(effect.effect);
                self.child_done(ticket, run, children);
            }
            // The host's list is not the one that the user confirmed.
            Err(data::Error::PairingReview(pairing_review::Refusal::InventoryMismatch)) => {
                self.confirmation_ended(ticket, &run, Pairing::ChoicesRequired);
            }
            Err(error) => self.pairing_failed(ticket, &run, error),
        }
    }

    /// Makes the next Profile of the round: records the one dispatch of its
    /// creation, and asks the host to make it. After the last one the host's
    /// list holds more than the one that the user confirmed: the account is
    /// read and reviewed again. `rest` is in reverse order.
    pub(super) fn create_natives(&mut self, ticket: Ticket, run: Run, mut rest: Vec<EffectId>) {
        let Some(effect) = rest.pop() else {
            return self.recheck(ticket, run);
        };
        let issued = self.store.issue_pairing_profile_create(self.token, effect);
        self.announce_setup();
        match issued {
            Ok(attempt) => self.ask_native(ticket, attempt, Then::Create { run, rest }),
            Err(error) => self.pairing_failed(ticket, &run, error),
        }
    }

    /// The host said what became of a creation.
    pub(super) fn native_answered(
        &mut self,
        ticket: Ticket,
        attempt: native_profiles::Attempt,
        then: Then,
        creation: ProfileCreation,
    ) {
        // An answer that settles nothing leaves the record as it was, also
        // when the record says that the Profile was made: it is no proof.
        let unresolved = matches!(
            creation,
            ProfileCreation::Unresolved | ProfileCreation::Gone { .. }
        );
        let outcome = match creation {
            ProfileCreation::Created { local, incarnation } => {
                native_profiles::Outcome::CreatedIncarnation { local, incarnation }
            }
            ProfileCreation::NotCreated => native_profiles::Outcome::NotCreated,
            // A Profile of a pairing that was made and is gone settles
            // nothing: its record is no proof of a Profile, and no ground to
            // make another.
            ProfileCreation::Unresolved | ProfileCreation::Gone { .. } => {
                native_profiles::Outcome::Unresolved
            }
        };
        let finished = self.store.finish_pairing_profile_effect(attempt, outcome);
        self.announce_setup();
        let stage = match finished {
            Ok(effect) => effect.stage,
            Err(error) => return self.native_failed(ticket, &then, error),
        };
        match stage {
            _ if unresolved => self.native_ended(
                ticket,
                &then,
                PairingReview::ProfileUnresolved,
                Pairing::ProfileUnresolved,
            ),
            Stage::Created => match then {
                Then::Begin {
                    asked,
                    key,
                    proof,
                    domain,
                    rest,
                } => self.settle_next(ticket, asked, key, proof, domain, rest),
                Then::Prove { run, next, rest } => self.prove_next(ticket, run, *next, rest),
                // The answer to a lookup does not continue the Store's
                // permission to create: the account is read and reviewed
                // again first.
                Then::Settle { run } => self.recheck(ticket, run),
                Then::Create { run, rest } => self.create_natives(ticket, run, rest),
            },
            Stage::NotCreated => self.native_ended(
                ticket,
                &then,
                PairingReview::ProfileNotCreated,
                Pairing::ProfileNotCreated,
            ),
            Stage::Prepared | Stage::Pending => {
                self.native_failed(ticket, &then, data::Error::InvalidData);
            }
        }
    }

    /// Ends a work at a creation with an answer that both works have.
    fn native_ended(
        &mut self,
        ticket: Ticket,
        then: &Then,
        review: PairingReview,
        pairing: Pairing,
    ) {
        self.drop_pairing(then.preview());
        let completion = if then.confirming() {
            Completion::Pairing(pairing)
        } else {
            Completion::PairingReview(review)
        };
        self.mount.completed(ticket, completion);
    }

    fn native_failed(&mut self, ticket: Ticket, then: &Then, error: data::Error) {
        self.drop_pairing(then.preview());
        self.setup_failed(ticket, error);
    }
}
