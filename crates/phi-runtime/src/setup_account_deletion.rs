//! The deletion of this device's data of an account that was deleted at the
//! service (ABI 1.50), driven on the account worker as a step of the setup.
//!
//! The host's account deletion purges the account at the service and binds
//! it to the signed-in subject; the core asks the service nothing and takes
//! no evidence of it (reset-flows.md, PHI-1798: booking and subject binding
//! stay with the host). The Store's kind-37 journal (accepted in M4) owns
//! every durable decision: the seal, which withdraws sync, keys, enrollment,
//! cleanup and rotation for good and fixes the manifest of the account's
//! device-key items; the dispatch of their removal, journaled before the
//! host acts; and the terminal record that every listed item is absent.
//! This module carries those steps to the host and the answers back, and
//! then asks the host once to remove the account's data root.
//!
//! Who removes what, in order: the Store seals its own store; the host
//! removes the account's device-key items from its secret storage, and a
//! lookup after the removal proves their absence; the Store records it; the
//! host accepts the removal of the data root (a closed allowlist, no path);
//! the work answers `Deleted`; the host closes the mount and removes the
//! root, this store with it. The core deletes no file. Each step is
//! journaled before its effect leaves, and every resume starts from the
//! journal and a fresh lookup, so an interruption between any two steps is
//! finished by the same work in a later mount. No secret crosses: the
//! effects name a reference and rotation references, never a key.
use super::{Session, Step as SetupStep};
use crate::{
    AccountDataDeletion, AccountDataItem, Answer, Completion, DeviceKeyRemovalState,
    DeviceKeyRemovalStep, Effect, EffectResult, Ticket,
};
use phi_core::ids::{OperationId, StoreId};
use phi_store::data::{
    self,
    account_deletion::{AccountDeletion, Phase, RemovalAttempt, RemovalResult},
};

pub(super) enum Step {
    /// A lookup or a removal of the account's device-key items, under the
    /// Store's journaled attempt. `removed`: the removal of this work ran.
    Keys {
        attempt: RemovalAttempt,
        step: DeviceKeyRemovalStep,
        removed: bool,
    },
    /// The host's removal of the account's data root.
    DataRoot { reference: String },
}

impl Step {
    /// How the step ends when the mount closes before the host answered:
    /// the deletion stays journaled and the same work resumes it.
    pub(super) fn closing(&self) -> Completion {
        Completion::AccountDataDeletion(AccountDataDeletion::Pending)
    }
}

fn new_operation() -> Result<OperationId, data::Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id)
        .map_err(|_| data::Error::Key(phi_core::keys::Error::RandomUnavailable))?;
    Ok(OperationId::from_bytes(id))
}

/// Whether the host's answer proves every item of the attempt absent.
fn all_absent(attempt: &RemovalAttempt, state: &DeviceKeyRemovalState) -> bool {
    let keys = &attempt.deletion().keys;
    state.reference == keys.reference
        && state.account_item_absent
        && keys
            .rotation_references
            .iter()
            .all(|reference| state.absent_references.contains(reference))
}

impl Session<'_, '_, '_> {
    fn account_data_deleted(&mut self, ticket: Ticket, answer: AccountDataDeletion) {
        self.report_sync();
        self.mount
            .completed(ticket, Completion::AccountDataDeletion(answer));
    }

    /// Begins or resumes the deletion of the account's data.
    pub(in super::super) fn delete_account_data(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.account_data_deleted(ticket, AccountDataDeletion::Busy);
        }
        let deletion = match self.store.inspect_account_deletion(self.token) {
            Ok(Some(deletion)) => deletion,
            Ok(None) => {
                // Nothing of the account's enrollment runs from here on: no
                // round, no stream, no passphrase, no pairing. The seal
                // retires the Store's permissions itself.
                self.stop_unlock_for_cleanup();
                self.drop_pairing(None);
                self.setup.enrolled = None;
                let sealed = new_operation()
                    .and_then(|operation| self.store.seal_account_deletion(self.token, operation));
                match sealed {
                    Ok(deletion) => {
                        self.announce_revision();
                        deletion
                    }
                    Err(error) => return self.setup_failed(ticket, error),
                }
            }
            Err(error) => return self.setup_failed(ticket, error),
        };
        self.advance_account_deletion(ticket, &deletion);
    }

    /// Takes the next step from where the journal stands.
    fn advance_account_deletion(&mut self, ticket: Ticket, deletion: &AccountDeletion) {
        match deletion.phase {
            Phase::Sealed | Phase::RemovalUncertain => {
                match self
                    .store
                    .issue_account_key_removal(self.token, deletion.operation)
                {
                    // The dispatch is journaled; the first look is a lookup.
                    Ok(attempt) => {
                        self.announce_revision();
                        self.ask_account_keys(ticket, attempt, DeviceKeyRemovalStep::Lookup, false);
                    }
                    Err(error) => self.setup_failed(ticket, error),
                }
            }
            Phase::KeysRemoved => {
                let reference = deletion.keys.reference.clone();
                let effect = Effect::RemoveAccountData {
                    reference: reference.clone(),
                    // The whole allowlist and nothing else: no path.
                    items: AccountDataItem::ALL.to_vec(),
                };
                self.setup_wait(
                    ticket,
                    effect,
                    SetupStep::from(Step::DataRoot { reference }),
                );
            }
        }
    }

    fn ask_account_keys(
        &mut self,
        ticket: Ticket,
        attempt: RemovalAttempt,
        step: DeviceKeyRemovalStep,
        removed: bool,
    ) {
        let keys = &attempt.deletion().keys;
        let effect = Effect::DeviceKeyRemoval {
            step,
            reference: keys.reference.clone(),
            rotation_references: keys.rotation_references.clone(),
        };
        self.setup_wait(
            ticket,
            effect,
            SetupStep::from(Step::Keys {
                attempt,
                step,
                removed,
            }),
        );
    }

    /// Takes an answer of the host for a step of the deletion.
    pub(super) fn account_deletion_answer(&mut self, ticket: Ticket, step: Step, answer: Answer) {
        match (step, answer) {
            (
                Step::Keys {
                    attempt,
                    step: DeviceKeyRemovalStep::Lookup,
                    removed,
                },
                Answer::Result(EffectResult::DeviceKeyRemoval(state)),
            ) => match state {
                Some(state) if all_absent(&attempt, &state) => {
                    self.finish_key_removal(ticket, attempt, &state);
                }
                // A present item, after this work's removal: the attempt
                // records what the lookup saw and the work ends pending.
                Some(state) if removed => self.finish_key_removal(ticket, attempt, &state),
                // A present item: one removal, then a lookup again.
                Some(state) if state.reference == attempt.deletion().keys.reference => {
                    self.ask_account_keys(ticket, attempt, DeviceKeyRemovalStep::Remove, true);
                }
                // An answer for another reference proves nothing; the
                // journal stays as it is and the next work asks again.
                Some(_) => self.account_data_deleted(ticket, AccountDataDeletion::Pending),
                None => self.key_removal_unavailable(ticket, attempt),
            },
            (
                Step::Keys {
                    attempt,
                    step: DeviceKeyRemovalStep::Remove,
                    ..
                },
                Answer::Result(EffectResult::DeviceKeyRemoval(state)),
            ) => match state {
                // What the removal answers proves nothing: a lookup does.
                Some(_) => {
                    self.ask_account_keys(ticket, attempt, DeviceKeyRemovalStep::Lookup, true)
                }
                None => self.key_removal_unavailable(ticket, attempt),
            },
            (
                Step::DataRoot { reference },
                Answer::Result(EffectResult::AccountDataRemoval(accepted)),
            ) => {
                let outcome = match accepted {
                    Some(echoed) if echoed == reference => AccountDataDeletion::Deleted,
                    _ => AccountDataDeletion::Pending,
                };
                self.account_data_deleted(ticket, outcome);
            }
            // The registry admits only an answer of the effect's kind.
            _ => self.setup_failed(ticket, data::Error::InvalidData),
        }
    }

    /// Records the lookup's state; the Store finishes only when every item
    /// is absent, and then the data root is asked for.
    fn finish_key_removal(
        &mut self,
        ticket: Ticket,
        attempt: RemovalAttempt,
        state: &DeviceKeyRemovalState,
    ) {
        let result = RemovalResult::State {
            reference: state.reference.clone(),
            account_item_absent: state.account_item_absent,
            absent_references: state.absent_references.clone(),
        };
        match self.store.finish_account_key_removal(attempt, result) {
            Ok(deletion) => {
                self.announce_revision();
                if deletion.phase == Phase::KeysRemoved {
                    self.advance_account_deletion(ticket, &deletion);
                } else {
                    self.account_data_deleted(ticket, AccountDataDeletion::Pending);
                }
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    fn key_removal_unavailable(&mut self, ticket: Ticket, attempt: RemovalAttempt) {
        match self
            .store
            .finish_account_key_removal(attempt, RemovalResult::Unavailable)
        {
            Ok(_) => {
                self.announce_revision();
                self.account_data_deleted(ticket, AccountDataDeletion::Pending);
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }
}
