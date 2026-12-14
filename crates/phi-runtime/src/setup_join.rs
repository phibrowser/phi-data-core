//! Joining an account that has keys with its recovery code: the way in for a
//! device that did not create the account's keys, and for one whose
//! registration with the account ended.
//!
//! The Store's recovery registration owns every durable decision: whether
//! this store may join at all, whether the account's keys are of a kind that
//! it reads, and whether the code opens them. This module carries its steps
//! to the host and the answers back: the device key, which the host creates
//! when it has none, and one read of the account's keys.
//!
//! A join that the code opens stages the registration of this device and
//! sends nothing that changes the account. `RegisterDevice` takes it from
//! there, with the envelope of the account key that the Store sealed for
//! this device. The code lives for the work and is wiped with it.
use super::{Session, Step as SetupStep};
use crate::{
    Answer, CleanupMode, Completion, Effect, EffectResult, HttpAnswer, Join, JoinApproval,
    JoinCancellation, Ticket,
};
use phi_core::{
    ids::{OperationId, StoreId},
    keys::{DevicePrivateKey, SecretText, http},
};
use phi_store::data::{
    self,
    cleanup::{Mode, Phase},
    registration::{
        Stage,
        recovery::{AccountAttempt, AccountResult},
    },
};

/// A join that waits for the cleanup of the sync setup that it runs first:
/// what the user asked to join with. The code is wiped with it; a join by
/// approval (ABI 1.59) and a request to start over (ABI 1.64) have none.
pub(super) struct After {
    name: String,
    platform: String,
    code: Option<SecretText>,
    way: Way,
}

/// The way in that a cleanup runs first for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Way {
    Code,
    Approval,
    StartOver,
}

impl After {
    /// A join by approval that waits for its cleanup.
    pub(super) fn approval(name: String, platform: String) -> Self {
        Self {
            name,
            platform,
            code: None,
            way: Way::Approval,
        }
    }
    /// A request to start over that waits for its cleanup.
    pub(super) fn start_over(name: String, platform: String) -> Self {
        Self {
            name,
            platform,
            code: None,
            way: Way::StartOver,
        }
    }
    pub(super) fn name(&self) -> &str {
        &self.name
    }
    pub(super) fn platform(&self) -> &str {
        &self.platform
    }
    /// The way in that waits.
    pub(super) fn way(&self) -> Way {
        self.way
    }
}

/// What a join does first about the sync setup.
pub(super) enum BeforeJoin {
    /// Nothing: the join begins.
    Nothing,
    /// A cleanup is pending that the join does not resume.
    Refused,
    /// The pending cleanup that the join resumes.
    Clean(phi_store::data::cleanup::Cleanup),
    /// The cleanup that the join stages and runs.
    Stage(CleanupMode),
}

pub(super) enum Step {
    /// The device key.
    Key {
        name: String,
        platform: String,
        code: SecretText,
    },
    /// The account's keys.
    Account {
        attempt: AccountAttempt,
        operation: OperationId,
        code: SecretText,
        key: DevicePrivateKey,
    },
}

impl Session<'_, '_, '_> {
    fn join(&mut self, ticket: Ticket, answer: Join) {
        self.mount.completed(ticket, Completion::Join(answer));
    }

    /// Joins the account with the recovery code that the user typed.
    pub(in super::super) fn join_with_recovery(
        &mut self,
        ticket: Ticket,
        store: StoreId,
        name: String,
        platform: String,
        code: SecretText,
    ) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.join(ticket, Join::Busy);
        }
        // A paired store whose enrollment ended (the device must join again,
        // or the service revoked it), native or imported: the join first
        // runs the cleanup of the sync setup that the user would otherwise
        // have to ask for, then joins (the coordinator's ruling of
        // 2026-12-03). A cleanup that such a join left pending is resumed.
        let after = After {
            name,
            platform,
            code: Some(code),
            way: Way::Code,
        };
        // A request of this device to start over goes on (ABI 1.64): it is
        // withdrawn first (CancelStartOver).
        match self.start_over_held() {
            Ok(true) => return self.join(ticket, Join::NotJoinable),
            Ok(false) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        let before = match self.cleanup_before_join() {
            Ok(before) => before,
            Err(error) => return self.setup_failed(ticket, error),
        };
        let after = match before {
            BeforeJoin::Nothing => after,
            BeforeJoin::Refused => return self.join(ticket, Join::NotJoinable),
            BeforeJoin::Clean(cleanup) => return self.clean_then_join(ticket, cleanup, after),
            BeforeJoin::Stage(mode) => return self.stage_then_join(ticket, mode, after),
        };
        // A store that a legacy client's enrollment carried into the import
        // (M6-4) counts as paired until a cleanup of its sync setup: no join
        // is admitted over it, and no device key is created for it (the
        // coordinator's ruling R1 of 2026-12-02). Its inactive stage admits
        // the join.
        match self.store.imported_enrollment(self.token) {
            Ok(Some((imported, _))) if imported.stage != Stage::Inactive => {
                return self.join(ticket, Join::NotJoinable);
            }
            Ok(_) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        self.join_after_cleanup(ticket, after);
    }

    /// What a join must do first about the sync setup of this store.
    pub(super) fn cleanup_before_join(&self) -> Result<BeforeJoin, data::Error> {
        let ended = self.store.ended_enrollment(self.token)?;
        let revoked = ended
            .as_ref()
            .is_some_and(|registration| registration.stage == Stage::Revoked);
        if let Some(cleanup) = self.store.pending_sync_cleanup(self.token)? {
            // Only a cleanup that this join would run itself is resumed: a
            // reconfiguration, or a removal that the service already
            // answered or whose device the service revoked. Any other one
            // waits for its own work, and no join is admitted meanwhile.
            let sent = !matches!(cleanup.phase, Phase::Prepared | Phase::RevokeUncertain);
            return Ok(match cleanup.mode {
                Mode::Reconfigure => BeforeJoin::Clean(cleanup),
                Mode::RemoveDevice if sent || revoked => BeforeJoin::Clean(cleanup),
                _ => BeforeJoin::Refused,
            });
        }
        Ok(match ended {
            None => BeforeJoin::Nothing,
            // The revoked device's key is refused by the service for good:
            // the removal's linked rotation gives the device the new key
            // that the join registers. The removal's request to the service
            // is the revocation of this device, which the service already
            // revoked.
            Some(_) if revoked => BeforeJoin::Stage(CleanupMode::RemoveThisDevice),
            Some(_) => BeforeJoin::Stage(CleanupMode::Reconfigure),
        })
    }

    /// Continues a join after the cleanup that it ran first, or at once: the
    /// device key, which the host creates when it has none.
    pub(super) fn join_after_cleanup(&mut self, ticket: Ticket, after: After) {
        let After {
            name,
            platform,
            code,
            way,
        } = after;
        if way == Way::StartOver {
            return self.start_over_after_cleanup(ticket, name, platform);
        }
        let Some(code) = code else {
            return self.approval_after_cleanup(ticket, name, platform);
        };
        // A device that joins can be one that has no key yet.
        self.setup_wait(
            ticket,
            Effect::CreateDeviceKey,
            SetupStep::Join(Step::Key {
                name,
                platform,
                code,
            }),
        );
    }

    /// Answers a join that the cleanup it ran first did not let through.
    pub(super) fn join_refused(&mut self, ticket: Ticket, way: Way, answer: Join) {
        if way == Way::Code {
            return self.join(ticket, answer);
        }
        if way == Way::StartOver {
            let answer = match answer {
                Join::Busy => crate::StartOverState::Busy,
                Join::NotSignedIn => crate::StartOverState::NotSignedIn,
                Join::Unavailable => crate::StartOverState::Unavailable,
                Join::DeviceKeyUnavailable => crate::StartOverState::DeviceKeyUnavailable,
                _ => crate::StartOverState::NotJoinable,
            };
            return self.mount.completed(ticket, Completion::StartOver(answer));
        }
        let answer = match answer {
            Join::Busy => JoinApproval::Busy,
            Join::NotSignedIn => JoinApproval::NotSignedIn,
            Join::Unavailable => JoinApproval::Unavailable,
            Join::DeviceKeyUnavailable => JoinApproval::DeviceKeyUnavailable,
            _ => JoinApproval::NotJoinable,
        };
        self.mount
            .completed(ticket, Completion::JoinApproval(answer));
    }

    /// Cancels the join that was staged and has not ended.
    pub(in super::super) fn cancel_join(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        // A withdrawal that a request to start over ran first and that did
        // not finish is this work's now.
        self.setup.start_over_after = None;
        let answer = |cancellation| Completion::JoinCancellation(cancellation);
        if self.setup.flow.is_some() {
            return self.mount.completed(ticket, answer(JoinCancellation::Busy));
        }
        let staged = self
            .store
            .unlockable_enrollment(self.token)
            .and_then(|paired| {
                if paired.is_some() {
                    return Ok(Err(JoinCancellation::Paired));
                }
                // The pairing was staged for the enrollment of this join.
                if self.store.current_pairing(self.token)?.is_some() {
                    return Ok(Err(JoinCancellation::PairingStaged));
                }
                Ok(match self.store.recovery_registration(self.token)? {
                    Some((registration, _))
                        if !matches!(
                            registration.stage,
                            Stage::Revoked | Stage::JoinRequired | Stage::Cancelled
                        ) =>
                    {
                        Ok(registration)
                    }
                    _ => Err(JoinCancellation::NothingStaged),
                })
            });
        let registration = match staged {
            Ok(Ok(registration)) => registration,
            // A join by approval that goes on is cancelled in the store and
            // withdrawn at the service (ABI 1.59).
            Ok(Err(JoinCancellation::NothingStaged))
                if self.cancel_approval_join(ticket).is_some() =>
            {
                return;
            }
            Ok(Err(refused)) => return self.mount.completed(ticket, answer(refused)),
            Err(error) => return self.setup_failed(ticket, error),
        };
        // The Store withdraws the proof of the device with the join, which
        // the pairing finds out when it asks whether the check of this mount
        // still stands. The review that was built on it is forgotten here.
        self.drop_pairing(None);
        match self
            .store
            .cancel_recovery_registration(self.token, registration.operation)
        {
            Ok(()) => {
                self.announce_setup();
                // What the store last saw of the device at the service. A
                // registration whose answer never came leaves no trace in
                // the store, so this does not say that the service holds
                // nothing.
                let registered = registration.was_registered;
                self.mount
                    .completed(ticket, answer(JoinCancellation::Cancelled { registered }));
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Takes an answer of the host for a step of the join.
    pub(super) fn join_answer(&mut self, ticket: Ticket, step: Step, answer: Answer) {
        match (step, answer) {
            (
                Step::Key {
                    name,
                    platform,
                    code,
                },
                Answer::DeviceKey(key),
            ) => self.joining(ticket, &name, &platform, code, key),
            (Step::Key { .. }, Answer::Result(EffectResult::DeviceKeyMissing)) => {
                self.join(ticket, Join::DeviceKeyMissing);
            }
            // The secret store cannot be read or written now (ABI 1.67):
            // nothing is created, staged or sent, and the code is wiped.
            (Step::Key { .. }, Answer::Result(EffectResult::DeviceKeyUnavailable)) => {
                self.join(ticket, Join::DeviceKeyUnavailable);
            }
            (
                Step::Account {
                    attempt,
                    operation,
                    code,
                    key,
                },
                Answer::Result(EffectResult::Http(response)),
            ) => self.join_account_read(ticket, attempt, operation, &code, &key, &response),
            // The registry admits only an answer of the effect's kind.
            _ => self.setup_failed(ticket, data::Error::InvalidData),
        }
    }

    /// Asks the Store whether this store may join, and reads the account's
    /// keys.
    fn joining(
        &mut self,
        ticket: Ticket,
        name: &str,
        platform: &str,
        code: SecretText,
        key: DevicePrivateKey,
    ) {
        let public = match key.public_key() {
            Ok(public) => public,
            Err(error) => return self.setup_failed(ticket, data::Error::Key(error)),
        };
        // A join that is staged and has not ended is continued under its own
        // operation, name and platform; one that ended is replaced.
        let staged = match self.store.recovery_registration(self.token) {
            Ok(staged) => staged.filter(|(registration, _)| {
                !matches!(
                    registration.stage,
                    Stage::Revoked | Stage::JoinRequired | Stage::Cancelled
                )
            }),
            Err(error) => return self.setup_failed(ticket, error),
        };
        let (operation, name, platform) = match staged {
            Some((_, device)) if device != public => {
                return self.join(ticket, Join::DeviceKeyChanged);
            }
            Some((registration, _)) => (
                registration.operation,
                registration.name,
                registration.platform,
            ),
            None => {
                let mut id = [0; 16];
                if getrandom::fill(&mut id).is_err() {
                    return self.setup_failed(
                        ticket,
                        data::Error::Key(phi_core::keys::Error::RandomUnavailable),
                    );
                }
                (
                    OperationId::from_bytes(id),
                    name.to_owned(),
                    platform.to_owned(),
                )
            }
        };
        // The Store withdraws every earlier proof of the device when a join
        // begins. The pairing finds that out when it asks whether the check
        // of this mount still stands.
        match self
            .store
            .issue_recovery_account(self.token, operation, &public, &name, &platform)
        {
            Ok(attempt) => self.setup_wait(
                ticket,
                Effect::Http(http::account()),
                SetupStep::Join(Step::Account {
                    attempt,
                    operation,
                    code,
                    key,
                }),
            ),
            // The store is paired, or holds a way into the account that has
            // not ended, such as keys of its own making.
            Err(data::Error::RecoveryRequired) => self.join(ticket, Join::NotJoinable),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// The service answered the read of the account's keys.
    fn join_account_read(
        &mut self,
        ticket: Ticket,
        attempt: AccountAttempt,
        operation: OperationId,
        code: &SecretText,
        key: &DevicePrivateKey,
        response: &HttpAnswer,
    ) {
        let (read, state) = http::read_account_named(response.as_answer());
        let result = match &read {
            http::Account::Found(account) => AccountResult::Account(account),
            http::Account::Missing => AccountResult::Missing,
            http::Account::Unauthorized => AccountResult::Unauthorized,
            http::Account::Unavailable => AccountResult::Unavailable,
        };
        match self.store.finish_recovery_account(attempt, result) {
            Err(error) => return self.setup_failed(ticket, error),
            // The Store took the account's keys: the code is tried on them.
            Ok(true) => {}
            Ok(false) => {
                return self.join(
                    ticket,
                    match read {
                        http::Account::Unauthorized => Join::NotSignedIn,
                        http::Account::Missing => Join::NoAccountKeys,
                        _ => Join::Unavailable,
                    },
                );
            }
        }
        let confirmed =
            self.store
                .confirm_recovery_registration(self.token, operation, code.expose(), key);
        self.announce_setup();
        match confirmed {
            // The account key that the code opened is wiped in the Store;
            // what stays is its envelope for this device, and in memory the
            // key state of the answer that the envelope came from.
            Ok(_) => {
                if let Some(state) = state {
                    self.setup.key_states.insert(operation, state);
                }
                self.join(ticket, Join::Joined)
            }
            Err(data::Error::Key(_)) => self.join(ticket, Join::WrongCode),
            Err(error) => self.setup_failed(ticket, error),
        }
    }
}
