//! The creation of the account's keys from this device, driven on the
//! account worker. It is the first part of the first-time setup.
//!
//! The Store's bootstrap owns every durable decision: which request may go
//! out, what an answer means, and when the recovery code counts as confirmed.
//! This module carries its steps to the host as effects and its answers back.
//!
//! New keys are made in memory and their recovery code is handed out first.
//! Nothing is staged and nothing is sent before the user typed that code
//! again and it opens the keys. Every durable record of a creation therefore
//! belongs to a code that the user held once: a creation that a lost answer
//! or the end of the app interrupted continues when the user types the code
//! again, and a code that was shown and never typed leaves nothing behind.
//! The Mac client creates the account's keys before it shows the code.
//!
//! No keys are made and no code is shown unless the Store would keep them
//! (`first_setup_admission`, open point 63). Over an enrollment that ended
//! the account is read first: one with keys is joined and nothing changes
//! here; for one without keys the reconfiguration of the sync setup runs
//! (no request to the service) before the keys are made.
//!
//! One step runs at a time. The device key and the typed code live for one
//! step and are wiped with it.
//!
//! The registration of the device, which follows the confirmed keys, is in
//! `setup_device.rs`, and the pairing, which follows the registration, in
//! `setup_pairing.rs`.
use super::Session;
use crate::{
    AccountKeys, Answer, Completion, Effect, EffectResult, HttpAnswer, Recovery, SetupStage,
    SetupState, Ticket,
};
use phi_core::{
    ids::{OperationId, StoreId},
    keys::{DevicePrivateKey, SecretText, bootstrap::Draft, http},
};
use phi_store::data::{
    self,
    enrollment::{CreateAttempt, CreateResult, LookupAttempt, Phase},
    read::Family,
    registration::Stage,
};

#[path = "setup_account_deletion.rs"]
mod account_deletion;
#[path = "setup_approval.rs"]
mod approval;
#[path = "setup_approving.rs"]
mod approving;
#[path = "setup_cleanup.rs"]
mod cleanup;
#[path = "setup_device.rs"]
mod device;
#[path = "setup_devices.rs"]
mod devices;
#[path = "setup_join.rs"]
mod join;
#[path = "setup_pairing.rs"]
mod pairing;
#[path = "setup_start_over.rs"]
mod start_over;

/// The creates that one confirmation sends at most. The second one is the
/// exact retry that the Store permits after the service said that the
/// account has no keys.
const CREATES: u8 = 2;

#[derive(Default)]
pub(super) struct State {
    /// New keys that the user has not confirmed. They exist in memory only.
    pending: Option<Pending>,
    /// The step that waits for the host.
    flow: Option<Flow>,
    /// The check of the device that this mount made last, which the pairing
    /// builds on.
    enrolled: Option<device::Enrolled>,
    /// The review of a pairing that waits for the user's confirmation.
    reviewed: Option<pairing::Reviewed>,
    /// A join by recovery code that waits for the cleanup of the sync setup
    /// that it runs first, over an enrollment that ended (the coordinator's
    /// ruling of 2026-12-03). The code lives here, in memory only, until
    /// the join continues or the work ends.
    join_after: Option<join::After>,
    /// A first setup over an enrollment that ended waits for the
    /// reconfiguration that it runs first, for an account that has no keys
    /// (open point 63, the coordinator's rulings of 2026-12-03).
    keys_after: bool,
    /// A request to start over that waits for the withdrawal of a join by
    /// approval that it runs first: its name and platform (ABI 1.64).
    start_over_after: Option<(String, String)>,
    /// The key state of the account key that a flow of this mount obtained,
    /// by the operation that holds that key: a bootstrap, a join's
    /// registration, or a join by approval (until its registration is
    /// staged). Memory only: nothing about the key state is stored, so a
    /// later mount learns it again where a flow reads it, or registers
    /// unnamed, which is what a device did before the key state.
    key_states: std::collections::BTreeMap<OperationId, phi_core::keys::key_state::KeyStateId>,
}

struct Pending {
    draft: Draft,
    code: SecretText,
}

struct Flow {
    ticket: Ticket,
    serial: u64,
    step: Step,
}

enum Step {
    /// `CreateAccountKeys`: whether the account has keys, before any are
    /// made.
    Account,
    /// `CreateAccountKeys` over an enrollment that ended: whether the
    /// account has keys, before anything is cleaned up or made.
    EndedAccount,
    /// `CreateAccountKeys`: the device key that new keys are made for.
    NewKey,
    /// `CreateAccountKeys`: what became of a create without an answer.
    Reconcile(LookupAttempt),
    /// `ConfirmRecovery`: the device key.
    Key { code: SecretText },
    /// `ConfirmRecovery`: the create of the account's keys.
    Create {
        attempt: CreateAttempt,
        confirming: Confirming,
    },
    /// `ConfirmRecovery`: what the service holds for the account.
    Lookup {
        attempt: LookupAttempt,
        confirming: Confirming,
    },
    /// `ConfirmRecovery`: the read of the account after a create that
    /// reported no key state (the Mac client's read-back). The create's
    /// attempt is finished by what the read shows.
    ReadBack {
        attempt: CreateAttempt,
        confirming: Confirming,
    },
    /// `RegisterDevice`: one of its steps.
    Device(Box<device::Step>),
    /// `ReviewPairing` or `ConfirmPairing`: one of its steps.
    Pairing(Box<pairing::Step>),
    /// `JoinWithRecovery`: one of its steps.
    Join(join::Step),
    /// `JoinByApproval`, `CheckJoinApproval` or the withdrawal of
    /// `CancelJoin`: one of their steps.
    Approval(Box<approval::Step>),
    /// `ListJoinRequests`, `ApproveJoinRequest` or `DenyJoinRequest`: one of
    /// their steps.
    Approving(Box<approving::Step>),
    /// `ListDevices`: the account's devices.
    Devices,
    /// `SyncCleanup`: one of its steps.
    Cleanup(Box<cleanup::Step>),
    /// `DeleteAccountData`: one of its steps.
    AccountDeletion(Box<account_deletion::Step>),
    /// `ReplaceLocalData`: the removal of its native Profiles.
    Replace(Box<pairing::ReplaceStep>),
    /// `StartOver`, `ReadStartOver`, `CancelStartOver` or
    /// `FinishStartOver`: one of their steps.
    StartOver(Box<start_over::Step>),
}
impl From<start_over::Step> for Step {
    fn from(step: start_over::Step) -> Self {
        Self::StartOver(Box::new(step))
    }
}
impl From<account_deletion::Step> for Step {
    fn from(step: account_deletion::Step) -> Self {
        Self::AccountDeletion(Box::new(step))
    }
}
impl From<approval::Step> for Step {
    fn from(step: approval::Step) -> Self {
        Self::Approval(Box::new(step))
    }
}
impl From<approving::Step> for Step {
    fn from(step: approving::Step) -> Self {
        Self::Approving(Box::new(step))
    }
}
impl From<cleanup::Step> for Step {
    fn from(step: cleanup::Step) -> Self {
        Self::Cleanup(Box::new(step))
    }
}
impl From<device::Step> for Step {
    fn from(step: device::Step) -> Self {
        Self::Device(Box::new(step))
    }
}
impl From<pairing::Step> for Step {
    fn from(step: pairing::Step) -> Self {
        Self::Pairing(Box::new(step))
    }
}

/// What a confirmation carries from one request to the next.
struct Confirming {
    operation: OperationId,
    code: SecretText,
    key: DevicePrivateKey,
    /// The creates that this confirmation sent.
    creates: u8,
}

impl Session<'_, '_, '_> {
    fn account_keys(&mut self, ticket: Ticket, answer: AccountKeys) {
        self.mount
            .completed(ticket, Completion::AccountKeys(answer));
    }

    fn recovery(&mut self, ticket: Ticket, answer: Recovery) {
        self.mount.completed(ticket, Completion::Recovery(answer));
    }

    fn setup_failed(&mut self, ticket: Ticket, error: data::Error) {
        self.mount.completed(ticket, Completion::Failed(error));
    }

    /// Hands an effect to the host and lets the step wait for its answer.
    fn setup_wait(&mut self, ticket: Ticket, effect: Effect, step: Step) {
        let serial = self.mount.suspend(ticket, effect);
        self.setup.flow = Some(Flow {
            ticket,
            serial,
            step,
        });
    }

    /// A transition of the bootstrap advanced the view. It changed no
    /// family, but a host must know the revision that its next command is
    /// checked against.
    fn announce_setup(&mut self) {
        self.announce(&Family::ALL);
    }

    /// Begins to create the account's keys, or says where an earlier
    /// beginning stands.
    pub(super) fn create_account_keys(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.account_keys(ticket, AccountKeys::Busy);
        }
        // A request of this device to start over goes on (ABI 1.64): no keys
        // are made while the account's data may still be deleted for it.
        match self.start_over_held() {
            Ok(true) => return self.account_keys(ticket, AccountKeys::StartOverPending),
            Ok(false) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        // An enrollment that ended (the device must join again, or the
        // service revoked it), native or imported, and a reconfiguration
        // that such a setup left pending: the account is asked first. One
        // that has keys is joined, and nothing is changed here; for one
        // without keys the reconfiguration runs (no request to the service),
        // then the keys are made (open point 63, the coordinator's rulings
        // R2 and R3 of 2026-12-03). An earlier bootstrap of this device is
        // not answered from: its enrollment ended.
        match self.ended_for_first_setup() {
            Ok(true) => {
                return self.setup_wait(ticket, Effect::Http(http::account()), Step::EndedAccount);
            }
            Ok(false) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        // A store imported with a legacy client's enrollment (M6-4): the
        // account has keys. No device key is created for it (the
        // coordinator's ruling R1 of 2026-12-02); a reset of the account
        // ends the record first.
        match self.store.imported_enrollment(self.token) {
            Ok(Some(_)) => return self.account_keys(ticket, AccountKeys::JoinRequired),
            Ok(None) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        let current = match self.store.current_bootstrap(self.token) {
            Ok(current) => current,
            Err(error) => return self.setup_failed(ticket, error),
        };
        match current.map(|bootstrap| (bootstrap.operation, bootstrap.phase)) {
            Some((_, Phase::RecoveryConfirmed)) => {
                self.account_keys(ticket, AccountKeys::Confirmed)
            }
            // The record exists because the user typed the code once.
            Some((_, Phase::Prepared | Phase::ExactRetryReady | Phase::RecoveryRequired)) => {
                self.account_keys(ticket, AccountKeys::ConfirmRecovery)
            }
            // A create has no answer: the service says what became of it. So
            // it does for keys of this device that met another device's (B3,
            // the implementer's design): that account can have been emptied
            // since (a request to start over, a reset), and then these keys,
            // whose code the user typed, are created as a create without an
            // answer is; while it has keys the join stays the way.
            Some((operation, Phase::CreationUncertain | Phase::JoinRequired)) => {
                match self.store.issue_bootstrap_lookup(self.token, operation) {
                    Ok(attempt) => {
                        self.announce_setup();
                        self.setup_wait(
                            ticket,
                            Effect::Http(http::account()),
                            Step::Reconcile(attempt),
                        );
                    }
                    Err(error) => self.setup_failed(ticket, error),
                }
            }
            // The code of keys that wait in memory is handed out again only
            // while the Store would still keep them.
            None if self.setup.pending.is_some() => {
                let admitted = self.setup.pending.as_ref().map(|pending| {
                    self.store
                        .first_setup_admission(self.token, pending.draft.device())
                });
                match admitted {
                    Some(Err(error)) => {
                        self.setup.pending = None;
                        self.setup_failed(ticket, error);
                    }
                    _ => self.hand_out(ticket),
                }
            }
            None => self.setup_wait(ticket, Effect::Http(http::account()), Step::Account),
        }
    }

    /// Whether a first setup must ask the account before anything else: the
    /// store's enrollment ended (the setup's stage is JoinRequired or
    /// Revoked), or a reconfiguration is pending, which such a setup resumes.
    /// Another pending cleanup waits for its own work.
    fn ended_for_first_setup(&self) -> Result<bool, data::Error> {
        if let Some(cleanup) = self.store.pending_sync_cleanup(self.token)? {
            return Ok(cleanup.mode == data::cleanup::Mode::Reconfigure);
        }
        if !matches!(
            self.setup_stage()?.0,
            SetupStage::JoinRequired | SetupStage::Revoked
        ) {
            return Ok(false);
        }
        // Keys of this device's making that met another account's keys hold
        // no registration that a reconfiguration could end: the join is the
        // way, and the setup answers so without asking anyone, as before.
        let met_other_keys = self.store.joined_registration(self.token)?.is_none()
            && self.store.imported_enrollment(self.token)?.is_none()
            && self
                .store
                .current_bootstrap(self.token)?
                .is_some_and(|bootstrap| bootstrap.phase == Phase::JoinRequired);
        Ok(!met_other_keys)
    }

    /// The account's answer for a first setup over an enrollment that ended.
    fn ended_account(&mut self, ticket: Ticket, response: &HttpAnswer) {
        match http::read_account(response.as_answer()) {
            // The account has keys: the join, which runs its own cleanup.
            // Nothing is changed here.
            http::Account::Found(_) => self.account_keys(ticket, AccountKeys::JoinRequired),
            http::Account::Missing => match self.store.pending_sync_cleanup(self.token) {
                Ok(pending) => {
                    self.setup.pending = None;
                    self.reconfigure_then_create(ticket, pending);
                }
                Err(error) => self.setup_failed(ticket, error),
            },
            http::Account::Unauthorized => self.account_keys(ticket, AccountKeys::NotSignedIn),
            http::Account::Unavailable => self.account_keys(ticket, AccountKeys::Unavailable),
        }
    }

    /// Goes on with a first setup after the reconfiguration that it ran
    /// first: the device key, then the keys. Any other outcome of the
    /// reconfiguration answers the setup, and no keys are made.
    pub(super) fn create_after_cleanup(&mut self, ticket: Ticket, outcome: crate::CleanupOutcome) {
        use crate::CleanupOutcome;
        match outcome {
            CleanupOutcome::Reconfigured => {
                self.setup_wait(ticket, Effect::CreateDeviceKey, Step::NewKey);
            }
            CleanupOutcome::Busy => self.account_keys(ticket, AccountKeys::Busy),
            CleanupOutcome::NotSignedIn => self.account_keys(ticket, AccountKeys::NotSignedIn),
            CleanupOutcome::Pending => self.account_keys(ticket, AccountKeys::Unavailable),
            _ => self.setup_failed(ticket, data::Error::RecoveryRequired),
        }
    }

    /// Makes new keys in memory for the device key that the host answered
    /// with, and hands out their code, only when the Store would keep them:
    /// no code is shown for keys that this store cannot stage (open point
    /// 63). A refusal answers the setup before any code exists.
    fn make_keys(&mut self, ticket: Ticket, key: &DevicePrivateKey) {
        let public = match key.public_key() {
            Ok(public) => public,
            Err(error) => return self.setup_failed(ticket, data::Error::Key(error)),
        };
        if let Err(error) = self.store.first_setup_admission(self.token, &public) {
            return self.setup_failed(ticket, error);
        }
        match Draft::generate(public).map_err(data::Error::Key) {
            Ok((draft, code)) => {
                self.setup.pending = Some(Pending { draft, code });
                self.hand_out(ticket);
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Says where the setup of this store stands. It reads what the store
    /// holds and what this mount keeps in memory, and changes neither.
    pub(super) fn inspect_setup(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        match self.setup_stage() {
            Ok((stage, verification_code)) => self.mount.completed(
                ticket,
                Completion::SetupState(SetupState {
                    stage,
                    busy: self.setup.flow.is_some(),
                    review_waits: self.setup.reviewed.is_some(),
                    verification_code,
                }),
            ),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// The stage of the setup, by the questions that its works ask the
    /// Store: the pairing first, then the way in that the store holds, then
    /// keys that wait in memory.
    fn setup_stage(&self) -> Result<(SetupStage, Option<String>), data::Error> {
        if self.store.unlockable_enrollment(self.token)?.is_some() {
            return Ok((SetupStage::Paired, None));
        }
        if self.store.current_pairing(self.token)?.is_some() {
            return Ok((SetupStage::PairingStaged, None));
        }
        // A join by approval that waits for another device is the latest way
        // in: the Store admits it over no other that goes on (ABI 1.59).
        if let Some(approval) = self.awaited_approval()? {
            return Ok((
                SetupStage::AwaitingApproval,
                Some(approval.device.verification_code()),
            ));
        }
        // A request to start over admits no other way in while it goes on.
        if self.start_over_held()? {
            return Ok((SetupStage::StartOverPending, None));
        }
        Ok((self.held_stage()?, None))
    }

    /// The stage of the setup by the way in that the store holds.
    fn held_stage(&self) -> Result<SetupStage, data::Error> {
        Ok(match self.held_registration()? {
            device::Held::Revoked => SetupStage::Revoked,
            device::Held::JoinRequired => SetupStage::JoinRequired,
            device::Held::Joined { .. } => SetupStage::Joined,
            // The registration of keys of this device's making can have
            // ended as a join does.
            device::Held::Created { bootstrap, .. } => match self
                .store
                .bootstrap_registration(self.token, bootstrap)?
                .map(|registration| registration.stage)
            {
                Some(Stage::Revoked) => SetupStage::Revoked,
                Some(Stage::JoinRequired | Stage::Cancelled) => SetupStage::JoinRequired,
                _ => SetupStage::KeysConfirmed,
            },
            device::Held::Unconfirmed => SetupStage::ConfirmRecovery,
            device::Held::Nothing if self.setup.pending.is_some() => SetupStage::RecoveryCode,
            device::Held::Nothing => SetupStage::NotBegun,
        })
    }

    /// Answers with the recovery code of the keys that wait in memory.
    fn hand_out(&mut self, ticket: Ticket) {
        let Some(pending) = &self.setup.pending else {
            return self.account_keys(ticket, AccountKeys::Unavailable);
        };
        match SecretText::from_utf8(pending.code.expose().as_bytes()) {
            Ok(code) => self.mount.completed_with_secret(
                ticket,
                Completion::AccountKeys(AccountKeys::RecoveryCode),
                code,
            ),
            Err(error) => self.setup_failed(ticket, data::Error::Key(error)),
        }
    }

    /// Takes the recovery code that the user typed again.
    pub(super) fn confirm_recovery(&mut self, ticket: Ticket, store: StoreId, code: SecretText) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.recovery(ticket, Recovery::Busy);
        }
        match self.store.current_bootstrap(self.token) {
            Ok(Some(bootstrap)) if bootstrap.phase == Phase::JoinRequired => {
                self.recovery(ticket, Recovery::JoinRequired)
            }
            Ok(None) if self.setup.pending.is_none() => {
                self.recovery(ticket, Recovery::NothingToConfirm)
            }
            Ok(_) => self.setup_wait(ticket, Effect::ReadDeviceKey, Step::Key { code }),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Takes an answer when it belongs to the setup; otherwise hands it
    /// back.
    pub(super) fn setup_answer(&mut self, serial: u64, answer: Answer) -> Option<Answer> {
        let Some(flow) = self.setup.flow.take_if(|flow| flow.serial == serial) else {
            return Some(answer);
        };
        let ticket = flow.ticket;
        match (flow.step, answer) {
            (Step::Account, Answer::Result(EffectResult::Http(response))) => {
                match http::read_account(response.as_answer()) {
                    // Nothing is made for an account that has keys.
                    http::Account::Found(_) => self.account_keys(ticket, AccountKeys::JoinRequired),
                    http::Account::Missing => {
                        self.setup_wait(ticket, Effect::CreateDeviceKey, Step::NewKey)
                    }
                    http::Account::Unauthorized => {
                        self.account_keys(ticket, AccountKeys::NotSignedIn)
                    }
                    http::Account::Unavailable => {
                        self.account_keys(ticket, AccountKeys::Unavailable)
                    }
                }
            }
            (Step::EndedAccount, Answer::Result(EffectResult::Http(response))) => {
                self.ended_account(ticket, &response);
            }
            (Step::NewKey, Answer::DeviceKey(key)) => self.make_keys(ticket, &key),
            (Step::NewKey, Answer::Result(EffectResult::DeviceKeyMissing)) => {
                self.account_keys(ticket, AccountKeys::DeviceKeyMissing)
            }
            // The secret store cannot be read or written now (ABI 1.67): no
            // keys are made and nothing is sent; the same work can be sent
            // again.
            (Step::NewKey, Answer::Result(EffectResult::DeviceKeyUnavailable)) => {
                self.account_keys(ticket, AccountKeys::DeviceKeyUnavailable)
            }
            (Step::Reconcile(attempt), Answer::Result(EffectResult::Http(response))) => {
                self.reconciled(ticket, attempt, &response);
            }
            (Step::Key { code }, Answer::DeviceKey(key)) => self.confirm_with(ticket, code, key),
            (Step::Key { .. }, Answer::Result(EffectResult::DeviceKeyMissing)) => {
                self.recovery(ticket, Recovery::DeviceKeyMissing)
            }
            // The keys that wait in memory still wait; the code is wiped
            // with the step, and the user sends it again (ABI 1.67).
            (Step::Key { .. }, Answer::Result(EffectResult::DeviceKeyUnavailable)) => {
                self.recovery(ticket, Recovery::DeviceKeyUnavailable)
            }
            (
                Step::Create {
                    attempt,
                    confirming,
                },
                Answer::Result(EffectResult::Http(response)),
            ) => self.created(ticket, attempt, confirming, &response),
            (
                Step::Lookup {
                    attempt,
                    confirming,
                },
                Answer::Result(EffectResult::Http(response)),
            ) => self.looked_up(ticket, attempt, confirming, &response),
            (
                Step::ReadBack {
                    attempt,
                    confirming,
                },
                Answer::Result(EffectResult::Http(response)),
            ) => self.read_back(ticket, attempt, confirming, &response),
            (Step::Device(step), answer) => self.device_answer(ticket, *step, answer),
            (Step::Pairing(step), answer) => self.pairing_answer(ticket, *step, answer),
            (Step::Join(step), answer) => self.join_answer(ticket, step, answer),
            (Step::Approval(step), answer) => self.approval_answer(ticket, *step, answer),
            (Step::Approving(step), answer) => self.approving_answer(ticket, *step, answer),
            (Step::Cleanup(step), answer) => self.cleanup_answer(ticket, *step, answer),
            (Step::AccountDeletion(step), answer) => {
                self.account_deletion_answer(ticket, *step, answer);
            }
            (Step::Replace(step), answer) => self.replace_answer(ticket, *step, answer),
            (Step::StartOver(step), answer) => self.start_over_answer(ticket, *step, answer),
            (Step::Devices, Answer::Result(EffectResult::Http(response))) => {
                self.devices_listed(ticket, &response);
            }
            // The registry admits only an answer of the effect's kind.
            _ => self.setup_failed(ticket, data::Error::InvalidData),
        }
        None
    }

    /// The service said what became of a create that an earlier step left
    /// without an answer.
    fn reconciled(&mut self, ticket: Ticket, attempt: LookupAttempt, response: &HttpAnswer) {
        let (read, state) = http::read_account_named(response.as_answer());
        self.remember_bootstrap_key_state(&read, state);
        let account = match read {
            http::Account::Found(account) => Some(account),
            http::Account::Missing => None,
            http::Account::Unauthorized => {
                return self.account_keys(ticket, AccountKeys::NotSignedIn);
            }
            http::Account::Unavailable => {
                return self.account_keys(ticket, AccountKeys::Unavailable);
            }
        };
        let finished = self
            .store
            .finish_bootstrap_lookup(attempt, account.as_ref());
        self.announce_setup();
        match finished {
            Ok(bootstrap) if bootstrap.phase == Phase::JoinRequired => {
                self.account_keys(ticket, AccountKeys::JoinRequired)
            }
            Ok(_) => self.account_keys(ticket, AccountKeys::ConfirmRecovery),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Checks the typed code against the keys that wait for it, stages keys
    /// that only waited in memory, and takes the Store's next step.
    fn confirm_with(&mut self, ticket: Ticket, code: SecretText, key: DevicePrivateKey) {
        let current = match self.store.current_bootstrap(self.token) {
            Ok(current) => current,
            Err(error) => return self.setup_failed(ticket, error),
        };
        let draft = match (&current, &self.setup.pending) {
            (Some(bootstrap), _) => bootstrap.draft.clone(),
            (None, Some(pending)) => pending.draft.clone(),
            (None, None) => return self.recovery(ticket, Recovery::NothingToConfirm),
        };
        if key.public_key().ok().as_ref() != Some(draft.device()) {
            // Keys that were made for another device key open nothing here.
            if current.is_none() {
                self.setup.pending = None;
            }
            return self.recovery(ticket, Recovery::DeviceKeyChanged);
        }
        // Nothing is staged and nothing is sent for a code that does not
        // open the keys.
        if draft.recover(code.expose(), &key).is_err() {
            return self.recovery(ticket, Recovery::WrongCode);
        }
        let operation = match current {
            Some(bootstrap) => bootstrap.operation,
            None => {
                let mut id = [0; 16];
                if getrandom::fill(&mut id).is_err() {
                    return self.setup_failed(
                        ticket,
                        data::Error::Key(phi_core::keys::Error::RandomUnavailable),
                    );
                }
                let operation = OperationId::from_bytes(id);
                if let Err(error) = self.store.stage_bootstrap(self.token, operation, &draft) {
                    // Keys that the Store refused are not handed out again;
                    // the next setup asks the Store before a new code.
                    self.setup.pending = None;
                    return self.setup_failed(ticket, error);
                }
                // The Store holds the keys now, and the user holds the code.
                self.setup.pending = None;
                self.announce_setup();
                operation
            }
        };
        self.advance_confirmation(
            ticket,
            Confirming {
                operation,
                code,
                key,
                creates: 0,
            },
        );
    }

    /// Takes the Store's next step towards the confirmed keys.
    fn advance_confirmation(&mut self, ticket: Ticket, mut confirming: Confirming) {
        let bootstrap = match self
            .store
            .inspect_bootstrap(self.token, confirming.operation)
        {
            Ok(Some(bootstrap)) => bootstrap,
            Ok(None) => return self.setup_failed(ticket, data::Error::InvalidData),
            Err(error) => return self.setup_failed(ticket, error),
        };
        match bootstrap.phase {
            Phase::Prepared | Phase::ExactRetryReady if confirming.creates < CREATES => {
                match self
                    .store
                    .issue_bootstrap_create(self.token, confirming.operation)
                {
                    Ok(attempt) => {
                        self.announce_setup();
                        confirming.creates += 1;
                        let draft = attempt.draft();
                        let request = http::put_account(draft.salt(), draft.recovery_envelope());
                        self.setup_wait(
                            ticket,
                            Effect::Http(request),
                            Step::Create {
                                attempt,
                                confirming,
                            },
                        );
                    }
                    Err(error) => self.setup_failed(ticket, error),
                }
            }
            // The service said twice that the account has no keys, and no
            // create was answered: the next confirmation tries again.
            Phase::Prepared | Phase::ExactRetryReady => {
                self.recovery(ticket, Recovery::Unavailable)
            }
            Phase::CreationUncertain => {
                match self
                    .store
                    .issue_bootstrap_lookup(self.token, confirming.operation)
                {
                    Ok(attempt) => {
                        self.announce_setup();
                        self.setup_wait(
                            ticket,
                            Effect::Http(http::account()),
                            Step::Lookup {
                                attempt,
                                confirming,
                            },
                        );
                    }
                    Err(error) => self.setup_failed(ticket, error),
                }
            }
            Phase::RecoveryRequired | Phase::RecoveryConfirmed => {
                let confirmed = self.store.confirm_bootstrap_recovery(
                    self.token,
                    confirming.operation,
                    confirming.code.expose(),
                    &confirming.key,
                );
                self.announce_setup();
                match confirmed {
                    // The account key that the code opened is wiped here:
                    // the registration of the device opens it afresh.
                    Ok(_) => self.recovery(ticket, Recovery::Confirmed),
                    Err(data::Error::Key(_)) => self.recovery(ticket, Recovery::WrongCode),
                    Err(error) => self.setup_failed(ticket, error),
                }
            }
            Phase::JoinRequired => self.recovery(ticket, Recovery::JoinRequired),
        }
    }

    /// The service holds this store's bootstrap when it holds the recovery
    /// envelope that the bootstrap sealed (its nonce is random): the key
    /// state reported with that envelope is then the bootstrap's account
    /// key's. A read after a create without an answer, also in a later mount,
    /// learns it so.
    fn remember_bootstrap_key_state(
        &mut self,
        read: &http::Account,
        state: Option<phi_core::keys::key_state::KeyStateId>,
    ) {
        if let (http::Account::Found(account), Some(state)) = (read, state)
            && let Ok(Some(bootstrap)) = self.store.current_bootstrap(self.token)
            && account.recovery_envelope == bootstrap.draft.recovery_envelope()
        {
            self.setup.key_states.insert(bootstrap.operation, state);
        }
    }

    /// The service answered the create of the account's keys.
    fn created(
        &mut self,
        ticket: Ticket,
        attempt: CreateAttempt,
        confirming: Confirming,
        response: &HttpAnswer,
    ) {
        let read = http::read_put_account(response.as_answer());
        if read == http::AccountCreated::Created {
            match http::read_put_account_key_state(response.as_answer()) {
                Some(state) => {
                    self.setup.key_states.insert(confirming.operation, state);
                }
                // A create that reports no key state (an instance without
                // the key state answers 204) is read back first, as the Mac
                // client does (`AccountKeyManager.keyStateIdOfAccount`).
                None => {
                    return self.setup_wait(
                        ticket,
                        Effect::Http(http::account()),
                        Step::ReadBack {
                            attempt,
                            confirming,
                        },
                    );
                }
            }
        }
        let result = match read {
            http::AccountCreated::Created => CreateResult::Created,
            http::AccountCreated::AlreadyExists => CreateResult::AlreadyExists,
            // Neither says what the service holds.
            http::AccountCreated::Unauthorized | http::AccountCreated::Unavailable => {
                CreateResult::Unknown
            }
        };
        let finished = self.store.finish_bootstrap_create(attempt, result);
        self.announce_setup();
        match (finished, read) {
            (Err(error), _) => self.setup_failed(ticket, error),
            (Ok(_), http::AccountCreated::Unauthorized) => {
                self.recovery(ticket, Recovery::NotSignedIn)
            }
            (Ok(_), _) => self.advance_confirmation(ticket, confirming),
        }
    }

    /// The service answered the read-back after a create that reported no
    /// key state. The account is this setup's only while it holds the
    /// recovery envelope that this setup sealed (its nonce is random); its
    /// key state, if any, is then this account key's. Another envelope, or
    /// no account at all, means that the account was reset after this setup
    /// created it. The Mac client then ends the setup with an error that
    /// offers another try, and so does this: the create counts as not
    /// known, nothing is registered, and the next confirmation asks the
    /// account as it is then (another device's keys lead to the join; no
    /// keys let the same keys, and so the same code, be created once more).
    /// A read that fails proves nothing: the create stands and the key
    /// stays unnamed, as on the Mac.
    fn read_back(
        &mut self,
        ticket: Ticket,
        attempt: CreateAttempt,
        confirming: Confirming,
        response: &HttpAnswer,
    ) {
        let (read, state) = http::read_account_named(response.as_answer());
        let ours = match &read {
            http::Account::Found(account) => {
                Some(account.recovery_envelope == attempt.draft().recovery_envelope())
            }
            http::Account::Missing => Some(false),
            http::Account::Unauthorized | http::Account::Unavailable => None,
        };
        if ours == Some(true)
            && let Some(state) = state
        {
            self.setup.key_states.insert(confirming.operation, state);
        }
        let void = ours == Some(false);
        let result = if void {
            CreateResult::Unknown
        } else {
            CreateResult::Created
        };
        let finished = self.store.finish_bootstrap_create(attempt, result);
        self.announce_setup();
        match finished {
            Err(error) => self.setup_failed(ticket, error),
            Ok(_) if void => self.recovery(ticket, Recovery::Unavailable),
            Ok(_) => self.advance_confirmation(ticket, confirming),
        }
    }

    /// The service said what it holds for the account.
    fn looked_up(
        &mut self,
        ticket: Ticket,
        attempt: LookupAttempt,
        confirming: Confirming,
        response: &HttpAnswer,
    ) {
        let (read, state) = http::read_account_named(response.as_answer());
        self.remember_bootstrap_key_state(&read, state);
        let account = match read {
            http::Account::Found(account) => Some(account),
            http::Account::Missing => None,
            http::Account::Unauthorized => return self.recovery(ticket, Recovery::NotSignedIn),
            http::Account::Unavailable => return self.recovery(ticket, Recovery::Unavailable),
        };
        let finished = self
            .store
            .finish_bootstrap_lookup(attempt, account.as_ref());
        self.announce_setup();
        match finished {
            Ok(_) => self.advance_confirmation(ticket, confirming),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// The mount closes while a step waits for the host. A step that wrote
    /// nothing ends as cancelled; one whose request can have reached the
    /// service leaves its record in the Store, and the next mount asks the
    /// service what became of it.
    pub(super) fn end_setup(&mut self) {
        self.setup.pending = None;
        self.setup.enrolled = None;
        self.setup.reviewed = None;
        self.setup.start_over_after = None;
        let joining = self.setup.join_after.take().is_some();
        // A first setup whose reconfiguration was interrupted wrote nothing
        // of its own either; the next setup resumes the journal.
        let joining = std::mem::take(&mut self.setup.keys_after) || joining;
        let Some(flow) = self.setup.flow.take() else {
            return;
        };
        let completion = match flow.step {
            Step::Account | Step::EndedAccount | Step::NewKey | Step::Key { .. } => {
                Completion::Cancelled
            }
            Step::Reconcile(_) => Completion::AccountKeys(AccountKeys::Unavailable),
            Step::Create { .. } | Step::Lookup { .. } | Step::ReadBack { .. } => {
                Completion::Recovery(Recovery::Unavailable)
            }
            Step::Device(step) => step.closing(),
            Step::Pairing(step) => step.closing(),
            // A join writes nothing before its last step, which waits for no
            // one.
            Step::Join(_) => Completion::Cancelled,
            // The Store journaled every request of a join by approval before
            // it went out; the same work continues it.
            Step::Approval(_) => Completion::Cancelled,
            // Nothing of a decision is journaled: a later list or read shows
            // where the request stands.
            Step::Approving(_) => Completion::Cancelled,
            // The list writes nothing.
            Step::Devices => Completion::Cancelled,
            // A join whose cleanup was interrupted wrote nothing of its own;
            // the cleanup's journal stays and the next join resumes it.
            Step::Cleanup(_) if joining => Completion::Cancelled,
            // The journal stays; the same work resumes it.
            Step::Cleanup(step) => step.closing(),
            // The journal stays; the same work resumes it.
            Step::AccountDeletion(step) => step.closing(),
            // The Store keeps each step of the removal; the same work
            // resumes it.
            Step::Replace(step) => step.closing(),
            // The Store journaled the request before it went out; the next
            // work asks the service about it before anything is sent again.
            Step::StartOver(_) => Completion::StartOver(crate::StartOverState::Unavailable),
        };
        self.mount.completed(flow.ticket, completion);
    }
}
