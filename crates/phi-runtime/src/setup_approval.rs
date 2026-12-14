//! Joining an account that has keys by the approval of a device that the
//! account already holds (ABI 1.59): the asking side.
//!
//! The Store's requester approval owns every durable decision (accepted in
//! M3; `docs/local-transactions.md`, "Durable requester approval and
//! cancellation", and `docs/approval-recovery.md`): which request may go out,
//! what an answer means, when a grant may be opened, and the cancel latch.
//! This module carries its steps to the host as effects and the answers
//! back, read by `phi_core::keys::join`.
//!
//! The request goes out under an operation of this store
//! (`PUT /keys/v1/join-operations/{operation_uuid}`), after the store
//! withdrew earlier unbound requests of the same device key that the
//! account's list shows (a legacy client of this device can have left one).
//! The deployed service keeps both kinds of request in one table, so any
//! device of the account approves it through the legacy routes, a legacy
//! client as well as one on the core. The approval is read with the exact
//! read of the request; its sealed account key is opened with the device key
//! only in the step that stages the registration of this device, and wiped
//! there. `RegisterDevice` then registers it, as after a join with the
//! recovery code.
//!
//! One pass of `JoinByApproval` or `CheckJoinApproval` reads the request at
//! most once; the host asks again every 3 seconds while its page waits, as
//! the legacy client polls. Every request that a pass sends is journaled by
//! the Store first, so a lost answer or the end of the app leaves the same
//! operation to continue: an operation whose answer never came is sent again
//! under the same ID and input, never as another request.
use super::{Session, Step as SetupStep, join::BeforeJoin};
use crate::{
    Answer, Completion, Effect, EffectResult, HttpAnswer, JoinApproval, JoinCancellation, Ticket,
};
use phi_core::{
    ids::{OperationId, StoreId},
    keys::{
        DevicePrivateKey,
        approval::PendingRequest,
        join::{self, OperationAnswer, Pending, Requested, Resolved},
    },
};
use phi_store::data::{
    self,
    approval::{
        Approval, ListAttempt, ListResult, OperationAttempt, OperationResult, Phase, PollAttempt,
        PollResult, RequestStatus, WithdrawalAttempt, WithdrawalResult,
    },
    registration::{Origin, Stage},
};

/// What one pass carries from one request to the next.
pub(super) struct Asking {
    operation: OperationId,
    /// The device key, for the grant; `None` in a cancellation, which opens
    /// nothing.
    key: Option<DevicePrivateKey>,
    /// The request was read in this pass.
    polled: bool,
    /// When the request stops waiting, as the last read said.
    expires_ms: Option<i64>,
    /// The pass answers `CancelJoin`.
    cancelling: bool,
}

pub(super) enum Step {
    /// The device key: created when the host has none for a new request,
    /// read for one that the store holds.
    Key {
        name: String,
        platform: String,
        check: bool,
    },
    List {
        attempt: ListAttempt,
        asking: Asking,
    },
    Withdraw {
        attempt: WithdrawalAttempt,
        asking: Asking,
    },
    Operation {
        attempt: OperationAttempt,
        asking: Asking,
    },
    Poll {
        attempt: PollAttempt,
        asking: Asking,
    },
}

/// Whether a journal still goes on: not ended, and not an approval whose
/// registration was staged.
fn live(approval: &Approval, staged: bool) -> bool {
    match approval.phase {
        Phase::Cancelled | Phase::Refused | Phase::Denied | Phase::Expired => false,
        Phase::Granted => !staged,
        _ => true,
    }
}

fn new_operation() -> Result<OperationId, data::Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id)
        .map_err(|_| data::Error::Key(phi_core::keys::Error::RandomUnavailable))?;
    Ok(OperationId::from_bytes(id))
}

impl Session<'_, '_, '_> {
    fn approval(&mut self, ticket: Ticket, answer: JoinApproval) {
        self.mount
            .completed(ticket, Completion::JoinApproval(answer));
    }

    /// The latest join by approval of this store, and whether the
    /// registration of this device was staged from it.
    pub(super) fn held_approval(&self) -> Result<Option<(Approval, bool)>, data::Error> {
        let Some(approval) = self.store.current_approval(self.token)? else {
            return Ok(None);
        };
        let staged =
            self.store
                .joined_registration(self.token)?
                .is_some_and(|(registration, _)| {
                    registration.origin == Origin::Approval(approval.operation)
                });
        Ok(Some((approval, staged)))
    }

    /// The join by approval that waits for another device, for the stage of
    /// the setup: one that goes on and was not cancelled.
    pub(super) fn awaited_approval(&self) -> Result<Option<Approval>, data::Error> {
        Ok(self
            .held_approval()?
            .filter(|(approval, staged)| live(approval, *staged) && !approval.cancelled)
            .map(|(approval, _)| approval))
    }

    /// Asks another device of the account to approve this one, or goes on
    /// with the request that the store holds.
    pub(in super::super) fn join_by_approval(
        &mut self,
        ticket: Ticket,
        store: StoreId,
        name: String,
        platform: String,
    ) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.approval(ticket, JoinApproval::Busy);
        }
        // A request of this device to start over goes on (ABI 1.64): it is
        // withdrawn first (CancelStartOver); its approval is followed by
        // CheckJoinApproval.
        match self.start_over_held() {
            Ok(true) => return self.approval(ticket, JoinApproval::NotJoinable),
            Ok(false) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        // A request that goes on, a cancelled one whose withdrawal is
        // unfinished included, is continued with the key that it was made
        // for; no cleanup runs before it.
        match self.held_approval() {
            Ok(Some((approval, staged))) if live(&approval, staged) => {
                return self.setup_wait(
                    ticket,
                    Effect::ReadDeviceKey,
                    SetupStep::from(Step::Key {
                        name,
                        platform,
                        check: false,
                    }),
                );
            }
            Ok(_) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        // Over an enrollment that ended, the cleanup that a join with the
        // recovery code runs first runs first (the coordinator's ruling R5 of
        // 2026-12-04).
        let after = super::join::After::approval(name, platform);
        match self.cleanup_before_join() {
            Ok(BeforeJoin::Nothing) => {}
            Ok(BeforeJoin::Refused) => return self.approval(ticket, JoinApproval::NotJoinable),
            Ok(BeforeJoin::Clean(cleanup)) => return self.clean_then_join(ticket, cleanup, after),
            Ok(BeforeJoin::Stage(mode)) => return self.stage_then_join(ticket, mode, after),
            Err(error) => return self.setup_failed(ticket, error),
        }
        // An imported enrollment that has not ended counts as paired (M6-4).
        match self.store.imported_enrollment(self.token) {
            Ok(Some((imported, _))) if imported.stage != Stage::Inactive => {
                return self.approval(ticket, JoinApproval::NotJoinable);
            }
            Ok(_) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        self.approval_after_cleanup(ticket, name_of(&after), platform_of(&after));
    }

    /// Continues a join by approval after the cleanup that it ran first, or
    /// at once: the device key, which the host creates when it has none.
    pub(super) fn approval_after_cleanup(
        &mut self,
        ticket: Ticket,
        name: String,
        platform: String,
    ) {
        self.setup_wait(
            ticket,
            Effect::CreateDeviceKey,
            SetupStep::from(Step::Key {
                name,
                platform,
                check: false,
            }),
        );
    }

    /// Reads the request that the store holds once.
    pub(in super::super) fn check_join_approval(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.approval(ticket, JoinApproval::Busy);
        }
        match self.held_approval() {
            Ok(Some((approval, staged))) if live(&approval, staged) && !approval.cancelled => self
                .setup_wait(
                    ticket,
                    Effect::ReadDeviceKey,
                    SetupStep::from(Step::Key {
                        name: approval.name,
                        platform: approval.platform,
                        check: true,
                    }),
                ),
            Ok(_) => self.approval(ticket, JoinApproval::NothingStaged),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Cancels the join by approval that goes on, for `CancelJoin`: the
    /// Store latches the cancellation first, then the request is withdrawn
    /// at the service. `None`: the store holds none that goes on.
    pub(super) fn cancel_approval_join(&mut self, ticket: Ticket) -> Option<()> {
        let (approval, _) = match self.held_approval() {
            Ok(Some((approval, staged))) if live(&approval, staged) => (approval, staged),
            Ok(_) => return None,
            Err(error) => {
                self.setup_failed(ticket, error);
                return Some(());
            }
        };
        if !approval.cancelled {
            // The pairing's check built on this join no longer stands.
            self.drop_pairing(None);
            if let Err(error) = self.store.cancel_approval(self.token, approval.operation) {
                self.setup_failed(ticket, error);
                return Some(());
            }
            self.announce_setup();
        }
        self.advance_approval(
            ticket,
            Asking {
                operation: approval.operation,
                key: None,
                polled: false,
                expires_ms: None,
                cancelling: true,
            },
        );
        Some(())
    }

    /// Takes an answer of the host for a step of the join by approval.
    pub(super) fn approval_answer(&mut self, ticket: Ticket, step: Step, answer: Answer) {
        match (step, answer) {
            (
                Step::Key {
                    name,
                    platform,
                    check,
                },
                Answer::DeviceKey(key),
            ) => self.asking(ticket, name, platform, check, key),
            (Step::Key { .. }, Answer::Result(EffectResult::DeviceKeyMissing)) => {
                self.approval(ticket, JoinApproval::DeviceKeyMissing);
            }
            // The secret store cannot be read or written now (ABI 1.67):
            // nothing is created, staged or sent, and a request that the
            // store holds stays as it was.
            (Step::Key { .. }, Answer::Result(EffectResult::DeviceKeyUnavailable)) => {
                self.approval(ticket, JoinApproval::DeviceKeyUnavailable);
            }
            (Step::List { attempt, asking }, Answer::Result(EffectResult::Http(response))) => {
                self.approval_listed(ticket, attempt, asking, &response);
            }
            (Step::Withdraw { attempt, asking }, Answer::Result(EffectResult::Http(response))) => {
                self.approval_withdrawn(ticket, attempt, asking, &response);
            }
            (Step::Operation { attempt, asking }, Answer::Result(EffectResult::Http(response))) => {
                self.approval_operated(ticket, attempt, asking, &response);
            }
            (Step::Poll { attempt, asking }, Answer::Result(EffectResult::Http(response))) => {
                self.approval_polled(ticket, attempt, asking, &response);
            }
            // The registry admits only an answer of the effect's kind.
            _ => self.setup_failed(ticket, data::Error::InvalidData),
        }
    }

    /// The host answered with the device key: the request that the store
    /// holds goes on with it, or a new one is staged for it.
    fn asking(
        &mut self,
        ticket: Ticket,
        name: String,
        platform: String,
        check: bool,
        key: DevicePrivateKey,
    ) {
        let public = match key.public_key() {
            Ok(public) => public,
            Err(error) => return self.setup_failed(ticket, data::Error::Key(error)),
        };
        let held = match self.held_approval() {
            Ok(held) => held.filter(|(approval, staged)| live(approval, *staged)),
            Err(error) => return self.setup_failed(ticket, error),
        };
        let operation = match held {
            Some((approval, _)) if approval.device != public => {
                return self.approval(ticket, JoinApproval::DeviceKeyChanged);
            }
            Some((approval, _)) => approval.operation,
            None if check => return self.approval(ticket, JoinApproval::NothingStaged),
            None => {
                let staged = new_operation().and_then(|operation| {
                    self.store
                        .stage_approval(self.token, operation, &public, &name, &platform)
                });
                match staged {
                    Ok(approval) => {
                        self.announce_setup();
                        approval.operation
                    }
                    Err(data::Error::RecoveryRequired) => {
                        return self.approval(ticket, JoinApproval::NotJoinable);
                    }
                    Err(error) => return self.setup_failed(ticket, error),
                }
            }
        };
        self.advance_approval(
            ticket,
            Asking {
                operation,
                key: Some(key),
                polled: false,
                expires_ms: None,
                cancelling: false,
            },
        );
    }

    /// Takes the next step of the journal, or answers where it stands.
    fn advance_approval(&mut self, ticket: Ticket, asking: Asking) {
        let approval = match self.store.inspect_approval(self.token, asking.operation) {
            Ok(Some(approval)) => approval,
            Ok(None) => return self.setup_failed(ticket, data::Error::InvalidData),
            Err(error) => return self.setup_failed(ticket, error),
        };
        let cancelling = asking.cancelling;
        let ended = |answer: JoinApproval| {
            if cancelling {
                Err(JoinCancellation::Cancelled { registered: false })
            } else {
                Ok(answer)
            }
        };
        let answer = match approval.phase {
            Phase::Cancelled => ended(JoinApproval::Cancelled),
            Phase::Refused => ended(JoinApproval::Refused),
            Phase::Denied => ended(JoinApproval::Denied),
            Phase::Expired => ended(JoinApproval::Expired),
            // A request whose operation went out: sent again, or withdrawn
            // under it.
            Phase::CreationUncertain => return self.send_operation(ticket, asking),
            Phase::Withdrawing if approval.cancelled => {
                // The withdrawal of the operation's request, or of an
                // unbound one that the preflight found.
                return match self
                    .store
                    .issue_approval_operation(self.token, asking.operation)
                {
                    Err(data::Error::RecoveryRequired) => self.send_withdrawal(ticket, asking),
                    issued => self.operation_issued(ticket, asking, issued),
                };
            }
            Phase::Withdrawing => return self.send_withdrawal(ticket, asking),
            Phase::ReadyToCreate => {
                // The permit to create lives in the mount that listed.
                return match self
                    .store
                    .issue_approval_operation(self.token, asking.operation)
                {
                    Err(data::Error::RecoveryRequired) => self.send_list(ticket, asking),
                    issued => self.operation_issued(ticket, asking, issued),
                };
            }
            Phase::Preflight | Phase::Ambiguous => return self.send_list(ticket, asking),
            _ if asking.cancelling => Err(JoinCancellation::Unavailable),
            Phase::Waiting if asking.polled => Ok(JoinApproval::Waiting {
                code: approval.device.verification_code(),
                expires_ms: asking.expires_ms,
            }),
            Phase::Waiting => return self.send_poll(ticket, asking),
            Phase::Granted => return self.stage_approved(ticket, asking, &approval),
        };
        match answer {
            Ok(answer) => self.approval(ticket, answer),
            Err(cancellation) => self.cancellation_ended(ticket, cancellation),
        }
    }

    /// A withdrawal ended: the answer to `CancelJoin`, or the next step of a
    /// request to start over that ran it first (ABI 1.64).
    fn cancellation_ended(&mut self, ticket: Ticket, cancellation: JoinCancellation) {
        if self.start_over_withdrawn(ticket, &cancellation) {
            return;
        }
        self.mount
            .completed(ticket, Completion::JoinCancellation(cancellation));
    }

    /// Answers a pass that a request without a readable answer ended.
    fn approval_unanswered(&mut self, ticket: Ticket, asking: &Asking, answer: JoinApproval) {
        if asking.cancelling {
            return self.cancellation_ended(ticket, JoinCancellation::Unavailable);
        }
        self.approval(ticket, answer);
    }

    fn send_list(&mut self, ticket: Ticket, asking: Asking) {
        match self.store.issue_approval_list(self.token, asking.operation) {
            Ok(attempt) => self.setup_wait(
                ticket,
                Effect::Http(join::pending()),
                SetupStep::from(Step::List { attempt, asking }),
            ),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    fn approval_listed(
        &mut self,
        ticket: Ticket,
        attempt: ListAttempt,
        asking: Asking,
        response: &HttpAnswer,
    ) {
        let read = join::read_pending(response.as_answer());
        let rows: Vec<PendingRequest> = match &read {
            Pending::Listed(list) => list
                .iter()
                .map(|item| PendingRequest {
                    request_id: item.request_id.clone(),
                    public_key: item.public_key.clone(),
                })
                .collect(),
            _ => Vec::new(),
        };
        let result = match read {
            Pending::Listed(_) => ListResult::Pending(&rows),
            Pending::Unauthorized => ListResult::Unauthorized,
            Pending::Unavailable => ListResult::Unavailable,
        };
        if let Err(error) = self.store.finish_approval_list(attempt, result) {
            return self.setup_failed(ticket, error);
        }
        match read {
            Pending::Listed(_) => self.advance_approval(ticket, asking),
            Pending::Unauthorized => {
                self.approval_unanswered(ticket, &asking, JoinApproval::NotSignedIn)
            }
            Pending::Unavailable => {
                self.approval_unanswered(ticket, &asking, JoinApproval::Unavailable)
            }
        }
    }

    fn send_withdrawal(&mut self, ticket: Ticket, asking: Asking) {
        let attempt = match self
            .store
            .issue_approval_withdrawal(self.token, asking.operation)
        {
            Ok(attempt) => attempt,
            Err(error) => return self.setup_failed(ticket, error),
        };
        match join::deny(attempt.request_id()) {
            Some(request) => self.setup_wait(
                ticket,
                Effect::Http(request),
                SetupStep::from(Step::Withdraw { attempt, asking }),
            ),
            // The service listed an ID that cannot be sent back; nothing is
            // withdrawn and the journal stays as it is.
            None => self.approval_unanswered(ticket, &asking, JoinApproval::Unavailable),
        }
    }

    fn approval_withdrawn(
        &mut self,
        ticket: Ticket,
        attempt: WithdrawalAttempt,
        asking: Asking,
        response: &HttpAnswer,
    ) {
        let result = match join::read_resolved(response.as_answer()) {
            Resolved::Done => WithdrawalResult::Withdrawn,
            Resolved::NotPending => WithdrawalResult::NotPending,
            Resolved::Missing => WithdrawalResult::NotFound,
            Resolved::Unauthorized => WithdrawalResult::Unauthorized,
            _ => WithdrawalResult::Unavailable,
        };
        if let Err(error) = self.store.finish_approval_withdrawal(attempt, result) {
            return self.setup_failed(ticket, error);
        }
        match result {
            WithdrawalResult::Unauthorized => {
                self.approval_unanswered(ticket, &asking, JoinApproval::NotSignedIn)
            }
            WithdrawalResult::Unavailable => {
                self.approval_unanswered(ticket, &asking, JoinApproval::Unavailable)
            }
            _ => self.advance_approval(ticket, asking),
        }
    }

    fn send_operation(&mut self, ticket: Ticket, asking: Asking) {
        let issued = self
            .store
            .issue_approval_operation(self.token, asking.operation);
        self.operation_issued(ticket, asking, issued);
    }

    fn operation_issued(
        &mut self,
        ticket: Ticket,
        asking: Asking,
        issued: Result<OperationAttempt, data::Error>,
    ) {
        match issued {
            Ok(attempt) => {
                let request = join::operation(
                    attempt.operation(),
                    attempt.device().as_bytes(),
                    attempt.name(),
                    attempt.platform(),
                    attempt.cancelled(),
                );
                self.setup_wait(
                    ticket,
                    Effect::Http(request),
                    SetupStep::from(Step::Operation { attempt, asking }),
                );
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    fn approval_operated(
        &mut self,
        ticket: Ticket,
        attempt: OperationAttempt,
        asking: Asking,
        response: &HttpAnswer,
    ) {
        let read = join::read_operation(response.as_answer());
        let result = match &read {
            OperationAnswer::Receipt {
                operation,
                request_id,
                cancelled,
            } => OperationResult::Receipt {
                operation: *operation,
                request_id,
                cancelled: *cancelled,
            },
            OperationAnswer::Conflict => OperationResult::Conflict,
            OperationAnswer::Unauthorized => OperationResult::Unauthorized,
            // A full quota proves nothing of an earlier attempt.
            OperationAnswer::TooManyPending | OperationAnswer::Unavailable => {
                OperationResult::Unavailable
            }
        };
        if let Err(error) = self.store.finish_approval_operation(attempt, result) {
            return self.setup_failed(ticket, error);
        }
        self.announce_setup();
        match read {
            OperationAnswer::Receipt { .. } | OperationAnswer::Conflict => {
                self.advance_approval(ticket, asking)
            }
            OperationAnswer::TooManyPending => {
                self.approval_unanswered(ticket, &asking, JoinApproval::TooManyPending)
            }
            OperationAnswer::Unauthorized => {
                self.approval_unanswered(ticket, &asking, JoinApproval::NotSignedIn)
            }
            OperationAnswer::Unavailable => {
                self.approval_unanswered(ticket, &asking, JoinApproval::Unavailable)
            }
        }
    }

    fn send_poll(&mut self, ticket: Ticket, asking: Asking) {
        let attempt = match self.store.issue_approval_poll(self.token, asking.operation) {
            Ok(attempt) => attempt,
            Err(error) => return self.setup_failed(ticket, error),
        };
        match join::request(attempt.request_id()) {
            Some(request) => self.setup_wait(
                ticket,
                Effect::Http(request),
                SetupStep::from(Step::Poll { attempt, asking }),
            ),
            None => self.approval_unanswered(ticket, &asking, JoinApproval::Unavailable),
        }
    }

    fn approval_polled(
        &mut self,
        ticket: Ticket,
        attempt: PollAttempt,
        mut asking: Asking,
        response: &HttpAnswer,
    ) {
        let read = join::read_request(response.as_answer());
        let request = match &read {
            Requested::Found(detail) => Some(PendingRequest {
                request_id: detail.request.request_id.clone(),
                public_key: detail.request.public_key.clone(),
            }),
            _ => None,
        };
        let result = match (&read, &request) {
            (Requested::Found(detail), Some(request)) => {
                let status = match detail.request.status.as_str() {
                    "pending" => Some(RequestStatus::Pending),
                    "approved" => Some(RequestStatus::Approved(&detail.envelope)),
                    "denied" => Some(RequestStatus::Denied),
                    "expired" => Some(RequestStatus::Expired),
                    _ => None,
                };
                // An operation-bound request is read only with the service's
                // latch; a service that does not name it proves nothing.
                match (status, detail.operation_cancelled) {
                    (Some(status), Some(cancelled)) => PollResult::Operation {
                        request,
                        status,
                        cancelled,
                    },
                    _ => PollResult::Unavailable,
                }
            }
            (Requested::Missing, _) => PollResult::NotFound,
            (Requested::Unauthorized, _) => PollResult::Unauthorized,
            _ => PollResult::Unavailable,
        };
        let readable = matches!(result, PollResult::Operation { .. });
        // The key state that the approver named with the grant, from the same
        // answer as the grant.
        if let Requested::Found(detail) = &read
            && detail.request.status == "approved"
        {
            match &detail.granted_key_state {
                Some(state) => self
                    .setup
                    .key_states
                    .insert(asking.operation, state.clone()),
                None => self.setup.key_states.remove(&asking.operation),
            };
        }
        if let Err(error) = self.store.finish_approval_poll(attempt, result) {
            return self.setup_failed(ticket, error);
        }
        asking.polled = true;
        if let Requested::Found(detail) = &read {
            asking.expires_ms = Some(detail.request.deadline_ms());
        }
        match read {
            _ if readable => self.advance_approval(ticket, asking),
            Requested::Unauthorized => {
                self.approval_unanswered(ticket, &asking, JoinApproval::NotSignedIn)
            }
            _ => self.approval_unanswered(ticket, &asking, JoinApproval::Unavailable),
        }
    }

    /// Another device approved: the grant is opened with the device key and
    /// the registration of this device staged. A grant that this mount did
    /// not read is read again first.
    fn stage_approved(&mut self, ticket: Ticket, asking: Asking, approval: &Approval) {
        let Some(key) = asking.key.as_ref() else {
            return self.approval_unanswered(ticket, &asking, JoinApproval::Unavailable);
        };
        let staged = new_operation().and_then(|operation| {
            self.store
                .stage_approval_registration(
                    self.token,
                    operation,
                    approval.operation,
                    key,
                    &approval.name,
                    &approval.platform,
                )
                .map(|_| operation)
        });
        match staged {
            Ok(operation) => {
                if let Some(state) = self.setup.key_states.get(&approval.operation).cloned() {
                    self.setup.key_states.insert(operation, state);
                }
                self.announce_setup();
                self.approval(ticket, JoinApproval::Approved);
            }
            // The permit to open the grant lives in the mount that read it.
            Err(data::Error::RecoveryRequired) if !asking.polled => self.send_poll(ticket, asking),
            Err(error) => self.setup_failed(ticket, error),
        }
    }
}

fn name_of(after: &super::join::After) -> String {
    after.name().to_owned()
}

fn platform_of(after: &super::join::After) -> String {
    after.platform().to_owned()
}
