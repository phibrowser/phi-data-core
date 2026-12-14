//! Asking to start sync over from a device that is not set up (B3, S3,
//! ABI 1.64): the asking side.
//!
//! The Store's record of the request (lifecycle kind 42,
//! `data_start_over.rs`) owns every durable decision: which request may go
//! out, under which operation and input, and when it ends. This module
//! carries its steps to the host as effects and the answers back, read by
//! `phi_core::keys::reset_request`. The rules are the Mac client's at
//! `3d5863f2` (`docs/sync.md`, "Starting over from a Mac that is not set up
//! for sync"; `SyncResetRequestJournal`), with the differences that
//! `docs/sync-design.md` names:
//!
//! - The request is journaled before it goes out. A request whose answer was
//!   lost is asked about first (`GET`), and sent again under the same
//!   operation and input only when the service does not know it.
//! - A refused request is forgotten only when this send alone went out; a
//!   request that the account has no keys for is forgotten at once. No
//!   answer, and a refused token, keep it.
//! - The deletion is asked for only by `FinishStartOver`, the user's
//!   Continue, and only when the read that it starts finds the request
//!   waiting and its date come by this device's clock. Nothing retries it.
//! - An approval of the request's join row hands the record over to a join
//!   by approval of that row (format 3), which `CheckJoinApproval` then
//!   follows to the registration of this device; nothing is deleted.
//! - A store without a record that finds the account's pending request made
//!   with its own device key takes it in (the Mac has no such step).
//!
//! A new request is offered only where the host offers the feature
//! (`Policy::start_over_requests`) and the service has the routes (the
//! pending read answers no bare `404`). A record that exists is followed on
//! any host. A join by approval that goes on is withdrawn first, as
//! `CancelJoin` withdraws it, and an enrollment that ended is cleaned up
//! first, as a join cleans it up.
use super::{Session, Step as SetupStep, join::BeforeJoin};
use crate::{
    Answer, Completion, Effect, EffectResult, HttpAnswer, JoinCancellation, StartOverState, Ticket,
};
use phi_core::{
    ids::{OperationId, StoreId},
    keys::{
        DevicePublicKey,
        reset_request::{self, Created, Executed, Pending, Requested, Status, Withdrawn},
    },
};
use phi_store::data::{
    self,
    registration::Stage,
    start_over::{PutAttempt, StartOver},
};

/// What a read of the journaled request is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Then {
    /// Answer where it stands (`StartOver` over a record, `ReadStartOver`).
    Report,
    /// Withdraw it while it waits (`CancelStartOver`).
    Cancel,
    /// Have the data deleted when it waits and its date has come
    /// (`FinishStartOver`).
    Finish,
}

pub(super) enum Step {
    /// The device key: created for a new request, read to find one.
    Key {
        /// The name and platform of a new request; `None` to find one only.
        asking: Option<(String, String)>,
    },
    /// The account's pending request.
    Pending {
        device: DevicePublicKey,
        asking: Option<(String, String)>,
    },
    /// A send of the request.
    Put { attempt: PutAttempt },
    /// A read of the journaled request.
    Read { operation: OperationId, then: Then },
    /// The withdrawal.
    Cancel { operation: OperationId },
    /// The deletion.
    Execute { operation: OperationId },
}

fn new_operation() -> Result<OperationId, data::Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id)
        .map_err(|_| data::Error::Key(phi_core::keys::Error::RandomUnavailable))?;
    Ok(OperationId::from_bytes(id))
}

impl Session<'_, '_, '_> {
    fn start_over_state(&mut self, ticket: Ticket, answer: StartOverState) {
        self.mount.completed(ticket, Completion::StartOver(answer));
    }

    /// The request that the store holds, for a command.
    fn held_start_over(&self) -> Result<Option<StartOver>, data::Error> {
        self.store.start_over_request(self.token)
    }

    /// Whether the store holds a request to start over: the setup and the
    /// joins answer from it.
    pub(super) fn start_over_held(&self) -> Result<bool, data::Error> {
        Ok(self.held_start_over()?.is_some())
    }

    /// Asks to start over, or goes on with the request that the store holds.
    pub(in super::super) fn start_over(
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
            return self.start_over_state(ticket, StartOverState::Busy);
        }
        match self.held_start_over() {
            Ok(Some(record)) => return self.read_start_over_record(ticket, &record, Then::Report),
            Ok(None) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        if !self.start_over {
            return self.start_over_state(ticket, StartOverState::NotOffered);
        }
        // A join by approval that goes on is withdrawn first, as CancelJoin
        // withdraws it (the Mac withdraws its own join requests first).
        self.setup.start_over_after = Some((name.clone(), platform.clone()));
        if self.cancel_approval_join(ticket).is_some() {
            return;
        }
        self.setup.start_over_after = None;
        self.start_over_after_withdrawal(ticket, name, platform);
    }

    /// The withdrawal of a join by approval that `StartOver` ran first ended.
    /// `true` when it belonged to a `StartOver`, which this answers or
    /// continues.
    pub(super) fn start_over_withdrawn(
        &mut self,
        ticket: Ticket,
        cancellation: &JoinCancellation,
    ) -> bool {
        let Some((name, platform)) = self.setup.start_over_after.take() else {
            return false;
        };
        match cancellation {
            JoinCancellation::Cancelled { .. } => {
                self.start_over_after_withdrawal(ticket, name, platform);
            }
            JoinCancellation::Busy => self.start_over_state(ticket, StartOverState::Busy),
            _ => self.start_over_state(ticket, StartOverState::Unavailable),
        }
        true
    }

    /// Goes on with a new request once no join by approval goes on: the
    /// cleanup that a join runs first over an enrollment that ended, then
    /// the device key.
    fn start_over_after_withdrawal(&mut self, ticket: Ticket, name: String, platform: String) {
        let after = super::join::After::start_over(name, platform);
        match self.cleanup_before_join() {
            Ok(BeforeJoin::Nothing) => {}
            Ok(BeforeJoin::Refused) => {
                return self.start_over_state(ticket, StartOverState::NotJoinable);
            }
            Ok(BeforeJoin::Clean(cleanup)) => return self.clean_then_join(ticket, cleanup, after),
            Ok(BeforeJoin::Stage(mode)) => return self.stage_then_join(ticket, mode, after),
            Err(error) => return self.setup_failed(ticket, error),
        }
        // An imported enrollment that has not ended counts as paired (M6-4).
        match self.store.imported_enrollment(self.token) {
            Ok(Some((imported, _))) if imported.stage != Stage::Inactive => {
                return self.start_over_state(ticket, StartOverState::NotJoinable);
            }
            Ok(_) => {}
            Err(error) => return self.setup_failed(ticket, error),
        }
        let (name, platform) = (after.name().to_owned(), after.platform().to_owned());
        self.start_over_after_cleanup(ticket, name, platform);
    }

    /// Asks for the device key of a new request, after the cleanup that it
    /// ran first, or at once.
    pub(super) fn start_over_after_cleanup(
        &mut self,
        ticket: Ticket,
        name: String,
        platform: String,
    ) {
        self.setup_wait(
            ticket,
            Effect::CreateDeviceKey,
            SetupStep::from(Step::Key {
                asking: Some((name, platform)),
            }),
        );
    }

    /// Says where the request that the store holds stands, or finds this
    /// device's own pending request where the host offers the feature.
    pub(in super::super) fn read_start_over(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.start_over_state(ticket, StartOverState::Busy);
        }
        match self.held_start_over() {
            Ok(Some(record)) => self.read_start_over_record(ticket, &record, Then::Report),
            Ok(None) if self.start_over => self.setup_wait(
                ticket,
                Effect::ReadDeviceKey,
                SetupStep::from(Step::Key { asking: None }),
            ),
            Ok(None) => self.start_over_state(ticket, StartOverState::None),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Withdraws the request that the store holds.
    pub(in super::super) fn cancel_start_over(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.start_over_state(ticket, StartOverState::Busy);
        }
        match self.held_start_over() {
            // A request whose making is not known is asked about first.
            Ok(Some(record)) if record.join_request_id.is_none() => {
                self.read_start_over_record(ticket, &record, Then::Cancel);
            }
            Ok(Some(record)) => self.send_start_over_cancel(ticket, &record),
            Ok(None) => self.start_over_state(ticket, StartOverState::None),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// The user's Continue: the request is read, and the deletion is asked
    /// for only when it waits and its date has come.
    pub(in super::super) fn finish_start_over(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.start_over_state(ticket, StartOverState::Busy);
        }
        match self.held_start_over() {
            Ok(Some(record)) => self.read_start_over_record(ticket, &record, Then::Finish),
            Ok(None) => self.start_over_state(ticket, StartOverState::None),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    fn read_start_over_record(&mut self, ticket: Ticket, record: &StartOver, then: Then) {
        self.setup_wait(
            ticket,
            Effect::Http(reset_request::request(record.operation)),
            SetupStep::from(Step::Read {
                operation: record.operation,
                then,
            }),
        );
    }

    fn send_start_over_cancel(&mut self, ticket: Ticket, record: &StartOver) {
        self.setup_wait(
            ticket,
            Effect::Http(reset_request::cancel(
                record.operation,
                &record.device_key_id(),
            )),
            SetupStep::from(Step::Cancel {
                operation: record.operation,
            }),
        );
    }

    /// Takes an answer of the host for a step of the request.
    pub(super) fn start_over_answer(&mut self, ticket: Ticket, step: Step, answer: Answer) {
        match (step, answer) {
            (Step::Key { asking }, Answer::DeviceKey(key)) => match key.public_key() {
                Ok(device) => self.setup_wait(
                    ticket,
                    Effect::Http(reset_request::pending()),
                    SetupStep::from(Step::Pending { device, asking }),
                ),
                Err(error) => self.setup_failed(ticket, data::Error::Key(error)),
            },
            (Step::Key { asking }, Answer::Result(EffectResult::DeviceKeyMissing)) => {
                let answer = if asking.is_some() {
                    StartOverState::DeviceKeyMissing
                } else {
                    StartOverState::None
                };
                self.start_over_state(ticket, answer);
            }
            // The secret store cannot be read or written now (ABI 1.67).
            // Unlike a missing key, it does not say that no request of this
            // device's key can exist: whether one waits is not known.
            // Nothing is created, journaled or sent.
            (Step::Key { .. }, Answer::Result(EffectResult::DeviceKeyUnavailable)) => {
                self.start_over_state(ticket, StartOverState::DeviceKeyUnavailable);
            }
            (Step::Pending { device, asking }, Answer::Result(EffectResult::Http(response))) => {
                self.start_over_pending_read(ticket, device, asking, &response);
            }
            (Step::Put { attempt }, Answer::Result(EffectResult::Http(response))) => {
                self.start_over_put(ticket, attempt, &response);
            }
            (Step::Read { operation, then }, Answer::Result(EffectResult::Http(response))) => {
                self.start_over_read(ticket, operation, then, &response);
            }
            (Step::Cancel { operation }, Answer::Result(EffectResult::Http(response))) => {
                self.start_over_cancelled(ticket, operation, &response);
            }
            (Step::Execute { operation }, Answer::Result(EffectResult::Http(response))) => {
                self.start_over_executed(ticket, operation, &response);
            }
            // The registry admits only an answer of the effect's kind.
            _ => self.setup_failed(ticket, data::Error::InvalidData),
        }
    }

    /// The account's pending request, before a new one is made or to find
    /// this device's own.
    fn start_over_pending_read(
        &mut self,
        ticket: Ticket,
        device: DevicePublicKey,
        asking: Option<(String, String)>,
        response: &HttpAnswer,
    ) {
        match reset_request::read_pending(response.as_answer()) {
            // This device's own request, whose record the store does not
            // hold: taken in as waiting, and nothing is sent.
            Pending::Found(request)
                if request.device_key_id == device.id()
                    && request.public_key == device.as_bytes() =>
            {
                let adopted = self.store.adopt_start_over(
                    self.token,
                    request.operation,
                    &device,
                    &request.name,
                    &request.platform,
                    request.execute_after_ms,
                    &request.join_request_id,
                );
                match adopted {
                    Ok(record) => {
                        self.announce_setup();
                        self.start_over_waiting(ticket, &record);
                    }
                    Err(error) => self.setup_failed(ticket, error),
                }
            }
            // Another device's request waits: the service would refuse a
            // new one until its date.
            Pending::Found(request) if asking.is_some() => self.start_over_state(
                ticket,
                StartOverState::RequestExists {
                    execute_after_ms: Some(request.execute_after_ms),
                },
            ),
            Pending::Found(_) => self.start_over_state(ticket, StartOverState::None),
            Pending::None => match asking {
                Some((name, platform)) => self.stage_start_over(ticket, &device, &name, &platform),
                None => self.start_over_state(ticket, StartOverState::None),
            },
            // An instance without the routes: nothing is offered.
            Pending::RouteMissing if asking.is_some() => {
                self.start_over_state(ticket, StartOverState::NotOffered);
            }
            Pending::RouteMissing => self.start_over_state(ticket, StartOverState::None),
            Pending::Unauthorized => self.start_over_state(ticket, StartOverState::NotSignedIn),
            Pending::Unavailable => self.start_over_state(ticket, StartOverState::Unavailable),
        }
    }

    /// Journals a new request and sends it.
    fn stage_start_over(
        &mut self,
        ticket: Ticket,
        device: &DevicePublicKey,
        name: &str,
        platform: &str,
    ) {
        let staged = new_operation().and_then(|operation| {
            self.store
                .stage_start_over(self.token, operation, device, name, platform)
        });
        match staged {
            Ok(record) => {
                self.announce_setup();
                self.send_start_over(ticket, record.operation);
            }
            Err(data::Error::RecoveryRequired) => {
                self.start_over_state(ticket, StartOverState::NotJoinable);
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Sends the journaled request, under its operation and input.
    fn send_start_over(&mut self, ticket: Ticket, operation: OperationId) {
        match self.store.issue_start_over_put(self.token, operation) {
            Ok(attempt) => {
                let request = reset_request::put(
                    attempt.operation(),
                    &attempt.device.id(),
                    attempt.device.as_bytes(),
                    &attempt.name,
                    &attempt.platform,
                );
                self.setup_wait(
                    ticket,
                    Effect::Http(request),
                    SetupStep::from(Step::Put { attempt }),
                );
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// The answer to a send of the request.
    fn start_over_put(&mut self, ticket: Ticket, attempt: PutAttempt, response: &HttpAnswer) {
        let operation = attempt.operation();
        let refused = match reset_request::read_put(response.as_answer()) {
            Created::Found {
                status,
                execute_after_ms,
                join_request_id,
            } => {
                return self.start_over_settled(
                    ticket,
                    operation,
                    status,
                    execute_after_ms,
                    &join_request_id,
                );
            }
            // The account has no keys: the record goes at once, and the
            // first setup is the way.
            Created::AccountNotFound => {
                return self.end_start_over(ticket, operation, StartOverState::AccountEmpty);
            }
            // No answer, and a refused token, prove nothing: the record
            // stays, and the next command asks about it first.
            Created::Unauthorized => {
                return self.start_over_state(ticket, StartOverState::NotSignedIn);
            }
            Created::Unavailable => {
                return self.start_over_state(ticket, StartOverState::Unavailable);
            }
            Created::StaleAuthentication => StartOverState::StaleAuthentication,
            Created::DeviceKnown => StartOverState::DeviceKnown,
            Created::RequestExists { execute_after_ms } => {
                StartOverState::RequestExists { execute_after_ms }
            }
            Created::DevicesActive(activity) => StartOverState::DevicesActive {
                last_active_ms: activity.last_active_ms,
                device_name: activity.device_name,
            },
            Created::Conflict => StartOverState::Conflict,
            Created::RouteMissing => StartOverState::NotOffered,
        };
        // A refusal: the record goes only when this send alone went out.
        match self.store.refuse_start_over_put(attempt) {
            Ok(_) => {
                self.announce_setup();
                self.start_over_state(ticket, refused);
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// The answer to a read of the journaled request.
    fn start_over_read(
        &mut self,
        ticket: Ticket,
        operation: OperationId,
        then: Then,
        response: &HttpAnswer,
    ) {
        let record = match self.held_start_over() {
            Ok(Some(record)) if record.operation == operation => record,
            Ok(_) => return self.setup_failed(ticket, data::Error::StaleSession),
            Err(error) => return self.setup_failed(ticket, error),
        };
        match reset_request::read_request(response.as_answer()) {
            Requested::Found {
                status: Status::Pending,
                execute_after_ms,
                join_request_id,
            } if then != Then::Report => {
                // What the read found is recorded first.
                let recorded = self.store.record_start_over_pending(
                    self.token,
                    operation,
                    execute_after_ms,
                    &join_request_id,
                );
                let record = match recorded {
                    Ok(record) => record,
                    Err(error) => return self.setup_failed(ticket, error),
                };
                self.announce_setup();
                if then == Then::Cancel {
                    return self.send_start_over_cancel(ticket, &record);
                }
                let now = self.probe.wall_ms().unwrap_or_else(crate::wall_ms);
                if now < execute_after_ms {
                    return self.start_over_state(
                        ticket,
                        StartOverState::TooEarly {
                            execute_after_ms: Some(execute_after_ms),
                        },
                    );
                }
                self.setup_wait(
                    ticket,
                    Effect::Http(reset_request::execute(operation, &record.device_key_id())),
                    SetupStep::from(Step::Execute { operation }),
                );
            }
            Requested::Found {
                status,
                execute_after_ms,
                join_request_id,
            } => self.start_over_settled(
                ticket,
                operation,
                status,
                execute_after_ms,
                &join_request_id,
            ),
            // The service does not know the request. One whose making is not
            // known is sent again under the same operation and input, except
            // for a withdrawal; one that waited is gone (the account was
            // emptied, or the request with it).
            Requested::Missing if record.join_request_id.is_none() && then != Then::Cancel => {
                self.send_start_over(ticket, operation);
            }
            Requested::Missing => self.end_start_over(ticket, operation, StartOverState::None),
            Requested::Unauthorized => self.start_over_state(ticket, StartOverState::NotSignedIn),
            Requested::RouteMissing | Requested::Unavailable => {
                self.start_over_state(ticket, StartOverState::Unavailable);
            }
        }
    }

    /// The answer to the withdrawal.
    fn start_over_cancelled(
        &mut self,
        ticket: Ticket,
        operation: OperationId,
        response: &HttpAnswer,
    ) {
        match reset_request::read_cancel(response.as_answer()) {
            Withdrawn::Withdrawn | Withdrawn::Missing => {
                self.end_start_over(ticket, operation, StartOverState::None);
            }
            // It had ended: its status says how; without one, a read does.
            Withdrawn::NotPending(Some(status)) => self.start_over_ended(ticket, operation, status),
            Withdrawn::NotPending(None) => match self.held_start_over() {
                Ok(Some(record)) => self.read_start_over_record(ticket, &record, Then::Report),
                Ok(None) => self.start_over_state(ticket, StartOverState::None),
                Err(error) => self.setup_failed(ticket, error),
            },
            Withdrawn::Unauthorized => self.start_over_state(ticket, StartOverState::NotSignedIn),
            Withdrawn::NotRequester | Withdrawn::RouteMissing | Withdrawn::Unavailable => {
                self.start_over_state(ticket, StartOverState::Unavailable);
            }
        }
    }

    /// The answer to the deletion. Nothing sends it again.
    fn start_over_executed(
        &mut self,
        ticket: Ticket,
        operation: OperationId,
        response: &HttpAnswer,
    ) {
        match reset_request::read_execute(response.as_answer()) {
            Executed::Executed => self.end_start_over(ticket, operation, StartOverState::Executed),
            Executed::TooEarly { execute_after_ms } => {
                self.start_over_state(ticket, StartOverState::TooEarly { execute_after_ms });
            }
            // A device of the account was active: the service closed the
            // request as blocked.
            Executed::DevicesActive(activity) => self.end_start_over(
                ticket,
                operation,
                StartOverState::Blocked {
                    last_active_ms: activity.last_active_ms,
                    device_name: activity.device_name,
                },
            ),
            Executed::NotPending(Some(status)) => self.start_over_ended(ticket, operation, status),
            Executed::NotPending(None) => match self.held_start_over() {
                Ok(Some(record)) => self.read_start_over_record(ticket, &record, Then::Report),
                Ok(None) => self.start_over_state(ticket, StartOverState::None),
                Err(error) => self.setup_failed(ticket, error),
            },
            Executed::Missing => self.end_start_over(ticket, operation, StartOverState::None),
            Executed::Unauthorized => self.start_over_state(ticket, StartOverState::NotSignedIn),
            Executed::NotRequester | Executed::RouteMissing | Executed::Unavailable => {
                self.start_over_state(ticket, StartOverState::Unavailable);
            }
        }
    }

    /// The service answered the request with its status, date and join row.
    fn start_over_settled(
        &mut self,
        ticket: Ticket,
        operation: OperationId,
        status: Status,
        execute_after_ms: i64,
        join_request_id: &str,
    ) {
        if !matches!(status, Status::Pending | Status::Approved) {
            return self.start_over_ended(ticket, operation, status);
        }
        let recorded = self.store.record_start_over_pending(
            self.token,
            operation,
            execute_after_ms,
            join_request_id,
        );
        match recorded {
            Ok(record) if status == Status::Pending => {
                self.announce_setup();
                self.start_over_waiting(ticket, &record);
            }
            Ok(_) => self.start_over_ended(ticket, operation, status),
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// The request no longer waits. An approval hands the record over to a
    /// join by approval of the request's join row; any other end forgets it.
    fn start_over_ended(&mut self, ticket: Ticket, operation: OperationId, status: Status) {
        let answer = match status {
            Status::Approved => {
                let handed = new_operation().and_then(|approval| {
                    self.store
                        .approve_start_over(self.token, operation, approval)
                });
                return match handed {
                    Ok(_) => {
                        self.announce_setup();
                        self.start_over_state(ticket, StartOverState::Approved);
                    }
                    Err(error) => self.setup_failed(ticket, error),
                };
            }
            // A waiting request that a withdrawal or a deletion found ended
            // differently is read again.
            Status::Pending => {
                return match self.held_start_over() {
                    Ok(Some(record)) => self.read_start_over_record(ticket, &record, Then::Report),
                    Ok(None) => self.start_over_state(ticket, StartOverState::None),
                    Err(error) => self.setup_failed(ticket, error),
                };
            }
            Status::Denied => StartOverState::Denied,
            Status::Blocked => StartOverState::Blocked {
                last_active_ms: None,
                device_name: None,
            },
            Status::Expired => StartOverState::Expired,
            Status::Cancelled => StartOverState::None,
            Status::Executed => StartOverState::Executed,
        };
        self.end_start_over(ticket, operation, answer);
    }

    /// Forgets the record and answers.
    fn end_start_over(&mut self, ticket: Ticket, operation: OperationId, answer: StartOverState) {
        match self.store.end_start_over(self.token, operation) {
            Ok(()) => {
                self.announce_setup();
                self.start_over_state(ticket, answer);
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// Answers a waiting request: before its date, or ready for the user's
    /// Continue, by this device's clock.
    fn start_over_waiting(&mut self, ticket: Ticket, record: &StartOver) {
        let Some(execute_after_ms) = record.execute_after_ms else {
            return self.setup_failed(ticket, data::Error::InvalidData);
        };
        let code = record.device.verification_code();
        let now = self.probe.wall_ms().unwrap_or_else(crate::wall_ms);
        let answer = if now < execute_after_ms {
            StartOverState::Pending {
                execute_after_ms,
                code,
            }
        } else {
            StartOverState::Ready {
                execute_after_ms,
                code,
            }
        };
        self.start_over_state(ticket, answer);
    }
}
