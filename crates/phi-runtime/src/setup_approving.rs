//! Approving and denying the join of another device (ABI 1.60): the
//! approving side of the join by approval.
//!
//! The requests are read and resolved through the legacy routes of the key
//! service, which serve the requests of legacy clients and of clients on the
//! core alike (one table on sync-service `8c5b3d8`), read by
//! `phi_core::keys::join` against the reference of the legacy Mac client.
//! Nothing here is journaled (the coordinator's ruling R2 of 2026-12-04): a
//! decision whose answer is lost is settled by reading the request again,
//! and a decision that the service did not take can be sent again.
//!
//! Before it seals the account key, the core reads the request again and
//! approves only one that still waits, that has not expired, whose key is a
//! device key other than this device's, and whose verification code is the
//! one that the user compared (ruling R3); this is stricter than the legacy
//! client, which approves from the list. The account key is opened with this
//! device's key under the authorization of the pass that reached `Ready`,
//! sealed for the asking device inside the Store and wiped; only the sealed
//! envelope leaves, in the body of the approve.
//!
//! A request to start sync over (ABI 1.61) is answered here too, where the
//! host offers the feature (`Policy::start_over_requests`), as the Mac client
//! at `3d5863f2` answers it. The service lists the asking device's join
//! request among the ordinary ones and nothing marks it, so the account's
//! pending request to start over is read before the list, and again before
//! each decision: its join request is listed apart, approving it is checked
//! against the pending request as well as against the compared code, and
//! denying it declines the request through its own route with this device's
//! ID, which the service records as this device's answer; the join route
//! would deny it with no answer recorded. A pending read that cannot be read
//! decides nothing. An instance without the routes (a `404` without a code)
//! has no such request: everything goes on as before.
use super::{Session, Step as SetupStep};
use crate::{
    Answer, Completion, Effect, EffectResult, HttpAnswer, JoinRequestDecision, JoinRequests,
    PendingJoinRequest, StartOverRequest, Ticket,
};
use phi_core::{
    ids::{OperationId, StoreId},
    keys::{
        DevicePublicKey,
        join::{self, Pending, Requested, Resolved},
        reset_request::{self, Declined, ResetRequest},
    },
};
use phi_store::data;

/// A device clock that runs ahead by up to this much still approves a
/// request that the service holds as waiting; the service decides.
const CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

pub(super) enum Step {
    /// `ListJoinRequests`: the account's pending request to start over, read
    /// before the list.
    ListStartOver,
    /// `ListJoinRequests`: the waiting requests, with the pending request to
    /// start over that was read before them.
    List {
        start_over: Option<Box<ResetRequest>>,
    },
    /// `ApproveJoinRequest` or `DenyJoinRequest`: the account's pending
    /// request to start over, read before anything is sealed or sent.
    Classify {
        request_id: String,
        code: Option<String>,
    },
    /// `ApproveJoinRequest`: the request read again before anything is
    /// sealed, with the pending request to start over whose join request it
    /// is.
    Read {
        request_id: String,
        code: String,
        start_over: Option<Box<ResetRequest>>,
    },
    /// `DenyJoinRequest` of a request to start over: its decline.
    Decline { operation: OperationId },
    /// The request to start over read after a decline whose answer proves
    /// nothing.
    DeclineSettle { operation: OperationId },
    /// `ApproveJoinRequest` or `DenyJoinRequest`: the decision sent, with
    /// the ID of this device for an approve.
    Decide {
        request_id: String,
        approver: Option<String>,
    },
    /// The request read after a decision whose answer proves nothing.
    Settle {
        request_id: String,
        approver: Option<String>,
    },
}

impl Session<'_, '_, '_> {
    fn decision(&mut self, ticket: Ticket, answer: JoinRequestDecision) {
        self.mount
            .completed(ticket, Completion::JoinRequestDecision(answer));
    }

    /// The public key of this device, when the unlock holds it.
    fn own_public_key(&self) -> Option<DevicePublicKey> {
        self.ready_device_key()
            .and_then(|(_, key)| key.public_key().ok())
    }

    pub(in super::super) fn list_join_requests(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self
                .mount
                .completed(ticket, Completion::JoinRequests(JoinRequests::Busy));
        }
        if self.start_over {
            return self.setup_wait(
                ticket,
                Effect::Http(reset_request::pending()),
                SetupStep::from(Step::ListStartOver),
            );
        }
        self.list_waiting(ticket, None);
    }

    fn list_waiting(&mut self, ticket: Ticket, start_over: Option<Box<ResetRequest>>) {
        self.setup_wait(
            ticket,
            Effect::Http(join::pending()),
            SetupStep::from(Step::List { start_over }),
        );
    }

    pub(in super::super) fn decide_join_request(
        &mut self,
        ticket: Ticket,
        store: StoreId,
        request_id: String,
        code: Option<String>,
    ) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.decision(ticket, JoinRequestDecision::Busy);
        }
        if join::request(&request_id).is_none() {
            return self.decision(ticket, JoinRequestDecision::Changed);
        }
        if code.is_some() && self.ready_device_key().is_none() {
            return self.decision(ticket, JoinRequestDecision::NotReady);
        }
        if self.start_over {
            return self.setup_wait(
                ticket,
                Effect::Http(reset_request::pending()),
                SetupStep::from(Step::Classify { request_id, code }),
            );
        }
        self.decide_ordinary(ticket, request_id, code, None);
    }

    /// The decision on a join request, with the pending request to start
    /// over whose join request it is, if it is one.
    fn decide_ordinary(
        &mut self,
        ticket: Ticket,
        request_id: String,
        code: Option<String>,
        start_over: Option<Box<ResetRequest>>,
    ) {
        let read = join::request(&request_id).expect("the ID was checked");
        match code {
            Some(code) => {
                self.setup_wait(
                    ticket,
                    Effect::Http(read),
                    SetupStep::from(Step::Read {
                        request_id,
                        code,
                        start_over,
                    }),
                );
            }
            None => {
                let deny = join::deny(&request_id).expect("the ID was checked");
                self.setup_wait(
                    ticket,
                    Effect::Http(deny),
                    SetupStep::from(Step::Decide {
                        request_id,
                        approver: None,
                    }),
                );
            }
        }
    }

    pub(super) fn approving_answer(&mut self, ticket: Ticket, step: Step, answer: Answer) {
        let Answer::Result(EffectResult::Http(response)) = answer else {
            // The registry admits only an answer of the effect's kind.
            return self.setup_failed(ticket, data::Error::InvalidData);
        };
        match step {
            Step::ListStartOver => {
                // A read that fails classifies nothing here: each decision
                // reads it again.
                let start_over = match reset_request::read_pending(response.as_answer()) {
                    reset_request::Pending::Found(request) => Some(request),
                    _ => None,
                };
                self.list_waiting(ticket, start_over);
            }
            Step::List { start_over } => self.join_requests_listed(ticket, &response, start_over),
            Step::Classify { request_id, code } => {
                self.classified(ticket, request_id, code, &response)
            }
            Step::Read {
                request_id,
                code,
                start_over,
            } => self.approve_after_read(ticket, request_id, &code, start_over, &response),
            Step::Decline { operation } => self.declined(ticket, operation, &response),
            Step::DeclineSettle { operation } => self.decline_settled(ticket, operation, &response),
            Step::Decide {
                request_id,
                approver,
            } => self.decided(ticket, request_id, approver, &response),
            Step::Settle {
                request_id,
                approver,
            } => self.settled(ticket, &request_id, approver.as_deref(), &response),
        }
    }

    fn join_requests_listed(
        &mut self,
        ticket: Ticket,
        response: &HttpAnswer,
        start_over: Option<Box<ResetRequest>>,
    ) {
        let answer = match join::read_pending(response.as_answer()) {
            Pending::Listed(list) => {
                let own = self.own_public_key();
                let joining = start_over
                    .as_ref()
                    .map(|request| request.join_request_id.clone());
                // The request's join request waits among the listed ones
                // until its date.
                let waits = list.iter().any(|item| {
                    item.status == "pending" && Some(&item.request_id) == joining.as_ref()
                });
                let requests = list
                    .into_iter()
                    .filter(|item| item.status == "pending")
                    .filter(|item| Some(&item.request_id) != joining.as_ref())
                    .filter_map(|item| {
                        let key = DevicePublicKey::from_bytes(&item.public_key).ok()?;
                        if own.as_ref() == Some(&key) {
                            return None;
                        }
                        Some(PendingJoinRequest {
                            verification_code: key.verification_code(),
                            expires_ms: item.deadline_ms(),
                            request_id: item.request_id,
                            name: item.name,
                            platform: item.platform,
                            created_ms: item.created_ms,
                        })
                    })
                    .collect();
                let now = self.probe.wall_ms().unwrap_or_else(crate::wall_ms);
                let start_over = start_over.map(|request| {
                    let key = DevicePublicKey::from_bytes(&request.public_key)
                        .ok()
                        .filter(|key| own.as_ref() != Some(key));
                    StartOverRequest {
                        verification_code: key
                            .as_ref()
                            .map(DevicePublicKey::verification_code)
                            .unwrap_or_default(),
                        approvable: waits && key.is_some() && now < request.execute_after_ms,
                        join_request_id: request.join_request_id,
                        name: request.name,
                        platform: request.platform,
                        created_ms: request.created_ms,
                        execute_after_ms: request.execute_after_ms,
                    }
                });
                JoinRequests::Listed {
                    requests,
                    start_over,
                }
            }
            Pending::Unauthorized => JoinRequests::NotSignedIn,
            Pending::Unavailable => JoinRequests::Unavailable,
        };
        self.mount
            .completed(ticket, Completion::JoinRequests(answer));
    }

    /// The account's pending request to start over was read before a
    /// decision. The decision on its join request is the request's own: an
    /// approve is checked against it, and a deny declines it.
    fn classified(
        &mut self,
        ticket: Ticket,
        request_id: String,
        code: Option<String>,
        response: &HttpAnswer,
    ) {
        let start_over = match reset_request::read_pending(response.as_answer()) {
            reset_request::Pending::Found(request) if request.join_request_id == request_id => {
                request
            }
            reset_request::Pending::Found(_)
            | reset_request::Pending::None
            | reset_request::Pending::RouteMissing => {
                return self.decide_ordinary(ticket, request_id, code, None);
            }
            // A read that fails decides nothing.
            reset_request::Pending::Unauthorized => {
                return self.decision(ticket, JoinRequestDecision::NotSignedIn);
            }
            reset_request::Pending::Unavailable => {
                return self.decision(ticket, JoinRequestDecision::Unavailable);
            }
        };
        let now = self.probe.wall_ms().unwrap_or_else(crate::wall_ms);
        if code.is_some() {
            // Past its date its join request can no longer be approved.
            if now >= start_over.execute_after_ms {
                return self.decision(ticket, JoinRequestDecision::Expired);
            }
            return self.decide_ordinary(ticket, request_id, code, Some(start_over));
        }
        // The decline names this device, which must hold the account key.
        let Some(device) = self.own_public_key().map(|key| key.id()) else {
            return self.decision(ticket, JoinRequestDecision::NotReady);
        };
        let operation = start_over.operation;
        self.setup_wait(
            ticket,
            Effect::Http(reset_request::deny(operation, &device)),
            SetupStep::from(Step::Decline { operation }),
        );
    }

    /// The service answered the decline of a request to start over.
    fn declined(&mut self, ticket: Ticket, operation: OperationId, response: &HttpAnswer) {
        let answer = match reset_request::read_deny(response.as_answer()) {
            Declined::Declined => JoinRequestDecision::DeclinedStartOver,
            Declined::NotPending(Some(reset_request::Status::Expired)) => {
                JoinRequestDecision::Expired
            }
            Declined::NotPending(_) | Declined::Missing => JoinRequestDecision::AlreadyResolved,
            Declined::NotEnrolled => JoinRequestDecision::NotEnrolled,
            Declined::Unauthorized => JoinRequestDecision::NotSignedIn,
            // Nothing known: the request is read again.
            Declined::RouteMissing | Declined::Unavailable => {
                return self.setup_wait(
                    ticket,
                    Effect::Http(reset_request::request(operation)),
                    SetupStep::from(Step::DeclineSettle { operation }),
                );
            }
        };
        self.decision(ticket, answer);
    }

    /// The request to start over as it stands after a decline whose answer
    /// proved nothing. A declined request is told as declined: the user
    /// declined it here, whoever's answer landed.
    fn decline_settled(&mut self, ticket: Ticket, _operation: OperationId, response: &HttpAnswer) {
        use reset_request::{Requested as Read, Status};
        let answer = match reset_request::read_request(response.as_answer()) {
            Read::Found {
                status: Status::Denied,
                ..
            } => JoinRequestDecision::DeclinedStartOver,
            Read::Found {
                status: Status::Expired,
                ..
            } => JoinRequestDecision::Expired,
            // The decline did not land: it can be sent again.
            Read::Found {
                status: Status::Pending,
                ..
            } => JoinRequestDecision::Unavailable,
            Read::Found { .. } | Read::Missing => JoinRequestDecision::AlreadyResolved,
            Read::Unauthorized => JoinRequestDecision::NotSignedIn,
            Read::RouteMissing | Read::Unavailable => JoinRequestDecision::Unavailable,
        };
        self.decision(ticket, answer);
    }

    /// The request was read again: the account key is sealed for it and the
    /// approve sent, or nothing is. The join request of a request to start
    /// over must carry the key that the pending request names.
    fn approve_after_read(
        &mut self,
        ticket: Ticket,
        request_id: String,
        code: &str,
        start_over: Option<Box<ResetRequest>>,
        response: &HttpAnswer,
    ) {
        let detail = match join::read_request(response.as_answer()) {
            Requested::Found(detail) => detail,
            Requested::Missing => {
                return self.decision(ticket, JoinRequestDecision::AlreadyResolved);
            }
            Requested::Unauthorized => {
                return self.decision(ticket, JoinRequestDecision::NotSignedIn);
            }
            Requested::Unavailable => {
                return self.decision(ticket, JoinRequestDecision::Unavailable);
            }
        };
        if detail.request.request_id != request_id {
            return self.decision(ticket, JoinRequestDecision::Changed);
        }
        if start_over
            .as_ref()
            .is_some_and(|request| request.public_key != detail.request.public_key)
        {
            return self.decision(ticket, JoinRequestDecision::Changed);
        }
        match detail.request.status.as_str() {
            "pending" if detail.operation_cancelled != Some(true) => {}
            "expired" => return self.decision(ticket, JoinRequestDecision::Expired),
            _ => return self.decision(ticket, JoinRequestDecision::AlreadyResolved),
        }
        let now = self.probe.wall_ms().unwrap_or_else(crate::wall_ms);
        if now > detail.request.deadline_ms().saturating_add(CLOCK_SKEW_MS) {
            return self.decision(ticket, JoinRequestDecision::Expired);
        }
        let Ok(recipient) = DevicePublicKey::from_bytes(&detail.request.public_key) else {
            return self.decision(ticket, JoinRequestDecision::Changed);
        };
        if recipient.verification_code() != code || self.own_public_key() == Some(recipient.clone())
        {
            return self.decision(ticket, JoinRequestDecision::Changed);
        }
        let Some((proof, key)) = self.ready_device_key() else {
            return self.decision(ticket, JoinRequestDecision::NotReady);
        };
        let sealed = self
            .store
            .seal_account_key_for(self.token, proof, key, &recipient);
        let (envelope, device) = match sealed {
            Ok(sealed) => sealed,
            // The authorization of the pass ended meanwhile.
            Err(data::Error::StaleSession | data::Error::RecoveryRequired) => {
                return self.decision(ticket, JoinRequestDecision::NotReady);
            }
            Err(error) => return self.setup_failed(ticket, error),
        };
        let key_state = self.ready_key_state();
        let Some(approve) = join::approve(&request_id, &envelope, &device, key_state.as_ref())
        else {
            return self.decision(ticket, JoinRequestDecision::Changed);
        };
        self.setup_wait(
            ticket,
            Effect::Http(approve),
            SetupStep::from(Step::Decide {
                request_id,
                approver: Some(device),
            }),
        );
    }

    /// The service answered a decision.
    fn decided(
        &mut self,
        ticket: Ticket,
        request_id: String,
        approver: Option<String>,
        response: &HttpAnswer,
    ) {
        let approve = approver.is_some();
        let answer = match join::read_resolved(response.as_answer()) {
            Resolved::Done if approve => JoinRequestDecision::Approved,
            Resolved::Done => JoinRequestDecision::Denied,
            Resolved::Missing => JoinRequestDecision::AlreadyResolved,
            // 400 on an approve: the service does not take this device as an
            // approver (`8c5b3d8`); `403 not_enrolled` on service main.
            Resolved::NotEnrolled | Resolved::Invalid if approve => {
                JoinRequestDecision::NotEnrolled
            }
            Resolved::Unauthorized => JoinRequestDecision::NotSignedIn,
            // The account was reset since this device unlocked: its account
            // key is not the account's, so it cannot approve. The request
            // still waits; this device must join again (its next unlock finds
            // no envelope).
            Resolved::KeyStateChanged => JoinRequestDecision::NotEnrolled,
            // No longer waiting, or nothing known: the request is read again.
            _ => {
                let read = join::request(&request_id).expect("the ID was checked");
                return self.setup_wait(
                    ticket,
                    Effect::Http(read),
                    SetupStep::from(Step::Settle {
                        request_id,
                        approver,
                    }),
                );
            }
        };
        self.decision(ticket, answer);
    }

    /// The request as it stands after a decision whose answer proved
    /// nothing.
    fn settled(
        &mut self,
        ticket: Ticket,
        request_id: &str,
        approver: Option<&str>,
        response: &HttpAnswer,
    ) {
        let approve = approver.is_some();
        let answer = match join::read_request(response.as_answer()) {
            Requested::Found(detail) if detail.request.request_id == request_id => {
                match detail.request.status.as_str() {
                    "approved" if approve && detail.resolved_by.as_deref() == approver => {
                        JoinRequestDecision::Approved
                    }
                    "denied" if !approve && detail.operation_cancelled != Some(true) => {
                        JoinRequestDecision::Denied
                    }
                    "expired" => JoinRequestDecision::Expired,
                    // The decision did not land: it can be sent again.
                    "pending" => JoinRequestDecision::Unavailable,
                    _ => JoinRequestDecision::AlreadyResolved,
                }
            }
            Requested::Found(_) => JoinRequestDecision::Changed,
            Requested::Missing => JoinRequestDecision::AlreadyResolved,
            Requested::Unauthorized => JoinRequestDecision::NotSignedIn,
            Requested::Unavailable => JoinRequestDecision::Unavailable,
        };
        self.decision(ticket, answer);
    }
}
