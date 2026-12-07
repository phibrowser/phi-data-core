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
use super::{Session, Step as SetupStep};
use crate::{
    Answer, Completion, Effect, EffectResult, HttpAnswer, JoinRequestDecision, JoinRequests,
    PendingJoinRequest, Ticket,
};
use phi_core::{
    ids::StoreId,
    keys::{
        DevicePublicKey,
        join::{self, Pending, Requested, Resolved},
    },
};
use phi_store::data;

/// A device clock that runs ahead by up to this much still approves a
/// request that the service holds as waiting; the service decides.
const CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

pub(super) enum Step {
    /// `ListJoinRequests`: the waiting requests.
    List,
    /// `ApproveJoinRequest`: the request read again before anything is
    /// sealed.
    Read { request_id: String, code: String },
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
        self.setup_wait(
            ticket,
            Effect::Http(join::pending()),
            SetupStep::from(Step::List),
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
        let Some(read) = join::request(&request_id) else {
            return self.decision(ticket, JoinRequestDecision::Changed);
        };
        match code {
            Some(code) => {
                if self.ready_device_key().is_none() {
                    return self.decision(ticket, JoinRequestDecision::NotReady);
                }
                self.setup_wait(
                    ticket,
                    Effect::Http(read),
                    SetupStep::from(Step::Read { request_id, code }),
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
            Step::List => self.join_requests_listed(ticket, &response),
            Step::Read { request_id, code } => {
                self.approve_after_read(ticket, request_id, &code, &response)
            }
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

    fn join_requests_listed(&mut self, ticket: Ticket, response: &HttpAnswer) {
        let answer = match join::read_pending(response.as_answer()) {
            Pending::Listed(list) => {
                let own = self.own_public_key();
                JoinRequests::Listed(
                    list.into_iter()
                        .filter(|item| item.status == "pending")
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
                        .collect(),
                )
            }
            Pending::Unauthorized => JoinRequests::NotSignedIn,
            Pending::Unavailable => JoinRequests::Unavailable,
        };
        self.mount
            .completed(ticket, Completion::JoinRequests(answer));
    }

    /// The request was read again: the account key is sealed for it and the
    /// approve sent, or nothing is.
    fn approve_after_read(
        &mut self,
        ticket: Ticket,
        request_id: String,
        code: &str,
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
        let Some(approve) = join::approve(&request_id, &envelope, &device) else {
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
