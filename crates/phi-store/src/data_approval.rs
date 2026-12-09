//! Durable requester approval. Persisted grants are neither pairing nor device authorization.
use super::*;
use phi_core::keys::{
    DevicePrivateKey, DevicePublicKey, SymmetricKey,
    approval::{PendingRequest, matching_requests},
    open_device_key,
};
use std::collections::BTreeSet;

const MAGIC: &[u8] = b"phi-approval-operation-v1\0";
const RECOVERABLE_MAGIC: &[u8] = b"phi-approval-operation-v2\0";
const START_OVER_MAGIC: &[u8] = b"phi-approval-operation-v3\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Legacy,
    Recoverable,
    /// The join row of a request to start sync over that another device
    /// approved (B3; format 3, the implementer's design). The service made
    /// the row with the request, so this store creates, lists and withdraws
    /// nothing: the journal begins waiting with the row's ID, and its only
    /// request is the exact read of that row. A cancellation ends it at once.
    StartOver,
}
impl Protocol {
    fn format(self) -> i64 {
        match self {
            Self::Legacy => 1,
            Self::Recoverable => 2,
            Self::StartOver => 3,
        }
    }
    fn magic(self) -> &'static [u8] {
        match self {
            Self::Legacy => MAGIC,
            Self::Recoverable => RECOVERABLE_MAGIC,
            Self::StartOver => START_OVER_MAGIC,
        }
    }
}
#[path = "data_approval_recovery.rs"]
mod recovery;
pub use recovery::{OperationAttempt, OperationResult};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    Preflight = 1,
    ReadyToCreate = 2,
    CreationUncertain = 3,
    Waiting = 4,
    Withdrawing = 5,
    Ambiguous = 6,
    Granted = 7,
    Cancelled = 8,
    Refused = 9,
    Denied = 10,
    Expired = 11,
}
impl Phase {
    fn decode(value: i64) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Preflight),
            2 => Ok(Self::ReadyToCreate),
            3 => Ok(Self::CreationUncertain),
            4 => Ok(Self::Waiting),
            5 => Ok(Self::Withdrawing),
            6 => Ok(Self::Ambiguous),
            7 => Ok(Self::Granted),
            8 => Ok(Self::Cancelled),
            9 => Ok(Self::Refused),
            10 => Ok(Self::Denied),
            11 => Ok(Self::Expired),
            _ => Err(Error::UnsupportedState),
        }
    }
    fn closed(self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::Refused | Self::Denied | Self::Expired
        )
    }
}
impl Approval {
    /// Whether it ended without a grant to register: cancelled, refused,
    /// declined or run out.
    pub fn ended(&self) -> bool {
        self.phase.closed()
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Approval {
    pub operation: OperationId,
    pub protocol: Protocol,
    pub enrollment_epoch: i64,
    pub phase: Phase,
    pub device: DevicePublicKey,
    pub name: String,
    pub platform: String,
    pub request_id: Option<String>,
    pub pending_ids: Vec<String>,
    pub cancelled: bool,
}
struct Journal {
    public: Approval,
    security: i64,
    attempt: i64,
    create_attempt: i64,
    create_refused: bool,
    candidates: Vec<String>,
    effect: u8,
    grant: Option<Vec<u8>>,
}
impl Journal {
    fn evidence(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.public.protocol.magic().to_vec();
        out.extend_from_slice(self.public.device.as_bytes());
        out.extend_from_slice(&[
            u8::from(self.public.cancelled),
            self.effect,
            u8::from(self.create_refused),
        ]);
        out.extend_from_slice(&self.create_attempt.to_be_bytes());
        for value in [&self.public.name, &self.public.platform] {
            put(&mut out, value.as_bytes())?;
        }
        put_optional(
            &mut out,
            self.public.request_id.as_ref().map(|s| s.as_bytes()),
        )?;
        out.extend_from_slice(
            &u32::try_from(self.public.pending_ids.len())
                .map_err(|_| Error::InvalidData)?
                .to_be_bytes(),
        );
        for id in &self.public.pending_ids {
            put(&mut out, id.as_bytes())?;
        }
        out.extend_from_slice(
            &u32::try_from(self.candidates.len())
                .map_err(|_| Error::InvalidData)?
                .to_be_bytes(),
        );
        for id in &self.candidates {
            put(&mut out, id.as_bytes())?;
        }
        put_optional(&mut out, self.grant.as_deref())?;
        if out.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        Ok(out)
    }
    fn digest(&self) -> Result<[u8; 32], Error> {
        let mut h = Sha256::new();
        h.update(match self.public.protocol {
            Protocol::Legacy => b"phi-approval-journal-v1\0",
            Protocol::Recoverable => b"phi-approval-journal-v2\0",
            Protocol::StartOver => b"phi-approval-journal-v3\0",
        });
        h.update(self.public.operation.as_bytes());
        for n in [
            self.public.phase as i64,
            self.public.enrollment_epoch,
            self.security,
            self.attempt,
        ] {
            h.update(n.to_be_bytes());
        }
        h.update(self.evidence()?);
        Ok(h.finalize().into())
    }
    fn outcome(&self) -> Option<i64> {
        match self.public.phase {
            Phase::Granted => Some(1),
            Phase::Cancelled => Some(2),
            Phase::Refused => Some(3),
            Phase::Denied => Some(4),
            Phase::Expired => Some(5),
            _ => None,
        }
    }
    fn cancel(&mut self) {
        let was_cancelled = self.public.cancelled;
        self.public.cancelled = true;
        self.effect = 0;
        // The join row of an approved request to start over is resolved:
        // nothing waits at the service that a withdrawal could end.
        if self.public.protocol == Protocol::StartOver
            || self.public.phase.closed()
            || self.public.phase == Phase::Granted
        {
            self.public.phase = Phase::Cancelled;
        } else if was_cancelled && self.public.phase == Phase::Withdrawing {
            // Retain partially completed cleanup, including all ambiguous IDs.
        } else if let Some(id) = &self.public.request_id {
            if !self.public.pending_ids.contains(id) {
                self.public.pending_ids.push(id.clone());
            }
            self.public.phase = Phase::Withdrawing;
        } else if !self.public.pending_ids.is_empty() {
            self.public.phase = Phase::Withdrawing;
        } else if self.create_attempt > 0 && !self.create_refused {
            self.public.phase = Phase::CreationUncertain;
        } else {
            self.public.phase = Phase::Cancelled;
        }
    }
    fn validate(&self) -> Result<(), Error> {
        let p = &self.public;
        // The service made the join row of a request to start over: it
        // counts as sent from the start.
        let start_over = p.protocol == Protocol::StartOver;
        let posted = self.create_attempt > 0 || start_over;
        let known = p.request_id.is_some();
        let queue = !p.pending_ids.is_empty();
        let ids: BTreeSet<_> = p.pending_ids.iter().collect();
        let candidates: BTreeSet<_> = self.candidates.iter().collect();
        if p.enrollment_epoch < 1
            || self.security < 0
            || self.attempt < 0
            || self.create_attempt < 0
            || self.create_attempt > self.attempt
            || self.effect
                > if p.protocol == Protocol::Recoverable {
                    4
                } else {
                    3
                }
            || ids.len() != p.pending_ids.len()
            || candidates.len() != self.candidates.len()
            || self.candidates.iter().any(|id| id.is_empty())
            || (!posted && !self.candidates.is_empty())
            || (posted
                && p.pending_ids
                    .iter()
                    .any(|id| Some(id) != p.request_id.as_ref() && !candidates.contains(id)))
            || p.pending_ids.iter().any(|id| id.is_empty())
            || p.request_id.as_ref().is_some_and(|id| id.is_empty())
            || (known && !posted)
            || (self.grant.is_some() && !known)
            || (self.create_refused
                && (!posted
                    || known
                    || !matches!(
                        p.phase,
                        Phase::Withdrawing | Phase::Refused | Phase::Cancelled
                    )))
        {
            return Err(Error::InvalidData);
        }
        if start_over
            && (self.create_attempt != 0
                || !self.candidates.is_empty()
                || !p.pending_ids.is_empty()
                || self.create_refused
                || p.request_id.is_none()
                || !matches!(self.effect, 0 | 3)
                || !matches!(
                    p.phase,
                    Phase::Waiting
                        | Phase::Granted
                        | Phase::Cancelled
                        | Phase::Denied
                        | Phase::Expired
                ))
        {
            return Err(Error::InvalidData);
        }
        if p.protocol != Protocol::Legacy
            && (!self.candidates.is_empty()
                || p.name.len() > 4096
                || p.platform.len() > 4096
                || p.name.contains('\0')
                || p.platform.contains('\0')
                || p.request_id
                    .as_ref()
                    .is_some_and(|id| id.len() > 4096 || id.contains('\0'))
                || (posted && matches!(self.effect, 1 | 2))
                || (self.effect == 4
                    && (!posted
                        || !matches!(
                            p.phase,
                            Phase::CreationUncertain | Phase::Withdrawing | Phase::Cancelled
                        ))))
        {
            return Err(Error::InvalidData);
        }
        let valid = match p.phase {
            Phase::Preflight | Phase::ReadyToCreate => !posted && !known && !queue && !p.cancelled,
            Phase::CreationUncertain => posted && !known && !queue,
            Phase::Waiting => posted && known && !queue && !p.cancelled,
            Phase::Withdrawing => {
                queue
                    && if let Some(id) = &p.request_id {
                        p.cancelled || !p.pending_ids.contains(id)
                    } else {
                        !posted || p.cancelled || self.create_refused
                    }
            }
            Phase::Ambiguous => {
                posted
                    && !known
                    && self.candidates.len() > 1
                    && p.pending_ids == self.candidates
                    && !p.cancelled
            }
            Phase::Granted => posted && known && !queue && !p.cancelled && self.grant.is_some(),
            Phase::Cancelled => p.cancelled && !queue && (!posted || known || self.create_refused),
            Phase::Refused => posted && self.create_refused && !known && !queue && !p.cancelled,
            Phase::Denied | Phase::Expired => posted && known && !queue && !p.cancelled,
        };
        if !valid
            || (self.grant.is_some() && !matches!(p.phase, Phase::Granted | Phase::Cancelled))
            || (self.effect == 1
                && !matches!(
                    p.phase,
                    Phase::Preflight
                        | Phase::ReadyToCreate
                        | Phase::CreationUncertain
                        | Phase::Ambiguous
                ))
            || (self.effect == 2 && p.phase != Phase::Withdrawing)
            || (self.effect == 3 && !matches!(p.phase, Phase::Waiting | Phase::Granted))
            || (self.attempt == 0
                && (self.effect != 0
                    || !(matches!(p.phase, Phase::Preflight | Phase::Cancelled)
                        || (start_over && p.phase == Phase::Waiting))))
        {
            return Err(Error::InvalidData);
        }
        self.evidence()?;
        Ok(())
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Permit {
    Create(OperationId),
    Grant(OperationId),
}
#[derive(Default)]
pub(super) struct Session {
    serial: u64,
    permit: Option<Permit>,
    cancelled: BTreeSet<OperationId>,
}
impl Session {
    fn invalidate(&mut self) -> Result<(), Error> {
        self.permit = None;
        self.serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(())
    }
}
#[derive(Debug)]
struct Handle {
    mount: MountToken,
    operation: OperationId,
    epoch: i64,
    attempt: i64,
    serial: u64,
    effect: u8,
}
#[derive(Debug)]
pub struct ListAttempt(Handle);
#[derive(Debug)]
pub struct WithdrawalAttempt {
    handle: Handle,
    request_id: String,
}
impl WithdrawalAttempt {
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
}
#[derive(Debug)]
pub struct PollAttempt {
    handle: Handle,
    request_id: String,
}
impl PollAttempt {
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
}
/// Send exactly once. No caller-supplied idempotency key exists on this endpoint.
#[derive(Debug)]
pub struct CreateAttempt {
    mount: MountToken,
    operation: OperationId,
    epoch: i64,
    attempt: i64,
    device: DevicePublicKey,
    name: String,
    platform: String,
}
impl CreateAttempt {
    pub fn device(&self) -> &DevicePublicKey {
        &self.device
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn platform(&self) -> &str {
        &self.platform
    }
}
pub enum ListResult<'a> {
    Pending(&'a [PendingRequest]),
    Unavailable,
    Unauthorized,
}
pub enum CreateResult<'a> {
    Created(&'a str),
    /// Only a definitive endpoint refusal with no created request. Transport,
    /// decode, proxy and server errors are Unknown, never this variant.
    Rejected,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WithdrawalResult {
    Withdrawn,
    NotPending,
    NotFound,
    Unavailable,
    Unauthorized,
}
pub enum RequestStatus<'a> {
    Pending,
    Approved(&'a [u8]),
    Denied,
    Expired,
}
pub enum PollResult<'a> {
    /// Required for operation-bound requests. Absence of the service latch is
    /// not equivalent to false; legacy responses cannot authorize format 2.
    Operation {
        request: &'a PendingRequest,
        status: RequestStatus<'a>,
        cancelled: bool,
    },
    Request {
        request: &'a PendingRequest,
        status: RequestStatus<'a>,
    },
    NotFound,
    Unavailable,
    Unauthorized,
}

impl Store<'_, '_> {
    pub(super) fn retire_approval_permissions(&mut self) -> Result<(), Error> {
        self.approval_session.invalidate()
    }
    pub fn inspect_approval(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Approval>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|v| v.public))
    }
    /// The latest join by approval that the store holds (the highest
    /// enrollment epoch), in whatever phase: the operation that a setup
    /// continues instead of staging another. A cancellation that this mount
    /// latched and has not saved yet shows as cancelled. It reads durable
    /// state only and grants nothing.
    pub fn current_approval(&self, token: MountToken) -> Result<Option<Approval>, Error> {
        self.ready(token)?;
        Ok(journals(&self.db)?.pop().map(|mut journal| {
            if self
                .approval_session
                .cancelled
                .contains(&journal.public.operation)
            {
                journal.public.cancelled = true;
            }
            journal.public
        }))
    }
    pub fn stage_approval(
        &mut self,
        token: MountToken,
        operation: OperationId,
        device: &DevicePublicKey,
        name: &str,
        platform: &str,
    ) -> Result<Approval, Error> {
        self.stage_approval_protocol(
            token,
            operation,
            device,
            name,
            platform,
            Protocol::Recoverable,
        )
    }
    // Legacy fixtures retain their original protocol. New production operations
    // must use the recoverable endpoint; retained v1 journals remain readable.
    #[cfg(test)]
    pub(super) fn stage_legacy_approval(
        &mut self,
        token: MountToken,
        operation: OperationId,
        device: &DevicePublicKey,
        name: &str,
        platform: &str,
    ) -> Result<Approval, Error> {
        self.stage_approval_protocol(token, operation, device, name, platform, Protocol::Legacy)
    }
    fn stage_approval_protocol(
        &mut self,
        token: MountToken,
        operation: OperationId,
        device: &DevicePublicKey,
        name: &str,
        platform: &str,
        protocol: Protocol,
    ) -> Result<Approval, Error> {
        self.ready(token)?;
        self.require_sync_available()?;
        if name
            .len()
            .checked_add(platform.len())
            .is_none_or(|n| n > wire::MAX_MESSAGE_BYTES - 128)
        {
            return Err(Error::InvalidData);
        }
        if read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        if let Some(old) = read(&self.db, operation)? {
            return if old.public.device == *device
                && old.public.name == name
                && old.public.platform == platform
            {
                Ok(old.public)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        if protocol == Protocol::Recoverable
            && (name.len() > 4096
                || platform.len() > 4096
                || name.contains('\0')
                || platform.contains('\0'))
        {
            return Err(Error::InvalidData);
        }
        pairing::require_unpaired(&self.db)?;
        eligible(&self.db)?;
        registration::recovery::admit_approval(&self.db, device)?;
        for old in journals(&self.db)? {
            if !old.public.phase.closed() {
                return Err(Error::RecoveryRequired);
            }
        }
        let epoch: i64 = self.db.query_row(
            "SELECT coalesce(max(enrollment_epoch),0) FROM lifecycle_journals",
            [],
            |r| r.get(0),
        )?;
        let next = Journal {
            public: Approval {
                operation,
                protocol,
                enrollment_epoch: epoch.checked_add(1).ok_or(Error::Exhausted)?,
                phase: Phase::Preflight,
                device: device.clone(),
                name: name.into(),
                platform: platform.into(),
                request_id: None,
                pending_ids: vec![],
                cancelled: false,
            },
            security: token.security,
            attempt: 0,
            create_attempt: 0,
            create_refused: false,
            candidates: vec![],
            effect: 0,
            grant: None,
        };
        self.approval_session.invalidate()?;
        self.save_approval(&next)?;
        Ok(next.public)
    }
    pub fn cancel_approval(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Approval, Error> {
        self.review_owner(token)?;
        let admission = self
            .ready(token)
            .and_then(|_| pairing::require_unpaired(&self.db));
        if matches!(admission, Err(Error::RecoveryRequired)) {
            return Err(Error::RecoveryRequired);
        }
        self.approval_session.cancelled.insert(operation);
        self.approval_session.invalidate()?;
        admission?;
        let mut next = required(&self.db, operation)?;
        next.cancel();
        self.save_approval(&next)?;
        Ok(next.public)
    }
    pub fn issue_approval_list(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<ListAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let next = self.approval_current(operation)?;
        if next.public.protocol == Protocol::Recoverable && next.create_attempt > 0 {
            return Err(Error::RecoveryRequired);
        }
        if !matches!(
            next.public.phase,
            Phase::Preflight | Phase::ReadyToCreate | Phase::CreationUncertain | Phase::Ambiguous
        ) {
            return Err(Error::RecoveryRequired);
        }
        Ok(ListAttempt(self.issue_approval_effect(token, next, 1)?))
    }
    pub fn finish_approval_list(
        &mut self,
        attempt: ListAttempt,
        result: ListResult<'_>,
    ) -> Result<Approval, Error> {
        let mut next = self.consume_approval_effect(attempt.0)?;
        if let ListResult::Pending(rows) = result {
            let ids = matching_requests(&next.public.device, rows).map_err(Error::Key)?;
            if next.create_attempt == 0 {
                next.public.pending_ids = ids;
                next.public.phase = if next.public.pending_ids.is_empty() {
                    Phase::ReadyToCreate
                } else {
                    Phase::Withdrawing
                };
            } else {
                for id in ids {
                    if !next.candidates.contains(&id) {
                        next.candidates.push(id.clone());
                        next.public.pending_ids.push(id);
                    }
                }
                match next.candidates.len() {
                    0 => next.public.phase = Phase::CreationUncertain,
                    1 => {
                        next.public.request_id = Some(next.candidates[0].clone());
                        next.public.pending_ids.clear();
                        next.public.phase = Phase::Waiting;
                    }
                    _ => {
                        next.public.phase = if next.public.cancelled {
                            if next.public.pending_ids.is_empty() {
                                Phase::CreationUncertain
                            } else {
                                Phase::Withdrawing
                            }
                        } else {
                            Phase::Ambiguous
                        };
                    }
                }
            }
        }
        if next.public.cancelled {
            next.cancel();
        }
        self.save_approval(&next)?;
        if next.public.phase == Phase::ReadyToCreate && matches!(result, ListResult::Pending(_)) {
            self.approval_session.permit = Some(Permit::Create(next.public.operation));
        }
        Ok(next.public)
    }
    pub fn issue_approval_create(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<CreateAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let mut next = self.approval_current(operation)?;
        if next.public.protocol != Protocol::Legacy
            || next.public.phase != Phase::ReadyToCreate
            || next.public.cancelled
            || next.create_attempt != 0
            || self.approval_session.permit != Some(Permit::Create(operation))
        {
            return Err(Error::RecoveryRequired);
        }
        self.approval_session.invalidate()?;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        next.create_attempt = next.attempt;
        next.effect = 0;
        next.public.phase = Phase::CreationUncertain;
        self.save_approval(&next)?;
        Ok(CreateAttempt {
            mount: token,
            operation,
            epoch: next.public.enrollment_epoch,
            attempt: next.create_attempt,
            device: next.public.device,
            name: next.public.name,
            platform: next.public.platform,
        })
    }
    pub fn finish_approval_create(
        &mut self,
        attempt: CreateAttempt,
        result: CreateResult<'_>,
    ) -> Result<Approval, Error> {
        self.ready(attempt.mount)?;
        let mut next = required(&self.db, attempt.operation)?;
        let durably_closed = next.public.phase.closed();
        if self.approval_session.cancelled.contains(&attempt.operation) && !next.public.cancelled {
            next.cancel();
        }
        if next.create_attempt != attempt.attempt
            || next.public.enrollment_epoch != attempt.epoch
            || next.public.device != attempt.device
        {
            return Err(Error::StaleSession);
        }
        // Only a durable terminal record may acknowledge without a new commit.
        // An in-memory latch after failed cancellation must still be persisted.
        if durably_closed {
            return match result {
                CreateResult::Created(id) if next.public.request_id.as_deref() == Some(id) => {
                    Ok(next.public)
                }
                CreateResult::Unknown => Ok(next.public),
                _ => Err(Error::StaleSession),
            };
        }
        // A newer list or cancellation must not discard the original server ID.
        // Remount/account fences still reject handles from retired owners.
        self.approval_session.invalidate()?;
        next.effect = 0;
        match result {
            CreateResult::Created(id) => {
                if id.is_empty() || id.len() > wire::MAX_MESSAGE_BYTES {
                    return Err(Error::InvalidData);
                }
                if let Some(old) = &next.public.request_id {
                    if old != id {
                        return Err(Error::InvalidData);
                    }
                } else {
                    if next.public.phase.closed() {
                        return Err(Error::StaleSession);
                    }
                    next.public.request_id = Some(id.into());
                    if next.public.cancelled {
                        if !next.public.pending_ids.iter().any(|old| old == id) {
                            next.public.pending_ids.push(id.into());
                        }
                    } else {
                        next.public.pending_ids.retain(|old| old != id);
                    }
                    next.public.phase = if next.public.pending_ids.is_empty() {
                        Phase::Waiting
                    } else {
                        Phase::Withdrawing
                    };
                }
            }
            CreateResult::Rejected => {
                if next.public.request_id.is_some() {
                    return Err(Error::InvalidData);
                }
                next.create_refused = true;
                next.public.phase = if next.public.pending_ids.is_empty() {
                    Phase::Refused
                } else {
                    Phase::Withdrawing
                };
            }
            CreateResult::Unknown => {}
        }
        if next.public.cancelled {
            next.cancel();
        }
        self.save_approval(&next)?;
        Ok(next.public)
    }
    pub fn issue_approval_withdrawal(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<WithdrawalAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let next = self.approval_current(operation)?;
        if next.public.phase != Phase::Withdrawing
            || (next.public.protocol == Protocol::Recoverable && next.create_attempt > 0)
        {
            return Err(Error::RecoveryRequired);
        }
        let request_id = next
            .public
            .pending_ids
            .first()
            .ok_or(Error::InvalidData)?
            .clone();
        Ok(WithdrawalAttempt {
            handle: self.issue_approval_effect(token, next, 2)?,
            request_id,
        })
    }
    pub fn finish_approval_withdrawal(
        &mut self,
        attempt: WithdrawalAttempt,
        result: WithdrawalResult,
    ) -> Result<Approval, Error> {
        let mut next = self.consume_approval_effect(attempt.handle)?;
        if next.public.pending_ids.first() != Some(&attempt.request_id) {
            return Err(Error::StaleSession);
        }
        if matches!(
            result,
            WithdrawalResult::Withdrawn | WithdrawalResult::NotPending | WithdrawalResult::NotFound
        ) {
            next.public.pending_ids.remove(0);
            if next.public.pending_ids.is_empty() {
                next.public.phase = if next.public.request_id.is_some() {
                    if next.public.cancelled {
                        Phase::Cancelled
                    } else {
                        Phase::Waiting
                    }
                } else if next.public.cancelled && (next.create_attempt == 0 || next.create_refused)
                {
                    Phase::Cancelled
                } else if next.create_refused {
                    Phase::Refused
                } else if next.create_attempt > 0 {
                    Phase::CreationUncertain
                } else {
                    Phase::Preflight
                };
            }
        }
        self.save_approval(&next)?;
        Ok(next.public)
    }
    pub fn issue_approval_poll(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<PollAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let next = self.approval_current(operation)?;
        if !matches!(next.public.phase, Phase::Waiting | Phase::Granted) || next.public.cancelled {
            return Err(Error::RecoveryRequired);
        }
        let request_id = next.public.request_id.clone().ok_or(Error::InvalidData)?;
        Ok(PollAttempt {
            handle: self.issue_approval_effect(token, next, 3)?,
            request_id,
        })
    }
    pub fn finish_approval_poll(
        &mut self,
        attempt: PollAttempt,
        result: PollResult<'_>,
    ) -> Result<Approval, Error> {
        let mut next = self.consume_approval_effect(attempt.handle)?;
        if next.public.request_id.as_ref() != Some(&attempt.request_id) {
            return Err(Error::StaleSession);
        }
        let mut approved = false;
        let observed = match result {
            PollResult::Operation {
                request,
                status,
                cancelled,
            } => Some((request, status, cancelled)),
            PollResult::Request { request, status } if next.public.protocol == Protocol::Legacy => {
                Some((request, status, false))
            }
            PollResult::Request { .. } => return Err(Error::InvalidData),
            _ => None,
        };
        if let Some((request, status, cancelled)) = observed {
            if request.request_id != attempt.request_id
                || request.public_key != next.public.device.as_bytes()
            {
                return Err(Error::InvalidData);
            }
            if cancelled {
                self.approval_session
                    .cancelled
                    .insert(next.public.operation);
                next.cancel();
                next.public.pending_ids.clear();
                next.public.phase = Phase::Cancelled;
                self.save_approval(&next)?;
                return Ok(next.public);
            }
            if next.public.phase == Phase::Granted && !matches!(status, RequestStatus::Approved(_))
            {
                return Err(Error::InvalidData);
            }
            match status {
                RequestStatus::Approved(envelope) => {
                    if envelope.len() > wire::MAX_MESSAGE_BYTES
                        || next.grant.as_deref().is_some_and(|old| old != envelope)
                    {
                        return Err(Error::InvalidData);
                    }
                    next.grant = Some(envelope.to_vec());
                    next.public.phase = Phase::Granted;
                    approved = true;
                }
                RequestStatus::Denied => next.public.phase = Phase::Denied,
                RequestStatus::Expired => next.public.phase = Phase::Expired,
                _ => {}
            }
        }
        if next.public.cancelled {
            next.cancel();
        }
        self.save_approval(&next)?;
        if !next.public.cancelled && approved {
            self.approval_session.permit = Some(Permit::Grant(next.public.operation));
        }
        Ok(next.public)
    }
    /// A transient key only: later fresh device authorization and pairing are mandatory.
    pub fn open_approval_grant(
        &self,
        token: MountToken,
        operation: OperationId,
        private: &DevicePrivateKey,
    ) -> Result<SymmetricKey, Error> {
        self.ready(token)?;
        let next = self.approval_current(operation)?;
        if next.public.phase != Phase::Granted
            || next.public.cancelled
            || self.approval_session.permit != Some(Permit::Grant(operation))
        {
            return Err(Error::RecoveryRequired);
        }
        if private.public_key().map_err(Error::Key)? != next.public.device {
            return Err(Error::Key(phi_core::keys::Error::DecryptFailed));
        }
        open_device_key(next.grant.as_deref().ok_or(Error::InvalidData)?, private)
            .map_err(Error::Key)
    }
    fn approval_current(&self, operation: OperationId) -> Result<Journal, Error> {
        self.require_sync_available()?;
        let mut next = required(&self.db, operation)?;
        rotation::require_live_epoch(&self.db, next.public.enrollment_epoch)?;
        if self.approval_session.cancelled.contains(&operation) && !next.public.cancelled {
            next.cancel();
        }
        Ok(next)
    }
    pub(super) fn approval_grant_serial(&self, operation: OperationId) -> Result<u64, Error> {
        let next = self.approval_current(operation)?;
        if next.public.phase != Phase::Granted
            || next.public.cancelled
            || self.approval_session.permit != Some(Permit::Grant(operation))
        {
            return Err(Error::RecoveryRequired);
        }
        Ok(self.approval_session.serial)
    }
    /// The parent serial of an approval-origin registration of `epoch` that
    /// reached the service (`was_registered`). Only the durable facts are
    /// checked: the approval exists for that epoch, the epoch is live, and
    /// the approval is granted and not cancelled (a cancellation latched in
    /// this mount included). The in-memory grant permit is not required: it
    /// exists only in the mount that read the grant, and the registration no
    /// longer depends on the grant once the service holds the device (the
    /// coordinator's ruling of 2026-12-07). The current serial is still
    /// returned, so that every approval step of this mount retires the
    /// child's effects and proofs as before, and an effect is consumed under
    /// the serial that it was issued with.
    pub(super) fn approval_registered_serial(
        &self,
        operation: OperationId,
        epoch: i64,
    ) -> Result<u64, Error> {
        let next = self.approval_current(operation)?;
        if next.public.enrollment_epoch != epoch
            || next.public.phase != Phase::Granted
            || next.public.cancelled
        {
            return Err(Error::RecoveryRequired);
        }
        Ok(self.approval_session.serial)
    }
    fn issue_approval_effect(
        &mut self,
        token: MountToken,
        mut next: Journal,
        effect: u8,
    ) -> Result<Handle, Error> {
        self.approval_session.invalidate()?;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        next.effect = effect;
        self.save_approval(&next)?;
        Ok(Handle {
            mount: token,
            operation: next.public.operation,
            epoch: next.public.enrollment_epoch,
            attempt: next.attempt,
            serial: self.approval_session.serial,
            effect,
        })
    }
    fn consume_approval_effect(&mut self, handle: Handle) -> Result<Journal, Error> {
        self.ready(handle.mount)?;
        if self.approval_session.serial != handle.serial {
            return Err(Error::StaleSession);
        }
        let mut next = self.approval_current(handle.operation)?;
        if next.public.enrollment_epoch != handle.epoch
            || next.attempt != handle.attempt
            || next.effect != handle.effect
        {
            return Err(Error::StaleSession);
        }
        self.approval_session.invalidate()?;
        next.effect = 0;
        Ok(next)
    }
    fn save_approval(&mut self, next: &Journal) -> Result<(), Error> {
        next.validate()?;
        self.commit_lifecycle(|db| write(db, next))
    }
}

fn write(db: &Connection, next: &Journal) -> Result<(), Error> {
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,request_id,public_key_identity,evidence,decision_digest,attempt_count,outcome) VALUES(?,3,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(operation_uuid) DO UPDATE SET stage=excluded.stage,request_id=excluded.request_id,evidence=excluded.evidence,decision_digest=excluded.decision_digest,attempt_count=excluded.attempt_count,outcome=excluded.outcome",
        params![next.public.operation.as_bytes().as_slice(),next.public.protocol.format(),next.public.phase as i64,next.public.enrollment_epoch,next.security,next.public.device.id().as_bytes(),next.public.request_id,next.public.device.as_bytes().as_slice(),next.evidence()?,next.digest()?.as_slice(),next.attempt,next.outcome()])?;
    Ok(())
}

/// Writes the journal of an approved request to start over in the caller's
/// lifecycle commit (`start_over::approve`): waiting for the exact read of
/// the join row that the service made with the request, for this device's
/// key. It is admitted as a new join by approval is (`stage_approval`):
/// the operation is unused, the store is not paired, no other way in goes
/// on, the device key may join, and every earlier approval has ended. The
/// mount's grant permits are dropped by the caller.
pub(super) fn stage_start_over(
    db: &Connection,
    security: i64,
    operation: OperationId,
    device: &DevicePublicKey,
    name: &str,
    platform: &str,
    request_id: &str,
) -> Result<Approval, Error> {
    if read_receipt(db, operation)?.is_some() || read(db, operation)?.is_some() {
        return Err(Error::OperationIdConflict);
    }
    if name.len() > 4096
        || platform.len() > 4096
        || request_id.len() > 4096
        || request_id.is_empty()
        || name.contains('\0')
        || platform.contains('\0')
        || request_id.contains('\0')
    {
        return Err(Error::InvalidData);
    }
    pairing::require_unpaired(db)?;
    eligible(db)?;
    registration::recovery::admit_approval(db, device)?;
    for old in journals(db)? {
        if !old.public.phase.closed() {
            return Err(Error::RecoveryRequired);
        }
    }
    let epoch: i64 = db.query_row(
        "SELECT coalesce(max(enrollment_epoch),0) FROM lifecycle_journals",
        [],
        |r| r.get(0),
    )?;
    let next = Journal {
        public: Approval {
            operation,
            protocol: Protocol::StartOver,
            enrollment_epoch: epoch.checked_add(1).ok_or(Error::Exhausted)?,
            phase: Phase::Waiting,
            device: device.clone(),
            name: name.into(),
            platform: platform.into(),
            request_id: Some(request_id.into()),
            pending_ids: vec![],
            cancelled: false,
        },
        security,
        attempt: 0,
        create_attempt: 0,
        create_refused: false,
        candidates: vec![],
        effect: 0,
        grant: None,
    };
    next.validate()?;
    write(db, &next)?;
    Ok(next.public)
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    if out
        .len()
        .checked_add(bytes.len())
        .and_then(|n| n.checked_add(4))
        .is_none_or(|n| n > wire::MAX_MESSAGE_BYTES)
    {
        return Err(Error::InvalidData);
    }
    out.extend_from_slice(
        &u32::try_from(bytes.len())
            .map_err(|_| Error::InvalidData)?
            .to_be_bytes(),
    );
    out.extend_from_slice(bytes);
    Ok(())
}
fn put_optional(out: &mut Vec<u8>, value: Option<&[u8]>) -> Result<(), Error> {
    out.push(u8::from(value.is_some()));
    if let Some(v) = value {
        put(out, v)?;
    }
    Ok(())
}
fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let value = bytes
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *bytes = &bytes[N..];
    Ok(value)
}
fn blob(bytes: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = u32::from_be_bytes(take(bytes)?) as usize;
    let value = bytes.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *bytes = &bytes[n..];
    Ok(value)
}
fn string(bytes: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(blob(bytes)?).map_err(|_| Error::InvalidData)
}
fn optional(bytes: &mut &[u8]) -> Result<Option<Vec<u8>>, Error> {
    match take::<1>(bytes)?[0] {
        0 => Ok(None),
        1 => Ok(Some(blob(bytes)?)),
        _ => Err(Error::InvalidData),
    }
}
fn required(db: &Connection, op: OperationId) -> Result<Journal, Error> {
    read(db, op)?.ok_or(Error::RecoveryRequired)
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Journal>, Error> {
    let mut stmt=db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = stmt.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, i64>(0)? != 3 {
        return Err(Error::OperationIdConflict);
    }
    let protocol = match row.get::<_, i64>(1)? {
        1 => Protocol::Legacy,
        2 => Protocol::Recoverable,
        3 => Protocol::StartOver,
        _ => return Err(Error::UnsupportedState),
    };
    let evidence: Vec<u8> = row.get(10)?;
    if evidence.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut bytes = evidence
        .strip_prefix(protocol.magic())
        .ok_or(Error::InvalidData)?;
    let device = DevicePublicKey::from_bytes(&take::<32>(&mut bytes)?).map_err(Error::Key)?;
    let flags = take::<3>(&mut bytes)?;
    if flags[0] > 1 || flags[2] > 1 {
        return Err(Error::InvalidData);
    }
    let create_attempt = i64::from_be_bytes(take(&mut bytes)?);
    let name = string(&mut bytes)?;
    let platform = string(&mut bytes)?;
    let request_id = optional(&mut bytes)?
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| Error::InvalidData)?;
    let count = u32::from_be_bytes(take(&mut bytes)?) as usize;
    if count > bytes.len() / 4 {
        return Err(Error::InvalidData);
    }
    let mut pending_ids = Vec::new();
    for _ in 0..count {
        pending_ids.push(string(&mut bytes)?);
    }
    let count = u32::from_be_bytes(take(&mut bytes)?) as usize;
    if count > bytes.len() / 4 {
        return Err(Error::InvalidData);
    }
    let mut candidates = Vec::new();
    for _ in 0..count {
        candidates.push(string(&mut bytes)?);
    }
    let grant = optional(&mut bytes)?;
    if !bytes.is_empty() {
        return Err(Error::InvalidData);
    }
    let next = Journal {
        public: Approval {
            operation,
            protocol,
            enrollment_epoch: row.get(3)?,
            phase: Phase::decode(row.get(2)?)?,
            device,
            name,
            platform,
            request_id,
            pending_ids,
            cancelled: flags[0] == 1,
        },
        security: row.get(4)?,
        attempt: row.get(12)?,
        create_attempt,
        create_refused: flags[2] == 1,
        candidates,
        effect: flags[1],
        grant,
    };
    next.validate()?;
    if row.get::<_, Option<Vec<u8>>>(5)?.as_deref() != Some(next.public.device.id().as_bytes())
        || row.get::<_, Option<i64>>(6)?.is_some()
        || row.get::<_, Option<String>>(7)? != next.public.request_id
        || row.get::<_, Option<Vec<u8>>>(8)?.as_deref()
            != Some(next.public.device.as_bytes().as_slice())
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(next.digest()?.as_slice())
        || row.get::<_, Option<i64>>(13)? != next.outcome()
        || read_receipt(db, operation)?.is_some()
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(next))
}
fn journals(db: &Connection) -> Result<Vec<Journal>, Error> {
    let mut stmt = db.prepare(
        "SELECT operation_uuid FROM lifecycle_journals WHERE kind=3 AND stage<>100 ORDER BY enrollment_epoch",
    )?;
    let ids = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    ids.into_iter()
        .map(|id| {
            required(
                db,
                OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?),
            )
        })
        .collect()
}

#[derive(Clone, Debug)]
pub(super) struct GrantSnapshot {
    pub operation: OperationId,
    pub epoch: i64,
    pub device: DevicePublicKey,
    pub envelope: Vec<u8>,
    pub cancelled: bool,
    request_id: String,
}
impl GrantSnapshot {
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"phi-approval-grant-v1\0");
        h.update(self.operation.as_bytes());
        h.update(self.epoch.to_be_bytes());
        h.update(self.device.as_bytes());
        h.update((self.request_id.len() as u64).to_be_bytes());
        h.update(self.request_id.as_bytes());
        h.update((self.envelope.len() as u64).to_be_bytes());
        h.update(&self.envelope);
        h.finalize().into()
    }
}
/// Stable historical evidence, including a cancelled parent. This grants no
/// permission; registration also requires the current in-memory grant serial.
pub(super) fn grant_snapshot(
    db: &Connection,
    operation: OperationId,
) -> Result<GrantSnapshot, Error> {
    let value = required(db, operation)?;
    if !matches!(value.public.phase, Phase::Granted | Phase::Cancelled) {
        return Err(Error::RecoveryRequired);
    }
    Ok(GrantSnapshot {
        operation,
        epoch: value.public.enrollment_epoch,
        device: value.public.device,
        envelope: value.grant.ok_or(Error::RecoveryRequired)?,
        cancelled: value.public.cancelled,
        request_id: value.public.request_id.ok_or(Error::InvalidData)?,
    })
}
pub(super) fn eligible(db: &Connection) -> Result<(), Error> {
    // A live bootstrap/registration cannot race a different enrollment flow.
    let registration: Option<i64> = db
        .query_row(
            "SELECT stage FROM lifecycle_journals WHERE kind=2 AND stage<>100",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let allowed = if let Some(stage) = registration {
        stage == registration::Stage::Revoked as i64
            || stage == registration::Stage::JoinRequired as i64
    } else {
        let bootstrap: Option<i64> = db
            .query_row(
                "SELECT stage FROM lifecycle_journals WHERE kind=1 AND stage<>100",
                [],
                |r| r.get(0),
            )
            .optional()?;
        bootstrap.is_none_or(|stage| stage == enrollment::Phase::JoinRequired as i64)
    };
    if allowed {
        Ok(())
    } else {
        Err(Error::RecoveryRequired)
    }
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let records = journals(db)?;
    let mut active = 0;
    let mut epochs = BTreeSet::new();
    let older: i64 = db.query_row(
        "SELECT coalesce(max(enrollment_epoch),0) FROM lifecycle_journals WHERE kind IN (1,2)",
        [],
        |r| r.get(0),
    )?;
    for next in &records {
        if next.security != security {
            return Err(Error::RecoveryRequired);
        }
        // A join by approval that ended may lie before the keys that the
        // device made afterwards (`enrollment::ENDED_APPROVALS`); one that
        // goes on is the latest way in.
        if (next.public.enrollment_epoch <= older && !next.public.phase.closed())
            || !epochs.insert(next.public.enrollment_epoch)
        {
            return Err(Error::InvalidData);
        }
        if !next.public.phase.closed() {
            active += 1;
            if records
                .last()
                .is_none_or(|last| last.public.operation != next.public.operation)
            {
                return Err(Error::InvalidData);
            }
        }
    }
    if active > 1 {
        return Err(Error::InvalidData);
    }
    // An approval that goes on races no other way in; ended ones are
    // history, also below the keys that the device made afterwards.
    if records.iter().any(|record| !record.public.phase.closed()) {
        eligible(db)?;
    }
    for record in &records {
        rotation::validate_historic_identity(
            db,
            &record.public.device,
            record.public.enrollment_epoch,
        )?;
    }
    Ok(())
}
