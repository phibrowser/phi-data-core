//! Operation-bound approval recovery; only the service receipt identifies the request.
use super::*;

#[derive(Debug)]
pub struct OperationAttempt {
    handle: Handle,
    device: DevicePublicKey,
    name: String,
    platform: String,
    cancelled: bool,
}
impl OperationAttempt {
    pub fn operation(&self) -> OperationId {
        self.handle.operation
    }
    pub fn device(&self) -> &DevicePublicKey {
        &self.device
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn platform(&self) -> &str {
        &self.platform
    }
    pub fn cancelled(&self) -> bool {
        self.cancelled
    }
}
pub enum OperationResult<'a> {
    Receipt {
        operation: OperationId,
        request_id: &'a str,
        cancelled: bool,
    },
    /// Includes unsupported endpoints, quota responses and uncertain transport.
    Unavailable,
    Unauthorized,
    Conflict,
}
impl Store<'_, '_> {
    /// PUT the retained input to /keys/v1/join-operations/{operation_uuid}.
    /// Retrying this endpoint never falls back to the legacy unbound POST.
    pub fn issue_approval_operation(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<OperationAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.review_owner(token)?;
        let permit = self.approval_session.permit;
        self.approval_session.invalidate()?;
        self.ready(token)?;
        let mut next = self.approval_current(operation)?;
        if next.public.protocol != Protocol::Recoverable {
            return Err(Error::RecoveryRequired);
        }
        if next.create_attempt == 0 {
            if next.public.phase != Phase::ReadyToCreate
                || next.public.cancelled
                || permit != Some(Permit::Create(operation))
            {
                return Err(Error::RecoveryRequired);
            }
            next.create_attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
            next.public.phase = Phase::CreationUncertain;
        } else if next.public.phase != Phase::CreationUncertain
            && !(next.public.cancelled
                && matches!(next.public.phase, Phase::Withdrawing | Phase::Cancelled))
        {
            return Err(Error::RecoveryRequired);
        }
        let device = next.public.device.clone();
        let name = next.public.name.clone();
        let platform = next.public.platform.clone();
        let cancelled = next.public.cancelled;
        let handle = self.issue_approval_effect(token, next, 4)?;
        Ok(OperationAttempt {
            handle,
            device,
            name,
            platform,
            cancelled,
        })
    }
    pub fn finish_approval_operation(
        &mut self,
        attempt: OperationAttempt,
        result: OperationResult<'_>,
    ) -> Result<Approval, Error> {
        let mut next = self.consume_approval_effect(attempt.handle)?;
        if next.public.protocol != Protocol::Recoverable {
            return Err(Error::InvalidData);
        }
        match result {
            OperationResult::Receipt {
                operation,
                request_id,
                cancelled,
            } => {
                if operation != next.public.operation
                    || request_id.is_empty()
                    || request_id.len() > 4096
                    || request_id.contains('\0')
                    || (attempt.cancelled && !cancelled)
                    || next
                        .public
                        .request_id
                        .as_deref()
                        .is_some_and(|old| old != request_id)
                {
                    return Err(Error::InvalidData);
                }
                next.public.request_id = Some(request_id.into());
                next.public.pending_ids.clear();
                if cancelled {
                    // The server's monotonic latch also fences a restored older
                    // local journal. Retire permission even if this save fails.
                    self.approval_session.cancelled.insert(operation);
                    next.public.cancelled = true;
                    next.public.phase = Phase::Cancelled;
                } else {
                    next.public.phase = Phase::Waiting;
                }
            }
            OperationResult::Conflict => {
                if next.public.request_id.is_some() {
                    // An already-bound immutable request cannot legitimately
                    // become a conflicting binding. Keep reconciliation open.
                    return Err(Error::InvalidData);
                }
                // A definitive immutable-input conflict cannot represent a
                // request created from this journal's exact retained input.
                // Retain the refusal rather than retrying or cancelling another
                // store's operation binding.
                next.effect = 0;
                next.create_refused = true;
                next.public.phase = if next.public.cancelled {
                    Phase::Cancelled
                } else {
                    Phase::Refused
                };
                self.save_approval(&next)?;
                return Err(Error::OperationIdConflict);
            }
            OperationResult::Unavailable | OperationResult::Unauthorized => {}
        }
        self.save_approval(&next)?;
        Ok(next.public)
    }
}
