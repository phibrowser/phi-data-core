//! Read-only account lookup and explicit code entry feeding the shared handler.
use super::*;
use crate::data::pairing::require_unpaired;
use phi_core::keys::bootstrap::AccountEnvelope;

#[derive(Clone, Debug)]
pub(super) struct Context {
    operation: OperationId,
    device: DevicePublicKey,
    name: String,
    platform: String,
}
pub(super) enum Pending {
    Account(Context),
    Code(Context, AccountEnvelope),
}
#[derive(Debug)]
pub struct AccountAttempt {
    mount: MountToken,
    serial: u64,
}
pub enum AccountResult<'a> {
    Account(&'a AccountEnvelope),
    Missing,
    Unauthorized,
    Unavailable,
}

impl Store<'_, '_> {
    /// The latest registration of a join with the recovery code that the
    /// store holds, with the public key of the device that it was staged
    /// for. Its stage says whether it goes on, or ended as revoked, as one
    /// to join again, or as cancelled. A setup finds here the operation that
    /// it continues instead of staging another. It reads durable state only
    /// and grants nothing.
    pub fn recovery_registration(
        &self,
        token: MountToken,
    ) -> Result<Option<(Registration, DevicePublicKey)>, Error> {
        self.ready(token)?;
        Ok(records(&self.db)?
            .into_iter()
            .filter(|journal| journal.public.origin == Origin::Recovery)
            .max_by_key(|journal| journal.public.enrollment_epoch)
            .and_then(|journal| {
                let device = journal.material.device()?.clone();
                Some((journal.public, device))
            }))
    }
    /// The latest registration of a join, with the recovery code or by an
    /// approval of another device, with the public key of the device that it
    /// was staged for: what `recovery_registration` says of the one, for
    /// both. It reads durable state only and grants nothing.
    pub fn joined_registration(
        &self,
        token: MountToken,
    ) -> Result<Option<(Registration, DevicePublicKey)>, Error> {
        self.ready(token)?;
        Ok(records(&self.db)?
            .into_iter()
            .filter(|journal| {
                matches!(
                    journal.public.origin,
                    Origin::Recovery | Origin::Approval(_)
                )
            })
            .max_by_key(|journal| journal.public.enrollment_epoch)
            .and_then(|journal| {
                let device = journal.material.device()?.clone();
                Some((journal.public, device))
            }))
    }
    pub fn issue_recovery_account(
        &mut self,
        token: MountToken,
        operation: OperationId,
        device: &DevicePublicKey,
        name: &str,
        platform: &str,
    ) -> Result<AccountAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.review_owner(token)?;
        self.retire_device_authorization()?;
        self.ready(token)?;
        self.require_sync_available()?;
        if self
            .registration_session
            .cancelled_recoveries
            .contains(&operation)
        {
            return Err(Error::RecoveryRequired);
        }
        let context = Context {
            operation,
            device: device.clone(),
            name: name.into(),
            platform: platform.into(),
        };
        check_context(&self.db, &context)?;
        self.registration_session.recovery = Some(Pending::Account(context));
        Ok(AccountAttempt {
            mount: token,
            serial: self.registration_session.serial,
        })
    }
    pub fn finish_recovery_account(
        &mut self,
        attempt: AccountAttempt,
        result: AccountResult<'_>,
    ) -> Result<bool, Error> {
        self.review_owner(attempt.mount)?;
        if attempt.serial != self.registration_session.serial {
            return Err(Error::StaleSession);
        }
        let Some(Pending::Account(context)) = self.registration_session.recovery.take() else {
            return Err(Error::StaleSession);
        };
        self.retire_device_authorization()?;
        self.ready(attempt.mount)?;
        self.require_sync_available()?;
        check_context(&self.db, &context)?;
        match result {
            AccountResult::Account(account) => {
                RecoveredDevice::validate_account(account).map_err(Error::Key)?;
                if account
                    .salt
                    .len()
                    .checked_add(context.name.len())
                    .and_then(|n| n.checked_add(context.platform.len()))
                    .is_none_or(|n| n > wire::MAX_MESSAGE_BYTES - 512)
                {
                    return Err(Error::InvalidData);
                }
                self.registration_session.recovery = Some(Pending::Code(context, account.clone()));
                Ok(true)
            }
            _ => Ok(false),
        }
    }
    pub fn confirm_recovery_registration(
        &mut self,
        token: MountToken,
        operation: OperationId,
        code: &str,
        private: &DevicePrivateKey,
    ) -> Result<Registration, Error> {
        self.review_owner(token)?;
        let pending = self.registration_session.recovery.take();
        self.retire_device_authorization()?;
        self.ready(token)?;
        self.require_sync_available()?;
        let Some(Pending::Code(context, account)) = pending else {
            return Err(Error::RecoveryRequired);
        };
        if context.operation != operation
            || private.public_key().map_err(Error::Key)? != context.device
        {
            return Err(Error::StaleSession);
        }
        check_context(&self.db, &context)?;
        if let Some(old) = read(&self.db, operation)? {
            let Material::Recovery(payload) = &old.material else {
                return Err(Error::OperationIdConflict);
            };
            payload
                .confirm(&account, code, private)
                .map_err(Error::Key)?;
            return Ok(old.public);
        }
        let payload =
            RecoveredDevice::prepare(&account, code, &context.device).map_err(Error::Key)?;
        let epoch: i64 = self.db.query_row(
            "SELECT coalesce(max(enrollment_epoch),0) FROM lifecycle_journals",
            [],
            |r| r.get(0),
        )?;
        let next = Journal {
            public: Registration {
                operation,
                origin: Origin::Recovery,
                enrollment_epoch: epoch.checked_add(1).ok_or(Error::Exhausted)?,
                stage: Stage::NeedsStatus,
                was_registered: false,
                name: context.name,
                platform: context.platform,
            },
            material: Material::Recovery(payload),
            security: token.security,
            attempt: 0,
            effect: 0,
            missing_envelope: false,
        };
        self.save_registration(&next)?;
        Ok(next.public)
    }
    pub fn cancel_recovery_registration(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<(), Error> {
        self.review_owner(token)?;
        let candidate = self.ready(token).and_then(|_| {
            if read_receipt(&self.db, operation)?.is_some() {
                return Err(Error::OperationIdConflict);
            }
            let value = read(&self.db, operation)?;
            if let Some(next) = &value {
                if next.public.origin != Origin::Recovery {
                    return Err(Error::OperationIdConflict);
                }
                require_unpaired(&self.db)?;
                if next.public.stage.terminal() && next.public.stage != Stage::Cancelled {
                    return Err(Error::RecoveryRequired);
                }
            }
            Ok(value)
        });
        if matches!(
            candidate,
            Err(Error::OperationIdConflict | Error::RecoveryRequired)
        ) {
            return candidate.map(|_| ());
        }
        let pending = self
            .registration_session
            .recovery
            .as_ref()
            .map(|p| match p {
                Pending::Account(context) | Pending::Code(context, _) => context.operation,
            });
        // Before a journal exists, the exact in-flight lookup/code prompt still
        // needs cancellation. An unrelated absent ID must leave it (and any
        // active device proof) alone.
        if matches!(candidate, Ok(None)) && pending != Some(operation) {
            return Ok(());
        }
        // A known policy refusal has no side effects. An unreadable state still
        // fails closed and retires any previously issued permission.
        self.registration_session
            .cancelled_recoveries
            .insert(operation);
        self.retire_device_authorization()?;
        let Some(mut next) = candidate? else {
            return Ok(());
        };
        if next.public.stage == Stage::Cancelled {
            return Ok(());
        }
        next.public.stage = Stage::Cancelled;
        next.effect = 0;
        self.save_registration(&next)
    }
}

fn check_context(db: &Connection, context: &Context) -> Result<(), Error> {
    validate_labels(&context.name, &context.platform)?;
    if context
        .name
        .len()
        .checked_add(context.platform.len())
        .is_none_or(|n| n > wire::MAX_MESSAGE_BYTES - 512)
    {
        return Err(Error::InvalidData);
    }
    require_unpaired(db)?;
    if read_receipt(db, context.operation)?.is_some() {
        return Err(Error::OperationIdConflict);
    }
    if let Some(old) = read(db, context.operation)? {
        if old.public.origin != Origin::Recovery
            || old.material.device() != Some(&context.device)
            || old.public.name != context.name
            || old.public.platform != context.platform
        {
            return Err(Error::OperationIdConflict);
        }
        if old.public.stage.terminal() {
            return Err(Error::RecoveryRequired);
        }
        return Ok(());
    }
    require_idle(db, &context.device)
}
fn require_idle(db: &Connection, device: &DevicePublicKey) -> Result<(), Error> {
    require_unpaired(db)?;
    for old in records(db)? {
        if !old.public.stage.terminal() && !old.material.parent_cancelled() {
            return Err(Error::RecoveryRequired);
        }
    }
    let blocked: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE (kind=3 AND stage NOT IN (8,9,10,11,100)) OR (kind=7 AND outcome IS NULL AND NOT EXISTS(SELECT 1 FROM lifecycle_journals c WHERE c.kind=10 AND c.stage IN(7,8,9,10,11) AND c.enrollment_epoch>=lifecycle_journals.enrollment_epoch)) OR (kind=1 AND stage NOT IN(5,100) AND NOT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=2 AND stage IN (6,7))))", [], |r| r.get(0))?;
    if blocked {
        return Err(Error::RecoveryRequired);
    }
    require_same_device(db, device)
}
fn require_same_device(db: &Connection, device: &DevicePublicKey) -> Result<(), Error> {
    rotation::admit_identity(db, device)
}
/// The approval owner checks this only when admitting a new parent. Historical
/// approval validation must not reinterpret a later recovery as earlier consent.
pub(in crate::data) fn admit_approval(
    db: &Connection,
    device: &DevicePublicKey,
) -> Result<(), Error> {
    for old in records(db)? {
        if old.public.origin == Origin::Recovery && !old.public.stage.terminal() {
            return Err(Error::RecoveryRequired);
        }
    }
    require_same_device(db, device)
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let values = records(db)?;
    let mut epochs = std::collections::BTreeSet::new();
    let mut stmt = db.prepare("SELECT enrollment_epoch FROM lifecycle_journals WHERE kind=3")?;
    for epoch in stmt.query_map([], |r| r.get::<_, i64>(0))? {
        epochs.insert(epoch?);
    }
    let oldest: i64 = db.query_row(
        "SELECT coalesce(max(enrollment_epoch),0) FROM lifecycle_journals WHERE kind IN (1,2)",
        [],
        |r| r.get(0),
    )?;
    for next in values
        .iter()
        .filter(|v| v.public.origin == Origin::Recovery)
    {
        if next.public.enrollment_epoch <= oldest || !epochs.insert(next.public.enrollment_epoch) {
            return Err(Error::InvalidData);
        }
        rotation::validate_historic_identity(
            db,
            next.material.device().ok_or(Error::InvalidData)?,
            next.public.enrollment_epoch,
        )?;
        if !next.public.stage.terminal() && db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=3 AND stage NOT IN (8,9,10,11,100))", [], |r| r.get::<_, bool>(0))? { return Err(Error::InvalidData); }
    }
    Ok(())
}
