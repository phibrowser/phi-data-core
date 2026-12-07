//! Best-effort Profile default-flag maintenance. It owns selection and reuse,
//! but never changes mapping readiness, publication admission or native keys.
use super::*;
use key_effects::{Intent, Phase, ReadResult, WriteResult};
use phi_core::ids::ProfileUuid;
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Debug)]
pub struct Handle {
    mount: MountToken,
    nonce: Arc<()>,
}
#[cfg(test)]
impl Handle {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            mount,
            nonce: Arc::new(()),
        }
    }
}
#[derive(Debug)]
pub struct InventoryAttempt {
    handle: Handle,
    rows: [(i64, i64); 2],
}
impl InventoryAttempt {
    pub fn handle(&self) -> &Handle {
        &self.handle
    }
}
#[derive(Clone, Eq, PartialEq)]
struct Target {
    local: LocalProfileId,
    remote: ProfileUuid,
    binding: key_effects::Binding,
}
impl Target {
    fn intent(&self) -> Intent {
        Intent::BackfillDefault {
            profile: self.remote.clone(),
            local: self.local.clone(),
        }
    }
}
struct Current {
    target: Target,
    operation: OperationId,
    write: bool,
    pending: Option<Arc<()>>,
}
struct Active {
    handle: Handle,
    permit: key_effects::DomainReadPermit,
    queue: Option<VecDeque<Target>>,
    current: Option<Current>,
}
#[derive(Default)]
pub(super) struct Session {
    active: Option<Active>,
    context: Option<key_effects::DomainReadPermit>,
    confirmed: BTreeMap<LocalProfileId, Target>,
}
impl Session {
    pub(super) fn retire(&mut self) {
        *self = Self::default();
    }
    /// A backfill pass is in progress.
    pub(super) fn busy(&self) -> bool {
        self.active.is_some()
    }
    pub(super) fn owns(&self, operation: OperationId) -> bool {
        self.context
            .as_ref()
            .is_some_and(|p| p.operation() == operation)
    }
}
#[derive(Debug)]
pub struct ReadAttempt {
    handle: Handle,
    nonce: Arc<()>,
    operation: OperationId,
    inner: key_effects::ReadAttempt,
}
impl ReadAttempt {
    pub fn target(&self) -> &key_effects::Target {
        self.inner.target()
    }
    pub fn operation(&self) -> OperationId {
        self.operation
    }
}
#[derive(Debug)]
pub struct WriteAttempt {
    handle: Handle,
    nonce: Arc<()>,
    inner: key_effects::WriteAttempt,
    expected: Vec<u8>,
}
impl WriteAttempt {
    pub fn target(&self) -> &key_effects::Target {
        self.inner.target()
    }
    pub fn expected(&self) -> &[u8] {
        &self.expected
    }
    pub fn envelope(&self) -> &[u8] {
        self.inner.envelope()
    }
}
#[derive(Debug)]
pub enum Work {
    Read(ReadAttempt),
    Write(WriteAttempt),
    Wait,
    Done,
}

impl Store<'_, '_> {
    pub fn begin_profile_default_backfill(
        &mut self,
        token: MountToken,
        domain: OperationId,
        proof: &registration::DeviceAuthorization,
        private: &DevicePrivateKey,
    ) -> Result<InventoryAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        self.require_sync_available()?;
        if self.sync_session.profile_backfill.active.is_some() {
            return Err(Error::Busy);
        }
        let permit = self.capture_domain_read(token, domain, proof)?;
        self.backfill_context(&permit)?;
        drop(self.preview_ark(&permit, private)?);
        let handle = Handle {
            mount: token,
            nonce: Arc::new(()),
        };
        let rows = profiles::claims::local_rows(&self.db)?;
        self.sync_session.profile_backfill.context = Some(permit.clone());
        self.sync_session.profile_backfill.active = Some(Active {
            handle: handle.clone(),
            permit,
            queue: None,
            current: None,
        });
        Ok(InventoryAttempt { handle, rows })
    }
    fn backfill_context(&self, permit: &key_effects::DomainReadPermit) -> Result<(), Error> {
        self.require_sync_available()?;
        self.validate_domain_read(permit)?;
        let state = read_state(&self.db)?.ok_or(Error::RecoveryRequired)?;
        if self.sync_session.pending_reset
            || state.reconfiguration_required
            || state.enrollment_token.is_none()
            || state.enrollment_epoch != permit.epoch()
        {
            return Err(Error::RecoveryRequired);
        }
        Ok(())
    }
    fn take_profile_backfill(
        &mut self,
        handle: &Handle,
        nonce: Option<&Arc<()>>,
    ) -> Result<Active, Error> {
        let a = self
            .sync_session
            .profile_backfill
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if handle.mount != self.token
            || !Arc::ptr_eq(&handle.nonce, &a.handle.nonce)
            || nonce.is_some_and(|n| {
                !a.current
                    .as_ref()
                    .and_then(|c| c.pending.as_ref())
                    .is_some_and(|p| Arc::ptr_eq(p, n))
            })
        {
            return Err(Error::StaleSession);
        }
        let a = self
            .sync_session
            .profile_backfill
            .active
            .take()
            .ok_or(Error::StaleSession)?;
        self.ready(handle.mount)?;
        self.backfill_context(&a.permit)?;
        if let Some(c) = &a.current
            && key_effects::binding(&self.db, &c.target.intent())?.as_ref()
                != Some(&c.target.binding)
        {
            return Err(Error::StaleSession);
        }
        Ok(a)
    }
    pub fn finish_profile_default_inventory(
        &mut self,
        attempt: InventoryAttempt,
        result: pairing_review::InventoryResult,
    ) -> Result<(), Error> {
        let mut a = self.take_profile_backfill(&attempt.handle, None)?;
        if a.queue.is_some() || profiles::claims::local_rows(&self.db)? != attempt.rows {
            return Err(Error::StaleSession);
        }
        let pairing_review::InventoryResult::Observed(native) = result else {
            return Err(Error::SyncGate(round::Gate::AwaitingProfiles));
        };
        let locals = self.profile_locals(&native)?;
        locals.validate().map_err(Error::SyncProfiles)?;
        let mut queue = VecDeque::new();
        let mut current = BTreeMap::new();
        for local in locals.assignable {
            let Some(remote) = locals.mappings.get(&local.id) else {
                continue;
            };
            let intent = Intent::BackfillDefault {
                profile: remote.clone(),
                local: local.id.clone(),
            };
            let target = Target {
                local: local.id,
                remote: remote.clone(),
                binding: key_effects::binding(&self.db, &intent)?.ok_or(Error::InvalidData)?,
            };
            if self
                .sync_session
                .profile_backfill
                .confirmed
                .get(&target.local)
                != Some(&target)
            {
                queue.push_back(target.clone());
            }
            current.insert(target.local.clone(), target);
        }
        self.sync_session
            .profile_backfill
            .confirmed
            .retain(|id, t| current.get(id) == Some(t));
        a.queue = Some(queue);
        self.sync_session.profile_backfill.active = Some(a);
        Ok(())
    }
    /// `operation` is used only if the selected target has no reusable durable
    /// key operation. Restart always reads the old CAS target before any write.
    pub fn next_profile_default_backfill(
        &mut self,
        token: MountToken,
        handle: &Handle,
        operation: OperationId,
        private: &DevicePrivateKey,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let mut a = self.take_profile_backfill(handle, None)?;
        if a.current.as_ref().is_some_and(|c| c.pending.is_some()) {
            self.sync_session.profile_backfill.active = Some(a);
            return Ok(Work::Wait);
        }
        if a.current.is_none() {
            let Some(target) = a.queue.as_mut().ok_or(Error::StaleSession)?.pop_front() else {
                return Ok(Work::Done);
            };
            if key_effects::binding(&self.db, &target.intent())?.as_ref() != Some(&target.binding) {
                return Err(Error::StaleSession);
            }
            let chosen = match key_effects::reusable_backfill(
                &self.db,
                a.permit.authorization(),
                &target.intent(),
            )? {
                Some(old) => old,
                None => {
                    let id = operation.as_bytes().as_slice();
                    if self.db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=? OR request_uuid=?) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=? OR operation_uuid=?)",params![id,id,id,id,id,id],|r|r.get::<_,bool>(0))? {
                        return Err(Error::OperationIdConflict);
                    }
                    self.stage_key_operation(
                        token,
                        operation,
                        a.permit.authorization(),
                        &target.intent(),
                        private,
                    )?;
                    operation
                }
            };
            a.current = Some(Current {
                target,
                operation: chosen,
                write: false,
                pending: None,
            });
        }
        let c = a.current.as_mut().ok_or(Error::InvalidData)?;
        let nonce = Arc::new(());
        let result = if c.write {
            let inner = self.issue_key_write(token, c.operation, a.permit.authorization())?;
            let expected = inner.expected().ok_or(Error::InvalidData)?.to_vec();
            Work::Write(WriteAttempt {
                handle: handle.clone(),
                nonce: nonce.clone(),
                inner,
                expected,
            })
        } else {
            let inner = self.issue_key_read(token, c.operation, a.permit.authorization())?;
            Work::Read(ReadAttempt {
                handle: handle.clone(),
                nonce: nonce.clone(),
                operation: c.operation,
                inner,
            })
        };
        c.pending = Some(nonce);
        self.sync_session.profile_backfill.active = Some(a);
        Ok(result)
    }
    pub fn finish_profile_default_read(
        &mut self,
        attempt: ReadAttempt,
        result: ReadResult<'_>,
        private: &DevicePrivateKey,
    ) -> Result<(), Error> {
        let mut a = self.take_profile_backfill(&attempt.handle, Some(&attempt.nonce))?;
        let unauthorized = matches!(result, ReadResult::Unauthorized);
        // A malformed remote envelope is a failed best-effort item, not a reason
        // to starve all later locals in the pass. Storage errors still propagate.
        let result = match result {
            ReadResult::Envelope(b) if !(29..=4096).contains(&b.len()) || b[0] != 1 => {
                ReadResult::Unavailable
            }
            other => other,
        };
        let next = match self.finish_key_read(attempt.inner, result, private) {
            Ok(next) => Some(next),
            Err(Error::Key(_)) => None,
            Err(e) => return Err(e),
        };
        if unauthorized {
            return Err(Error::RecoveryRequired);
        }
        let c = a.current.as_mut().ok_or(Error::StaleSession)?;
        c.pending = None;
        match next.map(|o| o.phase) {
            Some(Phase::Ready) => {
                self.key_open_journal(attempt.handle.mount, c.operation, a.permit.authorization())?;
                self.sync_session
                    .profile_backfill
                    .confirmed
                    .insert(c.target.local.clone(), c.target.clone());
                a.current = None;
            }
            Some(Phase::NeedsWrite) => c.write = true,
            _ => a.current = None,
        }
        self.sync_session.profile_backfill.active = Some(a);
        Ok(())
    }
    pub fn finish_profile_default_write(
        &mut self,
        attempt: WriteAttempt,
        result: WriteResult,
    ) -> Result<(), Error> {
        let mut a = self.take_profile_backfill(&attempt.handle, Some(&attempt.nonce))?;
        let next = self.finish_key_write(attempt.inner, result)?;
        if result == WriteResult::Unauthorized {
            return Err(Error::RecoveryRequired);
        }
        if result == WriteResult::Unavailable || next.phase == Phase::Contended {
            a.current = None;
        } else {
            let c = a.current.as_mut().ok_or(Error::StaleSession)?;
            c.pending = None;
            c.write = false;
        }
        self.sync_session.profile_backfill.active = Some(a);
        Ok(())
    }
    pub fn cancel_profile_default_backfill(
        &mut self,
        token: MountToken,
        handle: &Handle,
    ) -> Result<(), Error> {
        self.review_owner(token)?;
        if handle.mount != token
            || !self
                .sync_session
                .profile_backfill
                .active
                .as_ref()
                .is_some_and(|a| Arc::ptr_eq(&a.handle.nonce, &handle.nonce))
        {
            return Err(Error::StaleSession);
        }
        if let Some(c) = self
            .sync_session
            .profile_backfill
            .active
            .take()
            .and_then(|a| a.current)
        {
            self.retire_runtime_claim_reads(c.operation)?;
        }
        Ok(())
    }
}
