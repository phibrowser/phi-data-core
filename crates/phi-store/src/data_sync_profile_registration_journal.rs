//! Local registration intent and exact create recovery. A parent and its sealed
//! key candidate are reserved together, before either can dispatch a write.
use super::super::claims::{Binding, local_rows};
use super::*;
use phi_core::ids::{generate_profile_uuid, generate_runtime_registration_key_operation};

const KIND: i64 = 12;
const MAGIC: &[u8] = b"phi-runtime-registration-v1\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    Reserved = 1,
    Stopped = 2,
    Completed = 3,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub operation: OperationId,
    pub local: LocalProfileId,
    pub profile: ProfileUuid,
    pub name: String,
    pub key_operation: OperationId,
    pub phase: Phase,
}
pub enum CompletionWork {
    Observe(CompletionAttempt),
    Completed(Outcome),
}
#[derive(Debug)]
pub struct CompletionAttempt {
    handle: Handle,
    operation: OperationId,
    nonce: Arc<()>,
}
pub(in crate::data) struct MappingCompletion {
    pub epoch: i64,
    pub local: LocalProfileId,
    pub remote: ProfileUuid,
    pub revision: i64,
    pub guid: String,
    pub previous: Option<(ProfileUuid, i64, i64)>,
}
pub(in crate::data) fn completed_mappings(
    db: &Connection,
) -> Result<Vec<MappingCompletion>, Error> {
    let mut result = Vec::new();
    for r in records(db)? {
        if r.public.phase == Phase::Completed && !retirement::covered(db, r.epoch)? {
            result.push(MappingCompletion {
                epoch: r.epoch,
                local: r.public.local,
                remote: r.public.profile,
                revision: r.completed.ok_or(Error::InvalidData)?.0,
                guid: r.binding.guid,
                previous: r.binding.mapping,
            });
        }
    }
    Ok(result)
}
struct Record {
    public: Operation,
    store: StoreId,
    registration: OperationId,
    domain: OperationId,
    epoch: i64,
    security: i64,
    revision: i64,
    birthday: Option<String>,
    binding: Binding,
    completed: Option<(i64, i64)>,
}
fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_be_bytes());
    out.extend_from_slice(b)
}
fn take<const N: usize>(b: &mut &[u8]) -> Result<[u8; N], Error> {
    let value = b
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *b = &b[N..];
    Ok(value)
}
fn string(b: &mut &[u8]) -> Result<String, Error> {
    let len = usize::try_from(u64::from_be_bytes(take(b)?)).map_err(|_| Error::InvalidData)?;
    let value = String::from_utf8(b.get(..len).ok_or(Error::InvalidData)?.to_vec())
        .map_err(|_| Error::InvalidData)?;
    *b = &b[len..];
    Ok(value)
}
impl Record {
    fn evidence(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for id in [
            self.store.as_bytes(),
            self.registration.as_bytes(),
            self.domain.as_bytes(),
        ] {
            out.extend_from_slice(id)
        }
        for s in [self.public.local.as_str(), &self.public.name] {
            put(&mut out, s.as_bytes())
        }
        out.push(u8::from(self.birthday.is_some()));
        if let Some(s) = &self.birthday {
            put(&mut out, s.as_bytes())
        }
        self.binding.encode(&mut out);
        if let Some((rev, seq)) = self.completed {
            out.extend_from_slice(&rev.to_be_bytes());
            out.extend_from_slice(&seq.to_be_bytes())
        }
        out
    }
    fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(MAGIC);
        h.update(self.public.operation.as_bytes());
        for n in [
            KIND,
            self.public.phase as i64,
            self.epoch,
            self.security,
            self.revision,
        ] {
            h.update(n.to_be_bytes())
        }
        h.update(self.public.profile.as_bytes());
        h.update(self.evidence());
        h.finalize().into()
    }
    fn shape(&self) -> Result<(), Error> {
        if self.epoch < 1
            || self.security < 0
            || self.revision < 0
            || self.birthday.as_ref().is_some_and(String::is_empty)
            || self.binding.guid.is_empty()
            || self.binding.revision < 0
            || self.binding.revision > self.revision
            || self.public.name.len() > 4096
            || self
                .binding
                .mapping
                .as_ref()
                .is_some_and(|(_, r, p)| *r < 0 || *r > self.revision || !(0..=2).contains(p))
            || (self.public.phase == Phase::Completed) != self.completed.is_some()
            || self
                .completed
                .is_some_and(|(r, s)| r <= self.revision || s < 1)
            || self.evidence().len() > wire::MAX_MESSAGE_BYTES
        {
            return Err(Error::InvalidData);
        }
        if let Some(b) = &self.binding.sync {
            ProfileUuid::from_utf8(b).map_err(|_| Error::InvalidData)?;
        }
        if self.public.key_operation
            != generate_runtime_registration_key_operation(self.store, self.public.operation)
            || self.public.profile != generate_profile_uuid(self.store, self.public.key_operation)
            || BTreeSet::from([
                self.public.operation,
                self.public.key_operation,
                self.registration,
                self.domain,
            ])
            .len()
                != 4
        {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
    fn insert(&self, db: &Connection) -> Result<(), Error> {
        self.shape()?;
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count) VALUES(?,12,1,1,?,?,?,?,?,?,0)",params![self.public.operation.as_bytes().as_slice(),self.epoch,self.security,self.public.profile.as_bytes(),self.revision,self.evidence(),self.digest().as_slice()])?;
        Ok(())
    }
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Record>, Error> {
    let mut q=db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = q.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, i64>(0)? != KIND {
        return Err(Error::OperationIdConflict);
    }
    if row.get::<_, i64>(2)? == 100 {
        return Ok(None);
    }
    if row.get::<_, i64>(1)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let phase = match row.get::<_, i64>(2)? {
        1 => Phase::Reserved,
        2 => Phase::Stopped,
        3 => Phase::Completed,
        _ => return Err(Error::UnsupportedState),
    };
    let bytes: Vec<u8> = row.get(10)?;
    if bytes.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut b = bytes.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = StoreId::from_bytes(take(&mut b)?);
    let registration = OperationId::from_bytes(take(&mut b)?);
    let domain = OperationId::from_bytes(take(&mut b)?);
    let local = LocalProfileId::new(string(&mut b)?).map_err(|_| Error::InvalidData)?;
    let name = string(&mut b)?;
    let birthday = match take::<1>(&mut b)?[0] {
        0 => None,
        1 => Some(string(&mut b)?),
        _ => return Err(Error::InvalidData),
    };
    let binding = Binding::decode(&mut b)?;
    let completed = if phase == Phase::Completed {
        Some((
            i64::from_be_bytes(take(&mut b)?),
            i64::from_be_bytes(take(&mut b)?),
        ))
    } else {
        None
    };
    let record = Record {
        public: Operation {
            operation,
            local,
            name,
            profile: ProfileUuid::from_utf8(&row.get::<_, Vec<u8>>(5)?)
                .map_err(|_| Error::InvalidData)?,
            key_operation: generate_runtime_registration_key_operation(store, operation),
            phase,
        },
        store,
        registration,
        domain,
        epoch: row.get(3)?,
        security: row.get(4)?,
        revision: row.get(6)?,
        birthday,
        binding,
        completed,
    };
    record.shape()?;
    if !b.is_empty()
        || record.revision > header(db)?.0
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Vec<u8>>(11)? != record.digest()
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)?
            != match phase {
                Phase::Reserved => None,
                Phase::Stopped => Some(1),
                Phase::Completed => Some(2),
            }
    {
        return Err(Error::InvalidData);
    }
    match (completed, read_receipt(db, operation)?) {
        (Some((rev, seq)), Some((digest, Outcome::Changed(r))))
            if digest == record.digest()
                && r.get() == rev
                && rev <= header(db)?.0
                && seq <= header(db)?.1 =>
        {
            if db.query_row(
                "SELECT committed_sequence FROM command_receipts WHERE operation_uuid=?",
                [operation.as_bytes().as_slice()],
                |r| r.get::<_, i64>(0),
            )? != seq
            {
                return Err(Error::InvalidData);
            }
        }
        (None, None) => {}
        _ => return Err(Error::InvalidData),
    }
    Ok(Some(record))
}
fn records(db: &Connection) -> Result<Vec<Record>, Error> {
    let mut q=db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=12 AND stage<>100 ORDER BY operation_uuid")?;
    let mut rows = q.query([])?;
    let mut result = Vec::new();
    let mut bytes = 0usize;
    while let Some(row) = rows.next()? {
        let id = OperationId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        let r = read(db, id)?.ok_or(Error::InvalidData)?;
        bytes = bytes.saturating_add(r.evidence().len());
        if result.len() >= registry::MAX_PROFILES || bytes > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        result.push(r);
    }
    Ok(result)
}
pub(in crate::data) fn history_registration(
    db: &Connection,
    operation: OperationId,
) -> Result<OperationId, Error> {
    Ok(read(db, operation)?.ok_or(Error::InvalidData)?.registration)
}
pub(in crate::data) fn key_owner(
    db: &Connection,
    child: OperationId,
) -> Result<Option<Operation>, Error> {
    Ok(records(db)?
        .into_iter()
        .find(|r| r.public.key_operation == child)
        .map(|r| r.public))
}
pub(in crate::data) fn validate(db: &Connection) -> Result<(), Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let state = read_state(db)?;
    let mut reserved = BTreeSet::new();
    for r in records(db)? {
        let covered = retirement::covered(db, r.epoch)?;
        if store != r.store.as_bytes()
            || (covered && r.public.phase != Phase::Completed)
            || (!covered
                && state
                    .as_ref()
                    .is_none_or(|s| s.enrollment_epoch != r.epoch || s.enrollment_token.is_none()))
            || (r.public.phase == Phase::Reserved && !reserved.insert(r.public.local.clone()))
            || key_effects::domain_context(db, r.domain)? != (r.registration, r.epoch, r.security)
        {
            return Err(Error::InvalidData);
        }
        if covered {
            let old = retirement::read(db, r.public.key_operation)?.ok_or(Error::InvalidData)?;
            if old.kind != 5
                || old.original_format != 1
                || old.original_stage != 4
                || old.source != Some(r.registration)
                || old.epoch != r.epoch
                || old.security != r.security
                || old.target != r.public.profile.as_bytes()
                || old.pairing.is_some()
            {
                return Err(Error::InvalidData);
            }
        } else {
            let c = key_effects::read(db, r.public.key_operation)?.ok_or(Error::InvalidData)?;
            if c.public.registration != r.registration
                || c.public.enrollment_epoch != r.epoch
                || c.security != r.security
                || c.pairing.is_some()
                || c.public.target != key_effects::Target::Profile(r.public.profile.clone())
                || c.public.intent
                    != (key_effects::Intent::Register {
                        name: r.public.name.clone(),
                        is_default: r.public.local.as_str() == "Default",
                    })
                || c.public.cancelled != (r.public.phase == Phase::Stopped)
                || (r.public.phase == Phase::Completed
                    && c.public.phase != key_effects::Phase::Ready)
            {
                return Err(Error::InvalidData);
            }
        }
    }
    Ok(())
}
impl Store<'_, '_> {
    pub fn issue_profile_registration_completion(
        &mut self,
        token: MountToken,
        handle: &Handle,
        operation: OperationId,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<CompletionWork, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if r.public.phase == Phase::Completed {
            return Ok(CompletionWork::Completed(
                read_receipt(&self.db, operation)?
                    .ok_or(Error::InvalidData)?
                    .1,
            ));
        }
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let current = self
            .sync_session
            .profiles
            .registration
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if !Arc::ptr_eq(&handle.nonce, &current.context.handle.nonce)
            || current.reserved != Some(operation)
        {
            return Err(Error::StaleSession);
        }
        drop(self.open_key_payload(
            token,
            r.public.key_operation,
            current.context.permit.authorization(),
            private,
        )?);
        let mut active = self.take_registration_review(handle, now)?;
        let nonce = Arc::new(());
        active.completion = Some(nonce.clone());
        self.sync_session.profiles.registration = Some(active);
        Ok(CompletionWork::Observe(CompletionAttempt {
            handle: handle.clone(),
            operation,
            nonce,
        }))
    }
    pub fn finish_profile_registration_completion(
        &mut self,
        attempt: CompletionAttempt,
        inventory: pairing_review::InventoryResult,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Outcome, Error> {
        let current = self
            .sync_session
            .profiles
            .registration
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if attempt.handle.mount != self.token
            || !Arc::ptr_eq(&attempt.handle.nonce, &current.context.handle.nonce)
            || current.reserved != Some(attempt.operation)
            || !current
                .completion
                .as_ref()
                .is_some_and(|n| Arc::ptr_eq(n, &attempt.nonce))
        {
            return Err(Error::StaleSession);
        }
        let mut r = read(&self.db, attempt.operation)?.ok_or(Error::InvalidData)?;
        drop(self.open_key_payload(
            self.token,
            r.public.key_operation,
            current.context.permit.authorization(),
            private,
        )?);
        let key_envelope = key_effects::read(&self.db, r.public.key_operation)?
            .ok_or(Error::InvalidData)?
            .observed_envelope()
            .ok_or(Error::InvalidData)?
            .to_vec();
        self.refresh_profile_maintenance(now)?;
        let active = self.take_registration_review(&attempt.handle, now)?;
        let pairing_review::InventoryResult::Observed(rows) = inventory else {
            return Err(Error::SyncGate(round::Gate::AwaitingProfiles));
        };
        // The review's inventory is the account's view; the host's list is read
        // the same way, so a device-only Profile does not make it stale.
        let rows = self.account_natives(&rows)?;
        if Some(&rows)!=active.context.inventory.as_ref() || Some(self.profile_locals(&rows)?)!=active.locals
            || local_rows(&self.db)?!=active.rows.ok_or(Error::StaleSession)? || Binding::read(&self.db,&r.public.local)?!=r.binding
            || metadata::names::unknown_for_local(&self.db,&r.public.local)?
            || crate::pin_repairs::has_pending_in_view(&self.db).map_err(crate::data::repairs::error)?
            || self.db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=6 AND identity=?)",params![r.public.profile.as_bytes(),r.public.profile.as_bytes()],|row|row.get::<_,bool>(0))? {return Err(Error::StaleSession)}
        let old = header(&self.db)?;
        let revision = old.0.checked_add(1).ok_or(Error::Exhausted)?;
        let sequence = old.1.checked_add(1).ok_or(Error::Exhausted)?;
        let original = r.digest();
        r.public.phase = Phase::Completed;
        r.completed = Some((revision, sequence));
        r.shape()?;
        let digest = r.digest();
        let outcome =
            Outcome::Changed(StoreRevision::new(revision).map_err(|_| Error::InvalidData)?);
        self.retire_runtime_claim_reads(r.public.key_operation)?;
        let security = self.token.security;
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(|db| {
            if header(db)?!=old || Some(local_rows(db)?)!=active.rows || Binding::read(db,&r.public.local)?!=r.binding {return Err(Error::StaleSession)}
            db.execute("INSERT INTO profile_mappings(local_id,global_uuid,mapping_revision,provenance) VALUES(?,?,?,2) ON CONFLICT(local_id) DO UPDATE SET global_uuid=excluded.global_uuid,mapping_revision=excluded.mapping_revision,provenance=2",params![r.public.local.as_str(),r.public.profile.as_bytes(),revision])?;
            #[cfg(test)]tests::fail(failure,tests::Failure::SyncRegistration(4))?;
            if let Some((previous,_,_))=&r.binding.mapping {metadata::detach_profile(db,&r.public.local,previous)?;}
            #[cfg(test)]tests::fail(failure,tests::Failure::SyncRegistration(5))?;
            if db.execute("UPDATE lifecycle_journals SET stage=3,outcome=2,evidence=?,decision_digest=? WHERE operation_uuid=? AND kind=12 AND stage=1 AND decision_digest=?",params![r.evidence(),digest.as_slice(),r.public.operation.as_bytes().as_slice(),original.as_slice()])?!=1 {return Err(Error::StaleSession)}
            #[cfg(test)]tests::fail(failure,tests::Failure::SyncRegistration(6))?;
            db.execute("INSERT INTO command_receipts(operation_uuid,command_digest,status,result_version,result,committed_revision,committed_sequence) VALUES(?,?,1,1,?,?,?)",params![r.public.operation.as_bytes().as_slice(),digest.as_slice(),outcome.encode(),revision,sequence])?;
            #[cfg(test)]tests::fail(failure,tests::Failure::Receipt)?;Ok(())
        },|db| {validate(db)?;claims::validate(db)?;pairing::validate(db,security)?;metadata::validate(db)?;pins::validate(db,revision)?;Ok(())})?;
        self.sync_session
            .mapping_evidence
            .mapped(&active.context.handle.nonce, &r.public.local);
        self.remember_profile_key(
            &active.context.permit,
            &r.public.profile,
            Some(&key_envelope),
        )?;
        self.refresh_profile_maintenance(now)?;
        Ok(outcome)
    }
    pub fn inspect_profile_registration(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Operation>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|r| r.public))
    }
    /// The registration of this local Profile that is reserved and neither
    /// completed nor stopped, if the store has one. A driver finds here the
    /// operation that it continues: reserving another for the same Profile
    /// is refused as `Busy`. It reads durable state only and grants nothing.
    pub fn reserved_profile_registration(
        &self,
        token: MountToken,
        local: &LocalProfileId,
    ) -> Result<Option<Operation>, Error> {
        self.ready(token)?;
        Ok(records(&self.db)?
            .into_iter()
            .find(|r| r.public.phase == Phase::Reserved && &r.public.local == local)
            .map(|r| r.public))
    }
    pub fn reserve_profile_registration(
        &mut self,
        selection: Selection,
        operation: OperationId,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Operation, Error> {
        let current = self
            .sync_session
            .profiles
            .registration
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if !current
            .selection
            .as_ref()
            .is_some_and(|n| Arc::ptr_eq(n, &selection.nonce))
        {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_registration_review(&selection.handle, now)?;
        let binding = Binding::read(&self.db, &selection.local.id)?;
        // No remote/native claim may run beside a local mint. Its durable
        // recovery must first complete or explicitly stop.
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=11 AND stage=1)",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Busy);
        }
        let record = if let Some(old) = read(&self.db, operation)? {
            if old.public.phase != Phase::Reserved
                || old.public.local != selection.local.id
                || old.public.name != selection.local.name
                || old.store != self.token.store
                || old.registration != active.context.permit.registration()
                || old.domain != active.context.permit.operation()
                || old.epoch != active.context.state.enrollment_epoch
                || old.security != self.token.security
                || active.context.state.birthday != old.birthday
                || old.binding != binding
            {
                return Err(Error::OperationIdConflict);
            }
            old
        } else {
            for previous in records(&self.db)?.into_iter().filter(|r| {
                r.public.phase == Phase::Stopped && r.public.local == selection.local.id
            }) {
                let child = key_effects::read(&self.db, previous.public.key_operation)?
                    .ok_or(Error::InvalidData)?;
                if child.public.writes > 0 && child.public.phase != key_effects::Phase::Ready {
                    return Err(Error::CleanupPendingKeyOperation(
                        previous.public.key_operation,
                    ));
                }
            }
            if records(&self.db)?
                .iter()
                .any(|r| r.public.phase == Phase::Reserved && r.public.local == selection.local.id)
            {
                return Err(Error::Busy);
            }
            let child = generate_runtime_registration_key_operation(self.token.store, operation);
            let remote = generate_profile_uuid(self.token.store, child);
            for id in [operation, child] {
                if self.db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=? OR request_uuid=?) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=? OR operation_uuid=?)",params![id.as_bytes().as_slice(),id.as_bytes().as_slice(),id.as_bytes().as_slice(),id.as_bytes().as_slice(),id.as_bytes().as_slice(),id.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
            }
            if self.db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?) OR EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=5 AND target_identity=?) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=6 AND identity=?)",params![remote.as_bytes(),remote.as_bytes(),remote.as_bytes()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
            let record = Record {
                public: Operation {
                    operation,
                    local: selection.local.id,
                    name: selection.local.name,
                    profile: remote,
                    key_operation: child,
                    phase: Phase::Reserved,
                },
                store: self.token.store,
                registration: active.context.permit.registration(),
                domain: active.context.permit.operation(),
                epoch: active.context.state.enrollment_epoch,
                security: self.token.security,
                revision: active.context.revision,
                birthday: active.context.state.birthday.clone(),
                binding,
                completed: None,
            };
            let ark = self.preview_ark(&active.context.permit, private)?;
            let child = key_effects::Journal::runtime_registration_draft(
                self.token,
                child,
                record.registration,
                record.epoch,
                record.public.name.clone(),
                record.public.local.as_str() == "Default",
                &ark,
            )?;
            #[cfg(test)]
            let failure = self.failure;
            self.commit_lifecycle_checked(
                |db| {
                    record.insert(db)?;
                    #[cfg(test)]
                    tests::fail(failure, tests::Failure::SyncRegistration(0))?;
                    child.write(db)?;
                    #[cfg(test)]
                    tests::fail(failure, tests::Failure::SyncRegistration(1))?;
                    Ok(())
                },
                validate,
            )?;
            record
        };
        active.context.revision = header(&self.db)?.0;
        active.rows = Some(local_rows(&self.db)?);
        active.reserved = Some(operation);
        active.selection = None;
        self.sync_session.profiles.registration = Some(active);
        Ok(record.public)
    }
    pub(in crate::data) fn registration_key_gate(
        &self,
        child: OperationId,
        write: bool,
    ) -> Result<(), Error> {
        let Some(public) = key_owner(&self.db, child)? else {
            return Ok(());
        };
        if public.phase == Phase::Completed {
            return Err(Error::RecoveryRequired);
        }
        // Reads of a stopped create are reconciliation only. Opening or issuing
        // an ordinary write still checks cancellation in the key-effect owner.
        if !write {
            return Ok(());
        }
        let r = read(&self.db, public.operation)?.ok_or(Error::InvalidData)?;
        let active = self
            .sync_session
            .profiles
            .registration
            .as_ref()
            .ok_or(Error::RecoveryRequired)?;
        self.validate_domain_read(&active.context.permit)?;
        if active.reserved != Some(public.operation)
            || public.phase != Phase::Reserved
            || active.rows != Some(local_rows(&self.db)?)
            || active.context.permit.registration() != r.registration
            || active.context.permit.operation() != r.domain
            || active.context.handle.mount != self.token
            || read_state(&self.db)?.as_ref() != Some(&active.context.state)
            || self.sync_session.pending_reset
            || Binding::read(&self.db, &public.local)? != r.binding
        {
            return Err(Error::StaleSession);
        }
        Ok(())
    }
    pub fn stop_profile_registration(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Operation, Error> {
        self.review_owner(token)?;
        self.sync_session.profiles.retire();
        self.ready(token)?;
        let mut r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if r.public.phase == Phase::Stopped {
            return Ok(r.public);
        }
        if r.public.phase != Phase::Reserved {
            return Err(Error::RecoveryRequired);
        }
        self.retire_runtime_claim_key(r.public.key_operation)?;
        let mut child =
            key_effects::read(&self.db, r.public.key_operation)?.ok_or(Error::InvalidData)?;
        child.cancel();
        r.public.phase = Phase::Stopped;
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(|db| {
            db.execute("UPDATE lifecycle_journals SET stage=2,outcome=1,decision_digest=? WHERE operation_uuid=? AND kind=12 AND stage=1",params![r.digest().as_slice(),operation.as_bytes().as_slice()])?;
            #[cfg(test)]tests::fail(failure,tests::Failure::SyncRegistration(2))?;
            child.write(db)?;#[cfg(test)]tests::fail(failure,tests::Failure::SyncRegistration(3))?;Ok(())
        },validate)?;
        Ok(r.public)
    }
}
