//! Atomic runtime mapping completion and retained mapping dispositions.
use super::*;
use phi_core::ids::generate_local_profile_guid;
use std::time::{SystemTime, UNIX_EPOCH};
#[path = "data_sync_profile_dispositions.rs"]
mod dispositions;
pub(in crate::data) use dispositions::Dispositions;

const COMPLETED_MAGIC: &[u8] = b"phi-runtime-profile-completed-v1\0";
pub(super) struct Evidence {
    pub(super) local: LocalProfileId,
    pub(super) guid: String,
    pub(super) native_name: String,
    pub(super) revision: i64,
    pub(super) sequence: i64,
    pub(super) server_id: String,
    pub(super) server_version: i64,
    pub(super) projection: Vec<u8>,
}
impl Evidence {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(COMPLETED_MAGIC);
        for s in [
            self.local.as_str(),
            self.guid.as_str(),
            self.native_name.as_str(),
            self.server_id.as_str(),
        ] {
            put(out, s.as_bytes())
        }
        for n in [self.revision, self.sequence, self.server_version] {
            out.extend_from_slice(&n.to_be_bytes())
        }
        put(out, &self.projection);
    }
    pub(super) fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        *input = input
            .strip_prefix(COMPLETED_MAGIC)
            .ok_or(Error::InvalidData)?;
        Ok(Self {
            local: LocalProfileId::new(string(input)?).map_err(|_| Error::InvalidData)?,
            guid: string(input)?,
            native_name: string(input)?,
            server_id: string(input)?,
            revision: i64::from_be_bytes(take(input)?),
            sequence: i64::from_be_bytes(take(input)?),
            server_version: i64::from_be_bytes(take(input)?),
            projection: bytes(input)?,
        })
    }
    pub(super) fn validate(&self, parent: &Record) -> Result<(), Error> {
        if matches!(
            parent.public.phase,
            Phase::RetainedLocal | Phase::NativeGone
        ) && parent.public.target != policy::Target::Create
        {
            return Err(Error::InvalidData);
        }
        if self.revision <= parent.revision
            || self.sequence < 1
            || self.server_id.is_empty()
            || self.server_version < 1
            || self.guid.is_empty()
        {
            return Err(Error::InvalidData);
        }
        let key = phi_core::sync::prepared::EntityKey::from_payload(&self.projection)
            .map_err(|_| Error::InvalidData)?;
        if key.kind != projection::Kind::Profile || key.identity != parent.public.profile.as_bytes()
        {
            return Err(Error::InvalidData);
        }
        projection::validate_known_scalars(
            &wire::PhiEntity::decode(&self.projection).map_err(|_| Error::InvalidData)?,
        )
        .map_err(|_| Error::InvalidData)?;
        match &parent.public.target {
            policy::Target::Adopt { local, .. }
                if local == &self.local
                    && parent.binding.as_ref().is_some_and(|b| b.guid == self.guid) => {}
            policy::Target::Create
                if self.local.as_str() != "Default"
                    && self.guid
                        == generate_local_profile_guid(
                            parent.store,
                            parent.public.operation,
                            0,
                        ) => {}
            _ => return Err(Error::InvalidData),
        }
        Ok(())
    }
}

pub enum Work {
    Observe(Attempt),
    Completed(Outcome),
}
#[derive(Debug)]
pub struct Attempt {
    handle: Handle,
    operation: OperationId,
    nonce: Arc<()>,
}
impl Store<'_, '_> {
    fn take_profile_completion_owner(
        &mut self,
        handle: &Handle,
        operation: OperationId,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<(Active, Record, LocalProfileId, Option<native::Effect>), Error> {
        let active = self.take_profile_discovery_inner(handle, now, false)?;
        let parent = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if parent.public.phase != Phase::Reserved
            || active.reserved != Some(operation)
            || parent.registration != active.permit.registration()
            || parent.domain != active.permit.operation()
            || parent.security != self.token.security
            || parent.epoch != active.state.enrollment_epoch
            || active.state.birthday.as_ref() != Some(&parent.birthday)
            || active.claim_rows != Some(local_rows(&self.db)?)
            || active.claim_cursor.as_ref()
                != Some(&current_cursor(&self.db, &parent.public.profile)?)
        {
            return Err(Error::StaleSession);
        }
        let key = phi_core::sync::prepared::EntityKey {
            kind: projection::Kind::Profile,
            identity: parent.public.profile.as_bytes().to_vec(),
        };
        if !metadata::publication::confirmed(&self.db, &key)?
            || self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?)",
                [parent.public.profile.as_bytes()],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::StaleSession);
        }
        let inventory = active.inventory.as_ref().ok_or(Error::StaleSession)?;
        let old_locals = active.claim_locals.as_ref().ok_or(Error::StaleSession)?;
        let mut pending = native::pending(&self.db, &self.sync_session.profiles.native_receipts)?;
        let (local, created) = match &parent.public.target {
            policy::Target::Adopt { local, .. } => {
                if inventory != &parent.native
                    || parent.binding.as_ref() != Some(&Binding::read(&self.db, local)?)
                {
                    return Err(Error::StaleSession);
                }
                (local.clone(), None)
            }
            policy::Target::Create => {
                let effect = native::created_for_completion(
                    &self.db,
                    &parent,
                    &self.sync_session.profiles.native_receipts,
                )?;
                let local = effect.local.clone().ok_or(Error::InvalidData)?;
                // The initial pass has not enumerated its newly created identity
                // yet. A resumed pass already includes that exact receipt.
                if !old_locals.pending.contains_key(&parent.public.profile) {
                    pending.remove(&parent.public.profile);
                }
                (local, Some(effect))
            }
            policy::Target::ReuseCreated(_) => return Err(Error::InvalidData),
        };
        if locals(&self.db, inventory, pending)? != *old_locals
            || metadata::names::unknown_for_local(&self.db, &local)?
            || crate::pin_repairs::has_pending_in_view(&self.db)
                .map_err(crate::data::repairs::error)?
        {
            return Err(Error::StaleSession);
        }
        let payload = self.open_key_payload(
            self.token,
            parent.public.key_operation,
            active.permit.authorization(),
            private,
        )?;
        let selected = active
            .candidate
            .as_ref()
            .ok_or(Error::StaleSession)?
            .remote();
        if selected.id != parent.public.profile
            || selected.name.as_deref() != Some(payload.name())
            || selected.is_default != payload.is_default()
        {
            return Err(Error::StaleSession);
        }
        Ok((active, parent, local, created))
    }
    pub fn issue_profile_claim_completion(
        &mut self,
        token: MountToken,
        handle: &Handle,
        operation: OperationId,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let parent = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if matches!(
            parent.public.phase,
            Phase::RetainedLocal | Phase::NativeGone
        ) {
            return Err(Error::RecoveryRequired);
        }
        if let Some(evidence) = parent.completed {
            return Ok(Work::Completed(Outcome::Changed(
                StoreRevision::new(evidence.revision).map_err(|_| Error::InvalidData)?,
            )));
        }
        let (mut active, _, _, _) =
            self.take_profile_completion_owner(handle, operation, private, now)?;
        let nonce = Arc::new(());
        active.completion = Some(nonce.clone());
        self.sync_session.profiles.active = Some(active);
        Ok(Work::Observe(Attempt {
            handle: handle.clone(),
            operation,
            nonce,
        }))
    }
    pub fn finish_profile_claim_completion(
        &mut self,
        attempt: Attempt,
        inventory: pairing_review::InventoryResult,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Outcome, Error> {
        if self
            .sync_session
            .profiles
            .active
            .as_ref()
            .and_then(|a| a.completion.as_ref())
            .is_none_or(|n| !Arc::ptr_eq(n, &attempt.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.refresh_profile_maintenance(now)?;
        let (mut active, mut parent, local, created) =
            self.take_profile_completion_owner(&attempt.handle, attempt.operation, private, now)?;
        let key_envelope = key_effects::read(&self.db, parent.public.key_operation)?
            .ok_or(Error::InvalidData)?
            .observed_envelope()
            .ok_or(Error::InvalidData)?
            .to_vec();
        let pairing_review::InventoryResult::Observed(rows) = inventory else {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        };
        let rows = self.account_natives(&rows)?;
        self.profile_locals(&rows)?;
        let old = active.inventory.as_ref().ok_or(Error::StaleSession)?;
        if created.is_some() {
            if rows
                .iter()
                .filter(|r| r.id != local)
                .ne(old.iter().filter(|r| r.id != local))
            {
                return Err(Error::StaleSession);
            }
        } else if &rows != old {
            return Err(Error::StaleSession);
        }
        let name = rows
            .iter()
            .find(|r| r.id == local)
            .ok_or(Error::StaleSession)?
            .name
            .clone();
        let (old_revision, old_sequence) = header(&self.db)?;
        let revision = old_revision.checked_add(1).ok_or(Error::Exhausted)?;
        let sequence = old_sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let outcome =
            Outcome::Changed(StoreRevision::new(revision).map_err(|_| Error::InvalidData)?);
        let guid = match &parent.binding {
            Some(binding) => binding.guid.clone(),
            None => generate_local_profile_guid(parent.store, parent.public.operation, 0),
        };
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(time.as_secs()).map_err(|_| Error::Clock)?,
            time.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        let cursor = active.claim_cursor.as_ref().ok_or(Error::StaleSession)?;
        let original_digest = parent.plan_digest(&parent.body());
        parent.completed = Some(Evidence {
            local: local.clone(),
            guid: guid.clone(),
            native_name: name.clone(),
            revision,
            sequence,
            server_id: cursor.server_id.clone(),
            server_version: cursor.server_version,
            projection: cursor.projection.clone(),
        });
        parent.public.phase = Phase::Completed;
        parent.validate_shape()?;
        let evidence = parent.evidence();
        let digest = parent.digest(&evidence);
        let key = phi_core::sync::prepared::EntityKey {
            kind: projection::Kind::Profile,
            identity: parent.public.profile.as_bytes().to_vec(),
        };
        let previous = parent
            .binding
            .as_ref()
            .and_then(|b| b.mapping.as_ref())
            .map(|m| &m.0);
        let created_base = created
            .as_ref()
            .filter(|e| e.name.as_deref() == Some(&name))
            .map(|_| parent.public.name.as_str());
        active
            .scan
            .as_mut()
            .ok_or(Error::StaleSession)?
            .finish_claim(active.candidate.take().ok_or(Error::StaleSession)?)
            .map_err(Error::SyncProfiles)?;
        self.retire_runtime_claim_reads(parent.public.key_operation)?;
        let security = self.token.security;
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(|db| {
            if header(db)? != (old_revision, old_sequence) || local_rows(db)? != active.claim_rows.ok_or(Error::StaleSession)? { return Err(Error::StaleSession); }
            if created.is_some() {
                db.execute("INSERT INTO profiles(local_id,guid,display_name,sync_uuid,created_at,availability,revision,scope) VALUES(?,?,?,NULL,?,0,?,0)", params![local.as_str(),guid,name,TimestampValue(date),revision])?;
            } else if parent.binding.as_ref() != Some(&Binding::read(db, &local)?) { return Err(Error::StaleSession); }
            #[cfg(test)] tests::fail(failure, tests::Failure::SyncClaim(5))?;
            db.execute("INSERT INTO profile_mappings(local_id,global_uuid,mapping_revision,provenance) VALUES(?,?,?,1) ON CONFLICT(local_id) DO UPDATE SET global_uuid=excluded.global_uuid,mapping_revision=excluded.mapping_revision,provenance=1", params![local.as_str(),parent.public.profile.as_bytes(),revision])?;
            #[cfg(test)] tests::fail(failure, tests::Failure::SyncClaim(6))?;
            metadata::attach_profile(db, &key, &local, previous, created_base)?;
            #[cfg(test)] tests::fail(failure, tests::Failure::SyncClaim(7))?;
            if db.execute("UPDATE lifecycle_journals SET stage=3,outcome=2,evidence=?,decision_digest=? WHERE operation_uuid=? AND kind=11 AND stage=1 AND decision_digest=?",params![evidence,digest.as_slice(),parent.public.operation.as_bytes().as_slice(),original_digest.as_slice()])? != 1 { return Err(Error::StaleSession); }
            db.execute("INSERT INTO command_receipts(operation_uuid,command_digest,status,result_version,result,committed_revision,committed_sequence) VALUES(?,?,1,1,?,?,?)",params![parent.public.operation.as_bytes().as_slice(),digest.as_slice(),outcome.encode(),revision,sequence])?;
            #[cfg(test)] tests::fail(failure, tests::Failure::Receipt)?;
            Ok(())
        }, |db| {
            validate(db)?;
            pairing::validate(db, security)?;
            metadata::validate(db)?;
            pins::validate(db, revision)?;
            Ok(())
        })?;
        active.inventory = Some(rows);
        active.revision = revision;
        active.reserved = None;
        active.claim_locals = None;
        active.claim_rows = None;
        active.claim_cursor = None;
        active.completion = None;
        self.remember_profile_key(&active.permit, &parent.public.profile, Some(&key_envelope))?;
        self.sync_session.profiles.active = Some(active);
        self.refresh_profile_maintenance(now)?;
        Ok(outcome)
    }
}
