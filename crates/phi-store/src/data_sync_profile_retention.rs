//! Preserve an already-created native Profile locally without granting a sync
//! mapping. This recovery remains available while cleanup has retired auth.
use super::*;
use phi_core::ids::generate_local_profile_guid;
use std::time::{SystemTime, UNIX_EPOCH};

pub enum Work {
    Observe(Attempt),
    Retained(Outcome),
}
#[derive(Debug)]
pub struct Attempt {
    mount: MountToken,
    operation: OperationId,
    local: LocalProfileId,
    rows: [(i64, i64); 2],
    nonce: Arc<()>,
}
impl Store<'_, '_> {
    /// Use only after a fresh exact Created lookup. The host supplies a current
    /// native inventory; it cannot choose the retained local identity or GUID.
    pub fn issue_profile_claim_retention(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.review_owner(token)?;
        self.ready(token)?;
        let parent = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if parent.public.phase == Phase::RetainedLocal {
            let evidence = parent.completed.ok_or(Error::InvalidData)?;
            return Ok(Work::Retained(Outcome::Changed(
                StoreRevision::new(evidence.revision).map_err(|_| Error::InvalidData)?,
            )));
        }
        if parent.public.phase != Phase::Reserved || parent.public.target != policy::Target::Create
        {
            return Err(Error::RecoveryRequired);
        }
        if self.sync_session.active.is_some() {
            return Err(Error::Busy);
        }
        // Retention and account adoption cannot concurrently consume a claim.
        self.sync_session.profiles.active = None;
        let effect = native::created_for_completion(
            &self.db,
            &parent,
            &self.sync_session.profiles.native_receipts,
        )?;
        let nonce = Arc::new(());
        let attempt = Attempt {
            mount: token,
            operation,
            local: effect.local.ok_or(Error::InvalidData)?,
            rows: local_rows(&self.db)?,
            nonce: nonce.clone(),
        };
        self.sync_session
            .profiles
            .retentions
            .insert(operation, nonce);
        Ok(Work::Observe(attempt))
    }
    pub fn finish_profile_claim_retention(
        &mut self,
        attempt: Attempt,
        inventory: pairing_review::InventoryResult,
    ) -> Result<Outcome, Error> {
        if attempt.mount != self.token
            || self
                .sync_session
                .profiles
                .retentions
                .get(&attempt.operation)
                .is_none_or(|n| !Arc::ptr_eq(n, &attempt.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.sync_session
            .profiles
            .retentions
            .remove(&attempt.operation);
        self.ready(attempt.mount)?;
        let mut parent = read(&self.db, attempt.operation)?.ok_or(Error::InvalidData)?;
        if parent.public.phase != Phase::Reserved
            || parent.public.target != policy::Target::Create
            || local_rows(&self.db)? != attempt.rows
        {
            return Err(Error::StaleSession);
        }
        let effect = native::created_for_completion(
            &self.db,
            &parent,
            &self.sync_session.profiles.native_receipts,
        )?;
        if effect.local.as_ref() != Some(&attempt.local) {
            return Err(Error::StaleSession);
        }
        let pairing_review::InventoryResult::Observed(rows) = inventory else {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        };
        self.profile_locals(&rows)?;
        native::validate_created(&self.db, std::slice::from_ref(&attempt.local))?;
        let name = rows
            .iter()
            .find(|row| row.id == attempt.local)
            .ok_or(Error::StaleSession)?
            .name
            .clone();
        let old = header(&self.db)?;
        let revision = old.0.checked_add(1).ok_or(Error::Exhausted)?;
        let sequence = old.1.checked_add(1).ok_or(Error::Exhausted)?;
        let outcome =
            Outcome::Changed(StoreRevision::new(revision).map_err(|_| Error::InvalidData)?);
        let guid = generate_local_profile_guid(parent.store, parent.public.operation, 0);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(time.as_secs()).map_err(|_| Error::Clock)?,
            time.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        let old_digest = parent.plan_digest(&parent.body());
        parent.public.phase = Phase::RetainedLocal;
        parent.completed = Some(completion::Evidence {
            local: attempt.local.clone(),
            guid: guid.clone(),
            native_name: name.clone(),
            revision,
            sequence,
            server_id: parent.server_id.clone(),
            server_version: parent.server_version,
            projection: parent.projection.clone(),
        });
        parent.validate_shape()?;
        let evidence = parent.evidence();
        let digest = parent.digest(&evidence);
        let mut child =
            key_effects::read(&self.db, parent.public.key_operation)?.ok_or(Error::InvalidData)?;
        child.cancel();
        self.retire_runtime_claim_key(parent.public.key_operation)?;
        self.sync_session
            .profiles
            .native_receipts
            .remove(&effect.effect);
        self.sync_session
            .profiles
            .native_handles
            .remove(&effect.effect);
        let security = self.token.security;
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(|db| {
            if header(db)?!=old || local_rows(db)?!=attempt.rows {return Err(Error::StaleSession)}
            db.execute("INSERT INTO profiles(local_id,guid,display_name,sync_uuid,created_at,availability,revision,scope) VALUES(?,?,?,NULL,?,0,?,0)",params![attempt.local.as_str(),guid,name,TimestampValue(date),revision])?;
            #[cfg(test)] tests::fail(failure,tests::Failure::SyncClaim(8))?;
            child.write(db)?;
            #[cfg(test)] tests::fail(failure,tests::Failure::SyncClaim(9))?;
            if db.execute("UPDATE lifecycle_journals SET stage=4,outcome=2,evidence=?,decision_digest=? WHERE operation_uuid=? AND kind=11 AND stage=1 AND decision_digest=?",params![evidence,digest.as_slice(),parent.public.operation.as_bytes().as_slice(),old_digest.as_slice()])?!=1 {return Err(Error::StaleSession)}
            db.execute("INSERT INTO command_receipts(operation_uuid,command_digest,status,result_version,result,committed_revision,committed_sequence) VALUES(?,?,1,1,?,?,?)",params![parent.public.operation.as_bytes().as_slice(),digest.as_slice(),outcome.encode(),revision,sequence])?;
            #[cfg(test)] tests::fail(failure,tests::Failure::Receipt)?;
            Ok(())
        },|db| {
            validate(db)?;
            pairing::validate(db,security)?;
            metadata::validate(db)?;
            pins::validate(db,revision)?;
            Ok(())
        })?;
        Ok(outcome)
    }
}
