//! Terminal recovery for an exact runtime creation whose native incarnation is
//! proved gone. This never deletes a model, retires a mapping or sends an effect.
use super::*;
use phi_core::ids::generate_local_profile_guid;

impl Store<'_, '_> {
    pub(super) fn complete_runtime_native_gone(
        &mut self,
        mut parent: Record,
        mut r: NativeRecord,
        local: LocalProfileId,
    ) -> Result<Effect, Error> {
        if r.effect.stage == Stage::Gone {
            return if r.effect.local.as_ref() == Some(&local) {
                Ok(r.effect)
            } else {
                Err(Error::InvalidData)
            };
        }
        if parent.public.phase != Phase::Reserved
            || parent.public.target != policy::Target::Create
            || !matches!(r.effect.stage, Stage::Unknown | Stage::Created)
            || r.effect.local.as_ref().is_some_and(|old| old != &local)
            || phi_core::text::content_equal(local.as_str(), "Default")
            || parent
                .native
                .iter()
                .any(|p| phi_core::text::content_equal(p.id.as_str(), local.as_str()))
        {
            return Err(Error::InvalidData);
        }
        let (old_revision, old_sequence) = header(&self.db)?;
        let revision = old_revision.checked_add(1).ok_or(Error::Exhausted)?;
        let sequence = old_sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let old_digest = parent.plan_digest(&parent.body());
        parent.public.phase = Phase::NativeGone;
        parent.completed = Some(completion::Evidence {
            local: local.clone(),
            guid: generate_local_profile_guid(parent.store, parent.public.operation, 0),
            native_name: r.effect.name.clone().ok_or(Error::InvalidData)?,
            revision,
            sequence,
            server_id: parent.server_id.clone(),
            server_version: parent.server_version,
            projection: parent.projection.clone(),
        });
        parent.validate_shape()?;
        r.effect.stage = Stage::Gone;
        r.effect.local = Some(local);
        let mut child =
            key_effects::read(&self.db, parent.public.key_operation)?.ok_or(Error::InvalidData)?;
        child.cancel();
        // Invalidate capabilities before the fallible transaction. A rollback
        // retains uncertainty, but cannot leave the old claim/key callback live.
        self.sync_session.profiles.retire();
        self.retire_runtime_claim_key(parent.public.key_operation)?;
        let evidence = parent.evidence();
        let digest = parent.digest(&evidence);
        let outcome = crate::data::Outcome::Changed(
            StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
        );
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(|db| {
            if header(db)? != (old_revision,old_sequence) {return Err(Error::StaleSession);}
            r.write(db,&parent)?;
            #[cfg(test)] tests::fail(failure,tests::Failure::SyncClaim(10))?;
            child.write(db)?;
            #[cfg(test)] tests::fail(failure,tests::Failure::SyncClaim(11))?;
            if db.execute("UPDATE lifecycle_journals SET stage=5,outcome=2,evidence=?,decision_digest=? WHERE operation_uuid=? AND kind=11 AND stage=1 AND decision_digest=?",params![evidence,digest.as_slice(),parent.public.operation.as_bytes().as_slice(),old_digest.as_slice()])?!=1 {return Err(Error::StaleSession);}
            db.execute("INSERT INTO command_receipts(operation_uuid,command_digest,status,result_version,result,committed_revision,committed_sequence) VALUES(?,?,1,1,?,?,?)",params![parent.public.operation.as_bytes().as_slice(),digest.as_slice(),outcome.encode(),revision,sequence])?;
            #[cfg(test)] tests::fail(failure,tests::Failure::Receipt)?;
            Ok(())
        },super::super::validate)?;
        Ok(r.effect)
    }
}
