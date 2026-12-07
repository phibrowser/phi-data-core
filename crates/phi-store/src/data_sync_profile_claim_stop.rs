//! Stop only claims whose native creation is proved undispatched or refused.
use super::*;

impl Store<'_, '_> {
    pub fn stop_profile_claim(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Operation, Error> {
        self.review_owner(token)?;
        self.sync_session.profiles.retire();
        self.ready(token)?;
        let mut parent = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if parent.public.phase == Phase::Stopped {
            return Ok(parent.public);
        }
        if parent.public.phase != Phase::Reserved {
            return Err(Error::RecoveryRequired);
        }
        native::require_stoppable(&self.db, &parent)?;
        // Revoke before the transaction. A rolled-back stop cannot leave an
        // already-issued key callback or payload permission usable in this mount.
        self.retire_runtime_claim_key(parent.public.key_operation)?;
        let mut child =
            key_effects::read(&self.db, parent.public.key_operation)?.ok_or(Error::InvalidData)?;
        child.cancel();
        parent.public.phase = Phase::Stopped;
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle(|db| {
            if db.execute("UPDATE lifecycle_journals SET stage=2,outcome=1,decision_digest=? WHERE operation_uuid=? AND kind=11 AND stage=1",params![parent.digest(&parent.body()).as_slice(),operation.as_bytes().as_slice()])?!=1 {return Err(Error::StaleSession)}
            #[cfg(test)] tests::fail(failure,tests::Failure::SyncClaim(3))?;
            child.write(db)?;
            #[cfg(test)] tests::fail(failure,tests::Failure::SyncClaim(4))?;
            Ok(())
        })?;
        Ok(parent.public)
    }
}
