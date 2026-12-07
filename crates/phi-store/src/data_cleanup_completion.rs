//! Cleanup owns its required rotation child and completes its receipt last.
use super::*;

fn child_id(operation: OperationId) -> OperationId {
    let mut h = Sha256::new();
    h.update(b"phi-sync-cleanup-rotation-v1\0");
    h.update(operation.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    OperationId::from_bytes(id)
}
pub(super) fn linked(db: &Connection, next: &Journal) -> Result<rotation::Rotation, Error> {
    let op = next.public.rotation.ok_or(Error::InvalidData)?;
    if !next.public.mode.removes_device()
        || op != child_id(next.public.operation)
        || !matches!(next.public.phase, Phase::Rotating | Phase::Complete)
    {
        return Err(Error::InvalidData);
    }
    let r = rotation::cleanup_context(db, op)?;
    if next.public.device.key() != Some(&r.expected_old)
        || r.enrollment_epoch
            != next
                .public
                .enrollment_epoch
                .checked_add(1)
                .ok_or(Error::Exhausted)?
    {
        return Err(Error::InvalidData);
    }
    if next.public.phase == Phase::Rotating {
        let latest:Vec<u8>=db.query_row("SELECT operation_uuid FROM lifecycle_journals WHERE kind=9 ORDER BY enrollment_epoch DESC LIMIT 1",[],|r|r.get(0))?;
        if latest != op.as_bytes() {
            return Err(Error::InvalidData);
        }
    }
    Ok(r)
}
pub(super) fn receipt(db: &Connection, next: &Journal) -> Result<Outcome, Error> {
    if next.public.phase != Phase::Complete {
        return Err(Error::RecoveryRequired);
    }
    let (digest, outcome) = read_receipt(db, next.public.operation)?.ok_or(Error::InvalidData)?;
    let revision = outcome.revision().get();
    if digest != next.digest()
        || !matches!(outcome, Outcome::Changed(_))
        || next.public.retired_revision.is_none_or(|r| revision <= r)
        || revision > header(db)?.0
    {
        return Err(Error::InvalidData);
    }
    if next.public.mode.removes_device() && linked(db, next)?.phase != rotation::Phase::Complete {
        return Err(Error::InvalidData);
    }
    Ok(outcome)
}
impl Store<'_, '_> {
    // A verified historical retry leaves newer permissions untouched. A failed
    // control/journal read must still consume all previously granted effects.
    fn cleanup_completion_candidate(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Journal, Error> {
        self.review_owner(token)?;
        let next = self
            .ready(token)
            .and_then(|_| required(&self.db, operation));
        if next.is_err() {
            self.retire_cleanup_permissions(token)?;
        }
        next
    }
    pub(in crate::data) fn require_rotation_available(
        &self,
        operation: OperationId,
    ) -> Result<(), Error> {
        account_deletion::require_live(&self.db)?;
        let parent:Option<Vec<u8>>=self.db.query_row("SELECT operation_uuid FROM lifecycle_journals WHERE kind=10 AND stage NOT IN(4,11)",[],|r|r.get(0)).optional()?;
        let Some(parent) = parent else {
            return self.require_sync_available();
        };
        let parent = OperationId::from_bytes(parent.try_into().map_err(|_| Error::InvalidData)?);
        let next = required(&self.db, parent)?;
        if self.cleanup_session.blocked.is_some_and(|id| id != parent)
            || next.public.phase != Phase::Rotating
            || next.public.rotation != Some(operation)
        {
            return Err(Error::RecoveryRequired);
        }
        linked(&self.db, &next)?;
        Ok(())
    }
    pub fn stage_cleanup_rotation(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<rotation::Rotation, Error> {
        let mut next = self.cleanup_completion_candidate(token, operation)?;
        if matches!(next.public.phase, Phase::Rotating | Phase::Complete) {
            if next.public.phase == Phase::Complete {
                receipt(&self.db, &next)?;
            }
            return linked(&self.db, &next);
        }
        self.retire_cleanup_permissions(token)?;
        // A sealed store never stages another key item: its deletion manifest
        // is fixed by the identities and references already issued.
        account_deletion::require_live(&self.db)?;
        if next.public.phase != Phase::ArtifactsCleared || !next.public.mode.removes_device() {
            return Err(Error::RecoveryRequired);
        }
        let child = child_id(operation);
        next.public.rotation = Some(child);
        next.public.phase = Phase::Rotating;
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle(|db| {
            rotation::stage_cleanup_child(
                db,
                child,
                next.public.device.key().ok_or(Error::InvalidData)?,
                token.security,
            )?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::CleanupRotation)?;
            next.write(db)?;
            linked(db, &next)?;
            Ok(())
        })?;
        linked(&self.db, &next)
    }
    pub fn complete_sync_cleanup(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Outcome, Error> {
        let mut next = self.cleanup_completion_candidate(token, operation)?;
        if next.public.phase == Phase::Complete {
            let result = receipt(&self.db, &next)?;
            if self.cleanup_session.blocked == Some(operation) {
                self.cleanup_session.blocked = None;
            }
            return Ok(result);
        }
        self.retire_cleanup_permissions(token)?;
        match next.public.mode {
            Mode::Reconfigure if next.public.phase == Phase::ArtifactsCleared => {}
            Mode::RemoveDevice | Mode::ResetAccount
                if next.public.phase == Phase::Rotating
                    && linked(&self.db, &next)?.phase == rotation::Phase::Complete => {}
            _ => return Err(Error::RecoveryRequired),
        }
        local::validate_retired(&self.db)?;
        let (revision, sequence) = header(&self.db)?;
        let revision = revision.checked_add(1).ok_or(Error::Exhausted)?;
        let sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let outcome =
            Outcome::Changed(StoreRevision::new(revision).map_err(|_| Error::InvalidData)?);
        next.public.phase = Phase::Complete;
        next.effect = 0;
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle(|db| {
            next.write(db)?;
            db.execute(
                "INSERT INTO command_receipts(operation_uuid,command_digest,status,result_version,result,committed_revision,committed_sequence) VALUES(?,?,1,1,?,?,?)",
                params![
                    operation.as_bytes().as_slice(),
                    next.digest().as_slice(),
                    outcome.encode(),
                    revision,
                    sequence
                ],
            )?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::Receipt)?;
            Ok(())
        })?;
        if self.cleanup_session.blocked == Some(operation) {
            self.cleanup_session.blocked = None;
        }
        Ok(outcome)
    }
}
