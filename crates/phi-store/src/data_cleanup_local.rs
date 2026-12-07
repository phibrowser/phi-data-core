//! Quiescence precedes one transaction retiring account sync metadata.
use super::*;
const PREFIX: &str = "phi.sync.cleanup.v1/";
pub(super) const REFERENCE_LENGTH: usize = PREFIX.len() + 64;
pub enum QuiescenceResult {
    /// Durable host barrier for this account/store/operation and its old epoch.
    Quiesced {
        reference: String,
    },
    Unavailable,
}
pub(super) fn reference(db: &Connection, operation: OperationId) -> Result<String, Error> {
    let (backend, account, store): (String, String, Vec<u8>) = db.query_row(
        "SELECT backend_identity,account_storage_id,store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let mut h = Sha256::new();
    h.update(b"phi-sync-cleanup-reference-v1\0");
    for b in [
        backend.as_bytes(),
        account.as_bytes(),
        store.as_slice(),
        operation.as_bytes(),
    ] {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    }
    Ok(format!(
        "{PREFIX}{}",
        h.finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}
impl Store<'_, '_> {
    /// Host must durably drain/fence old native sync and secret-use effects before
    /// acknowledging. Repeating this operation may only strengthen that barrier.
    pub fn issue_cleanup_quiescence(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.review_owner(token)?;
        self.cleanup_session.retire()?;
        self.ready(token)?;
        let mut next = required(&self.db, operation)?;
        if !matches!(
            next.public.phase,
            Phase::Ready | Phase::Quiescing | Phase::Quiesced
        ) {
            return Err(Error::RecoveryRequired);
        }
        next.public.host_reference = Some(reference(&self.db, operation)?);
        next.public.phase = Phase::Quiescing;
        next.effect = 3;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        self.save_cleanup(&next)?;
        Ok(Attempt {
            mount: token,
            serial: self.cleanup_session.serial,
            attempt: next.attempt,
            effect: 3,
            cleanup: next.public,
        })
    }
    pub fn finish_cleanup_quiescence(
        &mut self,
        attempt: Attempt,
        result: QuiescenceResult,
    ) -> Result<Cleanup, Error> {
        let mut next = self.consume_cleanup(attempt, 3)?;
        match result {
            QuiescenceResult::Unavailable => return Ok(next.public),
            QuiescenceResult::Quiesced { reference }
                if Some(&reference) == next.public.host_reference.as_ref() => {}
            _ => return Err(Error::InvalidData),
        }
        next.public.phase = Phase::Quiesced;
        next.effect = 0;
        self.save_cleanup(&next)?;
        self.cleanup_session.quiesced = Some(next.public.operation);
        Ok(next.public)
    }
    /// This is not cleanup completion. Host artifact receipts and any required
    /// device rotation must still finish before new enrollment may begin.
    pub fn retire_local_sync_metadata(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Cleanup, Error> {
        self.review_owner(token)?;
        let permitted = self.cleanup_session.quiesced == Some(operation);
        self.cleanup_session.retire()?;
        self.ready(token)?;
        let mut next = required(&self.db, operation)?;
        if next.public.phase as i64 >= 7 {
            return Ok(next.public);
        }
        if next.public.phase != Phase::Quiesced || !permitted {
            return Err(Error::RecoveryRequired);
        }
        // M5 slice S3 (the coordinator's ruling D2 under the owner's decisions
        // of 2026-11-25): a Pin repair case never refuses the retirement. The
        // Store settles what it can first; the retirement then ends every case
        // that is still open (status 6), keeping every row. Slice S6c: the
        // current scope repair case of a pending Pin scope choice is ended the
        // same way (a terminal kind-35 envelope); the pending choice stays.
        self.settle_pin_repairs()?;
        retirement_blockers(&self.db)?;
        sync::profiles::claims::validate(&self.db)?;
        sync::profiles::register::validate(&self.db)?;
        let history = retirement::prepare(&self.db, operation)?;
        if history.is_empty() {
            return Err(Error::InvalidData);
        }
        let (revision, sequence) = header(&self.db)?;
        let revision = revision.checked_add(1).ok_or(Error::Exhausted)?;
        let sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        next.public.phase = Phase::LocallyRetired;
        next.public.retired_revision = Some(revision);
        next.effect = 0;
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(
            |db| {
                pin_settlement::end_open_cases(db, revision, sequence)?;
                scope_conversion::repair::end_current(db, revision, sequence)?;
                pins::retain_cleanup_seeds(db)?;
                space_content::retain_cleanup_seeds(db)?;
                profile_content::retain_cleanup_seeds(db)?;
                // URL-rule UUIDs identify business rows. Keep fresh local claims and
                // exact retained intent, while discarding every server association.
                rules::reset_cleanup_claims(db)?;
                #[cfg(test)]
                tests::fail(failure, tests::Failure::CleanupStage(0))?;
                db.execute("DELETE FROM entity_cursors WHERE kind<>5", [])?;
                db.execute(
                    "UPDATE tab_rows SET sync_uuid=NULL WHERE row_kind IN (1,2)",
                    [],
                )?;
                db.execute("DELETE FROM profile_mappings", [])?;
                db.execute("DELETE FROM space_mappings", [])?;
                db.execute("UPDATE profiles SET sync_uuid=NULL", [])?;
                db.execute("UPDATE data_settings SET default_space_uuid=NULL", [])?;
                settings::default_space::retire(db, revision)?;
                db.execute("DELETE FROM sync_state", [])?;
                sync::retire(db)?;
                #[cfg(test)]
                tests::fail(failure, tests::Failure::CleanupStage(1))?;
                for (index, old) in history.iter().enumerate() {
                    old.write(db)?;
                    #[cfg(test)]
                    tests::fail(failure, tests::Failure::CleanupJournal(index))?;
                    #[cfg(not(test))]
                    let _ = index;
                }
                #[cfg(test)]
                tests::fail(failure, tests::Failure::CleanupStage(2))?;
                next.write(db)?;
                validate_retired(db)?;
                Ok(())
            },
            |db| {
                // Validate after the header advances, while rollback still protects
                // both the retired metadata and current-revision local projections.
                validate_local_subset(db)?;
                retirement::validate(db, token.security)?;
                pairing::validate(db, token.security)?;
                Ok(())
            },
        )?;
        self.sync_session = sync::Session::default();
        Ok(next.public)
    }
}
/// The work that must end before the local retirement, in the order in which
/// `retire_local_sync_metadata` refuses for it (accepted in M4, G7.14): a
/// native Profile effect in flight, an unreconciled key operation, a Profile
/// deletion or claim in progress. An open Pin identity repair case no longer
/// refuses (M5 slice S3, the coordinator's ruling D2), nor does an active scope
/// repair case (M5 slice S6c, which changes G7.14 of M4): the retirement ends
/// both. The retirement and the admission read below ask this one function, so
/// the two cannot differ.
fn retirement_blockers(db: &Connection) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE stage=2 OR (kind=8 AND stage=3))",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::CleanupPendingNativeEffects);
    }
    key_effects::require_reconciled_cleanup(db)?;
    profile_deletion::require_cleanup(db)?;
    sync::profiles::claims::require_cleanup(db)?;
    Ok(())
}
impl Store<'_, '_> {
    /// Read-only (M5, finding V8 of the first real-device run): whether the
    /// local retirement of a cleanup staged now would refuse, with the error
    /// that it would give (`CleanupPendingNativeEffects`,
    /// `CleanupPendingKeyOperation`, or a Profile deletion's or claim's
    /// refusal). Since M5 slice S6c nothing gives `CleanupPendingRepair`: the
    /// variant stays for compatibility. A
    /// runtime asks it before it stages a new cleanup, so that nothing is
    /// sent to the service for a cleanup that could not end. It grants and
    /// changes nothing, and the retirement still checks for itself.
    pub fn require_sync_cleanup_admissible(&self, token: MountToken) -> Result<(), Error> {
        self.ready(token)?;
        retirement_blockers(&self.db)
    }
}
pub(super) fn validate_retired(db: &Connection) -> Result<(), Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings) OR EXISTS(SELECT 1 FROM space_mappings) OR EXISTS(SELECT 1 FROM sync_state) OR EXISTS(SELECT 1 FROM profiles WHERE sync_uuid IS NOT NULL) OR EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN (1,2,3,4,5,6,8,11,12,41) AND stage<>100 AND NOT(kind=11 AND stage IN(3,4,5)) AND NOT(kind=12 AND stage=3))",[],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData);}
    Ok(())
}
