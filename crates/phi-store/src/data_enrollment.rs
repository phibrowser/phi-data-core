//! Durable bootstrap admission and recovery confirmation under the account owner.
//! No method here grants pairing, device authorization or publication permission.
use super::*;
use phi_core::keys::{
    DevicePrivateKey, SymmetricKey,
    bootstrap::{AccountEnvelope, Draft},
};
const EVIDENCE_MAGIC: &[u8] = b"phi-bootstrap-operation-v1\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    Prepared = 1,
    CreationUncertain = 2,
    RecoveryRequired = 3,
    RecoveryConfirmed = 4,
    JoinRequired = 5,
    ExactRetryReady = 6,
}
impl Phase {
    fn decode(value: i64) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Prepared),
            2 => Ok(Self::CreationUncertain),
            3 => Ok(Self::RecoveryRequired),
            4 => Ok(Self::RecoveryConfirmed),
            5 => Ok(Self::JoinRequired),
            6 => Ok(Self::ExactRetryReady),
            _ => Err(Error::UnsupportedState),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bootstrap {
    pub operation: OperationId,
    pub phase: Phase,
    pub enrollment_epoch: i64,
    pub draft: Draft,
}
impl Bootstrap {
    pub fn requires_recovery_confirmation(&self) -> bool {
        self.phase != Phase::RecoveryConfirmed
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Stored {
    public: Bootstrap,
    security: i64,
    attempt: i64,
    effect: i64,
}
impl Stored {
    fn evidence(&self) -> Vec<u8> {
        let mut bytes = EVIDENCE_MAGIC.to_vec();
        bytes.extend_from_slice(&self.effect.to_be_bytes());
        bytes.extend_from_slice(&self.public.draft.encode());
        bytes
    }
    fn outcome(&self) -> Option<i64> {
        match self.public.phase {
            Phase::RecoveryConfirmed => Some(1),
            Phase::JoinRequired => Some(2),
            _ => None,
        }
    }
    fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"phi-bootstrap-journal-v1\0");
        hash.update(self.public.operation.as_bytes());
        for value in [
            self.public.phase as i64,
            self.public.enrollment_epoch,
            self.security,
            self.attempt,
            self.effect,
        ] {
            hash.update(value.to_be_bytes());
        }
        hash.update(self.public.draft.encode());
        hash.finalize().into()
    }
}
/// Captured only after the dispatch intent commits. Hosts must send this exact
/// draft once, and return the account-scoped result with this opaque handle.
#[derive(Debug)]
pub struct CreateAttempt {
    mount: MountToken,
    operation: OperationId,
    attempt: i64,
    draft: Draft,
}
impl CreateAttempt {
    pub fn draft(&self) -> &Draft {
        &self.draft
    }
}
#[derive(Debug)]
pub struct LookupAttempt {
    mount: MountToken,
    operation: OperationId,
    attempt: i64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateResult {
    Created,
    AlreadyExists,
    Unknown,
}

impl Store<'_, '_> {
    pub fn inspect_bootstrap(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Bootstrap>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|s| s.public))
    }
    /// The bootstrap of this store that is not retired, if it has one. A
    /// mount admits one at most, so a setup finds here the operation that it
    /// continues instead of staging another. It reads durable state only and
    /// grants nothing.
    pub fn current_bootstrap(&self, token: MountToken) -> Result<Option<Bootstrap>, Error> {
        self.ready(token)?;
        let ids = self
            .db
            .prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=1 AND stage<>100")?
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        match ids.as_slice() {
            [] => Ok(None),
            [id] => {
                let operation = OperationId::from_bytes(
                    id.as_slice().try_into().map_err(|_| Error::InvalidData)?,
                );
                Ok(Some(required(&self.db, operation)?.public))
            }
            _ => Err(Error::UnsupportedState),
        }
    }
    /// Persist before any account-create request. Reusing an operation requires
    /// exactly the same public ciphertexts; callers must retain/reload the draft.
    /// This initial lifecycle handler permits one bootstrap journal per account.
    pub fn stage_bootstrap(
        &mut self,
        token: MountToken,
        operation: OperationId,
        draft: &Draft,
    ) -> Result<Bootstrap, Error> {
        self.ready(token)?;
        self.require_sync_available()?;
        if read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=? AND kind<>1)",
            [operation.as_bytes().as_slice()],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(Error::OperationIdConflict);
        }
        if let Some(previous) = read(&self.db, operation)? {
            return if &previous.public.draft == draft {
                Ok(previous.public)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        let epoch = bootstrap_epoch(&self.db, draft.device())?;
        let next = Stored {
            public: Bootstrap {
                operation,
                phase: Phase::Prepared,
                enrollment_epoch: epoch,
                draft: draft.clone(),
            },
            security: token.security,
            attempt: 0,
            effect: 0,
        };
        self.save_bootstrap(&next)?;
        Ok(next.public)
    }
    /// Whether a new bootstrap for keys made for `device` would be staged
    /// now: the same admission as [`Self::stage_bootstrap`] for a new
    /// operation, refused with the error that it would give. A setup asks it
    /// before any keys are made or a recovery code is shown, so that no code
    /// is shown for keys that this store cannot keep (open point 63). It
    /// reads durable state only and grants nothing.
    pub fn first_setup_admission(
        &self,
        token: MountToken,
        device: &phi_core::keys::DevicePublicKey,
    ) -> Result<(), Error> {
        self.ready(token)?;
        self.require_sync_available()?;
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=1 AND stage<>100)",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::RecoveryRequired);
        }
        bootstrap_epoch(&self.db, device).map(|_| ())
    }
    pub fn issue_bootstrap_create(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<CreateAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        self.require_sync_available()?;
        let mut next = required(&self.db, operation)?;
        rotation::require_live_epoch(&self.db, next.public.enrollment_epoch)?;
        if !matches!(next.public.phase, Phase::Prepared | Phase::ExactRetryReady) {
            return Err(Error::RecoveryRequired);
        }
        next.public.phase = Phase::CreationUncertain;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        next.effect = 1;
        self.save_bootstrap(&next)?;
        Ok(CreateAttempt {
            mount: token,
            operation,
            attempt: next.attempt,
            draft: next.public.draft,
        })
    }
    pub fn finish_bootstrap_create(
        &mut self,
        attempt: CreateAttempt,
        result: CreateResult,
    ) -> Result<Bootstrap, Error> {
        self.ready(attempt.mount)?;
        self.require_sync_available()?;
        let mut next = matching(&self.db, attempt.operation, attempt.attempt, 1)?;
        if result == CreateResult::Created {
            next.public.phase = Phase::RecoveryRequired;
        }
        next.effect = 0;
        self.save_bootstrap(&next)?;
        Ok(next.public)
    }
    /// A new mount, timeout or lost response uses GET before attempting another
    /// PUT. Issuing the GET fences any earlier request callback in this mount.
    pub fn issue_bootstrap_lookup(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<LookupAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        self.require_sync_available()?;
        let mut next = required(&self.db, operation)?;
        rotation::require_live_epoch(&self.db, next.public.enrollment_epoch)?;
        // Keys that met another account's keys are looked up again too: the
        // account can have been emptied since (B3). The lookup says JoinRequired
        // again while it has other keys.
        if !matches!(
            next.public.phase,
            Phase::CreationUncertain | Phase::JoinRequired
        ) {
            return Err(Error::RecoveryRequired);
        }
        // Whether the account holds these keys is not known until the lookup
        // answers.
        next.public.phase = Phase::CreationUncertain;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        next.effect = 2;
        self.save_bootstrap(&next)?;
        Ok(LookupAttempt {
            mount: token,
            operation,
            attempt: next.attempt,
        })
    }
    /// Only a fresh authenticated account GET may supply Some/None. Transport,
    /// decoding and authorization failures must leave the operation uncertain.
    /// Confirmed absence permits replay of the SAME retained envelopes only;
    /// a delayed original PUT is harmless because account PUT is create-only.
    pub fn finish_bootstrap_lookup(
        &mut self,
        attempt: LookupAttempt,
        account: Option<&AccountEnvelope>,
    ) -> Result<Bootstrap, Error> {
        self.ready(attempt.mount)?;
        self.require_sync_available()?;
        let mut next = matching(&self.db, attempt.operation, attempt.attempt, 2)?;
        next.public.phase = match account {
            None => Phase::ExactRetryReady,
            Some(account) if next.public.draft.matches(account) => Phase::RecoveryRequired,
            Some(_) => Phase::JoinRequired,
        };
        next.effect = 0;
        self.save_bootstrap(&next)?;
        Ok(next.public)
    }
    /// Re-entered input is never included in an operation digest or journal.
    /// No key escapes on a failed/uncertain confirmation commit. Repeating a
    /// confirmed request still actually decrypts both envelopes with this device.
    pub fn confirm_bootstrap_recovery(
        &mut self,
        token: MountToken,
        operation: OperationId,
        code: &str,
        device: &DevicePrivateKey,
    ) -> Result<SymmetricKey, Error> {
        self.ready(token)?;
        self.require_sync_available()?;
        let mut next = required(&self.db, operation)?;
        rotation::require_live_epoch(&self.db, next.public.enrollment_epoch)?;
        if !matches!(
            next.public.phase,
            Phase::RecoveryRequired | Phase::RecoveryConfirmed
        ) {
            return Err(Error::RecoveryRequired);
        }
        let ark = next
            .public
            .draft
            .recover(code, device)
            .map_err(Error::Key)?;
        if next.public.phase != Phase::RecoveryConfirmed {
            next.public.phase = Phase::RecoveryConfirmed;
            self.save_bootstrap(&next)?;
        }
        Ok(ark)
    }
    fn save_bootstrap(&mut self, next: &Stored) -> Result<(), Error> {
        self.commit_lifecycle(|db| {
            let draft = &next.public.draft;
            db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,public_key_identity,evidence,decision_digest,attempt_count,outcome) VALUES(?,1,1,?,?,?,?,?,?,?,?,?) ON CONFLICT(operation_uuid) DO UPDATE SET stage=excluded.stage,attempt_count=excluded.attempt_count,outcome=excluded.outcome,decision_digest=excluded.decision_digest,evidence=excluded.evidence",
                params![next.public.operation.as_bytes().as_slice(), next.public.phase as i64, next.public.enrollment_epoch,
                    next.security, draft.device().id().as_bytes(), draft.device().as_bytes().as_slice(), next.evidence(),
                    next.digest().as_slice(), next.attempt, next.outcome()])?;
            Ok(())
        })
    }
    pub(super) fn commit_lifecycle(
        &mut self,
        write_rows: impl FnOnce(&Connection) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.commit_lifecycle_checked(write_rows, |_| Ok(()))
    }
    pub(super) fn commit_lifecycle_checked(
        &mut self,
        write_rows: impl FnOnce(&Connection) -> Result<(), Error>,
        verify: impl FnOnce(&Connection) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.commit_lifecycle_observed(
            |db| {
                write_rows(db)?;
                Ok(None)
            },
            verify,
        )
    }
    /// A plan may derive repair stamps only after resolving same-page owners.
    /// Persist their maximum in the separate control store before data COMMIT.
    /// A failed data commit may leave an unused clock gap, never an unobserved
    /// committed repair. This observes fixed stamps; it does not reauthor them.
    pub(super) fn commit_lifecycle_observed(
        &mut self,
        write_rows: impl FnOnce(&Connection) -> Result<Option<i64>, Error>,
        verify: impl FnOnce(&Connection) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.commit_lifecycle_declared(
            write_rows,
            verify,
            &std::cell::Cell::new(read::Families::ALL),
        )
    }
    /// As [`Self::commit_lifecycle_checked`] for a writer that can change
    /// only `families`.
    pub(super) fn commit_lifecycle_as(
        &mut self,
        families: read::Families,
        write_rows: impl FnOnce(&Connection) -> Result<(), Error>,
        verify: impl FnOnce(&Connection) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.commit_lifecycle_declared(
            |db| {
                write_rows(db)?;
                Ok(None)
            },
            verify,
            &std::cell::Cell::new(families),
        )
    }
    /// As [`Self::commit_lifecycle_observed`], with the families that the
    /// writes changed as `declared` holds it once they ran. Inside a step of
    /// a round the step counts them; a commit that cannot say counts all six.
    pub(super) fn commit_lifecycle_declared(
        &mut self,
        write_rows: impl FnOnce(&Connection) -> Result<Option<i64>, Error>,
        verify: impl FnOnce(&Connection) -> Result<(), Error>,
        declared: &std::cell::Cell<read::Families>,
    ) -> Result<(), Error> {
        match self.commit_lifecycle_once(write_rows, verify) {
            // A commit that changed no row but the view revision changed no
            // family.
            Ok(wrote) => {
                if wrote {
                    self.round_step_wrote(declared.get());
                }
                Ok(())
            }
            // Whatever the outcome, a host that reads again loses nothing.
            Err(Error::CommitOutcomeUnknown) => {
                self.round_step_wrote(read::Families::ALL);
                Err(Error::CommitOutcomeUnknown)
            }
            Err(error) => Err(error),
        }
    }
    /// Commits the rows and the next view revision. `true` when the rows
    /// changed more than the view revision.
    fn commit_lifecycle_once(
        &mut self,
        write_rows: impl FnOnce(&Connection) -> Result<Option<i64>, Error>,
        verify: impl FnOnce(&Connection) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        let (revision, sequence) = header(&self.db)?;
        let new_revision = revision.checked_add(1).ok_or(Error::Exhausted)?;
        let new_sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        #[cfg(test)]
        let failure = self.failure;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let write = (|| {
            if header(&tx)? != (revision, sequence) {
                return Err(Error::RecoveryRequired);
            }
            let before = tx.total_changes();
            let observed = write_rows(&tx)?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::Row)?;
            tx.execute(
                "UPDATE store_meta SET view_revision=?,storage_commit_sequence=? WHERE singleton=1",
                params![new_revision, new_sequence],
            )?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::Sequence)?;
            verify(&tx)?;
            if let Some(stamp) = observed {
                self.control.observe(stamp)?;
            }
            // The update of the view revision is one row.
            Ok(tx.total_changes() - before > 1)
        })();
        let wrote = match write {
            Ok(wrote) => wrote,
            Err(error) => {
                if tx.rollback().is_err() {
                    self.fenced = true;
                    return Err(Error::CommitOutcomeUnknown);
                }
                return Err(error);
            }
        };
        if tx.commit().is_err() {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        #[cfg(test)]
        if self.failure == Some(tests::Failure::Commit) {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        Ok(wrote)
    }
}

pub(super) fn contains(db: &Connection, operation: OperationId) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?)",
        [operation.as_bytes().as_slice()],
        |r| r.get(0),
    )?)
}
fn matching(
    db: &Connection,
    operation: OperationId,
    attempt: i64,
    effect: i64,
) -> Result<Stored, Error> {
    let stored = required(db, operation)?;
    if stored.attempt != attempt
        || stored.effect != effect
        || stored.public.phase != Phase::CreationUncertain
    {
        return Err(Error::StaleSession);
    }
    Ok(stored)
}
fn required(db: &Connection, operation: OperationId) -> Result<Stored, Error> {
    read(db, operation)?.ok_or(Error::RecoveryRequired)
}
pub(super) fn bootstrap(db: &Connection, operation: OperationId) -> Result<Bootstrap, Error> {
    Ok(required(db, operation)?.public)
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Stored>, Error> {
    let mut statement = db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = statement.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, i64>(0)? != 1 || row.get::<_, i64>(1)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let phase = Phase::decode(row.get(2)?)?;
    let epoch: i64 = row.get(3)?;
    let security: i64 = row.get(4)?;
    let evidence: Vec<u8> = row.get(10)?;
    let body = evidence
        .strip_prefix(EVIDENCE_MAGIC)
        .ok_or(Error::InvalidData)?;
    let effect = i64::from_be_bytes(
        body.get(..8)
            .ok_or(Error::InvalidData)?
            .try_into()
            .map_err(|_| Error::InvalidData)?,
    );
    let draft =
        Draft::decode(body.get(8..).ok_or(Error::InvalidData)?).map_err(|_| Error::InvalidData)?;
    let attempt: i64 = row.get(12)?;
    if epoch < 1
        || security < 0
        || attempt < 0
        || row.get::<_, Option<Vec<u8>>>(5)?.as_deref() != Some(draft.device().id().as_bytes())
        || row.get::<_, Option<i64>>(6)?.is_some()
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.as_deref()
            != Some(draft.device().as_bytes().as_slice())
        || row.get::<_, Option<String>>(9)?.is_some()
        || !matches!(effect, 0..=2)
        || (phase == Phase::Prepared && (attempt != 0 || effect != 0))
        || (phase != Phase::Prepared && attempt == 0)
        || (phase != Phase::CreationUncertain && effect != 0)
        || read_receipt(db, operation)?.is_some()
    {
        return Err(Error::InvalidData);
    }
    let stored = Stored {
        public: Bootstrap {
            operation,
            phase,
            enrollment_epoch: epoch,
            draft,
        },
        security,
        attempt,
        effect,
    };
    if row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(stored.digest().as_slice())
        || row.get::<_, Option<i64>>(13)? != stored.outcome()
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(stored))
}
/// Lifecycle kinds local commands write before any enrollment: local Bookmark
/// and Pin deletion incarnations (20, 24), Pin allocation provenance (30),
/// completed Pin scope conversions (31), scope repair cases (35, 36) and the
/// local data replace receipt (38) with the records of its native Profiles (40,
/// M5), and the record of a guest's transfer into this store (44,
/// `guest_transfer`). A first bootstrap is admitted over them, and so is "Use your account's
/// data".
pub(super) const PRE_ENROLLMENT_HISTORY: &str = "20,24,30,31,35,36,38,40,44";
/// Joins by approval (kind 3) that ended without a grant to register:
/// cancelled, refused, declined or run out (phases 8 to 11). Such a store
/// never enrolled, so a first setup is admitted over them (B3, the
/// implementer's design: a device that asked to join, then had the
/// account's data deleted, makes the account's new keys).
const ENDED_APPROVALS: &str = "(kind=3 AND stage IN (8,9,10,11))";
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let mut statement = db.prepare(
        "SELECT operation_uuid FROM lifecycle_journals WHERE kind NOT IN (2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44) AND stage<>100",
    )?;
    let ids = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if ids.len() > 1 {
        return Err(Error::UnsupportedState);
    }
    for id in ids {
        let operation = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
        let next = required(db, operation)?;
        if next.security != security {
            return Err(Error::RecoveryRequired);
        }
        let epoch = next.public.enrollment_epoch;
        if epoch != 1 {
            // A later bootstrap needs the completed cleanup that closed the
            // epoch directly before it, and the device identity that the
            // cleanup left (open point 63); or only joins by approval that
            // ended before it, with the device identity that they named.
            let Some((closed, mode)) = cleanup::closing_cleanup(db)? else {
                if db.query_row(
                    &format!(
                        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE enrollment_epoch<? AND NOT (kind IN ({PRE_ENROLLMENT_HISTORY}) OR {ENDED_APPROVALS}))"
                    ),
                    [epoch],
                    |r| r.get::<_, bool>(0),
                )? {
                    return Err(Error::InvalidData);
                }
                rotation::validate_historic_identity(db, next.public.draft.device(), epoch)?;
                continue;
            };
            if closed.checked_add(1) != Some(epoch) {
                return Err(Error::InvalidData);
            }
            require_successor_identity(db, next.public.draft.device(), epoch, mode)?;
        }
    }
    Ok(())
}
/// Test-only: rewrite a bootstrap's epoch under a recomputed digest, so mount
/// validation is exercised on the epoch rule rather than on a digest mismatch.
#[cfg(test)]
pub(in crate::data) fn forge_epoch(db: &Connection, operation: OperationId, epoch: i64) {
    let mut next = required(db, operation).unwrap();
    next.public.enrollment_epoch = epoch;
    db.execute(
        "UPDATE lifecycle_journals SET enrollment_epoch=?,decision_digest=? WHERE operation_uuid=?",
        params![
            epoch,
            next.digest().as_slice(),
            operation.as_bytes().as_slice()
        ],
    )
    .unwrap();
}
/// The epoch of a new bootstrap for keys made for `device`, or the refusal.
///
/// A store's first bootstrap is epoch 1. A later one (the coordinator's
/// ruling of 2026-12-03 on open point 63, under the owner's decision that the
/// refusal is a bug; it widens the owner decision of 2026-10-30, which
/// admitted it after a completed last-device reset only) follows a completed
/// cleanup of any mode that closed this store's latest enrollment, with every
/// earlier credential retired. It never stands for proof that the account has
/// no keys: that is the account read before any keys are made, the service's
/// create-only account write and the lookup that turns any other account into
/// JoinRequired, as for a store that never enrolled.
fn bootstrap_epoch(
    db: &Connection,
    device: &phi_core::keys::DevicePublicKey,
) -> Result<i64, Error> {
    if !db.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind NOT IN({PRE_ENROLLMENT_HISTORY}))"
        ),
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(1);
    }
    // Over joins by approval that ended, and nothing else that enrolled:
    // the epoch after theirs, for the device key that they named.
    if !db.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE NOT (kind IN ({PRE_ENROLLMENT_HISTORY}) OR {ENDED_APPROVALS}))"
        ),
        [],
        |r| r.get::<_, bool>(0),
    )? {
        let latest: i64 = db.query_row(
            "SELECT coalesce(max(enrollment_epoch),0) FROM lifecycle_journals",
            [],
            |r| r.get(0),
        )?;
        let epoch = latest.checked_add(1).ok_or(Error::Exhausted)?;
        rotation::validate_historic_identity(db, device, epoch)
            .map_err(|_| Error::RecoveryRequired)?;
        return Ok(epoch);
    }
    let (epoch, mode) = successor_epoch(db)?.ok_or(Error::RecoveryRequired)?;
    require_successor_identity(db, device, epoch, mode).map_err(|_| Error::RecoveryRequired)?;
    Ok(epoch)
}
/// The epoch of a bootstrap after a completed cleanup, with that cleanup's
/// mode: the latest enrollment event of this store must be the epoch that the
/// cleanup closed (its rotation child's when it removed the device), and every
/// earlier credential must already be retired by that cleanup.
fn successor_epoch(db: &Connection) -> Result<Option<(i64, cleanup::Mode)>, Error> {
    let Some((closed, mode)) = cleanup::closing_cleanup(db)? else {
        return Ok(None);
    };
    let latest: i64 = db.query_row(
        "SELECT coalesce(max(enrollment_epoch),0) FROM lifecycle_journals",
        [],
        |r| r.get(0),
    )?;
    if latest != closed || db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN (1,2,3,4,5,6,8,11,12,41) AND stage<>100 AND NOT(kind=11 AND stage IN(3,4,5)) AND NOT(kind=12 AND stage=3))", [], |r| r.get::<_, bool>(0))? {
        return Ok(None);
    }
    Ok(closed.checked_add(1).map(|epoch| (epoch, mode)))
}
/// The device of a bootstrap after a cleanup is the identity that the
/// rotation chain expects at its epoch. After a removal or a reset that is
/// the rotated candidate, which was never enrolled before, so no earlier
/// identity reaches the new enrollment. A reconfiguration replaces no key:
/// the device keeps the key of the enrollment that it closed, as a join after
/// a reconfiguration does.
fn require_successor_identity(
    db: &Connection,
    device: &phi_core::keys::DevicePublicKey,
    epoch: i64,
    mode: cleanup::Mode,
) -> Result<(), Error> {
    if mode.removes_device() {
        require_fresh_identity(db, device, epoch)
    } else {
        rotation::validate_historic_identity(db, device, epoch)
    }
}
/// The device key is the rotated candidate and was never enrolled before.
fn require_fresh_identity(
    db: &Connection,
    device: &phi_core::keys::DevicePublicKey,
    epoch: i64,
) -> Result<(), Error> {
    rotation::validate_historic_identity(db, device, epoch)?;
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN (1,3,8,41) AND enrollment_epoch<? AND public_key_identity=?)",
        params![epoch, device.as_bytes().as_slice()],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::InvalidData);
    }
    Ok(())
}
