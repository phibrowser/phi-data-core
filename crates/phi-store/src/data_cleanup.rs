//! Durable cleanup intent and remote-revocation prerequisite. Ready is not completion.
use super::*;
use phi_core::keys::{
    DevicePublicKey,
    devices::{self, Observation},
};

const MAGIC: &[u8] = b"phi-sync-cleanup-v1\0";
#[path = "data_cleanup_local.rs"]
mod local;
pub use local::QuiescenceResult;
#[path = "data_cleanup_artifacts.rs"]
mod artifacts;
pub use artifacts::{Artifact, ArtifactResult, ArtifactState};
#[path = "data_cleanup_completion.rs"]
mod completion;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Mode {
    Reconfigure = 1,
    RemoveDevice = 2,
    /// Last-device account reset (`PUT /keys/v1/reset-operations`). After the
    /// service answers `reset` it shares RemoveDevice's local chain, including
    /// the linked device-key rotation.
    ResetAccount = 3,
}
impl Mode {
    /// Modes whose remote prerequisite removes this device from the account and
    /// therefore require confirmed registration and a linked key rotation.
    pub fn removes_device(self) -> bool {
        matches!(self, Self::RemoveDevice | Self::ResetAccount)
    }
}
/// Why the service refused an account reset. Both refusals deleted nothing for
/// this request; the journal keeps which one for the host's fixed copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ResetRefusal {
    /// 409 `not_last_device`: another device of the account is active.
    NotLastDevice = 1,
    /// 404 `device_not_found`: this device is not active on a live account.
    DeviceNotFound = 2,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    Prepared = 1,
    RevokeUncertain = 2,
    Ready = 3,
    Rejected = 4,
    Quiescing = 5,
    Quiesced = 6,
    LocallyRetired = 7,
    ArtifactsPending = 8,
    ArtifactsCleared = 9,
    Rotating = 10,
    Complete = 11,
}
/// The device that a cleanup names. A native registration always knows its
/// public key; an imported enrollment (kind 41, M6-4) whose key was never
/// bound or learned names its device by the service's ID alone, which only a
/// reconfiguration admits (a removal and a reset name the old key to the
/// host's rotation).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Device {
    Key(DevicePublicKey),
    Id(String),
}
impl Device {
    /// The service's identity of the device.
    pub fn id(&self) -> String {
        match self {
            Self::Key(key) => key.id(),
            Self::Id(id) => id.clone(),
        }
    }
    pub fn key(&self) -> Option<&DevicePublicKey> {
        match self {
            Self::Key(key) => Some(key),
            Self::Id(_) => None,
        }
    }
}
impl PartialEq<DevicePublicKey> for Device {
    fn eq(&self, other: &DevicePublicKey) -> bool {
        self.key() == Some(other)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cleanup {
    pub operation: OperationId,
    pub registration: OperationId,
    pub enrollment_epoch: i64,
    pub device: Device,
    pub mode: Mode,
    /// New removal operations require the operation-bound revoke endpoint.
    /// Legacy journals retain false and never reinterpret old dispatches.
    pub recoverable_revoke: bool,
    pub phase: Phase,
    pub host_reference: Option<String>,
    pub retired_revision: Option<i64>,
    pub rotation: Option<OperationId>,
    /// Present exactly for a Rejected ResetAccount journal.
    pub reset_refusal: Option<ResetRefusal>,
}
struct Journal {
    public: Cleanup,
    security: i64,
    attempt: i64,
    effect: u8,
    revokes: i64,
    clears: i64,
    artifacts_mask: u16,
}
impl Journal {
    fn format(&self) -> i64 {
        if self.public.recoverable_revoke {
            5
        } else {
            self.body_format()
        }
    }
    fn body_format(&self) -> i64 {
        if matches!(self.public.phase, Phase::Rotating | Phase::Complete) {
            4
        } else if matches!(
            self.public.phase,
            Phase::ArtifactsPending | Phase::ArtifactsCleared
        ) {
            3
        } else if self.public.host_reference.is_some() {
            2
        } else {
            1
        }
    }
    fn evidence(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.push(self.public.mode as u8);
        bytes.extend_from_slice(self.public.registration.as_bytes());
        bytes.push(self.effect);
        bytes.extend_from_slice(&self.revokes.to_be_bytes());
        if let Some(reference) = &self.public.host_reference {
            bytes.extend_from_slice(reference.as_bytes());
        }
        if self.body_format() >= 3 {
            bytes.extend_from_slice(&1_u16.to_be_bytes());
            bytes.extend_from_slice(&self.artifacts_mask.to_be_bytes());
            bytes.extend_from_slice(&self.clears.to_be_bytes());
        }
        if self.body_format() == 4 {
            bytes.push(u8::from(self.public.rotation.is_some()));
            if let Some(id) = self.public.rotation {
                bytes.extend_from_slice(id.as_bytes());
            }
        }
        if self.public.mode == Mode::ResetAccount {
            bytes.push(self.public.reset_refusal.map_or(0, |r| r as u8));
        }
        if self.public.recoverable_revoke {
            bytes.push(self.body_format() as u8);
        }
        bytes
    }
    fn digest(&self) -> [u8; 32] {
        self.digest_of(&self.evidence())
    }
    fn digest_of(&self, evidence: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(if self.public.recoverable_revoke {
            b"phi-sync-cleanup-journal-v5\0"
        } else if self.body_format() == 4 {
            b"phi-sync-cleanup-journal-v4\0"
        } else if self.format() == 3 {
            b"phi-sync-cleanup-journal-v3\0"
        } else if self.public.host_reference.is_some() {
            b"phi-sync-cleanup-journal-v2\0"
        } else {
            b"phi-sync-cleanup-journal-v1\0"
        });
        h.update(self.public.operation.as_bytes());
        for n in [
            self.public.phase as i64,
            self.public.enrollment_epoch,
            self.security,
            self.attempt,
        ] {
            h.update(n.to_be_bytes());
        }
        match &self.public.device {
            Device::Key(key) => h.update(key.as_bytes()),
            Device::Id(id) => {
                h.update(b"phi-sync-cleanup-device-id\0");
                h.update((id.len() as u64).to_be_bytes());
                h.update(id.as_bytes());
            }
        }
        h.update(evidence);
        if self.public.host_reference.is_some() {
            h.update(self.public.retired_revision.unwrap_or(-1).to_be_bytes());
        }
        h.finalize().into()
    }
    fn outcome(&self) -> Option<i64> {
        match self.public.phase {
            Phase::Rejected => Some(1),
            Phase::Complete => Some(2),
            _ => None,
        }
    }
}
#[derive(Default)]
pub(super) struct Session {
    serial: u64,
    blocked: Option<OperationId>,
    retry: Option<OperationId>,
    quiesced: Option<OperationId>,
    artifacts: Option<OperationId>,
}
impl Session {
    #[cfg(test)]
    pub(super) fn serial(&self) -> u64 {
        self.serial
    }
    fn retire(&mut self) -> Result<(), Error> {
        self.retry = None;
        self.quiesced = None;
        self.artifacts = None;
        self.serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(())
    }
}
#[derive(Debug)]
pub struct Attempt {
    mount: MountToken,
    serial: u64,
    attempt: i64,
    effect: u8,
    cleanup: Cleanup,
}
impl Attempt {
    /// The host routes this request using the captured account and this exact ID.
    pub fn cleanup(&self) -> &Cleanup {
        &self.cleanup
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevokeOutcome {
    Revoked,
    LastActiveDevice,
    Missing,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevokeResult {
    Acknowledged,
    /// A definitive response to this request, not a transport classification.
    LastActiveDevice,
    Unauthorized,
    /// The service also returns this for already-revoked targets.
    NotFound,
    /// Authenticated `revoke_operation_conflict` for this exact request. The
    /// service durably bound this UUID to another target. Not a generic 409/400.
    OperationConflict,
    Unknown,
}

impl Store<'_, '_> {
    pub(super) fn retire_cleanup_permissions(&mut self, token: MountToken) -> Result<(), Error> {
        self.profile_rename_session = profile_rename::Session::default();
        self.profile_creation_session = profile_creation::Session::default();
        self.cleanup_session.retire()?;
        self.retire_rotation_permissions()?;
        self.retire_device_authorization()?;
        self.retire_approval_permissions()?;
        self.retire_pairing_confirmation(token)
    }
    pub(super) fn require_sync_available(&self) -> Result<(), Error> {
        if self.cleanup_session.blocked.is_some() {
            return Err(Error::RecoveryRequired);
        }
        require_no_pending(&self.db)
    }
    pub fn inspect_sync_cleanup(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Cleanup>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|v| v.public))
    }
    /// The cleanup whose journal is pending (neither Rejected nor Complete),
    /// if any: at most one is (`require_no_pending`). Read-only; it grants
    /// nothing. A runtime resumes this operation instead of staging another
    /// (M5, ABI 1.43).
    pub fn pending_sync_cleanup(&self, token: MountToken) -> Result<Option<Cleanup>, Error> {
        self.ready(token)?;
        let mut stmt = self.db.prepare(
            "SELECT operation_uuid FROM lifecycle_journals WHERE kind=10 AND stage NOT IN (4,11)",
        )?;
        let mut rows = stmt.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let id: Vec<u8> = row.get(0)?;
        if rows.next()?.is_some() {
            return Err(Error::InvalidData);
        }
        let id: [u8; 16] = id.try_into().map_err(|_| Error::InvalidData)?;
        Ok(read(&self.db, OperationId::from_bytes(id))?.map(|v| v.public))
    }
    /// The device that a removal or a reset of `registration` would name to
    /// its linked rotation as the old key, by its key or, for an imported
    /// enrollment that knows no key yet, by its ID; `None` when the
    /// registration is retired or the removal's admission of it refuses
    /// (a registration never confirmed). Read-only; it grants nothing. The
    /// runtime compares the host's key with it before anything is staged or
    /// sent (the coordinator's ruling (C) of 2026-12-03).
    pub fn sync_cleanup_device(
        &self,
        token: MountToken,
        registration: OperationId,
    ) -> Result<Option<Device>, Error> {
        self.ready(token)?;
        if retirement::read(&self.db, registration)?.is_some() {
            return Ok(None);
        }
        let (device, _) = registration::cleanup_target(&self.db, registration)?;
        // A device known by its ID alone learns its key before the staging,
        // which checks the admission then.
        if matches!(device, Device::Key(_)) {
            match registration::require_recoverable_cleanup(&self.db, registration, true) {
                Ok(()) => {}
                Err(Error::RecoveryRequired) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        Ok(Some(device))
    }
    /// The highest epoch that a completed cleanup closed, if any (read-only):
    /// with no enrollment after it, the store must be set up again.
    pub fn completed_sync_cleanup_epoch(&self, token: MountToken) -> Result<Option<i64>, Error> {
        self.ready(token)?;
        completed_cleanup_epoch(&self.db)
    }
    #[cfg(test)]
    pub(in crate::data) fn stage_legacy_sync_cleanup(
        &mut self,
        token: MountToken,
        operation: OperationId,
        registration: OperationId,
        mode: Mode,
    ) -> Result<Cleanup, Error> {
        let value = self.stage_sync_cleanup(token, operation, registration, mode)?;
        if value.recoverable_revoke && mode == Mode::RemoveDevice {
            let mut next = required(&self.db, operation)?;
            if next.attempt != 0 {
                return Err(Error::RecoveryRequired);
            }
            next.public.recoverable_revoke = false;
            self.save_cleanup(&next)?;
            Ok(next.public)
        } else {
            Ok(value)
        }
    }
    pub fn stage_sync_cleanup(
        &mut self,
        token: MountToken,
        operation: OperationId,
        registration: OperationId,
        mode: Mode,
    ) -> Result<Cleanup, Error> {
        self.review_owner(token)?;
        let previous = self.ready(token).and_then(|_| read(&self.db, operation));
        if previous.is_err() {
            self.retire_cleanup_permissions(token)?;
        }
        if let Some(old) = previous?
            && old.public.phase == Phase::Complete
        {
            if old.public.registration != registration || old.public.mode != mode {
                return Err(Error::OperationIdConflict);
            }
            completion::receipt(&self.db, &old)?;
            if self.cleanup_session.blocked == Some(operation) {
                self.cleanup_session.blocked = None;
            }
            return Ok(old.public);
        }
        self.review_owner(token)?;
        self.retire_cleanup_permissions(token)?;
        self.ready(token)?;
        if self
            .cleanup_session
            .blocked
            .is_some_and(|id| id != operation)
        {
            return Err(Error::RecoveryRequired);
        }
        if read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        if let Some(old) = read(&self.db, operation)? {
            if old.public.registration != registration || old.public.mode != mode {
                return Err(Error::OperationIdConflict);
            }
            self.cleanup_session.blocked =
                (old.public.phase != Phase::Rejected).then_some(operation);
            return Ok(old.public);
        }
        require_no_pending(&self.db)?;
        if retirement::read(&self.db, registration)?.is_some() {
            return Err(Error::RecoveryRequired);
        }
        registration::require_recoverable_cleanup(&self.db, registration, mode.removes_device())?;
        key_effects::require_reconciled_cleanup(&self.db)?;
        let (device, epoch) = registration::cleanup_target(&self.db, registration)?;
        require_current_registration_epoch(&self.db, epoch)?;
        rotation::require_live_epoch(&self.db, epoch)?;
        rotation::admit_device(&self.db, &device)?;
        let next = Journal {
            public: Cleanup {
                operation,
                registration,
                enrollment_epoch: epoch,
                device,
                mode,
                recoverable_revoke: mode.removes_device(),
                host_reference: None,
                retired_revision: None,
                rotation: None,
                reset_refusal: None,
                phase: if mode == Mode::Reconfigure {
                    Phase::Ready
                } else {
                    Phase::Prepared
                },
            },
            security: token.security,
            attempt: 0,
            effect: 0,
            revokes: 0,
            clears: 0,
            artifacts_mask: 0,
        };
        self.cleanup_session.blocked = Some(operation);
        self.save_cleanup(&next)?;
        Ok(next.public)
    }
    /// Device status cannot prove an account reset, so it serves RemoveDevice only.
    pub fn issue_cleanup_status(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_cleanup(token, operation, 1, Mode::RemoveDevice)
    }
    pub fn issue_cleanup_revoke(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_cleanup(token, operation, 2, Mode::RemoveDevice)
    }
    /// Persist the dispatch of `PUT /keys/v1/reset-operations/{operation_uuid}`
    /// with this journal's exact device ID before the host sends it. Every retry
    /// of an uncertain answer reuses the same operation (the service keeps no
    /// receipt and answers a retry from the account state).
    pub fn issue_cleanup_reset(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.review_owner(token)?;
        let attempt = self.issue_cleanup(token, operation, 2, Mode::ResetAccount)?;
        debug_assert!(
            self.db.is_autocommit(),
            "A23: transaction held at reset dispatch"
        );
        Ok(attempt)
    }
    fn issue_cleanup(
        &mut self,
        token: MountToken,
        operation: OperationId,
        effect: u8,
        mode: Mode,
    ) -> Result<Attempt, Error> {
        self.review_owner(token)?;
        let retry = self.cleanup_session.retry == Some(operation);
        self.cleanup_session.retire()?;
        self.ready(token)?;
        let mut next = required(&self.db, operation)?;
        if next.public.mode != mode
            || !matches!(next.public.phase, Phase::Prepared | Phase::RevokeUncertain)
        {
            return Err(Error::RecoveryRequired);
        }
        if effect == 2 {
            if next.public.phase == Phase::RevokeUncertain
                && !retry
                && !next.public.recoverable_revoke
            {
                return Err(Error::RecoveryRequired);
            }
            next.public.phase = Phase::RevokeUncertain;
            next.revokes = next.revokes.checked_add(1).ok_or(Error::Exhausted)?;
        }
        next.effect = effect;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        self.save_cleanup(&next)?;
        Ok(Attempt {
            mount: token,
            serial: self.cleanup_session.serial,
            attempt: next.attempt,
            effect,
            cleanup: next.public,
        })
    }
    fn consume_cleanup(&mut self, attempt: Attempt, effect: u8) -> Result<Journal, Error> {
        self.review_owner(attempt.mount)?;
        if attempt.serial != self.cleanup_session.serial {
            return Err(Error::StaleSession);
        }
        self.cleanup_session.retire()?;
        self.ready(attempt.mount)?;
        let next = required(&self.db, attempt.cleanup.operation)?;
        if next.public != attempt.cleanup
            || next.attempt != attempt.attempt
            || next.effect != effect
            || attempt.effect != effect
        {
            return Err(Error::StaleSession);
        }
        Ok(next)
    }
    pub fn finish_cleanup_revoke(
        &mut self,
        attempt: Attempt,
        result: RevokeResult,
    ) -> Result<Cleanup, Error> {
        if attempt.cleanup.mode != Mode::RemoveDevice {
            return Err(Error::RecoveryRequired);
        }
        if attempt.cleanup.recoverable_revoke {
            if !matches!(
                result,
                RevokeResult::Unknown
                    | RevokeResult::Unauthorized
                    | RevokeResult::OperationConflict
            ) {
                return Err(Error::RecoveryRequired);
            }
            let mut next = self.consume_cleanup(attempt, 2)?;
            if result == RevokeResult::OperationConflict {
                return self.save_cleanup_revoke_result(next, result);
            }
            next.effect = 0;
            self.save_cleanup(&next)?;
            return Ok(next.public);
        }
        if result == RevokeResult::OperationConflict {
            return Err(Error::RecoveryRequired);
        }
        self.finish_cleanup_revoke_result(attempt, result)
    }
    pub fn finish_cleanup_revoke_receipt(
        &mut self,
        attempt: Attempt,
        operation: OperationId,
        device: &str,
        outcome: RevokeOutcome,
    ) -> Result<Cleanup, Error> {
        let next = self.consume_cleanup(attempt, 2)?;
        if next.public.mode != Mode::RemoveDevice
            || !next.public.recoverable_revoke
            || operation != next.public.operation
            || device != next.public.device.id()
        {
            return Err(Error::InvalidData);
        }
        let result = match outcome {
            RevokeOutcome::Revoked => RevokeResult::Acknowledged,
            RevokeOutcome::LastActiveDevice => RevokeResult::LastActiveDevice,
            RevokeOutcome::Missing => RevokeResult::NotFound,
        };
        self.save_cleanup_revoke_result(next, result)
    }
    /// Consume one reset dispatch with the host's classified answer
    /// (`phi_core::keys::reset::classify`). `Reset` must echo this exact operation
    /// and device; it records Ready and continues RemoveDevice's local chain.
    /// `NotLastDevice`/`DeviceNotFound` record Rejected with that refusal: this
    /// request deleted nothing and local state stays. Unauthorized/Unknown keep
    /// the operation uncertain for an exact retry.
    pub fn finish_cleanup_reset(
        &mut self,
        attempt: Attempt,
        response: &phi_core::keys::reset::Response,
    ) -> Result<Cleanup, Error> {
        use phi_core::keys::reset::Response;
        if attempt.cleanup.mode != Mode::ResetAccount {
            return Err(Error::RecoveryRequired);
        }
        let mut next = self.consume_cleanup(attempt, 2)?;
        let (phase, refusal) = match response {
            Response::Reset { operation, device } => {
                if *operation != next.public.operation || device != &next.public.device.id() {
                    return Err(Error::InvalidData);
                }
                (Phase::Ready, None)
            }
            Response::NotLastDevice => (Phase::Rejected, Some(ResetRefusal::NotLastDevice)),
            Response::DeviceNotFound => (Phase::Rejected, Some(ResetRefusal::DeviceNotFound)),
            Response::Unauthorized | Response::Unknown => (Phase::RevokeUncertain, None),
        };
        next.effect = 0;
        next.public.phase = phase;
        next.public.reset_refusal = refusal;
        // A remote reset is never undone by a local persistence failure.
        self.cleanup_session.blocked = Some(next.public.operation);
        self.save_cleanup(&next)?;
        if phase == Phase::Rejected {
            self.cleanup_session.blocked = None;
        }
        Ok(next.public)
    }
    fn finish_cleanup_revoke_result(
        &mut self,
        attempt: Attempt,
        result: RevokeResult,
    ) -> Result<Cleanup, Error> {
        let next = self.consume_cleanup(attempt, 2)?;
        self.save_cleanup_revoke_result(next, result)
    }
    fn save_cleanup_revoke_result(
        &mut self,
        mut next: Journal,
        result: RevokeResult,
    ) -> Result<Cleanup, Error> {
        next.effect = 0;
        next.public.phase = match result {
            RevokeResult::Acknowledged => Phase::Ready,
            RevokeResult::LastActiveDevice
            | RevokeResult::NotFound
            | RevokeResult::OperationConflict
                if next.public.recoverable_revoke =>
            {
                Phase::Rejected
            }
            RevokeResult::LastActiveDevice | RevokeResult::Unauthorized if next.revokes == 1 => {
                Phase::Rejected
            }
            _ => Phase::RevokeUncertain,
        };
        // Remote success is never undone by a local persistence failure.
        self.cleanup_session.blocked = Some(next.public.operation);
        self.save_cleanup(&next)?;
        if next.public.phase == Phase::Rejected {
            self.cleanup_session.blocked = None;
        }
        Ok(next.public)
    }
    pub fn finish_cleanup_status(
        &mut self,
        attempt: Attempt,
        result: registration::StatusResult<'_>,
    ) -> Result<Cleanup, Error> {
        let mut next = self.consume_cleanup(attempt, 1)?;
        let observed = match result {
            registration::StatusResult::Devices(rows) => {
                devices::observe(next.public.device.key().ok_or(Error::InvalidData)?, rows)
            }
            _ => Observation::Invalid,
        };
        next.effect = 0;
        if observed == Observation::Revoked {
            next.public.phase = Phase::Ready;
        }
        self.save_cleanup(&next)?;
        if observed == Observation::Active {
            self.cleanup_session.retry = Some(next.public.operation);
        }
        Ok(next.public)
    }
    fn save_cleanup(&mut self, next: &Journal) -> Result<(), Error> {
        self.commit_lifecycle(|db| next.write(db))
    }
}
/// Test-only forgery under a recomputed digest, so mount validation is exercised
/// on semantic contradictions rather than on a digest mismatch alone.
#[cfg(test)]
pub(in crate::data) fn forge(
    db: &Connection,
    operation: OperationId,
    mutate: impl FnOnce(&mut Cleanup),
    patch_evidence: impl FnOnce(&mut Vec<u8>),
) {
    let mut next = read(db, operation).unwrap().unwrap();
    mutate(&mut next.public);
    let mut evidence = next.evidence();
    patch_evidence(&mut evidence);
    next.write_evidence(db, &evidence).unwrap();
}
impl Journal {
    fn write(&self, db: &Connection) -> Result<(), Error> {
        self.write_evidence(db, &self.evidence())
    }
    fn write_evidence(&self, db: &Connection, evidence: &[u8]) -> Result<(), Error> {
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,public_key_identity,evidence,decision_digest,attempt_count,outcome) VALUES(?,10,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(operation_uuid) DO UPDATE SET format_version=excluded.format_version,stage=excluded.stage,expected_revision=excluded.expected_revision,evidence=excluded.evidence,decision_digest=excluded.decision_digest,attempt_count=excluded.attempt_count,outcome=excluded.outcome",
            params![self.public.operation.as_bytes().as_slice(),self.format(),self.public.phase as i64,self.public.enrollment_epoch,self.security,self.public.device.id().as_bytes(),self.public.retired_revision,self.public.device.key().map(|k|k.as_bytes().as_slice()),evidence,self.digest_of(evidence).as_slice(),self.attempt,self.outcome()])?;
        Ok(())
    }
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Journal>, Error> {
    let mut stmt = db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = stmt.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, i64>(0)? != 10 {
        return Err(Error::OperationIdConflict);
    }
    let format = row.get::<_, i64>(1)?;
    if !matches!(format, 1..=5) {
        return Err(Error::UnsupportedState);
    }
    let phase = match row.get::<_, i64>(2)? {
        1 => Phase::Prepared,
        2 => Phase::RevokeUncertain,
        3 => Phase::Ready,
        4 => Phase::Rejected,
        5 => Phase::Quiescing,
        6 => Phase::Quiesced,
        7 => Phase::LocallyRetired,
        8 => Phase::ArtifactsPending,
        9 => Phase::ArtifactsCleared,
        10 => Phase::Rotating,
        11 => Phase::Complete,
        _ => return Err(Error::UnsupportedState),
    };
    let recoverable_revoke = format == 5;
    let evidence: Vec<u8> = row.get(10)?;
    let (format, evidence) = if recoverable_revoke {
        let (body_format, bytes) = evidence.split_last().ok_or(Error::InvalidData)?;
        (i64::from(*body_format), bytes)
    } else {
        (format, evidence.as_slice())
    };
    // Mode 3 appends its reset-refusal byte after the phase-dependent body.
    let reset = evidence.get(MAGIC.len()) == Some(&(Mode::ResetAccount as u8));
    let (reset_refusal, evidence) = if reset {
        let (refusal, bytes) = evidence.split_last().ok_or(Error::InvalidData)?;
        let refusal = match refusal {
            0 => None,
            1 => Some(ResetRefusal::NotLastDevice),
            2 => Some(ResetRefusal::DeviceNotFound),
            _ => return Err(Error::InvalidData),
        };
        (refusal, bytes)
    } else {
        (None, evidence)
    };
    let b = evidence
        .strip_prefix(MAGIC)
        .filter(|b| match format {
            1 => b.len() == 26,
            2 => b.len() == 26 + local::REFERENCE_LENGTH,
            3 => b.len() == 38 + local::REFERENCE_LENGTH,
            4 => matches!(
                b.len().checked_sub(38 + local::REFERENCE_LENGTH),
                Some(1 | 17)
            ),
            _ => false,
        })
        .ok_or(Error::InvalidData)?;
    let tail = 26 + local::REFERENCE_LENGTH;
    if format >= 3 && b[tail..tail + 2] != 1_u16.to_be_bytes() {
        return Err(Error::UnsupportedState);
    }
    let mode = match b[0] {
        1 => Mode::Reconfigure,
        2 => Mode::RemoveDevice,
        3 => Mode::ResetAccount,
        _ => return Err(Error::UnsupportedState),
    };
    let device = match row.get::<_, Option<Vec<u8>>>(8)? {
        Some(bytes) => Device::Key(DevicePublicKey::from_bytes(&bytes).map_err(Error::Key)?),
        // Only a reconfiguration names its device by ID alone.
        None if mode == Mode::Reconfigure => Device::Id(
            String::from_utf8(row.get::<_, Vec<u8>>(5)?).map_err(|_| Error::InvalidData)?,
        ),
        None => return Err(Error::InvalidData),
    };
    let next = Journal {
        public: Cleanup {
            operation,
            registration: OperationId::from_bytes(
                b[1..17].try_into().map_err(|_| Error::InvalidData)?,
            ),
            enrollment_epoch: row.get(3)?,
            device,
            mode,
            recoverable_revoke,
            phase,
            host_reference: if format >= 2 {
                Some(
                    std::str::from_utf8(&b[26..tail])
                        .map_err(|_| Error::InvalidData)?
                        .to_owned(),
                )
            } else {
                None
            },
            retired_revision: row.get(6)?,
            rotation: if format == 4 {
                match b[tail + 12] {
                    0 if b.len() == tail + 13 => None,
                    1 if b.len() == tail + 29 => Some(OperationId::from_bytes(
                        b[tail + 13..].try_into().map_err(|_| Error::InvalidData)?,
                    )),
                    _ => return Err(Error::InvalidData),
                }
            } else {
                None
            },
            reset_refusal,
        },
        security: row.get(4)?,
        attempt: row.get(12)?,
        effect: b[17],
        revokes: i64::from_be_bytes(b[18..26].try_into().map_err(|_| Error::InvalidData)?),
        clears: if format >= 3 {
            i64::from_be_bytes(
                b[tail + 4..tail + 12]
                    .try_into()
                    .map_err(|_| Error::InvalidData)?,
            )
        } else {
            0
        },
        artifacts_mask: if format >= 3 {
            u16::from_be_bytes(
                b[tail + 2..tail + 4]
                    .try_into()
                    .map_err(|_| Error::InvalidData)?,
            )
        } else {
            0
        },
    };
    if row.get::<_, Vec<u8>>(5)? != next.public.device.id().as_bytes()
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Vec<u8>>(11)? != next.digest()
        || row.get::<_, Option<i64>>(13)? != next.outcome()
        || next.public.registration == operation
        || next.public.enrollment_epoch <= 0
        || next.security < 0
        || next.attempt < 0
        || next.revokes < 0
        || next.revokes > next.attempt
        || next.effect > 5
        || (next.effect != 0 && next.attempt == 0)
        || (format == 1
            && mode == Mode::Reconfigure
            && (phase != Phase::Ready
                || next.attempt != 0
                || next.revokes != 0
                || next.effect != 0))
        || (phase == Phase::Prepared && (next.revokes != 0 || next.effect == 2))
        || (phase == Phase::RevokeUncertain && next.revokes == 0)
        || (recoverable_revoke && (!mode.removes_device() || !(1..=4).contains(&format)))
        || (mode == Mode::ResetAccount && !recoverable_revoke)
        || next.public.reset_refusal.is_some()
            != (mode == Mode::ResetAccount && phase == Phase::Rejected)
        || (phase == Phase::Rejected
            && (next.revokes < 1 || (!recoverable_revoke && next.revokes != 1)))
        || (matches!(phase, Phase::Ready | Phase::Rejected) && next.effect != 0)
        || (next.effect == 2 && phase != Phase::RevokeUncertain)
        || (mode.removes_device()
            && matches!(phase, Phase::Ready | Phase::Rejected)
            && next.attempt == 0)
        || (format == 1
            && (phase as i64 >= 5 || next.public.retired_revision.is_some() || next.effect >= 3))
        || (format >= 2
            && (!matches!(
                phase,
                Phase::Quiescing
                    | Phase::Quiesced
                    | Phase::LocallyRetired
                    | Phase::ArtifactsPending
                    | Phase::ArtifactsCleared
                    | Phase::Rotating
                    | Phase::Complete
            ) || next.public.host_reference.as_deref()
                != Some(local::reference(db, operation)?.as_str())
                || (phase == Phase::Quiescing && next.effect != 3)
                || (phase != Phase::Quiescing
                    && phase != Phase::ArtifactsPending
                    && next.effect != 0)
                || next.attempt == 0))
        || (format >= 2 && mode == Mode::Reconfigure && next.revokes != 0)
        || (next.public.retired_revision.is_some() != (phase as i64 >= 7))
        || next.public.retired_revision.is_some_and(|r| r <= 0)
        || (format == 3) != matches!(phase, Phase::ArtifactsPending | Phase::ArtifactsCleared)
        || (format == 4) != matches!(phase, Phase::Rotating | Phase::Complete)
        || (format == 4 && next.public.rotation.is_some() != mode.removes_device())
        || (phase == Phase::Rotating && !mode.removes_device())
        || next.clears < 0
        || next.clears > next.attempt
        || next.artifacts_mask & !artifacts::ALL_MASK != 0
        || (phase == Phase::ArtifactsPending && !matches!(next.effect, 0 | 4 | 5))
        || (next.effect == 5 && next.clears == 0)
        || (matches!(
            phase,
            Phase::ArtifactsCleared | Phase::Rotating | Phase::Complete
        ) && (next.artifacts_mask != artifacts::ALL_MASK || next.clears == 0))
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(next))
}
fn required(db: &Connection, operation: OperationId) -> Result<Journal, Error> {
    read(db, operation)?.ok_or(Error::RecoveryRequired)
}
/// The highest epoch closed by any completed cleanup: its rotation child's
/// epoch when it removed the device, otherwise its own. Every lifecycle journal
/// at or below it belongs to an enrollment that cleanup retired.
pub(super) fn completed_cleanup_epoch(db: &Connection) -> Result<Option<i64>, Error> {
    Ok(closing_cleanup(db)?.map(|(epoch, _)| epoch))
}
/// The completed cleanup that closed the highest epoch, with that epoch and
/// its mode, when its final receipt (and its completed rotation when it
/// removed the device) validates.
pub(super) fn closing_cleanup(db: &Connection) -> Result<Option<(i64, Mode)>, Error> {
    completed_epoch(db)
}
/// The window of a merge after a cleanup of the sync setup (the owner's
/// decision of 2026-11-25, option B; the design is the implementer's): a
/// cleanup of this store completed and the current enrollment's first replay
/// is not complete. Only inside it are the Bookmarks and Pins that the cleanup
/// kept matched to the account's copies; a store that never completed a
/// cleanup, and every store after that replay, is unchanged.
///
/// The coordinator's ruling P1 of 2026-12-02 (M6-4) opens the same window
/// for a store imported from a legacy store whose sync setup was not active
/// (form A) during the first replay of its first enrollment (replay
/// generation 1), so that its Pins meet the account's by lineage and content;
/// no cleanup record is forged. The import marks such a store with the
/// evidence row [`FORM_A_SOURCE`]/[`FORM_A_FIELD`] in `legacy_extensions`
/// beside `store_meta.migration_uuid`; a store imported without sync state
/// (M6-4a) or with an active enrollment has no such row and keeps M4's rule.
pub(super) fn rejoin_window(db: &Connection) -> Result<bool, Error> {
    let Some(state) = crate::data::sync::read_state(db)? else {
        return Ok(false);
    };
    if state.full_replay_complete {
        return Ok(false);
    }
    if completed_cleanup_epoch(db)?.is_some() {
        return Ok(true);
    }
    Ok(state.replay_generation == 1
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM store_meta WHERE migration_uuid IS NOT NULL) AND EXISTS(SELECT 1 FROM legacy_extensions WHERE source=? AND field=?)",
            [FORM_A_SOURCE, FORM_A_FIELD],
            |r| r.get::<_, bool>(0),
        )?)
}
/// The `legacy_extensions` evidence row of a store imported in form A (M6-4):
/// source and field; its record ID is empty and its raw value names the
/// legacy states that made the setup not active.
pub(crate) const FORM_A_SOURCE: &str = "mac-sync";
pub(crate) const FORM_A_FIELD: &str = "setupNotActive";
fn completed_epoch(db: &Connection) -> Result<Option<(i64, Mode)>, Error> {
    let mut stmt =
        db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=10 AND stage=11")?;
    let ids = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut latest: Option<(i64, Mode)> = None;
    for id in ids {
        let next = required(
            db,
            OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?),
        )?;
        completion::receipt(db, &next)?;
        let epoch = if next.public.mode.removes_device() {
            completion::linked(db, &next)?.enrollment_epoch
        } else {
            next.public.enrollment_epoch
        };
        // Two completed cleanups never close one epoch: each retires the
        // enrollment it names, and a later one names a later enrollment.
        if latest.is_none_or(|(closed, _)| epoch > closed) {
            latest = Some((epoch, next.public.mode));
        }
    }
    Ok(latest)
}
pub(super) fn require_no_pending(db: &Connection) -> Result<(), Error> {
    account_deletion::require_live(db)?;
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=10 AND stage NOT IN (4,11))",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}
fn require_current_registration_epoch(db: &Connection, epoch: i64) -> Result<(), Error> {
    let latest: Option<i64> = db.query_row(
        "SELECT max(enrollment_epoch) FROM lifecycle_journals WHERE kind IN (1,3,8,41)",
        [],
        |r| r.get(0),
    )?;
    if latest != Some(epoch) {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let mut stmt = db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=10")?;
    let ids = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut pending = 0;
    for id in ids {
        let next = required(
            db,
            OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?),
        )?;
        let (device, epoch) = registration::cleanup_target(db, next.public.registration)?;
        if next.security != security
            || next.public.device != device
            || next.public.enrollment_epoch != epoch
        {
            return Err(Error::InvalidData);
        }
        rotation::validate_historic_device(db, &device, epoch)?;
        if next.public.phase == Phase::Complete {
            completion::receipt(db, &next)?;
        } else if read_receipt(db, next.public.operation)?.is_some() {
            return Err(Error::InvalidData);
        }
        if !matches!(next.public.phase, Phase::Rejected | Phase::Complete) {
            require_current_registration_epoch(db, epoch)?;
            if next.public.phase == Phase::Rotating {
                completion::linked(db, &next)?;
            } else {
                rotation::require_live_epoch(db, epoch)?;
            }
            pending += 1;
        }
        if next.public.phase as i64 >= 7 {
            if next.public.phase != Phase::Complete {
                local::validate_retired(db)?;
            }
            let revision = header(db)?.0;
            if next.public.retired_revision.is_none_or(|r| r > revision)
                || retirement::read(db, next.public.registration)?
                    .is_none_or(|r| r.cleanup != next.public.operation)
            {
                return Err(Error::InvalidData);
            }
        }
    }
    if pending > 1 {
        return Err(Error::InvalidData);
    }
    Ok(())
}
