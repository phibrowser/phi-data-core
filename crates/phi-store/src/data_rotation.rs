//! Explicit device identity replacement. Host receipts never grant key-use authority.
use super::*;
use phi_core::keys::{DevicePrivateKey, DevicePublicKey};
use std::collections::BTreeSet;

const MAGIC: &[u8] = b"phi-device-rotation-v1\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    Prepared = 1,
    Staging = 2,
    Staged = 3,
    Activating = 4,
    Activated = 5,
    Retiring = 6,
    Complete = 7,
}
impl Phase {
    fn decode(n: i64) -> Result<Self, Error> {
        match n {
            1 => Ok(Self::Prepared),
            2 => Ok(Self::Staging),
            3 => Ok(Self::Staged),
            4 => Ok(Self::Activating),
            5 => Ok(Self::Activated),
            6 => Ok(Self::Retiring),
            7 => Ok(Self::Complete),
            _ => Err(Error::UnsupportedState),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rotation {
    pub operation: OperationId,
    pub enrollment_epoch: i64,
    pub expected_old: DevicePublicKey,
    pub candidate: Option<DevicePublicKey>,
    pub reference: String,
    pub phase: Phase,
}
#[derive(Clone, Debug)]
pub struct HostState {
    pub reference: String,
    pub expected_old: DevicePublicKey,
    pub candidate: DevicePublicKey,
    /// Confirmed absence is distinct from an unavailable observation.
    pub current: Option<DevicePublicKey>,
    pub old_retired: bool,
}
pub enum HostResult {
    Absent { current: Option<DevicePublicKey> },
    State(HostState),
    Unavailable,
}
#[derive(Debug)]
pub struct RotationAttempt {
    mount: MountToken,
    serial: u64,
    attempt: i64,
    effect: u8,
    operation: Rotation,
    private: Option<DevicePrivateKey>,
}
impl RotationAttempt {
    pub fn operation(&self) -> &Rotation {
        &self.operation
    }
    /// Only a staging attempt carries secret bytes. The host must atomically
    /// retain/reconcile the first key at this reference and wipe temporary copies.
    pub fn private_key(&self) -> Option<&DevicePrivateKey> {
        self.private.as_ref()
    }
}
struct Journal {
    public: Rotation,
    security: i64,
    attempt: i64,
    effect: u8,
}
impl Journal {
    fn evidence(&self) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend_from_slice(self.public.expected_old.as_bytes());
        b.push(self.effect);
        b
    }
    fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"phi-device-rotation-journal-v1\0");
        h.update(self.public.operation.as_bytes());
        for n in [
            self.public.phase as i64,
            self.public.enrollment_epoch,
            self.security,
            self.attempt,
        ] {
            h.update(n.to_be_bytes());
        }
        h.update((self.public.reference.len() as u64).to_be_bytes());
        h.update(self.public.reference.as_bytes());
        h.update([u8::from(self.public.candidate.is_some())]);
        if let Some(key) = &self.public.candidate {
            h.update(key.as_bytes());
        }
        h.update(self.evidence());
        h.finalize().into()
    }
    fn outcome(&self) -> Option<i64> {
        (self.public.phase == Phase::Complete).then_some(1)
    }
}
#[derive(Default)]
pub(super) struct Session {
    serial: u64,
    permit: Option<(OperationId, u8)>,
}
impl Session {
    fn retire(&mut self) -> Result<(), Error> {
        self.permit = None;
        self.serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(())
    }
}
impl Store<'_, '_> {
    pub fn inspect_device_rotation(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Rotation>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|v| v.public))
    }
    pub fn stage_device_rotation(
        &mut self,
        token: MountToken,
        operation: OperationId,
        expected_old: &DevicePublicKey,
    ) -> Result<Rotation, Error> {
        self.review_owner(token)?;
        self.rotation_session.retire()?;
        self.retire_device_authorization()?;
        self.retire_approval_permissions()?;
        self.retire_pairing_confirmation(token)?;
        self.ready(token)?;
        self.require_sync_available()?;
        if read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        if let Some(old) = read(&self.db, operation)? {
            return if old.public.expected_old == *expected_old {
                Ok(old.public)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        pairing::require_unpaired(&self.db)?;
        registration::require_no_live_registration(&self.db)?;
        admit_identity(&self.db, expected_old)?;
        let blocked:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE (kind=3 AND stage NOT IN (8,9,10,11,100)) OR (kind=7 AND outcome IS NULL AND NOT EXISTS(SELECT 1 FROM lifecycle_journals c WHERE c.kind=10 AND c.stage IN(7,8,9,10,11) AND c.enrollment_epoch>=lifecycle_journals.enrollment_epoch)) OR (kind=1 AND stage NOT IN(5,100) AND NOT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=2 AND stage IN (6,7)))) OR EXISTS(SELECT 1 FROM host_effects WHERE stage=2)",[],|r|r.get(0))?;
        if blocked {
            return Err(Error::RecoveryRequired);
        }
        let epoch: i64 = self.db.query_row(
            "SELECT coalesce(max(enrollment_epoch),0) FROM lifecycle_journals",
            [],
            |r| r.get(0),
        )?;
        let next = Journal {
            public: Rotation {
                operation,
                enrollment_epoch: epoch.checked_add(1).ok_or(Error::Exhausted)?,
                expected_old: expected_old.clone(),
                candidate: None,
                reference: reference(&self.db, operation)?,
                phase: Phase::Prepared,
            },
            security: token.security,
            attempt: 0,
            effect: 0,
        };
        self.save_rotation(&next)?;
        Ok(next.public)
    }
    pub fn issue_rotation_lookup(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<RotationAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_rotation(token, operation, 1)
    }
    pub fn issue_rotation_stage(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<RotationAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_rotation(token, operation, 2)
    }
    pub fn issue_rotation_activation(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<RotationAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_rotation(token, operation, 3)
    }
    pub fn issue_rotation_retirement(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<RotationAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_rotation(token, operation, 4)
    }
    fn issue_rotation(
        &mut self,
        token: MountToken,
        operation: OperationId,
        effect: u8,
    ) -> Result<RotationAttempt, Error> {
        self.review_owner(token)?;
        let permit = self.rotation_session.permit;
        self.rotation_session.retire()?;
        self.ready(token)?;
        self.require_rotation_available(operation)?;
        let mut next = required(&self.db, operation)?;
        if next.public.phase == Phase::Complete
            || (effect != 1 && permit != Some((operation, effect)))
        {
            return Err(Error::RecoveryRequired);
        }
        let private = match effect {
            1 => None,
            2 if matches!(next.public.phase, Phase::Prepared | Phase::Staging)
                && next.public.candidate.is_none() =>
            {
                let key = DevicePrivateKey::generate().map_err(Error::Key)?;
                check_candidate(
                    &self.db,
                    operation,
                    &next.public.expected_old,
                    &key.public_key().map_err(Error::Key)?,
                )?;
                next.public.phase = Phase::Staging;
                Some(key)
            }
            3 if next.public.phase == Phase::Staged => {
                next.public.phase = Phase::Activating;
                None
            }
            4 if next.public.phase == Phase::Activated => {
                next.public.phase = Phase::Retiring;
                None
            }
            _ => return Err(Error::RecoveryRequired),
        };
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        next.effect = effect;
        self.save_rotation(&next)?;
        Ok(RotationAttempt {
            mount: token,
            serial: self.rotation_session.serial,
            attempt: next.attempt,
            effect,
            operation: next.public,
            private,
        })
    }
    pub fn finish_device_rotation(
        &mut self,
        attempt: RotationAttempt,
        result: HostResult,
    ) -> Result<Rotation, Error> {
        self.review_owner(attempt.mount)?;
        if attempt.serial != self.rotation_session.serial {
            return Err(Error::StaleSession);
        }
        self.rotation_session.retire()?;
        self.ready(attempt.mount)?;
        self.require_rotation_available(attempt.operation.operation)?;
        let mut next = required(&self.db, attempt.operation.operation)?;
        if next.attempt != attempt.attempt
            || next.effect != attempt.effect
            || next.public != attempt.operation
        {
            return Err(Error::StaleSession);
        }
        let mut permit = None;
        match result {
            HostResult::Unavailable => {}
            HostResult::Absent { current } => {
                if attempt.effect != 1
                    || next.public.candidate.is_some()
                    || !matches!(next.public.phase, Phase::Prepared | Phase::Staging)
                    || current.is_some_and(|k| k != next.public.expected_old)
                {
                    return Err(Error::RecoveryRequired);
                }
                permit = Some((next.public.operation, 2));
            }
            HostResult::State(host) => {
                if host.reference != next.public.reference
                    || host.expected_old != next.public.expected_old
                {
                    return Err(Error::InvalidData);
                }
                check_candidate(
                    &self.db,
                    next.public.operation,
                    &next.public.expected_old,
                    &host.candidate,
                )?;
                if next
                    .public
                    .candidate
                    .as_ref()
                    .is_some_and(|k| k != &host.candidate)
                {
                    return Err(Error::InvalidData);
                }
                let active = host.current.as_ref() == Some(&host.candidate);
                if !active
                    && host
                        .current
                        .as_ref()
                        .is_some_and(|k| k != &next.public.expected_old)
                {
                    return Err(Error::RecoveryRequired);
                }
                if host.old_retired && next.public.phase == Phase::Retiring {
                    if !active {
                        return Err(Error::RecoveryRequired);
                    }
                    next.public.phase = Phase::Complete;
                } else if host.old_retired {
                    // The coordinator's ruling B1 of 2026-12-03: a host that
                    // held no key when it activated the candidate has no old
                    // key to keep, and says the old one is retired at once.
                    // That records Activated as an activation does; the
                    // completion still needs the RETIRE step.
                    if !active || !matches!(next.public.phase, Phase::Activating | Phase::Activated)
                    {
                        return Err(Error::RecoveryRequired);
                    }
                    next.public.phase = Phase::Activated;
                    permit = Some((next.public.operation, 4));
                } else if active {
                    if !matches!(
                        next.public.phase,
                        Phase::Activating | Phase::Activated | Phase::Retiring
                    ) {
                        return Err(Error::RecoveryRequired);
                    }
                    next.public.phase = Phase::Activated;
                    permit = Some((next.public.operation, 4));
                } else {
                    if !matches!(
                        next.public.phase,
                        Phase::Staging | Phase::Staged | Phase::Activating
                    ) {
                        return Err(Error::RecoveryRequired);
                    }
                    next.public.phase = Phase::Staged;
                    permit = Some((next.public.operation, 3));
                }
                next.public.candidate = Some(host.candidate);
            }
        }
        next.effect = 0;
        self.save_rotation(&next)?;
        self.rotation_session.permit = permit;
        Ok(next.public)
    }
    pub(super) fn retire_rotation_permissions(&mut self) -> Result<(), Error> {
        self.rotation_session.retire()
    }
    fn save_rotation(&mut self, next: &Journal) -> Result<(), Error> {
        self.commit_lifecycle(|db| next.write(db))
    }
}
impl Journal {
    fn write(&self, db: &Connection) -> Result<(), Error> {
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome) VALUES(?,9,1,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(operation_uuid) DO UPDATE SET stage=excluded.stage,public_key_identity=excluded.public_key_identity,evidence=excluded.evidence,decision_digest=excluded.decision_digest,attempt_count=excluded.attempt_count,outcome=excluded.outcome",params![self.public.operation.as_bytes().as_slice(),self.public.phase as i64,self.public.enrollment_epoch,self.security,self.public.expected_old.id().as_bytes(),self.public.candidate.as_ref().map(|k|k.as_bytes().as_slice()),self.public.reference,self.evidence(),self.digest().as_slice(),self.attempt,self.outcome()])?;
        Ok(())
    }
}
pub(super) fn cleanup_context(db: &Connection, operation: OperationId) -> Result<Rotation, Error> {
    Ok(required(db, operation)?.public)
}
/// Caller inserts this child and its cleanup link in the same transaction.
pub(super) fn stage_cleanup_child(
    db: &Connection,
    operation: OperationId,
    old: &DevicePublicKey,
    security: i64,
) -> Result<(), Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?)",params![operation.as_bytes().as_slice(),operation.as_bytes().as_slice(),operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict);}
    pairing::require_unpaired(db)?;
    registration::require_no_live_registration(db)?;
    admit_identity(db, old)?;
    let epoch: i64 = db.query_row(
        "SELECT coalesce(max(enrollment_epoch),0) FROM lifecycle_journals",
        [],
        |r| r.get(0),
    )?;
    Journal {
        public: Rotation {
            operation,
            enrollment_epoch: epoch.checked_add(1).ok_or(Error::Exhausted)?,
            expected_old: old.clone(),
            candidate: None,
            reference: reference(db, operation)?,
            phase: Phase::Prepared,
        },
        security,
        attempt: 0,
        effect: 0,
    }
    .write(db)
}

fn reference(db: &Connection, operation: OperationId) -> Result<String, Error> {
    let (backend, account, store): (String, String, Vec<u8>) = db.query_row(
        "SELECT backend_identity,account_storage_id,store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let mut h = Sha256::new();
    h.update(b"phi-device-rotation-reference-v1\0");
    for bytes in [
        backend.as_bytes(),
        account.as_bytes(),
        &store,
        operation.as_bytes(),
    ] {
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    }
    let digest: [u8; 32] = h.finalize().into();
    Ok(format!(
        "phi.device.rotation.v1/{}",
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Journal>, Error> {
    let mut stmt=db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = stmt.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, i64>(0)? != 9 {
        return Err(Error::OperationIdConflict);
    }
    if row.get::<_, i64>(1)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let bytes: Vec<u8> = row.get(10)?;
    let body = bytes.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    if body.len() != 33 {
        return Err(Error::InvalidData);
    }
    let candidate = row
        .get::<_, Option<Vec<u8>>>(8)?
        .map(|b| DevicePublicKey::from_bytes(&b).map_err(Error::Key))
        .transpose()?;
    let next = Journal {
        public: Rotation {
            operation,
            phase: Phase::decode(row.get(2)?)?,
            enrollment_epoch: row.get(3)?,
            expected_old: DevicePublicKey::from_bytes(&body[..32]).map_err(Error::Key)?,
            candidate,
            reference: row.get(9)?,
        },
        security: row.get(4)?,
        attempt: row.get(12)?,
        effect: body[32],
    };
    if next.public.enrollment_epoch < 1
        || next.security < 0
        || next.attempt < 0
        || next.effect > 4
        || row.get::<_, Option<Vec<u8>>>(5)?.as_deref()
            != Some(next.public.expected_old.id().as_bytes())
        || row.get::<_, Option<i64>>(6)?.is_some()
        || row.get::<_, Option<String>>(7)?.is_some()
        || next.public.reference != reference(db, operation)?
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(next.digest().as_slice())
        || row.get::<_, Option<i64>>(13)? != next.outcome()
        || read_receipt(db, operation)?.is_some()
        || (next.public.candidate.is_none()
            != matches!(next.public.phase, Phase::Prepared | Phase::Staging))
        || next.public.candidate.as_ref() == Some(&next.public.expected_old)
        || (next.attempt == 0 && (next.public.phase != Phase::Prepared || next.effect != 0))
        || (next.effect == 2 && next.public.phase != Phase::Staging)
        || (next.effect == 3 && next.public.phase != Phase::Activating)
        || (next.effect == 4 && next.public.phase != Phase::Retiring)
        || (next.public.phase == Phase::Complete && next.effect != 0)
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(next))
}
fn required(db: &Connection, op: OperationId) -> Result<Journal, Error> {
    read(db, op)?.ok_or(Error::RecoveryRequired)
}
fn records(db: &Connection) -> Result<Vec<Journal>, Error> {
    let mut stmt = db.prepare(
        "SELECT operation_uuid FROM lifecycle_journals WHERE kind=9 ORDER BY enrollment_epoch",
    )?;
    let ids = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    ids.into_iter()
        .map(|b| {
            required(
                db,
                OperationId::from_bytes(b.try_into().map_err(|_| Error::InvalidData)?),
            )
        })
        .collect()
}
/// The public key of the store's first enrollment. An imported enrollment
/// (kind 41) that never learned or bound its key leaves the first device
/// unknown: no later enrollment stands in for it.
fn first_device(db: &Connection) -> Result<Option<DevicePublicKey>, Error> {
    let bytes:Option<Vec<u8>>=db.query_row("SELECT public_key_identity FROM lifecycle_journals WHERE kind IN (1,3,8,41) ORDER BY enrollment_epoch LIMIT 1",[],|r|r.get(0)).optional()?.flatten();
    bytes
        .map(|b| DevicePublicKey::from_bytes(&b).map_err(Error::Key))
        .transpose()
}
fn check_candidate(
    db: &Connection,
    operation: OperationId,
    old: &DevicePublicKey,
    new: &DevicePublicKey,
) -> Result<(), Error> {
    if old == new {
        return Err(Error::InvalidData);
    }
    for record in records(db)? {
        if record.public.operation != operation
            && (record.public.expected_old == *new || record.public.candidate.as_ref() == Some(new))
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
pub(super) fn admit_identity(db: &Connection, device: &DevicePublicKey) -> Result<(), Error> {
    let records = records(db)?;
    let expected = if let Some(last) = records.last() {
        if last.public.phase != Phase::Complete {
            return Err(Error::RecoveryRequired);
        }
        last.public.candidate.clone()
    } else {
        first_device(db)?
    };
    if expected.is_some_and(|key| key != *device) {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}
/// `admit_identity` for a cleanup's device: a device named by ID alone (an
/// imported enrollment that knows no key) is admitted when the expected
/// identity is unknown or has that ID.
pub(super) fn admit_device(db: &Connection, device: &cleanup::Device) -> Result<(), Error> {
    match device {
        cleanup::Device::Key(key) => admit_identity(db, key),
        cleanup::Device::Id(id) => {
            let records = records(db)?;
            let expected = if let Some(last) = records.last() {
                if last.public.phase != Phase::Complete {
                    return Err(Error::RecoveryRequired);
                }
                last.public.candidate.clone()
            } else {
                first_device(db)?
            };
            if expected.is_some_and(|key| key.id() != *id) {
                return Err(Error::RecoveryRequired);
            }
            Ok(())
        }
    }
}
/// `validate_historic_identity` for a cleanup's device.
pub(super) fn validate_historic_device(
    db: &Connection,
    device: &cleanup::Device,
    epoch: i64,
) -> Result<(), Error> {
    match device {
        cleanup::Device::Key(key) => validate_historic_identity(db, key, epoch),
        cleanup::Device::Id(id) => {
            let records = records(db)?;
            let mut expected = records
                .first()
                .map(|r| r.public.expected_old.clone())
                .or(first_device(db)?);
            for record in records {
                if record.public.enrollment_epoch == epoch {
                    return Err(Error::InvalidData);
                }
                if record.public.enrollment_epoch < epoch {
                    if record.public.phase != Phase::Complete {
                        return Err(Error::InvalidData);
                    }
                    expected = record.public.candidate;
                }
            }
            if expected.is_some_and(|key| key.id() != *id) {
                return Err(Error::InvalidData);
            }
            Ok(())
        }
    }
}
pub(super) fn require_live_epoch(db: &Connection, epoch: i64) -> Result<(), Error> {
    if let Some(last) = records(db)?.last()
        && (last.public.phase != Phase::Complete || epoch <= last.public.enrollment_epoch)
    {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}
pub(super) fn validate_historic_identity(
    db: &Connection,
    device: &DevicePublicKey,
    epoch: i64,
) -> Result<(), Error> {
    let records = records(db)?;
    let mut expected = records
        .first()
        .map(|r| r.public.expected_old.clone())
        .or(first_device(db)?);
    for record in records {
        if record.public.enrollment_epoch == epoch {
            return Err(Error::InvalidData);
        }
        if record.public.enrollment_epoch < epoch {
            if record.public.phase != Phase::Complete {
                return Err(Error::InvalidData);
            }
            expected = record.public.candidate;
        }
    }
    if expected.is_some_and(|key| key != *device) {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let records = records(db)?;
    let mut seen = BTreeSet::new();
    let mut epochs = BTreeSet::new();
    let mut stmt =
        db.prepare("SELECT enrollment_epoch FROM lifecycle_journals WHERE kind IN (1,3,8,41)")?;
    for epoch in stmt.query_map([], |r| r.get::<_, i64>(0))? {
        epochs.insert(epoch?);
    }
    let first = first_device(db)?;
    // A first enrollment after a rotation uses its new key; only earlier roots
    // establish the original expected identity.
    let first_epoch: Option<i64> = db.query_row(
        "SELECT min(enrollment_epoch) FROM lifecycle_journals WHERE kind IN (1,3,8,41)",
        [],
        |r| r.get(0),
    )?;
    let mut expected = if records
        .first()
        .is_some_and(|r| first_epoch.is_some_and(|e| e < r.public.enrollment_epoch))
    {
        first
    } else {
        None
    };
    for (i, record) in records.iter().enumerate() {
        let r = &record.public;
        registration::require_no_live_registration_before(db, r.enrollment_epoch)?;
        let active_ancestor:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals p WHERE enrollment_epoch<? AND NOT EXISTS(SELECT 1 FROM lifecycle_journals c WHERE c.kind=10 AND c.stage IN (7,8,9,10,11) AND c.enrollment_epoch>=p.enrollment_epoch) AND ((kind=3 AND stage NOT IN (8,9,10,11,100)) OR (kind=7 AND (outcome IS NULL OR stage=5)) OR (kind=41 AND stage NOT IN (9,100)))) OR EXISTS(SELECT 1 FROM host_effects WHERE enrollment_epoch<? AND stage=2)", params![r.enrollment_epoch,r.enrollment_epoch], |r|r.get(0))?;
        if active_ancestor {
            return Err(Error::InvalidData);
        }
        if record.security != security
            || !epochs.insert(r.enrollment_epoch)
            || expected.as_ref().is_some_and(|old| old != &r.expected_old)
            || (r.phase != Phase::Complete && i + 1 != records.len())
        {
            return Err(Error::InvalidData);
        }
        seen.insert(*r.expected_old.as_bytes());
        if let Some(candidate) = &r.candidate
            && !seen.insert(*candidate.as_bytes())
        {
            return Err(Error::InvalidData);
        }
        if r.phase==Phase::Complete {expected=r.candidate.clone();}
        else if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN (1,3,8,41) AND enrollment_epoch>?)",[r.enrollment_epoch],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData);}
    }
    Ok(())
}
