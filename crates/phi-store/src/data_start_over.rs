//! The request of this device to start sync over (lifecycle kind 42, B3):
//! the asking side's journal. The design is the implementer's
//! (`docs/local-transactions.md`, "A request to start sync over"); the Mac
//! client keeps the same facts in its account defaults
//! (`sync.resetRequest`).
//!
//! A device that is not set up for sync asks the service to delete the
//! account's synced data after a waiting period
//! (`PUT /keys/v1/reset-requests/{operation}`). The record is written before
//! that request goes out, under the operation that the request names, so a
//! lost answer or the end of the app leaves the same operation to ask about
//! (`GET` first, the same request again only when the service does not know
//! it). It holds what the request sent (the device's public key, its name
//! and platform), how often it was sent, and, once the service answered
//! with a waiting request, its date and its join row. It never holds a
//! secret, and nothing about the account's data.
//!
//! One record at most: a store asks once at a time. It ends when the request
//! ends (withdrawn, declined, blocked, run out, executed, or unknown to the
//! service), and the row is deleted then, as the Mac client clears its
//! journal by the operation. An approval hands it over, in one lifecycle
//! commit, to the journal of a join by approval of the request's join row
//! (kind 3, format 3), which the existing asking side then follows.
//!
//! A record may also be adopted: a store without one that finds the
//! account's pending request made with its own device key (a journal that
//! was lost, or a legacy store's that the import did not carry) takes it in
//! as waiting, without sending anything. The Mac client has no such step.
//!
//! The record is no enrollment: it names no epoch (0), and a first setup is
//! not admitted while it exists (it is not pre-enrollment history).
use super::*;
use phi_core::keys::DevicePublicKey;

/// The lifecycle kind of a request to start over.
pub const KIND: i64 = 42;
const MAGIC: &[u8] = b"phi-start-over-request-v1\0";
const LABEL_LIMIT: usize = 4096;

/// Where the request stands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Stage {
    /// Written before the request went out; whether the service made it is
    /// not known.
    Staged = 1,
    /// The service answered with a waiting request: its date and its join
    /// row are known.
    Pending = 2,
}
impl Stage {
    fn from(value: i64) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Staged),
            2 => Ok(Self::Pending),
            _ => Err(Error::InvalidData),
        }
    }
}

/// The request as the record holds it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartOver {
    pub operation: OperationId,
    pub stage: Stage,
    /// The device key that the request names.
    pub device: DevicePublicKey,
    pub name: String,
    pub platform: String,
    /// How many times the request was handed to the host to send.
    pub sent: i64,
    /// From when the data may be deleted (`Pending`).
    pub execute_after_ms: Option<i64>,
    /// The request's join row (`Pending`).
    pub join_request_id: Option<String>,
    /// Taken in from the account's pending request, not sent by this store.
    pub adopted: bool,
}
impl StartOver {
    /// The device ID that the request names.
    pub fn device_key_id(&self) -> String {
        self.device.id()
    }
}

/// A send of the request that the record allows: the same operation and
/// input every time.
#[derive(Debug)]
pub struct PutAttempt {
    mount: MountToken,
    operation: OperationId,
    sent: i64,
    pub device: DevicePublicKey,
    pub name: String,
    pub platform: String,
}
impl PutAttempt {
    pub fn operation(&self) -> OperationId {
        self.operation
    }
    /// Whether no earlier send of this operation went out: a refusal then
    /// proves that nothing was made.
    pub fn first(&self) -> bool {
        self.sent == 1
    }
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn evidence(r: &StartOver) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(r.device.as_bytes());
    out.push(u8::from(r.adopted));
    put(&mut out, r.name.as_bytes());
    put(&mut out, r.platform.as_bytes());
    match r.execute_after_ms {
        Some(ms) => {
            out.push(1);
            out.extend_from_slice(&ms.to_be_bytes());
        }
        None => out.push(0),
    }
    out
}

fn digest(r: &StartOver, security: i64, evidence: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"phi-start-over-journal-v1\0");
    h.update(r.operation.as_bytes());
    for n in [r.stage as i64, security, r.sent] {
        h.update(n.to_be_bytes());
    }
    let join = r.join_request_id.as_deref().unwrap_or("");
    h.update((join.len() as u64).to_be_bytes());
    h.update(join.as_bytes());
    h.update(evidence);
    h.finalize().into()
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    if bytes.len() < n {
        return Err(Error::InvalidData);
    }
    let (head, rest) = bytes.split_at(n);
    *bytes = rest;
    Ok(head)
}

fn label(bytes: &mut &[u8]) -> Result<String, Error> {
    let len = u32::from_be_bytes(take(bytes, 4)?.try_into().map_err(|_| Error::InvalidData)?);
    let text = std::str::from_utf8(take(bytes, len as usize)?).map_err(|_| Error::InvalidData)?;
    if text.len() > LABEL_LIMIT || text.contains('\0') {
        return Err(Error::InvalidData);
    }
    Ok(text.to_owned())
}

/// stage, epoch, security, target, revision, request, public key, secret,
/// evidence, digest, attempts, outcome, operation.
type Raw = (
    i64,
    i64,
    i64,
    Option<Vec<u8>>,
    Option<i64>,
    Option<String>,
    Option<Vec<u8>>,
    Option<String>,
    Vec<u8>,
    Option<Vec<u8>>,
    i64,
    Option<i64>,
    Vec<u8>,
    i64,
);

/// The records, each checked; at most one is admitted by the mount.
fn records(db: &Connection) -> Result<Vec<(StartOver, i64)>, Error> {
    let mut q = db.prepare("SELECT stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome,operation_uuid,format_version FROM lifecycle_journals WHERE kind=?")?;
    let raw = q
        .query_map([KIND], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
                r.get(10)?,
                r.get(11)?,
                r.get(12)?,
                r.get(13)?,
            ))
        })?
        .collect::<Result<Vec<Raw>, _>>()?;
    let mut out = Vec::with_capacity(raw.len());
    for (
        stage,
        epoch,
        security,
        target,
        revision,
        request,
        key,
        secret,
        ev,
        stored,
        sent,
        outcome,
        id,
        format,
    ) in raw
    {
        let operation =
            OperationId::from_bytes(id.as_slice().try_into().map_err(|_| Error::InvalidData)?);
        let mut bytes = ev.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
        let device = DevicePublicKey::from_bytes(take(&mut bytes, 32)?).map_err(Error::Key)?;
        let adopted = match take(&mut bytes, 1)?[0] {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidData),
        };
        let name = label(&mut bytes)?;
        let platform = label(&mut bytes)?;
        let execute_after_ms = match take(&mut bytes, 1)?[0] {
            0 => None,
            1 => Some(i64::from_be_bytes(
                take(&mut bytes, 8)?
                    .try_into()
                    .map_err(|_| Error::InvalidData)?,
            )),
            _ => return Err(Error::InvalidData),
        };
        if !bytes.is_empty() {
            return Err(Error::InvalidData);
        }
        let record = StartOver {
            operation,
            stage: Stage::from(stage)?,
            device,
            name,
            platform,
            sent,
            execute_after_ms,
            join_request_id: request,
            adopted,
        };
        let pending = record.stage == Stage::Pending;
        let consistent = match record.stage {
            // A staged request is one that this store sends.
            Stage::Staged => {
                !record.adopted
                    && record.execute_after_ms.is_none()
                    && record.join_request_id.is_none()
            }
            Stage::Pending => {
                record.execute_after_ms.is_some()
                    && record.join_request_id.as_ref().is_some_and(|id| {
                        !id.is_empty() && id.len() <= LABEL_LIMIT && !id.contains('\0')
                    })
            }
        };
        if format != 1
            || epoch != 0
            || security < 0
            || sent < 0
            || (record.adopted && sent != 0)
            || (!record.adopted && pending && sent < 1)
            || !consistent
            || target.is_some()
            || revision.is_some()
            || key.as_deref() != Some(record.device.as_bytes().as_slice())
            || secret.is_some()
            || outcome.is_some()
            || stored.as_deref() != Some(digest(&record, security, &ev).as_slice())
        {
            return Err(Error::InvalidData);
        }
        out.push((record, security));
    }
    Ok(out)
}

fn write(db: &Connection, r: &StartOver, security: i64) -> Result<(), Error> {
    let ev = evidence(r);
    db.execute(
        "INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,request_id,public_key_identity,evidence,decision_digest,attempt_count,outcome) VALUES(?,?,1,?,0,?,?,?,?,?,?,NULL) ON CONFLICT(operation_uuid) DO UPDATE SET stage=excluded.stage,request_id=excluded.request_id,evidence=excluded.evidence,decision_digest=excluded.decision_digest,attempt_count=excluded.attempt_count",
        params![
            r.operation.as_bytes().as_slice(),
            KIND,
            r.stage as i64,
            security,
            r.join_request_id,
            r.device.as_bytes().as_slice(),
            ev,
            digest(r, security, &ev).as_slice(),
            r.sent
        ],
    )?;
    Ok(())
}

fn delete(db: &Connection, operation: OperationId) -> Result<(), Error> {
    let changed = db.execute(
        "DELETE FROM lifecycle_journals WHERE operation_uuid=? AND kind=?",
        params![operation.as_bytes().as_slice(), KIND],
    )?;
    if changed != 1 {
        return Err(Error::StaleSession);
    }
    Ok(())
}

/// Mount validation: at most one well-formed record, of this store's
/// security generation.
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let records = records(db)?;
    if records.len() > 1 {
        return Err(Error::InvalidData);
    }
    if records.iter().any(|(_, held)| *held != security) {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}

fn labels_valid(name: &str, platform: &str) -> bool {
    name.len() <= LABEL_LIMIT
        && platform.len() <= LABEL_LIMIT
        && !name.contains('\0')
        && !platform.contains('\0')
}

impl Store<'_, '_> {
    /// The request of this store to start over, if it has one.
    pub fn start_over_request(&self, token: MountToken) -> Result<Option<StartOver>, Error> {
        self.ready(token)?;
        Ok(records(&self.db)?.pop().map(|(record, _)| record))
    }

    /// The record of the request one held, by its operation.
    fn start_over_held(&self, operation: OperationId) -> Result<StartOver, Error> {
        records(&self.db)?
            .into_iter()
            .map(|(record, _)| record)
            .find(|record| record.operation == operation)
            .ok_or(Error::StaleSession)
    }

    /// Admission of a new record: none exists, the operation is unused, and
    /// the store holds no enrollment that goes on and no join by approval
    /// that has not ended (the asking side withdraws one first).
    fn admit_start_over(&self, operation: OperationId) -> Result<(), Error> {
        self.require_sync_available()?;
        if !records(&self.db)?.is_empty() {
            return Err(Error::RecoveryRequired);
        }
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?)",
            params![operation.as_bytes().as_slice(), operation.as_bytes().as_slice()],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::OperationIdConflict);
        }
        pairing::require_unpaired(&self.db)?;
        // No bootstrap or registration goes on, as for a join by approval.
        approval::eligible(&self.db)?;
        if self.unlockable_enrollment(self.token)?.is_some()
            || self.current_pairing(self.token)?.is_some()
            || self
                .current_approval(self.token)?
                .is_some_and(|approval| !approval.ended())
        {
            return Err(Error::RecoveryRequired);
        }
        Ok(())
    }

    /// Writes the record of a new request before it is sent.
    pub fn stage_start_over(
        &mut self,
        token: MountToken,
        operation: OperationId,
        device: &DevicePublicKey,
        name: &str,
        platform: &str,
    ) -> Result<StartOver, Error> {
        self.ready(token)?;
        if !labels_valid(name, platform) {
            return Err(Error::InvalidData);
        }
        self.admit_start_over(operation)?;
        let record = StartOver {
            operation,
            stage: Stage::Staged,
            device: device.clone(),
            name: name.into(),
            platform: platform.into(),
            sent: 0,
            execute_after_ms: None,
            join_request_id: None,
            adopted: false,
        };
        let security = token.security;
        self.commit_lifecycle(|db| write(db, &record, security))?;
        Ok(record)
    }

    /// Takes in the account's pending request that names this device's key,
    /// as waiting; nothing is sent for it.
    #[allow(clippy::too_many_arguments)]
    pub fn adopt_start_over(
        &mut self,
        token: MountToken,
        operation: OperationId,
        device: &DevicePublicKey,
        name: &str,
        platform: &str,
        execute_after_ms: i64,
        join_request_id: &str,
    ) -> Result<StartOver, Error> {
        self.ready(token)?;
        if !labels_valid(name, platform) {
            return Err(Error::InvalidData);
        }
        self.admit_start_over(operation)?;
        let record = StartOver {
            operation,
            stage: Stage::Pending,
            device: device.clone(),
            name: name.into(),
            platform: platform.into(),
            sent: 0,
            execute_after_ms: Some(execute_after_ms),
            join_request_id: Some(join_request_id.into()),
            adopted: true,
        };
        let security = token.security;
        self.commit_lifecycle_checked(
            |db| write(db, &record, security),
            |db| records(db).map(|_| ()),
        )?;
        Ok(record)
    }

    /// Records a send of the staged request before the host is asked to
    /// send it.
    pub fn issue_start_over_put(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<PutAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let mut record = self.start_over_held(operation)?;
        if record.stage != Stage::Staged {
            return Err(Error::RecoveryRequired);
        }
        record.sent = record.sent.checked_add(1).ok_or(Error::Exhausted)?;
        let security = token.security;
        self.commit_lifecycle(|db| write(db, &record, security))?;
        Ok(PutAttempt {
            mount: token,
            operation,
            sent: record.sent,
            device: record.device,
            name: record.name,
            platform: record.platform,
        })
    }

    /// The service answered a send, or a read, with a waiting request: its
    /// date and its join row are recorded. A record that is waiting already
    /// takes a new date only for the same join row.
    pub fn record_start_over_pending(
        &mut self,
        token: MountToken,
        operation: OperationId,
        execute_after_ms: i64,
        join_request_id: &str,
    ) -> Result<StartOver, Error> {
        self.ready(token)?;
        if join_request_id.is_empty()
            || join_request_id.len() > LABEL_LIMIT
            || join_request_id.contains('\0')
        {
            return Err(Error::InvalidData);
        }
        let mut record = self.start_over_held(operation)?;
        match (&record.stage, &record.join_request_id) {
            (Stage::Staged, _) if record.sent >= 1 => {}
            (Stage::Pending, Some(join)) if join == join_request_id => {}
            _ => return Err(Error::InvalidData),
        }
        if record.stage == Stage::Pending && record.execute_after_ms == Some(execute_after_ms) {
            return Ok(record);
        }
        record.stage = Stage::Pending;
        record.execute_after_ms = Some(execute_after_ms);
        record.join_request_id = Some(join_request_id.into());
        let security = token.security;
        self.commit_lifecycle(|db| write(db, &record, security))?;
        Ok(record)
    }

    /// Ends the record of the request of `operation`: the request ended, or
    /// a send of it that alone went out was refused.
    pub fn end_start_over(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<(), Error> {
        self.ready(token)?;
        self.start_over_held(operation)?;
        self.commit_lifecycle(|db| delete(db, operation))
    }

    /// Ends a send that was refused: the record goes only when this send was
    /// the request's first, so that no earlier send can have made it.
    /// `true` when it went.
    pub fn refuse_start_over_put(&mut self, attempt: PutAttempt) -> Result<bool, Error> {
        self.ready(attempt.mount)?;
        let record = self.start_over_held(attempt.operation)?;
        if record.stage != Stage::Staged || record.sent != attempt.sent {
            return Err(Error::StaleSession);
        }
        if !attempt.first() {
            return Ok(false);
        }
        self.commit_lifecycle(|db| delete(db, attempt.operation))?;
        Ok(true)
    }

    /// Another device approved the request: the record is handed over, in
    /// one lifecycle commit, to the journal of a join by approval of the
    /// request's join row (`approval_operation`), for the device key that
    /// the request named.
    pub fn approve_start_over(
        &mut self,
        token: MountToken,
        operation: OperationId,
        approval_operation: OperationId,
    ) -> Result<approval::Approval, Error> {
        self.ready(token)?;
        self.require_sync_available()?;
        let record = self.start_over_held(operation)?;
        let (Stage::Pending, Some(join)) = (record.stage, record.join_request_id.clone()) else {
            return Err(Error::RecoveryRequired);
        };
        let security = token.security;
        let mut staged = None;
        self.retire_approval_permissions()?;
        self.commit_lifecycle(|db| {
            delete(db, operation)?;
            staged = Some(approval::stage_start_over(
                db,
                security,
                approval_operation,
                &record.device,
                &record.name,
                &record.platform,
                &join,
            )?);
            Ok(())
        })?;
        staged.ok_or(Error::InvalidData)
    }
}
