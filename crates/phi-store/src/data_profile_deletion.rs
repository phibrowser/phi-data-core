//! Durable physical deletion and exact native-incarnation recovery.
//! A native host must fence the exact physical incarnation and persist receipts.
use super::*;
pub use phi_core::sync::profile_deletion::NativeResult;
use std::{collections::BTreeMap, sync::Arc};

const MAGIC: &[u8] = b"phi-local-profile-delete-v1\0";
const MAPPED_MAGIC: &[u8] = b"phi-local-profile-delete-v2\0";
const REMOTE_MAGIC: &[u8] = b"phi-remote-profile-delete-v4\0";
const CASCADE_MAGIC: &[u8] = b"phi-profile-pin-cascade-v5\0";
const SPACE_MAGIC: &[u8] = b"phi-profile-space-cascade-v6\0";
#[path = "data_profile_absence.rs"]
mod absence;
#[path = "data_profile_pin_cascade.rs"]
mod cascade;
#[path = "data_profile_incarnation.rs"]
mod incarnation;
#[path = "data_profile_deletion_sync.rs"]
mod mapped;
#[path = "data_profile_remote_deletion.rs"]
pub mod remote;
#[path = "data_profile_remote_policy.rs"]
mod remote_policy;
#[path = "data_profile_account_removal.rs"]
pub mod removal;
#[path = "data_profile_replacement.rs"]
mod replacement;
pub(in crate::data) use replacement::validate_native_identity as validate_rename_identity;
pub(in crate::data) use replacement::{allows_local_creation, allows_native_creation};
#[path = "data_profile_space_cascade.rs"]
pub(in crate::data) mod space_cascade;
#[path = "data_profile_user_deletion.rs"]
pub mod user;
pub(in crate::data) use incarnation::recreate;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Stage {
    Prepared = 1,
    Unknown = 2,
    Completed = 3,
    Refused = 4,
    Cancelled = 5,
    Deferred = 6,
    Protected = 7,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub store: StoreId,
    pub operation: OperationId,
    pub local: LocalProfileId,
    pub guid: String,
    /// Opaque stable native identity, not a directory basename or display name.
    pub incarnation: [u8; 32],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub request: Request,
    pub stage: Stage,
    pub completed_revision: Option<i64>,
    pub completed_sequence: Option<i64>,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeBlockers {
    pub importing: bool,
    pub running_agent: bool,
    pub persistent_agent: bool,
}
pub enum Observation {
    Present {
        local: LocalProfileId,
        incarnation: [u8; 32],
        blockers: NativeBlockers,
    },
    /// Fresh proof that this exact model's physical incarnation is gone. The
    /// host must fence queued work against that incarnation; failed enumeration
    /// or absence of a cached basename is not this observation.
    Absent {
        local: LocalProfileId,
        guid: String,
        incarnation: [u8; 32],
    },
    Unavailable,
}
#[derive(Clone, Debug)]
struct Owner {
    mount: MountToken,
    operation: OperationId,
    nonce: Arc<()>,
    deadline: u64,
}
#[cfg(test)]
impl Owner {
    fn a23_probe(mount: MountToken) -> Self {
        Self {
            mount,
            operation: OperationId::from_bytes([0xA2; 16]),
            nonce: Arc::new(()),
            deadline: 0,
        }
    }
}
#[derive(Debug)]
pub struct ReviewAttempt {
    owner: Owner,
    local: LocalProfileId,
    guid: String,
    revision: i64,
    mapping: Option<Mapping>,
    cascade: Option<[u8; 32]>,
    spaces: Option<space_cascade::Manifest>,
}
impl ReviewAttempt {
    pub fn local(&self) -> &LocalProfileId {
        &self.local
    }
    pub fn guid(&self) -> &str {
        &self.guid
    }
}
#[derive(Debug)]
pub struct CheckAttempt {
    owner: Owner,
    request: Request,
}
#[cfg(test)]
impl CheckAttempt {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            owner: Owner::a23_probe(mount),
            request: Request {
                store: StoreId::from_bytes([0xA2; 16]),
                operation: OperationId::from_bytes([0xA2; 16]),
                local: LocalProfileId::new("Default".into()).unwrap(),
                guid: "a23".into(),
                incarnation: [0xA2; 32],
            },
        }
    }
}
impl CheckAttempt {
    pub fn request(&self) -> &Request {
        &self.request
    }
}
#[derive(Debug)]
pub struct NativeAttempt {
    owner: Owner,
    request: Request,
    lookup: bool,
}
impl NativeAttempt {
    pub fn request(&self) -> &Request {
        &self.request
    }
    pub fn is_lookup(&self) -> bool {
        self.lookup
    }
}
#[derive(Debug)]
pub enum Work {
    Observe(CheckAttempt),
    Lookup(NativeAttempt),
    Done(Operation),
}
#[derive(Debug)]
pub enum Start {
    Review(ReviewAttempt),
    /// Exact retained operation/receipt. Retrying a request cannot begin a new
    /// deletion, even if its old physical basename is later reused.
    Existing(Operation),
}
#[derive(Default)]
pub(super) struct Session {
    nonces: BTreeMap<OperationId, Arc<()>>,
    clock: Option<u64>,
}

#[derive(Clone)]
struct Evidence {
    store: [u8; 16],
    operation: [u8; 16],
    local: String,
    guid: String,
    incarnation: [u8; 32],
    reservation_revision: i64,
    completed_revision: Option<i64>,
    completed_sequence: Option<i64>,
    mapping: Option<Mapping>,
    successor: Option<incarnation::Successor>,
    remote: Option<remote::Evidence>,
    cascade: Option<[u8; 32]>,
    spaces: Option<space_cascade::Manifest>,
    absence: Option<absence::Origin>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Mapping {
    remote: phi_core::ids::ProfileUuid,
    revision: i64,
    provenance: i64,
    model_sync: Option<String>,
}
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let bytes = input
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *input = &input[N..];
    Ok(bytes)
}
fn text_field(input: &mut &[u8]) -> Result<String, Error> {
    let len = usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
    let result = String::from_utf8(input.get(..len).ok_or(Error::InvalidData)?.to_vec())
        .map_err(|_| Error::InvalidData)?;
    *input = &input[len..];
    Ok(result)
}
fn optional_i64(input: &mut &[u8]) -> Result<Option<i64>, Error> {
    match take::<1>(input)?[0] {
        0 => Ok(None),
        1 => Ok(Some(i64::from_be_bytes(take(input)?))),
        _ => Err(Error::InvalidData),
    }
}
impl Evidence {
    fn decode(body: &[u8]) -> Result<Self, Error> {
        if let Some(input) = body.strip_prefix(absence::MAGIC) {
            return absence::decode(input);
        }
        // v6 may wrap one canonical v5 pin wrapper, never another v6.
        if let Some(mut input) = body.strip_prefix(SPACE_MAGIC) {
            let size = usize::try_from(u64::from_be_bytes(take(&mut input)?))
                .map_err(|_| Error::InvalidData)?;
            let base = input.get(..size).ok_or(Error::InvalidData)?;
            if base.starts_with(SPACE_MAGIC) || base.starts_with(absence::MAGIC) {
                return Err(Error::InvalidData);
            }
            let mut result = Self::decode(base)?;
            input = &input[size..];
            result.spaces = Some(space_cascade::Manifest::decode(&mut input)?);
            if !input.is_empty() {
                return Err(Error::InvalidData);
            }
            return Ok(result);
        }
        // One wrapper only; never recursively admit unbounded nested bodies.
        if let Some(mut input) = body.strip_prefix(CASCADE_MAGIC) {
            let size = usize::try_from(u64::from_be_bytes(take(&mut input)?))
                .map_err(|_| Error::InvalidData)?;
            let base = input.get(..size).ok_or(Error::InvalidData)?;
            if base.starts_with(CASCADE_MAGIC)
                || base.starts_with(SPACE_MAGIC)
                || base.starts_with(absence::MAGIC)
            {
                return Err(Error::InvalidData);
            }
            let mut result = Self::decode(base)?;
            input = &input[size..];
            result.cascade = Some(take(&mut input)?);
            if !input.is_empty() {
                return Err(Error::InvalidData);
            }
            return Ok(result);
        }
        let remote = body.starts_with(REMOTE_MAGIC);
        let successor = body.starts_with(incarnation::MAGIC);
        let mapped = remote || successor || body.starts_with(MAPPED_MAGIC);
        let mut input = body
            .strip_prefix(if remote {
                REMOTE_MAGIC
            } else if successor {
                incarnation::MAGIC
            } else if mapped {
                MAPPED_MAGIC
            } else {
                MAGIC
            })
            .ok_or(Error::InvalidData)?;
        let mut result = Self {
            store: take(&mut input)?,
            operation: take(&mut input)?,
            local: text_field(&mut input)?,
            guid: text_field(&mut input)?,
            incarnation: take(&mut input)?,
            reservation_revision: i64::from_be_bytes(take(&mut input)?),
            completed_revision: optional_i64(&mut input)?,
            completed_sequence: optional_i64(&mut input)?,
            mapping: None,
            successor: None,
            remote: None,
            cascade: None,
            spaces: None,
            absence: None,
        };
        if mapped {
            result.mapping = Some(Mapping {
                remote: phi_core::ids::ProfileUuid::new(text_field(&mut input)?)
                    .map_err(|_| Error::InvalidData)?,
                revision: i64::from_be_bytes(take(&mut input)?),
                provenance: i64::from_be_bytes(take(&mut input)?),
                model_sync: match take::<1>(&mut input)?[0] {
                    0 => None,
                    1 => Some(text_field(&mut input)?),
                    _ => return Err(Error::InvalidData),
                },
            });
        }
        if remote {
            result.remote = Some(remote::Evidence::decode(&mut input)?);
            match take::<1>(&mut input)?[0] {
                0 => {}
                1 => result.successor = Some(incarnation::Successor::decode(&mut input)?),
                _ => return Err(Error::InvalidData),
            }
        } else if successor {
            result.successor = Some(incarnation::Successor::decode(&mut input)?);
        }
        if !input.is_empty() {
            return Err(Error::InvalidData);
        }
        Ok(result)
    }
}
struct Record {
    e: Evidence,
    stage: Stage,
    mount: i64,
    security: i64,
    epoch: i64,
}
impl Record {
    fn public(&self) -> Result<Operation, Error> {
        Ok(Operation {
            request: Request {
                store: StoreId::from_bytes(self.e.store),
                operation: OperationId::from_bytes(self.e.operation),
                local: LocalProfileId::new(self.e.local.clone()).map_err(|_| Error::InvalidData)?,
                guid: self.e.guid.clone(),
                incarnation: self.e.incarnation,
            },
            stage: self.stage,
            completed_revision: self.e.completed_revision,
            completed_sequence: self.e.completed_sequence,
        })
    }
    fn evidence(&self) -> Result<Vec<u8>, Error> {
        let mut out = if self.e.remote.is_some() {
            REMOTE_MAGIC
        } else if self.e.successor.is_some() {
            incarnation::MAGIC
        } else if self.e.mapping.is_some() {
            MAPPED_MAGIC
        } else {
            MAGIC
        }
        .to_vec();
        out.extend(self.e.store);
        out.extend(self.e.operation);
        for value in [&self.e.local, &self.e.guid] {
            out.extend((value.len() as u64).to_be_bytes());
            out.extend(value.as_bytes());
        }
        out.extend(self.e.incarnation);
        out.extend(self.e.reservation_revision.to_be_bytes());
        for value in [self.e.completed_revision, self.e.completed_sequence] {
            out.push(u8::from(value.is_some()));
            if let Some(value) = value {
                out.extend(value.to_be_bytes());
            }
        }
        if let Some(m) = &self.e.mapping {
            out.extend((m.remote.as_bytes().len() as u64).to_be_bytes());
            out.extend(m.remote.as_bytes());
            out.extend(m.revision.to_be_bytes());
            out.extend(m.provenance.to_be_bytes());
            out.push(u8::from(m.model_sync.is_some()));
            if let Some(value) = &m.model_sync {
                out.extend((value.len() as u64).to_be_bytes());
                out.extend(value.as_bytes());
            }
        }
        if let Some(remote) = &self.e.remote {
            remote.encode(&mut out);
            out.push(u8::from(self.e.successor.is_some()));
        }
        if let Some(successor) = &self.e.successor {
            successor.encode(&mut out);
        }
        if let Some(fingerprint) = self.e.cascade {
            let mut wrapped = CASCADE_MAGIC.to_vec();
            wrapped.extend((out.len() as u64).to_be_bytes());
            wrapped.extend(out);
            wrapped.extend(fingerprint);
            out = wrapped;
        }
        if let Some(spaces) = &self.e.spaces {
            let mut wrapped = SPACE_MAGIC.to_vec();
            wrapped.extend((out.len() as u64).to_be_bytes());
            wrapped.extend(out);
            spaces.encode(&mut wrapped);
            out = wrapped;
        }
        if let Some(origin) = self.e.absence {
            out = absence::encode(&out, origin);
        }
        Ok(out)
    }
    fn response(&self) -> Option<Vec<u8>> {
        match self.stage {
            Stage::Completed if self.e.absence.is_some() => Some(vec![5]),
            Stage::Completed => Some(vec![1]),
            Stage::Refused => Some(vec![0]),
            Stage::Cancelled => Some(vec![2]),
            Stage::Deferred => Some(vec![3]),
            Stage::Protected => Some(vec![4]),
            _ => None,
        }
    }
    fn digest(&self, body: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(MAGIC);
        for v in [self.stage as i64, self.mount, self.security, self.epoch] {
            h.update(v.to_be_bytes());
        }
        h.update((body.len() as u64).to_be_bytes());
        h.update(body);
        h.finalize().into()
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        let body = self.evidence()?;
        if body.len() > wire::MAX_MESSAGE_BYTES / 64 {
            return Err(Error::InvalidData);
        }
        let digest = self.digest(&body);
        let response = self.response();
        let attempt = absence::attempts(self);
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,13,1,?,?,?,?,?,?,?,?,?) ON CONFLICT(operation_uuid) DO UPDATE SET stage=excluded.stage,evidence=excluded.evidence,decision_digest=excluded.decision_digest,attempt_count=excluded.attempt_count,outcome=excluded.outcome",params![self.e.operation.as_slice(),self.stage as i64,self.epoch,self.security,self.e.local.as_bytes(),self.e.reservation_revision,body,digest.as_slice(),attempt,response.as_ref().map(|_|self.stage as i64)])?;
        db.execute("INSERT INTO host_effects(effect_uuid,operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,stage,request,reconciliation_policy,attempt_count,response) VALUES(?,?,4,1,?,?,?,?,?,?,1,?,?) ON CONFLICT(effect_uuid) DO UPDATE SET mount_generation=excluded.mount_generation,stage=excluded.stage,request=excluded.request,attempt_count=excluded.attempt_count,response=excluded.response",params![self.e.operation.as_slice(),self.e.operation.as_slice(),self.e.local.as_bytes(),self.mount,self.security,self.epoch,self.stage as i64,body,attempt,response])?;
        Ok(())
    }
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Record>, Error> {
    let mut q=db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = q.query([operation.as_bytes().as_slice()])?;
    let Some(r) = rows.next()? else {
        return Ok(None);
    };
    if r.get::<_, i64>(0)? != 13 {
        return Err(Error::OperationIdConflict);
    }
    // The SQL container format stays at 1. Its canonical evidence carries the
    // versioned body; v1 unmapped histories remain valid byte-for-byte.
    if r.get::<_, i64>(1)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let stage = match r.get::<_, i64>(2)? {
        1 => Stage::Prepared,
        2 => Stage::Unknown,
        3 => Stage::Completed,
        4 => Stage::Refused,
        5 => Stage::Cancelled,
        6 => Stage::Deferred,
        7 => Stage::Protected,
        _ => return Err(Error::UnsupportedState),
    };
    let body: Vec<u8> = r.get(10)?;
    if body.len() > wire::MAX_MESSAGE_BYTES / 64 {
        return Err(Error::InvalidData);
    }
    let e = Evidence::decode(&body)?;
    let mut h=db.prepare("SELECT operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,scope_generation,stage,request,reconciliation_policy,attempt_count,response FROM host_effects WHERE effect_uuid=?")?;
    let mut hs = h.query([operation.as_bytes().as_slice()])?;
    let hr = hs.next()?.ok_or(Error::InvalidData)?;
    let record = Record {
        e,
        stage,
        mount: hr.get(4)?,
        security: r.get(4)?,
        epoch: r.get(3)?,
    };
    record.public()?;
    let response = record.response();
    let attempt = absence::attempts(&record);
    let (revision, sequence) = header(db)?;
    if record.e.operation != *operation.as_bytes()
        || record.e.guid.is_empty()
        || record.e.mapping.as_ref().is_some_and(|m| {
            m.revision < 0
                || m.revision >= record.e.reservation_revision
                || !(0..=2).contains(&m.provenance)
                || m.model_sync.as_ref().is_some_and(String::is_empty)
        })
        || (record.e.local == "Default"
            && !(record.e.remote.is_some() && record.stage == Stage::Protected))
        || record.evidence()? != body
        || r.get::<_, Vec<u8>>(11)? != record.digest(&body)
        || r.get::<_, Vec<u8>>(5)? != record.e.local.as_bytes()
        || r.get::<_, i64>(6)? != record.e.reservation_revision
        || r.get::<_, Option<String>>(7)?.is_some()
        || r.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || r.get::<_, Option<String>>(9)?.is_some()
        || r.get::<_, i64>(12)? != attempt
        || r.get::<_, Option<i64>>(13)? != response.as_ref().map(|_| stage as i64)
        || hr.get::<_, Vec<u8>>(0)? != operation.as_bytes()
        || hr.get::<_, i64>(1)? != 4
        || hr.get::<_, i64>(2)? != 1
        || hr.get::<_, Vec<u8>>(3)? != record.e.local.as_bytes()
        || hr.get::<_, i64>(5)? != record.security
        || hr.get::<_, i64>(6)? != record.epoch
        || hr.get::<_, Option<i64>>(7)?.is_some()
        || hr.get::<_, Option<i64>>(8)?.is_some()
        || hr.get::<_, i64>(9)? != stage as i64
        || hr.get::<_, Vec<u8>>(10)? != body
        || hr.get::<_, i64>(11)? != 1
        || hr.get::<_, i64>(12)? != attempt
        || hr.get::<_, Option<Vec<u8>>>(13)? != response
        || record.e.reservation_revision < 1
        || record.e.reservation_revision > revision
        || (response.is_some() != record.e.completed_revision.is_some())
        || (record.e.completed_revision.is_some() != record.e.completed_sequence.is_some())
        || record.e.completed_revision.is_some_and(|v| {
            v > revision
                || if matches!(record.stage, Stage::Deferred | Stage::Protected)
                    || absence::immediate(&record)
                {
                    v != record.e.reservation_revision
                } else {
                    v <= record.e.reservation_revision
                }
        })
        || record
            .e
            .completed_sequence
            .is_some_and(|v| v < 1 || v > sequence)
    {
        return Err(Error::InvalidData);
    }
    remote::validate_record(&record)?;
    absence::validate(&record)?;
    if let Some(spaces) = &record.e.spaces
        && (matches!(record.stage, Stage::Deferred | Stage::Protected)
            || spaces
                .children
                .iter()
                .any(|c| c.completed_revision >= record.e.reservation_revision))
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(record))
}
fn unused_operation(db: &Connection, operation: OperationId) -> Result<(), Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1)",[operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    Ok(())
}
fn require_initial_history(db: &Connection) -> Result<(), Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE (kind IN (11,12) AND stage=1) OR (kind=7 AND outcome IS NULL))",[],|r|r.get::<_,bool>(0))? {return Err(Error::RecoveryRequired)}
    Ok(())
}
fn check_row(db: &Connection, r: &Record) -> Result<(), Error> {
    if cascade::capture(db, &r.e.local)? != (r.e.cascade, r.e.spaces.clone()) {
        return Err(Error::StaleSession);
    }
    if mapped::binding(db, &r.e.local)? != r.e.mapping {
        return Err(Error::StaleSession);
    }
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND guid=? AND revision=? AND availability=1)",params![r.e.local,r.e.guid,r.e.reservation_revision],|r|r.get::<_,bool>(0))? {return Err(Error::StaleSession)}
    Ok(())
}
pub(super) fn require_cleanup(db: &Connection) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=13 AND stage IN (1,2))",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::CleanupPendingNativeEffects);
    }
    Ok(())
}
/// Retained names remain reserved. A creation owner may waive its own collision
/// check only after proving a later, distinct physical incarnation; callers
/// without that proof must keep the reservation.
pub(super) fn reserved_local_ids(db: &Connection) -> Result<Vec<String>, Error> {
    let mut q =
        db.prepare("SELECT target_identity FROM lifecycle_journals WHERE kind=13 AND stage=3")?;
    q.query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|r| String::from_utf8(r?).map_err(|_| Error::InvalidData))
        .collect()
}
pub(super) struct Disposition {
    pub local: String,
    pub completed: bool,
    pub remote: bool,
    pub revision: i64,
}
pub(super) fn disposition(db: &Connection, remote: &[u8]) -> Result<Option<Disposition>, Error> {
    Ok(dispositions(db)?.remove(remote))
}
pub(super) fn dispositions(db: &Connection) -> Result<BTreeMap<Vec<u8>, Disposition>, Error> {
    let mut found = BTreeMap::new();
    let Some(state) = sync::read_state(db)?.filter(|s| s.enrollment_token.is_some()) else {
        return Ok(found);
    };
    if retirement::covered(db, state.enrollment_epoch)? {
        return Ok(found);
    }
    for r in mapped::records(db)? {
        if let Some(m) = r.e.mapping
            && r.e.successor.is_none()
            && r.epoch == state.enrollment_epoch
            && found
                .insert(
                    m.remote.as_bytes().to_vec(),
                    Disposition {
                        local: r.e.local,
                        completed: r.stage == Stage::Completed,
                        remote: r.e.remote.is_some(),
                        revision: r.e.completed_revision.unwrap_or(r.e.reservation_revision),
                    },
                )
                .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    // A Profile taken out of the account is a completed local deletion of
    // its account Profile (`removal`).
    for (remote, disposition) in removal::dispositions(db)? {
        if found.insert(remote, disposition).is_some() {
            return Err(Error::InvalidData);
        }
    }
    Ok(found)
}
pub(super) type HistoricalMapping = (Vec<u8>, i64, i64, String);
pub(super) fn historical_mapping(
    db: &Connection,
    local: &str,
    guid: &str,
) -> Result<Option<HistoricalMapping>, Error> {
    for r in mapped::records(db)? {
        if r.e.local == local
            && r.e.guid == guid
            && mapped::current_epoch(db, &r)?
            && let Some(m) = r.e.mapping
        {
            return Ok(Some((
                m.remote.as_bytes().to_vec(),
                m.revision,
                m.provenance,
                r.e.guid,
            )));
        }
    }
    Ok(None)
}
pub(super) fn historical_pairing(
    db: &Connection,
    local: &LocalProfileId,
    remote: &phi_core::ids::ProfileUuid,
    revision: i64,
    minted: bool,
) -> Result<bool, Error> {
    for r in mapped::records(db)? {
        if r.e.local == local.as_str()
            && r.e.reservation_revision > revision
            && mapped::current_epoch(db, &r)?
            && r.e.mapping.as_ref().is_some_and(|m| {
                &m.remote == remote
                    && if minted {
                        m.revision == revision && m.provenance == 2
                    } else {
                        m.revision <= revision
                    }
            })
        {
            return Ok(true);
        }
    }
    // A mapping that the user's removal from the account ended (ABI 1.71).
    let epoch = sync::read_state(db)?.map(|s| s.enrollment_epoch);
    Ok(removal::removed(db)?.iter().any(|r| {
        Some(r.epoch) == epoch
            && r.local == local.as_str()
            && r.at > revision
            && &r.remote == remote
            && if minted {
                r.revision == revision && r.provenance == 2
            } else {
                r.revision <= revision
            }
    }))
}
pub(super) fn historical_local(db: &Connection, local: &str, guid: &str) -> Result<bool, Error> {
    Ok(mapped::records(db)?
        .iter()
        .any(|r| r.e.local == local && r.e.guid == guid))
}
pub(super) fn historical_local_after(
    db: &Connection,
    local: &str,
    guid: &str,
    revision: i64,
) -> Result<bool, Error> {
    Ok(mapped::records(db)?
        .iter()
        .any(|r| r.e.local == local && r.e.guid == guid && r.e.reservation_revision > revision))
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let store: Vec<u8> = db.query_row("SELECT store_uuid FROM store_meta", [], |r| r.get(0))?;
    let mut q = db.prepare(
        "SELECT operation_uuid FROM lifecycle_journals WHERE kind=13 ORDER BY operation_uuid",
    )?;
    let ids = q
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut locals = std::collections::BTreeSet::new();
    for id in &ids {
        let op = OperationId::from_bytes(id.clone().try_into().map_err(|_| Error::InvalidData)?);
        let r = read(db, op)?.ok_or(Error::InvalidData)?;
        if r.e.store.as_slice() != store || r.security > security {
            return Err(Error::InvalidData);
        }
        replacement::validate_native_identity(db, &r.e.local, &r.e.guid, r.e.incarnation)?;
        if matches!(r.stage, Stage::Prepared | Stage::Unknown) {
            if !locals.insert(r.e.local.clone()) {
                return Err(Error::InvalidData);
            }
            check_row(db, &r)?;
        } else if r.stage == Stage::Completed {
            replacement::validate_model(db, &r)?;
        }
        incarnation::validate(db, &r)?;
        if r.stage == Stage::Completed {
            space_cascade::validate_completed(db, &r)?;
        }
        remote::validate_history(db, &r)?;
        if r.stage == Stage::Completed
            && r.e.successor.is_none()
            && let Some(m) = &r.e.mapping
            && mapped::current_epoch(db, &r)?
            && db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?2) OR EXISTS(SELECT 1 FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.local_id=?1 AND p.guid=?3) OR NOT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=6 AND identity=?2)",params![r.e.local,m.remote.as_bytes(),r.e.guid],|r|r.get::<_,bool>(0))? {
            return Err(Error::InvalidData)
        }
    }
    let count: i64 = db.query_row("SELECT COUNT(*) FROM host_effects WHERE kind=4", [], |r| {
        r.get(0)
    })?;
    if count != ids.len() as i64 {
        return Err(Error::InvalidData);
    }
    removal::validate(db, security)?;
    dispositions(db)?;
    Ok(())
}
impl Store<'_, '_> {
    fn deletion_time(&mut self, now: u64) -> Result<(), Error> {
        if self
            .profile_deletion_session
            .clock
            .is_some_and(|old| now < old)
        {
            return Err(Error::InvalidData);
        }
        now.checked_add(120000).ok_or(Error::Exhausted)?;
        self.profile_deletion_session.clock = Some(now);
        Ok(())
    }
    fn deletion_owner(&mut self, operation: OperationId, now: u64) -> Result<Owner, Error> {
        self.deletion_time(now)?;
        let nonce = Arc::new(());
        self.profile_deletion_session
            .nonces
            .insert(operation, nonce.clone());
        Ok(Owner {
            mount: self.token,
            operation,
            nonce,
            deadline: now + 120000,
        })
    }
    fn consume_deletion_owner(&mut self, owner: &Owner, now: u64) -> Result<(), Error> {
        self.ready(owner.mount)?;
        if self
            .profile_deletion_session
            .nonces
            .get(&owner.operation)
            .is_none_or(|n| !Arc::ptr_eq(n, &owner.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.deletion_time(now)?;
        self.profile_deletion_session
            .nonces
            .remove(&owner.operation);
        if now >= owner.deadline {
            return Err(Error::StaleSession);
        }
        Ok(())
    }
    pub fn request_local_profile_deletion(
        &mut self,
        token: MountToken,
        operation: OperationId,
        local: &LocalProfileId,
        now: u64,
    ) -> Result<Start, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        if let Some(r) = read(&self.db, operation)? {
            let previous = r.public()?;
            if r.e.remote.is_some()
                || previous.request.store != token.store
                || previous.request.local != *local
            {
                return Err(Error::OperationIdConflict);
            }
            return Ok(Start::Existing(previous));
        }
        self.begin_local_profile_deletion(token, operation, local, now)
            .map(Start::Review)
    }
    pub(in crate::data) fn begin_local_profile_deletion(
        &mut self,
        token: MountToken,
        operation: OperationId,
        local: &LocalProfileId,
        now: u64,
    ) -> Result<ReviewAttempt, Error> {
        self.ready(token)?;
        self.require_sync_available()?;
        if phi_core::text::content_equal(local.as_str(), "Default") {
            return Err(Error::RecoveryRequired);
        }
        unused_operation(&self.db, operation)?;
        require_initial_history(&self.db)?;
        let cascade = cascade::capture(&self.db, local.as_str())?;
        let mapping = mapped::binding(&self.db, local.as_str())?;
        if mapping.is_some()
            && sync::read_state(&self.db)?.is_none_or(|s| s.enrollment_token.is_none())
        {
            return Err(Error::RecoveryRequired);
        }
        let (guid, revision): (String, i64) = self
            .db
            .query_row(
                "SELECT guid,revision FROM profiles WHERE local_id=? AND availability=0",
                [local.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(Error::RecoveryRequired)?;
        let owner = self.deletion_owner(operation, now)?;
        Ok(ReviewAttempt {
            owner,
            local: local.clone(),
            guid,
            revision,
            mapping,
            cascade: cascade.0,
            spaces: cascade.1,
        })
    }
    fn deletion_observation(
        local: &LocalProfileId,
        observation: Observation,
    ) -> Result<[u8; 32], Error> {
        match observation {
            Observation::Present {
                local: observed,
                incarnation,
                blockers,
            } if observed == *local
                && !blockers.importing
                && !blockers.running_agent
                && !blockers.persistent_agent =>
            {
                Ok(incarnation)
            }
            _ => Err(Error::RecoveryRequired),
        }
    }
    pub fn finish_profile_deletion_review(
        &mut self,
        a: ReviewAttempt,
        observation: Observation,
        now: u64,
    ) -> Result<Operation, Error> {
        if a.mapping.is_some() && matches!(observation, Observation::Absent { .. }) {
            return Err(Error::InvalidData);
        }
        self.finish_profile_deletion_review_at(a, observation, now, 0)
    }
    pub fn finish_profile_deletion_review_at(
        &mut self,
        a: ReviewAttempt,
        observation: Observation,
        now: u64,
        wall_ms: i64,
    ) -> Result<Operation, Error> {
        self.consume_deletion_owner(&a.owner, now)?;
        self.require_sync_available()?;
        if wall_ms < 0 {
            return Err(Error::InvalidData);
        }
        let (incarnation, absent) = match observation {
            Observation::Absent {
                local,
                guid,
                incarnation,
            } if local == a.local && guid == a.guid => (incarnation, true),
            other => (Self::deletion_observation(&a.local, other)?, false),
        };
        replacement::validate_native_identity(&self.db, a.local.as_str(), &a.guid, incarnation)?;
        if cascade::capture(&self.db, a.local.as_str())? != (a.cascade, a.spaces.clone()) {
            return Err(Error::StaleSession);
        }
        if mapped::binding(&self.db, a.local.as_str())? != a.mapping {
            return Err(Error::StaleSession);
        }
        let mut r = Record {
            e: Evidence {
                store: *self.token.store.as_bytes(),
                operation: *a.owner.operation.as_bytes(),
                local: a.local.as_str().to_owned(),
                guid: a.guid.clone(),
                incarnation,
                reservation_revision: header(&self.db)?.0.checked_add(1).ok_or(Error::Exhausted)?,
                completed_revision: None,
                completed_sequence: None,
                mapping: a.mapping,
                successor: None,
                remote: None,
                cascade: a.cascade,
                spaces: a.spaces,
                absence: absent.then_some(absence::Origin::Initial),
            },
            stage: Stage::Prepared,
            mount: self.token.generation,
            security: self.token.security,
            epoch: sync::read_state(&self.db)?.map_or(0, |s| s.enrollment_epoch),
        };
        self.withdraw_deleting_profile(&a.local)?;
        if absent {
            r.stage = Stage::Completed;
            self.complete_profile_deletion_record(&mut r, wall_ms, Some(a.revision))?;
            return r.public();
        }
        self.commit_lifecycle(|db| {
            unused_operation(db,a.owner.operation)?;
            require_initial_history(db)?;
            if db.execute("UPDATE profiles SET availability=1,revision=? WHERE local_id=? AND guid=? AND revision=? AND availability=0",params![r.e.reservation_revision,a.local.as_str(),a.guid,a.revision])?!=1 {return Err(Error::StaleSession)}
            r.write(db)
        })?;
        r.public()
    }
    pub fn issue_profile_deletion(
        &mut self,
        token: MountToken,
        operation: OperationId,
        now: u64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| store.issue_profile_deletion_step(token, operation, now))
    }
    fn issue_profile_deletion_step(
        &mut self,
        token: MountToken,
        operation: OperationId,
        now: u64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        let op = r.public()?;
        if !matches!(r.stage, Stage::Prepared | Stage::Unknown) {
            return Ok(Work::Done(op));
        }
        check_row(&self.db, &r)?;
        let owner = self.deletion_owner(operation, now)?;
        if r.stage == Stage::Unknown {
            Ok(Work::Lookup(NativeAttempt {
                owner,
                request: op.request,
                lookup: true,
            }))
        } else {
            Ok(Work::Observe(CheckAttempt {
                owner,
                request: op.request,
            }))
        }
    }
    pub fn finish_profile_deletion_check(
        &mut self,
        a: CheckAttempt,
        observation: Observation,
        now: u64,
    ) -> Result<NativeAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.consume_deletion_owner(&a.owner, now)?;
        self.require_sync_available()?;
        let identity = Self::deletion_observation(&a.request.local, observation)?;
        let mut r = read(&self.db, a.owner.operation)?.ok_or(Error::InvalidData)?;
        if r.stage != Stage::Prepared
            || r.public()?.request != a.request
            || identity != a.request.incarnation
            || r.security != self.token.security
            || r.epoch != sync::read_state(&self.db)?.map_or(0, |s| s.enrollment_epoch)
        {
            return Err(Error::StaleSession);
        }
        check_row(&self.db, &r)?;
        r.stage = Stage::Unknown;
        r.mount = self.token.generation;
        self.commit_lifecycle(|db| r.write(db))?;
        let owner = self.deletion_owner(a.owner.operation, now)?;
        Ok(NativeAttempt {
            owner,
            request: a.request,
            lookup: false,
        })
    }
    pub fn finish_profile_deletion(
        &mut self,
        a: NativeAttempt,
        result: NativeResult,
        now: u64,
    ) -> Result<Operation, Error> {
        self.ready(a.owner.mount)?;
        // Legacy convenience for the timestamp-free unmapped subset.
        if read(&self.db, a.owner.operation)?.is_some_and(|r| r.e.mapping.is_some()) {
            return Err(Error::InvalidData);
        }
        self.finish_profile_deletion_at(a, result, now, 0)
    }
    pub fn finish_profile_deletion_at(
        &mut self,
        a: NativeAttempt,
        result: NativeResult,
        now: u64,
        wall_ms: i64,
    ) -> Result<Operation, Error> {
        self.round_step(|store| store.finish_profile_deletion_at_step(a, result, now, wall_ms))
    }
    fn finish_profile_deletion_at_step(
        &mut self,
        a: NativeAttempt,
        result: NativeResult,
        now: u64,
        wall_ms: i64,
    ) -> Result<Operation, Error> {
        self.consume_deletion_owner(&a.owner, now)?;
        if wall_ms < 0 {
            return Err(Error::InvalidData);
        }
        let mut r = read(&self.db, a.owner.operation)?.ok_or(Error::InvalidData)?;
        if r.stage != Stage::Unknown || r.public()?.request != a.request {
            return Err(Error::StaleSession);
        }
        check_row(&self.db, &r)?;
        if result == NativeResult::Unknown {
            return r.public();
        }
        r.stage = if result == NativeResult::Deleted {
            Stage::Completed
        } else {
            Stage::Refused
        };
        self.complete_profile_deletion_record(&mut r, wall_ms, None)?;
        r.public()
    }
    pub fn cancel_profile_deletion(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Operation, Error> {
        self.ready(token)?;
        let mut r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if matches!(
            r.stage,
            Stage::Completed
                | Stage::Refused
                | Stage::Cancelled
                | Stage::Deferred
                | Stage::Protected
        ) {
            return r.public();
        }
        if r.stage != Stage::Prepared {
            return Err(Error::RecoveryRequired);
        }
        self.profile_deletion_session.nonces.remove(&operation);
        check_row(&self.db, &r)?;
        r.stage = Stage::Cancelled;
        self.complete_profile_deletion_record(&mut r, 0, None)?;
        r.public()
    }
    fn complete_profile_deletion_record(
        &mut self,
        r: &mut Record,
        wall_ms: i64,
        initial_row_revision: Option<i64>,
    ) -> Result<(), Error> {
        let (revision, sequence) = header(&self.db)?;
        r.e.completed_revision = Some(revision.checked_add(1).ok_or(Error::Exhausted)?);
        r.e.completed_sequence = Some(sequence.checked_add(1).ok_or(Error::Exhausted)?);
        let security = self.token.security;
        self.commit_lifecycle_checked(|db| {
            if let Some(row_revision) = initial_row_revision {
                absence::check_initial(db,r,row_revision)?;
            } else {
                check_row(db,r)?;
            }
            if r.stage==Stage::Completed {
                if let Some(spaces)=&r.e.spaces {space_cascade::apply(db,spaces)?;}
                cascade::apply(db,&r.e.local)?;
            }
            if r.e.remote.is_some() { remote::settle(db,r,wall_ms)?; }
            else if r.stage==Stage::Completed {mapped::complete(db,r,wall_ms)?;}
            // A dispatched deletion holds the row at 1; an immediate review
            // finds it available (0), or absent here (2, `Followed`).
            let availability = if initial_row_revision.is_none() {1} else if r.e.absence == Some(absence::Origin::Followed) {2} else {0};
            let changed=if r.stage==Stage::Completed {db.execute("DELETE FROM profiles WHERE local_id=? AND guid=? AND availability=?",params![r.e.local,r.e.guid,availability])?}
                else {db.execute("UPDATE profiles SET availability=0,revision=? WHERE local_id=? AND guid=? AND availability=1",params![r.e.completed_revision,r.e.local,r.e.guid])?};
            if changed!=1 {return Err(Error::StaleSession)}
            if r.stage!=Stage::Completed {mapped::restored(db,r)?;}
            r.write(db)
        }, |db| {
            validate_local_subset(db)?;
            validate(db,security)
        })
    }
}
