//! Enrollment-independent native Profile creation. A physical receipt and a
//! fresh complete inventory precede the atomic local model/command receipt.
use super::*;
use phi_core::ids::{EffectId, generate_local_profile_guid};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
const MAGIC: &[u8] = b"phi-local-profile-create-v1\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Stage {
    Prepared = 1,
    Unknown = 2,
    Created = 3,
    Completed = 4,
    NotCreated = 5,
    Gone = 6,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub store: StoreId,
    pub operation: OperationId,
    pub guid: String,
    pub name: String,
    pub created_at: LocalTimestamp,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub request: Request,
    pub stage: Stage,
    pub local: Option<LocalProfileId>,
    pub incarnation: Option<[u8; 32]>,
    pub actual_name: Option<String>,
}
#[derive(Debug)]
pub struct Pending {
    pub operations: Vec<Operation>,
    /// Resume strictly after this operation; None means the current scan ended.
    pub next: Option<OperationId>,
}
#[derive(Debug)]
pub struct Check {
    token: MountToken,
    nonce: Arc<()>,
    operation: OperationId,
    name: String,
    generation: (i64, i64),
}
impl Check {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn operation(&self) -> OperationId {
        self.operation
    }
    pub fn mount_token(&self) -> MountToken {
        self.token
    }
}
#[derive(Debug)]
pub enum Start {
    Check(Check),
    Existing(Operation),
}
/// The frozen native case-insensitive duplicate query includes every current
/// native Profile; it excludes none. A failed query is None, not unavailable=false.
pub struct Names {
    pub native: Vec<pairing_review::NativeProfile>,
    pub unavailable: bool,
}
#[derive(Debug)]
pub struct Attempt {
    token: MountToken,
    nonce: Arc<()>,
    request: Request,
    lookup: bool,
}
impl Attempt {
    pub fn request(&self) -> &Request {
        &self.request
    }
    pub fn is_lookup(&self) -> bool {
        self.lookup
    }
}
pub enum Outcome {
    Unresolved,
    /// Durable terminal refusal with a barrier against queued or late dispatch.
    NotCreated,
    /// Exact (store, operation) receipt, including stable physical incarnation.
    Created {
        local: LocalProfileId,
        incarnation: [u8; 32],
    },
    /// Exact physical receipt proving absence with a barrier against late work.
    Gone {
        local: LocalProfileId,
        incarnation: [u8; 32],
    },
}
#[derive(Debug)]
pub struct Completion {
    token: MountToken,
    nonce: Arc<()>,
    operation: Operation,
    generation: (i64, i64),
}
impl Completion {
    pub fn operation(&self) -> &Operation {
        &self.operation
    }
    pub fn mount_token(&self) -> MountToken {
        self.token
    }
}
pub struct Observation {
    pub local: LocalProfileId,
    pub incarnation: [u8; 32],
    pub native: Vec<pairing_review::NativeProfile>,
}
#[derive(Default)]
pub(super) struct Session {
    nonces: BTreeMap<OperationId, Arc<()>>,
    ready: Option<(OperationId, MountToken, (i64, i64))>,
    verified: BTreeSet<OperationId>,
}
struct Record {
    operation: Operation,
    mount: i64,
    security: i64,
    reservation: i64,
    completion: Option<(i64, i64)>,
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u64).to_be_bytes());
    out.extend(bytes)
}
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let out = input
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *input = &input[N..];
    Ok(out)
}
fn bytes(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
    let out = input.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *input = &input[n..];
    Ok(out)
}
fn string(input: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes(input)?).map_err(|_| Error::InvalidData)
}
impl Record {
    fn body(&self) -> Vec<u8> {
        let r = &self.operation.request;
        let mut b = MAGIC.to_vec();
        b.extend(r.store.as_bytes());
        blob(&mut b, r.guid.as_bytes());
        blob(&mut b, r.name.as_bytes());
        blob(&mut b, &r.created_at.encode());
        b.extend(self.reservation.to_be_bytes());
        b
    }
    fn response(&self) -> Result<Option<Vec<u8>>, Error> {
        let e = &self.operation;
        match e.stage {
            Stage::Prepared | Stage::Unknown => Ok(None),
            Stage::NotCreated => Ok(Some(vec![0])),
            Stage::Created | Stage::Completed | Stage::Gone => {
                let mut out = vec![match e.stage {
                    Stage::Created => 1,
                    Stage::Completed => 2,
                    _ => 3,
                }];
                blob(
                    &mut out,
                    e.local
                        .as_ref()
                        .ok_or(Error::InvalidData)?
                        .as_str()
                        .as_bytes(),
                );
                out.extend(e.incarnation.ok_or(Error::InvalidData)?);
                if e.stage == Stage::Completed {
                    blob(
                        &mut out,
                        e.actual_name.as_ref().ok_or(Error::InvalidData)?.as_bytes(),
                    );
                    let (v, s) = self.completion.ok_or(Error::InvalidData)?;
                    out.extend(v.to_be_bytes());
                    out.extend(s.to_be_bytes())
                }
                Ok(Some(out))
            }
        }
    }
    fn digest(&self, body: &[u8], response: Option<&[u8]>) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(MAGIC);
        h.update(self.operation.request.operation.as_bytes());
        h.update(self.mount.to_be_bytes());
        h.update(self.security.to_be_bytes());
        h.update((self.operation.stage as i64).to_be_bytes());
        h.update((body.len() as u64).to_be_bytes());
        h.update(body);
        if let Some(r) = response {
            h.update([1]);
            h.update((r.len() as u64).to_be_bytes());
            h.update(r)
        } else {
            h.update([0])
        }
        h.finalize().into()
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        let mut body = self.body();
        let response = self.response()?;
        body.extend(self.digest(&body, response.as_deref()));
        if body.len() > wire::MAX_MESSAGE_BYTES
            || response
                .as_ref()
                .is_some_and(|b| b.len() > wire::MAX_MESSAGE_BYTES)
        {
            return Err(Error::InvalidData);
        }
        let r = &self.operation.request;
        db.execute("INSERT INTO host_effects(effect_uuid,operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,stage,request,reconciliation_policy,attempt_count,response) VALUES(?1,?1,8,1,?2,?3,?4,0,?5,?6,1,?7,?8) ON CONFLICT(effect_uuid) DO UPDATE SET mount_generation=excluded.mount_generation,security_generation=excluded.security_generation,stage=excluded.stage,request=excluded.request,attempt_count=excluded.attempt_count,response=excluded.response",params![r.operation.as_bytes().as_slice(),r.guid.as_bytes(),self.mount,self.security,self.operation.stage as i64,body,i64::from(self.operation.stage!=Stage::Prepared),response])?;
        Ok(())
    }
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Record>, Error> {
    let mut q=db.prepare("SELECT operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,scope_generation,stage,request,reconciliation_policy,attempt_count,response FROM host_effects WHERE effect_uuid=?")?;
    let mut rows = q.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, Vec<u8>>(0)? != operation.as_bytes()
        || row.get::<_, i64>(1)? != 8
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(6)? != 0
        || row.get::<_, Option<i64>>(7)?.is_some()
        || row.get::<_, Option<i64>>(8)?.is_some()
        || row.get::<_, i64>(11)? != 1
    {
        return Err(Error::UnsupportedState);
    }
    let stage = match row.get::<_, i64>(9)? {
        1 => Stage::Prepared,
        2 => Stage::Unknown,
        3 => Stage::Created,
        4 => Stage::Completed,
        5 => Stage::NotCreated,
        6 => Stage::Gone,
        _ => return Err(Error::UnsupportedState),
    };
    let raw: Vec<u8> = row.get(10)?;
    if raw.len() < 32 || raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let (body, digest) = raw.split_at(raw.len() - 32);
    let mut input = body.strip_prefix(MAGIC).ok_or(Error::UnsupportedState)?;
    let store = StoreId::from_bytes(take(&mut input)?);
    let guid = string(&mut input)?;
    let name = string(&mut input)?;
    let created_at = LocalTimestamp::decode(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let reservation = i64::from_be_bytes(take(&mut input)?);
    let response: Option<Vec<u8>> = row.get(13)?;
    if response
        .as_ref()
        .is_some_and(|b| b.len() > wire::MAX_MESSAGE_BYTES)
    {
        return Err(Error::InvalidData);
    }
    let mut e = Operation {
        request: Request {
            store,
            operation,
            guid,
            name,
            created_at,
        },
        stage,
        local: None,
        incarnation: None,
        actual_name: None,
    };
    let mut completion = None;
    match (stage, response.as_deref()) {
        (Stage::Prepared | Stage::Unknown, None) | (Stage::NotCreated, Some([0])) => {}
        (Stage::Created, Some([1, rest @ ..]))
        | (Stage::Completed, Some([2, rest @ ..]))
        | (Stage::Gone, Some([3, rest @ ..])) => {
            let mut rest = rest;
            e.local =
                Some(LocalProfileId::new(string(&mut rest)?).map_err(|_| Error::InvalidData)?);
            e.incarnation = Some(take(&mut rest)?);
            if stage == Stage::Completed {
                e.actual_name = Some(string(&mut rest)?);
                completion = Some((
                    i64::from_be_bytes(take(&mut rest)?),
                    i64::from_be_bytes(take(&mut rest)?),
                ))
            }
            if !rest.is_empty() {
                return Err(Error::InvalidData);
            }
        }
        _ => return Err(Error::InvalidData),
    }
    let r = Record {
        operation: e,
        mount: row.get(4)?,
        security: row.get(5)?,
        reservation,
        completion,
    };
    let req = &r.operation.request;
    let (view, seq) = header(db)?;
    let store_id: Vec<u8> = db.query_row("SELECT store_uuid FROM store_meta", [], |r| r.get(0))?;
    if !input.is_empty()
        || req.guid != generate_local_profile_guid(store, operation, 0)
        || req.name.is_empty()
        || req.name.len() > wire::MAX_MESSAGE_BYTES / 4
        || pairing::native_profiles::trimmed_name(&req.name) != req.name
        || r.operation.local.as_ref().is_some_and(|id| {
            id.as_str() == "Default" || id.as_str().len() > wire::MAX_MESSAGE_BYTES / 4
        })
        || r.operation
            .actual_name
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > wire::MAX_MESSAGE_BYTES / 4)
        || r.mount < 0
        || r.security < 0
        || reservation < 0
        || reservation > view
        || completion.is_some_and(|(v, s)| v <= reservation || v > view || s < 1 || s > seq)
        || store_id != store.as_bytes()
        || row.get::<_, Vec<u8>>(3)? != req.guid.as_bytes()
        || row.get::<_, i64>(12)? != i64::from(stage != Stage::Prepared)
        || digest != r.digest(body, response.as_deref())
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(r))
}
fn records(db: &Connection) -> Result<Vec<Record>, Error> {
    let mut q =
        db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=8 ORDER BY effect_uuid")?;
    q.query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|id| {
            read(
                db,
                OperationId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?),
            )?
            .ok_or(Error::InvalidData)
        })
        .collect()
}
pub(super) fn known_incarnations(
    db: &Connection,
) -> Result<Vec<(EffectId, LocalProfileId, [u8; 32])>, Error> {
    Ok(records(db)?
        .into_iter()
        .filter_map(|r| {
            Some((
                EffectId::from_bytes(*r.operation.request.operation.as_bytes()),
                r.operation.local?,
                r.operation.incarnation?,
            ))
        })
        .collect())
}
/// Whether a creation was dispatched and has no answer: the native Profile
/// that it made, if any, is not known yet (`data_profile_reconcile.rs`).
pub(super) fn dispatch_unresolved(db: &Connection) -> Result<bool, Error> {
    Ok(records(db)?
        .iter()
        .any(|r| r.operation.stage == Stage::Unknown))
}
pub(super) fn unmaterialized(db: &Connection) -> Result<Vec<LocalProfileId>, Error> {
    Ok(records(db)?
        .into_iter()
        .filter(|r| r.operation.stage == Stage::Created)
        .filter_map(|r| r.operation.local)
        .collect())
}
pub(super) fn materialized_incarnation(
    db: &Connection,
    local: &str,
    guid: &str,
) -> Result<Option<(i64, [u8; 32])>, Error> {
    let mut found = None;
    for r in records(db)? {
        if r.operation.stage == Stage::Completed
            && r.operation.request.guid == guid
            && r.operation
                .local
                .as_ref()
                .is_some_and(|l| l.as_str() == local)
            && found
                .replace((
                    r.reservation,
                    r.operation.incarnation.ok_or(Error::InvalidData)?,
                ))
                .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(found)
}
fn unused(db: &Connection, operation: OperationId) -> Result<(), Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1)",[operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))?{return Err(Error::OperationIdConflict)}
    Ok(())
}
fn gate(db: &Connection) -> Result<(), Error> {
    cleanup::require_no_pending(db)?;
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=7 AND outcome IS NULL)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::Busy);
    }
    Ok(())
}
/// Check the full native snapshot first, including canonical aliases. Known
/// unmaterialized creations are excluded only from assignment, never the name
/// guard. This lets concurrent receipt settlement progress without minting fake
/// global Profile identities for local commands.
fn inventory(db: &Connection, native: &[pairing_review::NativeProfile]) -> Result<(), Error> {
    let all = phi_core::sync::profiles::Locals {
        assignable: native
            .iter()
            .map(|p| phi_core::pairing::profiles::Local {
                id: p.id.clone(),
                name: p.name.clone(),
                is_default: p.id.as_str() == "Default",
            })
            .collect(),
        mappings: BTreeMap::new(),
        pending: BTreeMap::new(),
    };
    all.validate().map_err(Error::SyncProfiles)?;
    let mut extra: BTreeSet<_> = records(db)?
        .into_iter()
        .filter(|r| r.operation.stage == Stage::Created)
        .filter_map(|r| r.operation.local)
        .collect();
    extra.extend(
        pairing::native_profiles::unmaterialized(db)?
            .into_iter()
            .filter_map(|e| e.local),
    );
    extra.extend(sync::profiles::claims::native::unmaterialized_locals(db)?);
    let filtered: Vec<_> = native
        .iter()
        .filter(|p| !extra.contains(&p.id))
        .cloned()
        .collect();
    sync::profiles::locals(db, &filtered, BTreeMap::new())?
        .validate()
        .map_err(Error::SyncProfiles)
}
fn validate_candidate(db: &Connection, r: &Record) -> Result<(), Error> {
    let local = r.operation.local.as_ref().ok_or(Error::InvalidData)?;
    if local.as_str() == "Default" || local.as_str().len() > wire::MAX_MESSAGE_BYTES / 4 {
        return Err(Error::InvalidData);
    }
    let identity = r.operation.incarnation.ok_or(Error::InvalidData)?;
    let mut ids = db
        .prepare("SELECT local_id FROM profiles")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let replacement = profile_deletion::allows_local_creation(db, local, r.reservation, identity)?;
    ids.extend(
        profile_deletion::reserved_local_ids(db)?
            .into_iter()
            .filter(|id| !replacement || id != local.as_str()),
    );
    ids.extend(
        pairing::native_profiles::unmaterialized(db)?
            .into_iter()
            .filter_map(|e| e.local)
            .map(|l| l.as_str().to_owned()),
    );
    ids.extend(
        sync::profiles::claims::native::unmaterialized_locals(db)?
            .into_iter()
            .map(|l| l.as_str().to_owned()),
    );
    for old in records(db)? {
        if old.operation.request.operation != r.operation.request.operation
            && old.operation.stage == Stage::Created
        {
            ids.push(
                old.operation
                    .local
                    .ok_or(Error::InvalidData)?
                    .as_str()
                    .to_owned(),
            )
        }
    }
    if ids
        .iter()
        .any(|id| phi_core::text::content_equal(id, local.as_str()))
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn validate(db: &Connection) -> Result<i64, Error> {
    for r in records(db)? {
        if r.operation.stage == Stage::Created {
            validate_candidate(db, &r)?;
        }
        if r.operation.stage == Stage::Completed {
            let row: Option<(String, Option<TimestampValue>, i64)> = db
                .query_row(
                    "SELECT guid,created_at,revision FROM profiles WHERE local_id=?",
                    [r.operation
                        .local
                        .as_ref()
                        .ok_or(Error::InvalidData)?
                        .as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((guid, date, revision)) = row
                && guid == r.operation.request.guid
                && (date.map(|d| d.0) != Some(r.operation.request.created_at)
                    || revision < r.completion.ok_or(Error::InvalidData)?.0)
            {
                return Err(Error::InvalidData);
            }
        }
    }
    sync::profiles::claims::native::validate_incarnations(db)?;
    Ok(0)
}
pub(super) fn validate_security(db: &Connection, security: i64) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE kind=8 AND security_generation>?)",
        [security],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::InvalidData);
    }
    Ok(())
}
impl Store<'_, '_> {
    /// Bounded recovery inventory, at most 25 operations and 16 MiB per page.
    /// These records grant no effect permission. Start a new pass after writes;
    /// pagination is an observation, not a retained snapshot or authorization.
    pub fn pending_profile_creations(
        &self,
        token: MountToken,
        after: Option<OperationId>,
    ) -> Result<Pending, Error> {
        self.ready(token)?;
        let mut q=self.db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=8 AND stage IN(1,2,3) AND (?1 IS NULL OR effect_uuid>?1) ORDER BY effect_uuid")?;
        let after = after.map(|id| id.as_bytes().to_vec());
        let mut rows = q.query([after])?;
        let mut result: Vec<Operation> = Vec::new();
        let mut size = 0usize;
        while let Some(row) = rows.next()? {
            let op = OperationId::from_bytes(
                row.get::<_, Vec<u8>>(0)?
                    .try_into()
                    .map_err(|_| Error::InvalidData)?,
            );
            let r = read(&self.db, op)?.ok_or(Error::InvalidData)?;
            let added = r
                .body()
                .len()
                .saturating_add(r.response()?.map_or(0, |b| b.len()))
                .saturating_add(128);
            if result.len() == 25 || size.saturating_add(added) > wire::MAX_MESSAGE_BYTES {
                let next = result.last().ok_or(Error::InvalidData)?.request.operation;
                return Ok(Pending {
                    operations: result,
                    next: Some(next),
                });
            }
            size += added;
            result.push(r.operation);
        }
        Ok(Pending {
            operations: result,
            next: None,
        })
    }
    pub fn begin_profile_creation(
        &mut self,
        token: MountToken,
        operation: OperationId,
        requested: String,
    ) -> Result<Start, Error> {
        self.ready(token)?;
        let name = pairing::native_profiles::trimmed_name(&requested).to_owned();
        if name.is_empty() || name.len() > wire::MAX_MESSAGE_BYTES / 4 {
            return Err(Error::InvalidData);
        }
        let exists = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=? AND kind=8)",
            [operation.as_bytes().as_slice()],
            |r| r.get::<_, bool>(0),
        )?;
        if exists {
            let r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
            if r.operation.request.name != name {
                return Err(Error::OperationIdConflict);
            }
            if r.operation.stage != Stage::Prepared {
                return Ok(Start::Existing(r.operation));
            }
        } else {
            unused(&self.db, operation)?
        }
        gate(&self.db)?;
        let nonce = Arc::new(());
        self.profile_creation_session
            .nonces
            .insert(operation, nonce.clone());
        self.profile_creation_session.ready = None;
        Ok(Start::Check(Check {
            token,
            nonce,
            operation,
            name,
            generation: header(&self.db)?,
        }))
    }
    pub fn finish_profile_creation_check(
        &mut self,
        check: Check,
        result: Option<Names>,
    ) -> Result<Option<Operation>, Error> {
        self.ready(check.token)?;
        self.take_profile_creation_nonce(check.operation, &check.nonce)?;
        if header(&self.db)? != check.generation {
            return Err(Error::StaleSession);
        }
        gate(&self.db)?;
        let Some(result) = result else {
            return Ok(None);
        };
        // The store follows the native list before it checks it (open point
        // 21). A reconciliation that is held leaves the check as it was.
        self.reconcile_profiles(&result.native)?;
        inventory(&self.db, &result.native)?;
        if result.unavailable {
            return Ok(None);
        };
        let r = if let Some(r) = read(&self.db, check.operation)? {
            if r.operation.stage != Stage::Prepared {
                return Err(Error::StaleSession);
            }
            r
        } else {
            unused(&self.db, check.operation)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Clock)?;
            let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
                i64::try_from(now.as_secs()).map_err(|_| Error::Clock)?,
                now.subsec_nanos(),
            )
            .map_err(|_| Error::Clock)?;
            let r = Record {
                operation: Operation {
                    request: Request {
                        store: check.token.store,
                        operation: check.operation,
                        guid: generate_local_profile_guid(check.token.store, check.operation, 0),
                        name: check.name,
                        created_at: date,
                    },
                    stage: Stage::Prepared,
                    local: None,
                    incarnation: None,
                    actual_name: None,
                },
                mount: check.token.generation,
                security: check.token.security,
                reservation: header(&self.db)?.0.checked_add(1).ok_or(Error::Exhausted)?,
                completion: None,
            };
            self.commit_lifecycle_checked(
                |db| r.write(db),
                |db| {
                    validate_local_subset(db)?;
                    Ok(())
                },
            )?;
            r
        };
        self.profile_creation_session.ready =
            Some((check.operation, check.token, header(&self.db)?));
        Ok(Some(r.operation))
    }
    fn take_profile_creation_nonce(
        &mut self,
        operation: OperationId,
        nonce: &Arc<()>,
    ) -> Result<(), Error> {
        if self
            .profile_creation_session
            .nonces
            .get(&operation)
            .is_none_or(|n| !Arc::ptr_eq(n, nonce))
        {
            return Err(Error::StaleSession);
        }
        self.profile_creation_session.nonces.remove(&operation);
        Ok(())
    }
    pub fn issue_profile_creation(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        if self.profile_creation_session.ready != Some((operation, token, header(&self.db)?)) {
            return Err(Error::StaleSession);
        }
        self.profile_creation_session.ready = None;
        gate(&self.db)?;
        let mut r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if r.operation.stage != Stage::Prepared {
            return Err(Error::StaleSession);
        }
        r.operation.stage = Stage::Unknown;
        // Only this transaction authorizes physical execution. A Prepared
        // command can be freshly checked after an intervening deletion; bind
        // replacement ordering to the sole dispatch, not its older UI intent.
        r.reservation = header(&self.db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
        r.mount = token.generation;
        r.security = token.security;
        self.commit_lifecycle_checked(
            |db| r.write(db),
            |db| {
                validate_local_subset(db)?;
                Ok(())
            },
        )?;
        let nonce = Arc::new(());
        self.profile_creation_session
            .nonces
            .insert(operation, nonce.clone());
        Ok(Attempt {
            token,
            nonce,
            request: r.operation.request,
            lookup: false,
        })
    }
    pub fn lookup_profile_creation(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if !matches!(r.operation.stage, Stage::Unknown | Stage::Created) {
            return Err(Error::InvalidData);
        }
        self.profile_creation_session.verified.remove(&operation);
        let nonce = Arc::new(());
        self.profile_creation_session
            .nonces
            .insert(operation, nonce.clone());
        Ok(Attempt {
            token,
            nonce,
            request: r.operation.request,
            lookup: true,
        })
    }
    pub fn finish_profile_creation(
        &mut self,
        attempt: Attempt,
        outcome: Outcome,
    ) -> Result<Operation, Error> {
        self.ready(attempt.token)?;
        let op = attempt.request.operation;
        self.take_profile_creation_nonce(op, &attempt.nonce)?;
        let mut r = read(&self.db, op)?.ok_or(Error::InvalidData)?;
        if !matches!(r.operation.stage, Stage::Unknown | Stage::Created)
            || r.operation.request != attempt.request
        {
            return Err(Error::StaleSession);
        };
        if let Outcome::Created { local, incarnation } = &outcome
            && r.operation.stage == Stage::Created
        {
            if r.operation.local.as_ref() != Some(local)
                || r.operation.incarnation != Some(*incarnation)
            {
                return Err(Error::InvalidData);
            }
            self.profile_creation_session.verified.insert(op);
            return Ok(r.operation);
        }
        let gone = matches!(outcome, Outcome::Gone { .. });
        match outcome {
            Outcome::Unresolved => return Ok(r.operation),
            Outcome::NotCreated => {
                if r.operation.stage != Stage::Unknown {
                    return Err(Error::InvalidData);
                }
                r.operation.stage = Stage::NotCreated
            }
            Outcome::Created { local, incarnation } | Outcome::Gone { local, incarnation } => {
                if r.operation.local.as_ref().is_some_and(|l| l != &local)
                    || r.operation.incarnation.is_some_and(|i| i != incarnation)
                {
                    return Err(Error::InvalidData);
                }
                r.operation.stage = if gone { Stage::Gone } else { Stage::Created };
                r.operation.local = Some(local);
                r.operation.incarnation = Some(incarnation);
                // Gone is historical physical evidence, not a claim on the
                // basename. A newer incarnation may already own that name.
                // The shared registry still rejects recycling the old exact
                // incarnation through another creation operation.
                if !gone {
                    validate_candidate(&self.db, &r)?;
                }
            }
        }
        self.commit_lifecycle_checked(
            |db| r.write(db),
            |db| {
                validate_local_subset(db)?;
                Ok(())
            },
        )?;
        if r.operation.stage == Stage::Created {
            self.profile_creation_session.verified.insert(op);
        }
        Ok(r.operation)
    }
    /// A fresh exact receipt lookup after restart must precede this observation.
    /// Native inventory and incarnation are observed together; queued effects
    /// must be serialized by the host with this observation.
    pub fn observe_profile_creation(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Completion, Error> {
        self.ready(token)?;
        let r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if r.operation.stage != Stage::Created {
            return Err(Error::InvalidData);
        }
        if !self.profile_creation_session.verified.contains(&operation) {
            return Err(Error::RecoveryRequired);
        }
        let nonce = Arc::new(());
        self.profile_creation_session
            .nonces
            .insert(operation, nonce.clone());
        Ok(Completion {
            token,
            nonce,
            operation: r.operation,
            generation: header(&self.db)?,
        })
    }
    pub fn complete_profile_creation(
        &mut self,
        check: Completion,
        observation: Observation,
    ) -> Result<Operation, Error> {
        self.ready(check.token)?;
        let op = check.operation.request.operation;
        self.take_profile_creation_nonce(op, &check.nonce)?;
        if header(&self.db)? != check.generation
            || check.operation.local.as_ref() != Some(&observation.local)
            || check.operation.incarnation != Some(observation.incarnation)
        {
            return Err(Error::StaleSession);
        }
        let mut r = read(&self.db, op)?.ok_or(Error::InvalidData)?;
        if r.operation != check.operation {
            return Err(Error::StaleSession);
        }
        validate_candidate(&self.db, &r)?;
        // The store follows the native list before it checks it (open point
        // 21). This creation's own Profile is not taken in: it is at Created.
        self.reconcile_profiles(&observation.native)?;
        inventory(&self.db, &observation.native)?;
        let name = observation
            .native
            .iter()
            .find(|p| p.id == observation.local)
            .ok_or(Error::StaleSession)?
            .name
            .clone();
        if name.is_empty() || name.len() > wire::MAX_MESSAGE_BYTES / 4 {
            return Err(Error::InvalidData);
        }
        let (v, s) = header(&self.db)?;
        let rev = v.checked_add(1).ok_or(Error::Exhausted)?;
        r.completion = Some((rev, s.checked_add(1).ok_or(Error::Exhausted)?));
        r.operation.stage = Stage::Completed;
        r.operation.actual_name = Some(name.clone());
        self.commit_lifecycle_checked(|db|{db.execute("INSERT INTO profiles(local_id,guid,display_name,sync_uuid,created_at,availability,revision,scope) VALUES(?,?,?,NULL,?,0,?,0)",params![observation.local.as_str(),r.operation.request.guid,name,TimestampValue(r.operation.request.created_at),rev])?;r.write(db)},|db|{validate_local_subset(db)?;profile_deletion::validate(db,check.token.security)?;Ok(())})?;
        Ok(r.operation)
    }
}
