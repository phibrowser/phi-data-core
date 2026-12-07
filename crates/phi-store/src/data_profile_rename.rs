//! Local, enrollment-independent native rename commands. Native receipts are
//! durable and incarnation-bound; account intent exists only after completion.
use super::*;
use phi_core::metadata_intent::{Field, Intents, Kind};
use std::{collections::BTreeMap, sync::Arc};
const MAGIC: &[u8] = b"phi-local-profile-rename-v1\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Stage {
    Prepared = 1,
    Unknown = 2,
    Applied = 3,
    Refused = 4,
    Unchanged = 5,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub store: StoreId,
    pub operation: OperationId,
    pub local: LocalProfileId,
    pub guid: String,
    pub incarnation: [u8; 32],
    pub name: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub request: Request,
    pub stage: Stage,
    pub actual_name: Option<String>,
}
#[derive(Debug)]
pub struct Check {
    token: MountToken,
    nonce: Arc<()>,
    operation: OperationId,
    local: LocalProfileId,
    guid: String,
    name: String,
    generation: (i64, i64),
}
impl Check {
    pub fn mount_token(&self) -> MountToken {
        self.token
    }
    pub fn operation(&self) -> OperationId {
        self.operation
    }
    pub fn local(&self) -> &LocalProfileId {
        &self.local
    }
    pub fn guid(&self) -> &str {
        &self.guid
    }
    pub fn name(&self) -> &str {
        &self.name
    }
}
/// One page of the open renames: Prepared and Unknown records.
#[derive(Debug)]
pub struct Pending {
    pub operations: Vec<Operation>,
    /// Resume strictly after this operation; None means the current scan ended.
    pub next: Option<OperationId>,
}
#[derive(Debug)]
pub enum Start {
    Check(Check),
    Existing(Operation),
}
/// One fresh native observation. `unavailable` is the frozen case-insensitive
/// duplicate guard for Check::name, excluding Check::local. Inventory must be
/// complete; the incarnation identifies the physical target, not its basename.
pub struct Observation {
    pub local: LocalProfileId,
    pub guid: String,
    pub incarnation: [u8; 32],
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
    Refused,
    Applied {
        local: LocalProfileId,
        guid: String,
        incarnation: [u8; 32],
        name: String,
    },
}
#[derive(Default)]
pub(super) struct Session {
    nonces: BTreeMap<OperationId, Arc<()>>,
    ready: Option<(OperationId, MountToken, (i64, i64))>,
}
struct Record {
    operation: Operation,
    mount: i64,
    security: i64,
    revision: i64,
    intent: Option<Intents>,
    completion: Option<(i64, i64)>,
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u64).to_be_bytes());
    out.extend(bytes);
}
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let result = input
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *input = &input[N..];
    Ok(result)
}
fn bytes(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
    let result = input.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *input = &input[n..];
    Ok(result)
}
fn string(input: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes(input)?).map_err(|_| Error::InvalidData)
}
impl Record {
    fn body(&self) -> Result<Vec<u8>, Error> {
        let r = &self.operation.request;
        let mut body = MAGIC.to_vec();
        body.extend(r.store.as_bytes());
        blob(&mut body, r.local.as_str().as_bytes());
        blob(&mut body, r.guid.as_bytes());
        body.extend(r.incarnation);
        body.extend(self.revision.to_be_bytes());
        blob(&mut body, r.name.as_bytes());
        let intent = self
            .intent
            .as_ref()
            .map(Intents::encode)
            .transpose()
            .map_err(|_| Error::InvalidData)?
            .unwrap_or_default();
        blob(&mut body, &intent);
        Ok(body)
    }
    fn response(&self) -> Result<Option<Vec<u8>>, Error> {
        match self.operation.stage {
            Stage::Applied => {
                let mut out = vec![1];
                blob(
                    &mut out,
                    self.operation
                        .actual_name
                        .as_ref()
                        .ok_or(Error::InvalidData)?
                        .as_bytes(),
                );
                let (revision, sequence) = self.completion.ok_or(Error::InvalidData)?;
                out.extend(revision.to_be_bytes());
                out.extend(sequence.to_be_bytes());
                Ok(Some(out))
            }
            Stage::Refused => Ok(Some(vec![0])),
            Stage::Unchanged => Ok(Some(vec![2])),
            _ => Ok(None),
        }
    }
    fn digest(&self, body: &[u8], response: Option<&[u8]>) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(MAGIC);
        hash.update(self.operation.request.operation.as_bytes());
        hash.update(self.mount.to_be_bytes());
        hash.update(self.security.to_be_bytes());
        hash.update((self.operation.stage as i64).to_be_bytes());
        hash.update((body.len() as u64).to_be_bytes());
        hash.update(body);
        if let Some(r) = response {
            hash.update([1]);
            hash.update((r.len() as u64).to_be_bytes());
            hash.update(r)
        } else {
            hash.update([0])
        }
        hash.finalize().into()
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        let mut body = self.body()?;
        let response = self.response()?;
        body.extend(self.digest(&body, response.as_deref()));
        if body.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let r = &self.operation.request;
        db.execute("INSERT INTO host_effects(effect_uuid,operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,stage,request,reconciliation_policy,attempt_count,response) VALUES(?1,?1,7,1,?2,?3,?4,0,?5,?6,1,?7,?8) ON CONFLICT(effect_uuid) DO UPDATE SET mount_generation=excluded.mount_generation,security_generation=excluded.security_generation,stage=excluded.stage,request=excluded.request,attempt_count=excluded.attempt_count,response=excluded.response",params![r.operation.as_bytes().as_slice(),r.local.as_str().as_bytes(),self.mount,self.security,self.operation.stage as i64,body,i64::from(!matches!(self.operation.stage,Stage::Prepared|Stage::Unchanged)),response])?;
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
        || row.get::<_, i64>(1)? != 7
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
        3 => Stage::Applied,
        4 => Stage::Refused,
        5 => Stage::Unchanged,
        _ => return Err(Error::InvalidData),
    };
    let raw: Vec<u8> = row.get(10)?;
    if raw.len() < 32 || raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let (body, digest) = raw.split_at(raw.len() - 32);
    let mut input = body.strip_prefix(MAGIC).ok_or(Error::UnsupportedState)?;
    let store = StoreId::from_bytes(take(&mut input)?);
    let local = LocalProfileId::new(string(&mut input)?).map_err(|_| Error::InvalidData)?;
    let guid = string(&mut input)?;
    let incarnation = take(&mut input)?;
    let revision = i64::from_be_bytes(take(&mut input)?);
    let name = string(&mut input)?;
    let raw_intent = bytes(&mut input)?;
    let intent = if raw_intent.is_empty() {
        None
    } else {
        Some(Intents::decode(&raw_intent).map_err(|_| Error::InvalidData)?)
    };
    let response: Option<Vec<u8>> = row.get(13)?;
    let (actual_name, completion) = match (stage, response.as_deref()) {
        (Stage::Prepared | Stage::Unknown, None) => (None, None),
        (Stage::Refused, Some([0])) => (None, None),
        (Stage::Unchanged, Some([2])) => (None, None),
        (Stage::Applied, Some([1, rest @ ..])) => {
            let mut rest = rest;
            let actual = string(&mut rest)?;
            let rev = i64::from_be_bytes(take(&mut rest)?);
            let seq = i64::from_be_bytes(take(&mut rest)?);
            if !rest.is_empty()
                || actual.is_empty()
                || actual.len() > wire::MAX_MESSAGE_BYTES / 4
                || rev <= revision
                || seq < 1
            {
                return Err(Error::InvalidData);
            }
            (Some(actual), Some((rev, seq)))
        }
        _ => return Err(Error::InvalidData),
    };
    let r = Record {
        operation: Operation {
            request: Request {
                store,
                operation,
                local,
                guid,
                incarnation,
                name,
            },
            stage,
            actual_name,
        },
        mount: row.get(4)?,
        security: row.get(5)?,
        revision,
        intent,
        completion,
    };
    let (view, sequence) = header(db)?;
    let store_id: Vec<u8> = db.query_row("SELECT store_uuid FROM store_meta", [], |r| r.get(0))?;
    if !input.is_empty()
        || r.operation.request.guid.is_empty()
        || r.operation.request.name.is_empty()
        || r.operation.request.name.len() > wire::MAX_MESSAGE_BYTES / 4
        || pairing::native_profiles::trimmed_name(&r.operation.request.name)
            != r.operation.request.name
        || (r.intent.is_none() != (stage == Stage::Unchanged))
        || r.intent.as_ref().is_some_and(|i| {
            i.kind() != Kind::Profile
                || i.native_name() != Some(r.operation.request.name.as_str())
                || i.get(Field::Name)
                    .is_none_or(|v| v.str() != r.operation.request.name)
        })
        || r.mount < 0
        || r.security < 0
        || revision < 0
        || revision > view
        || completion.is_some_and(|(v, s)| v > view || s > sequence)
        || store_id != store.as_bytes()
        || row.get::<_, Vec<u8>>(3)? != r.operation.request.local.as_str().as_bytes()
        || row.get::<_, i64>(12)? != i64::from(!matches!(stage, Stage::Prepared | Stage::Unchanged))
        || digest != r.digest(body, response.as_deref())
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(r))
}
fn model(db: &Connection, local: &LocalProfileId) -> Result<(String, i64), Error> {
    db.query_row(
        "SELECT guid,revision FROM profiles WHERE local_id=? AND availability=0",
        [local.as_str()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?
    .ok_or(Error::StaleSession)
}
pub(super) fn unknown(db: &Connection, local: &str) -> Result<bool, Error> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE kind=7 AND stage=2 AND target_identity=?)",
        [local.as_bytes()],
        |r| r.get(0),
    )
    .map_err(Into::into)
}
/// Previously observed physical identity remains bound to this exact model GUID.
/// Read only record structure here; recursively validating owners would cycle.
pub(super) fn validate_identity(
    db: &Connection,
    local: &str,
    guid: &str,
    identity: [u8; 32],
) -> Result<(), Error> {
    let mut q =
        db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=7 AND target_identity=?")?;
    let mut rows = q.query([local.as_bytes()])?;
    while let Some(row) = rows.next()? {
        let op = OperationId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        let r = read(db, op)?.ok_or(Error::InvalidData)?;
        if r.operation.request.guid == guid && r.operation.request.incarnation != identity {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
fn gate(db: &Connection, local: &LocalProfileId) -> Result<(), Error> {
    cleanup::require_no_pending(db)?;
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=7 AND outcome IS NULL)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::Busy);
    }
    if sync::metadata::names::unknown_for_local(db, local)? {
        return Err(Error::Busy);
    }
    Ok(())
}
fn unused(db: &Connection, operation: OperationId) -> Result<(), Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1)",[operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    Ok(())
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<i64, Error> {
    let mut q = db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=7")?;
    let mut rows = q.query([])?;
    let mut pending = std::collections::BTreeSet::new();
    let mut high = 0;
    while let Some(row) = rows.next()? {
        let op = OperationId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        let r = read(db, op)?.ok_or(Error::InvalidData)?;
        if r.security > security {
            return Err(Error::InvalidData);
        }
        if r.operation.stage == Stage::Unknown {
            if !pending.insert(r.operation.request.local.clone())
                || sync::metadata::names::unknown_account_for_local(db, &r.operation.request.local)?
                || model(db, &r.operation.request.local)?
                    != (r.operation.request.guid.clone(), r.revision)
            {
                return Err(Error::InvalidData);
            }
            profile_deletion::validate_rename_identity(
                db,
                r.operation.request.local.as_str(),
                &r.operation.request.guid,
                r.operation.request.incarnation,
            )?;
        }
        high = high.max(r.intent.as_ref().and_then(Intents::max_stamp).unwrap_or(0));
    }
    Ok(high)
}
impl Store<'_, '_> {
    /// Bounded recovery inventory of the open renames (Prepared and Unknown),
    /// at most 25 operations and 16 MiB per page, ordered by operation. It
    /// reads durable records only and grants no effect permission: each one
    /// is taken forward with `begin_profile_rename` under its own request.
    pub fn pending_profile_renames(
        &self,
        token: MountToken,
        after: Option<OperationId>,
    ) -> Result<Pending, Error> {
        self.ready(token)?;
        let mut q = self.db.prepare(
            "SELECT effect_uuid FROM host_effects WHERE kind=7 AND stage IN(1,2) AND (?1 IS NULL OR effect_uuid>?1) ORDER BY effect_uuid",
        )?;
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
            let added = r.body()?.len().saturating_add(128);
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
    /// Begin a local command without requiring enrollment or a sync round.
    /// A retained terminal result is exact and never dispatches another effect.
    pub fn begin_profile_rename(
        &mut self,
        token: MountToken,
        operation: OperationId,
        local: LocalProfileId,
        requested: String,
    ) -> Result<Start, Error> {
        self.ready(token)?;
        let name = pairing::native_profiles::trimmed_name(&requested).to_owned();
        if name.is_empty() || name.len() > wire::MAX_MESSAGE_BYTES / 4 {
            return Err(Error::InvalidData);
        }
        let existing = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=? AND kind=7)",
            [operation.as_bytes().as_slice()],
            |r| r.get::<_, bool>(0),
        )?;
        if existing {
            let r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
            if r.operation.request.local != local || r.operation.request.name != name {
                return Err(Error::OperationIdConflict);
            }
            if r.operation.stage != Stage::Prepared {
                return Ok(Start::Existing(r.operation));
            }
            if model(&self.db, &local)? != (r.operation.request.guid, r.revision) {
                return Err(Error::StaleSession);
            }
        } else {
            unused(&self.db, operation)?;
        }
        gate(&self.db, &local)?;
        let (guid, _) = model(&self.db, &local)?;
        let nonce = Arc::new(());
        self.profile_rename_session
            .nonces
            .insert(operation, nonce.clone());
        self.profile_rename_session.ready = None;
        Ok(Start::Check(Check {
            token,
            nonce,
            operation,
            local,
            guid,
            name,
            generation: header(&self.db)?,
        }))
    }
    /// None is failed/unavailable observation, with no accepted command. A
    /// successful no-op returns a durable Unchanged operation without a stamp.
    pub fn finish_profile_rename_check(
        &mut self,
        check: Check,
        result: Option<Observation>,
    ) -> Result<Option<Operation>, Error> {
        let wall = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Clock)?
                .as_millis(),
        )
        .map_err(|_| Error::Clock)?;
        self.finish_profile_rename_check_at(check, result, wall)
    }
    pub(in crate::data) fn finish_profile_rename_check_at(
        &mut self,
        check: Check,
        result: Option<Observation>,
        wall: i64,
    ) -> Result<Option<Operation>, Error> {
        self.ready(check.token)?;
        if self
            .profile_rename_session
            .nonces
            .get(&check.operation)
            .is_none_or(|n| !Arc::ptr_eq(n, &check.nonce))
            || header(&self.db)? != check.generation
        {
            return Err(Error::StaleSession);
        }
        self.profile_rename_session.nonces.remove(&check.operation);
        gate(&self.db, &check.local)?;
        let Some(result) = result else {
            return Ok(None);
        };
        if result.local != check.local || result.guid != check.guid {
            return Err(Error::StaleSession);
        }
        // The store follows the native list before it checks it (open point
        // 21). A reconciliation that is held leaves the check as it was.
        self.reconcile_profiles(&result.native)?;
        let locals = sync::profiles::locals(&self.db, &result.native, BTreeMap::new())?;
        locals.validate().map_err(Error::SyncProfiles)?;
        let observed = locals
            .assignable
            .iter()
            .find(|p| p.id == check.local)
            .ok_or(Error::StaleSession)?;
        let native: Option<String> = self.db.query_row(
            "SELECT display_name FROM profiles WHERE local_id=?",
            [check.local.as_str()],
            |r| r.get(0),
        )?;
        if native.as_ref().is_some_and(|n| n != &observed.name) {
            return Err(Error::StaleSession);
        }
        profile_deletion::validate_rename_identity(
            &self.db,
            check.local.as_str(),
            &check.guid,
            result.incarnation,
        )?;
        if result.unavailable {
            return Ok(None);
        }
        let old = read(&self.db, check.operation)?;
        let r = if let Some(r) = old {
            if r.operation.stage != Stage::Prepared
                || r.operation.request.incarnation != result.incarnation
            {
                return Err(Error::StaleSession);
            }
            r
        } else {
            unused(&self.db, check.operation)?;
            let unchanged = phi_core::text::content_equal(&observed.name, &check.name);
            let intent = if unchanged {
                None
            } else {
                let floor = profile_content::name_floor(&self.db, check.local.as_str())?;
                let stamp = self.control.reserve(wall, floor)?;
                Some(profile_content::prepare_name(
                    &self.db,
                    check.local.as_str(),
                    &check.name,
                    stamp,
                )?)
            };
            let (_, revision) = model(&self.db, &check.local)?;
            let r = Record {
                operation: Operation {
                    request: Request {
                        store: check.token.store,
                        operation: check.operation,
                        local: check.local,
                        guid: check.guid,
                        incarnation: result.incarnation,
                        name: check.name,
                    },
                    stage: if unchanged {
                        Stage::Unchanged
                    } else {
                        Stage::Prepared
                    },
                    actual_name: None,
                },
                mount: check.token.generation,
                security: check.token.security,
                revision,
                intent,
                completion: None,
            };
            self.commit_lifecycle_checked(
                |db| r.write(db),
                |db| {
                    validate_local_subset(db)?;
                    validate(db, r.security)?;
                    Ok(())
                },
            )?;
            r
        };
        if r.operation.stage == Stage::Prepared {
            self.profile_rename_session.ready =
                Some((check.operation, check.token, header(&self.db)?));
        }
        Ok(Some(r.operation))
    }
    /// Persist uncertainty before the host's single incarnation-bound dispatch.
    /// The host must persist an exact receipt before reporting completion.
    pub fn issue_profile_rename(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        if self.profile_rename_session.ready != Some((operation, token, header(&self.db)?)) {
            return Err(Error::StaleSession);
        }
        self.profile_rename_session.ready = None;
        let mut r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        gate(&self.db, &r.operation.request.local)?;
        if r.operation.stage != Stage::Prepared
            || model(&self.db, &r.operation.request.local)?
                != (r.operation.request.guid.clone(), r.revision)
        {
            return Err(Error::StaleSession);
        }
        r.operation.stage = Stage::Unknown;
        r.mount = token.generation;
        r.security = token.security;
        self.commit_lifecycle_checked(
            |db| r.write(db),
            |db| {
                validate_local_subset(db)?;
                validate(db, r.security)?;
                Ok(())
            },
        )?;
        let nonce = Arc::new(());
        self.profile_rename_session
            .nonces
            .insert(operation, nonce.clone());
        Ok(Attempt {
            token,
            nonce,
            request: r.operation.request,
            lookup: false,
        })
    }
    pub fn lookup_profile_rename(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let r = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if r.operation.stage != Stage::Unknown {
            return Err(Error::InvalidData);
        }
        let nonce = Arc::new(());
        self.profile_rename_session
            .nonces
            .insert(operation, nonce.clone());
        Ok(Attempt {
            token,
            nonce,
            request: r.operation.request,
            lookup: true,
        })
    }
    pub fn finish_profile_rename(
        &mut self,
        attempt: Attempt,
        outcome: Outcome,
    ) -> Result<Operation, Error> {
        self.ready(attempt.token)?;
        let op = attempt.request.operation;
        if self
            .profile_rename_session
            .nonces
            .get(&op)
            .is_none_or(|n| !Arc::ptr_eq(n, &attempt.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.profile_rename_session.nonces.remove(&op);
        let mut r = read(&self.db, op)?.ok_or(Error::InvalidData)?;
        if r.operation.stage != Stage::Unknown || r.operation.request != attempt.request {
            return Err(Error::StaleSession);
        }
        match outcome {
            Outcome::Unresolved => return Ok(r.operation),
            Outcome::Refused => r.operation.stage = Stage::Refused,
            Outcome::Applied {
                local,
                guid,
                incarnation,
                name,
            } => {
                if local != r.operation.request.local
                    || guid != r.operation.request.guid
                    || incarnation != r.operation.request.incarnation
                    || name.is_empty()
                    || name.len() > wire::MAX_MESSAGE_BYTES / 4
                {
                    return Err(Error::InvalidData);
                }
                if model(&self.db, &local)? != (guid, r.revision) {
                    return Err(Error::RecoveryRequired);
                }
                let (rev, seq) = header(&self.db)?;
                r.completion = Some((
                    rev.checked_add(1).ok_or(Error::Exhausted)?,
                    seq.checked_add(1).ok_or(Error::Exhausted)?,
                ));
                r.operation.stage = Stage::Applied;
                r.operation.actual_name = Some(name);
            }
        }
        self.commit_lifecycle_checked(|db|{
            if let Some(actual)=&r.operation.actual_name {
                let revision=r.completion.ok_or(Error::InvalidData)?.0;
                profile_content::capture_initial_origin(db,r.operation.request.local.as_str())?;
                db.execute("UPDATE profiles SET display_name=?,revision=? WHERE local_id=? AND guid=? AND revision=?",params![actual,revision,r.operation.request.local.as_str(),r.operation.request.guid,r.revision])?;
                profile_content::complete_name(db,r.operation.request.local.as_str(),r.intent.clone().ok_or(Error::InvalidData)?,actual,revision)?;
            }
            r.write(db)?;Ok(())
        },|db|{
            validate_local_subset(db)?;
            validate(db,attempt.token.security)?;
            Ok(())
        })?;
        Ok(r.operation)
    }
}
