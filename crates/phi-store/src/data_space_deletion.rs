//! Exact Space-window retreat receipts. The host retains window selection and
//! execution; a durable Unknown reservation permits one dispatch, then lookup.
use super::*;
use phi_core::{ids::SpaceUuid, projection::Kind, sync::prepared::EntityKey, wire::updates};
use std::{collections::BTreeMap, sync::Arc};
use sync::metadata::space_tombstones as tombstones;
#[path = "data_local_space_deletion.rs"]
pub mod local;
#[path = "data_space_profile_link.rs"]
pub(in crate::data) mod profile_link;
const MAGIC: &[u8] = b"phi-space-hide-v1\0";
const DEFAULT: &str = "default-space";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Stage {
    Unknown = 2,
    Applied = 3,
    Refused = 4,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub store: StoreId,
    pub operation: OperationId,
    pub space: SpaceUuid,
    pub local: LocalSpaceId,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub request: Request,
    pub stage: Stage,
    pub completed_revision: Option<i64>,
    pub completed_sequence: Option<i64>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Exact durable request receipt: all affected windows have retreated and
    /// this operation is terminal. The adapter must match every Request field.
    Hidden,
    /// Durable terminal fence: this operation did not and cannot execute.
    NotHidden,
    Unknown,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Observation {
    /// Observes the logical window target, including an implicit default target
    /// without a physical Space row. This is not a model-existence assertion.
    Present {
        local: LocalSpaceId,
        importing: bool,
    },
    Unavailable,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Deferral {
    Importing,
    LastDefault,
}
#[derive(Debug)]
pub enum Decision {
    Dispatch(Attempt),
    Deferred(Deferral),
}
#[derive(Debug)]
pub enum Work {
    Lookup(Attempt),
    Done(Operation),
}
/// What a pull left for the host about Spaces. It is durable pending work,
/// not permission to execute a native effect: `lookup_sync_space_hide` and
/// `begin_sync_space_hide` admit each item under the current round.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PendingHides {
    /// Hides of this enrollment whose dispatch has no answer, in the order of
    /// their operations. The host is asked what each of them did.
    pub unanswered: Vec<OperationId>,
    /// Spaces that the account deleted and that still wait for their hide,
    /// in the order of their identities, without those of `unanswered`.
    pub spaces: Vec<SpaceUuid>,
}
#[derive(Debug)]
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
pub struct Review {
    owner: Owner,
    handle: sync::Handle,
    request: Request,
    revision: i64,
    binding: Binding,
    birthday: String,
    raw: Vec<u8>,
}
#[cfg(test)]
impl Review {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            owner: Owner::a23_probe(mount),
            handle: sync::Handle::a23_probe(mount),
            request: Request {
                store: StoreId::from_bytes([0xA2; 16]),
                operation: OperationId::from_bytes([0xA2; 16]),
                space: SpaceUuid::new("a23".into()).unwrap(),
                local: LocalSpaceId::new("a23".into()).unwrap(),
            },
            revision: 0,
            binding: Binding {
                mapping: None,
                row: None,
            },
            birthday: String::new(),
            raw: Vec::new(),
        }
    }
}
impl Review {
    pub fn local(&self) -> &LocalSpaceId {
        &self.request.local
    }
}
#[derive(Debug)]
pub struct Attempt {
    owner: Owner,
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
#[derive(Default)]
pub(super) struct Session {
    nonces: BTreeMap<OperationId, Arc<()>>,
    clock: Option<u64>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Binding {
    mapping: Option<(i64, i64)>,
    // Creation bytes and owner identify the retained model; reordering may
    // legitimately change its ordinary revision during an unknown effect.
    row: Option<(String, Vec<u8>)>,
}
#[derive(Clone)]
struct Completion {
    revision: i64,
    sequence: i64,
    wall: i64,
    raw: Vec<u8>,
}
#[derive(Clone)]
struct Purge {
    revision: i64,
    sequence: i64,
    wall: i64,
    removed_rules: Vec<Vec<u8>>,
    server_id: Option<String>,
    server_version: i64,
}
struct Record {
    request: Request,
    stage: Stage,
    mount: i64,
    security: i64,
    epoch: i64,
    reservation: i64,
    observed: i64,
    binding: Binding,
    birthday: String,
    raw: Vec<u8>,
    completion: Option<Completion>,
    purge: Option<Purge>,
}
fn key(space: &SpaceUuid) -> EntityKey {
    EntityKey {
        kind: Kind::Space,
        identity: space.as_bytes().to_vec(),
    }
}
fn unused(db: &Connection, operation: OperationId) -> Result<(), Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1)",[operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? { return Err(Error::OperationIdConflict) }
    Ok(())
}
fn binding(db: &Connection, request: &Request) -> Result<Binding, Error> {
    let mapping = if request.space.as_str() == DEFAULT {
        if request.local.as_str() != DEFAULT {
            return Err(Error::InvalidData);
        }
        None
    } else {
        Some(db.query_row("SELECT mapping_revision,provenance FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=? AND global_uuid=?",params![request.local.as_str(),request.space.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or(Error::RecoveryRequired)?)
    };
    let row = db
        .query_row(
            "SELECT profile_id,created_at FROM spaces WHERE local_id=?",
            [request.local.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if row.is_none() && request.space.as_str() != DEFAULT {
        return Err(Error::RecoveryRequired);
    }
    Ok(Binding { mapping, row })
}
fn current_epoch(db: &Connection, r: &Record) -> Result<bool, Error> {
    Ok(sync::read_state(db)?
        .is_some_and(|s| s.enrollment_epoch == r.epoch && s.enrollment_token.is_some())
        && !retirement::covered(db, r.epoch)?)
}
fn put_blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u64).to_be_bytes());
    out.extend(bytes)
}
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let value = input
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *input = &input[N..];
    Ok(value)
}
fn integer(input: &mut &[u8]) -> Result<i64, Error> {
    Ok(i64::from_be_bytes(take(input)?))
}
fn blob(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
    let value = input.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *input = &input[n..];
    Ok(value)
}
fn string(input: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(blob(input)?).map_err(|_| Error::InvalidData)
}
fn boolean(input: &mut &[u8]) -> Result<bool, Error> {
    match take::<1>(input)?[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidData),
    }
}
impl Record {
    fn public(&self) -> Operation {
        Operation {
            request: self.request.clone(),
            stage: self.stage,
            completed_revision: self.completion.as_ref().map(|c| c.revision),
            completed_sequence: self.completion.as_ref().map(|c| c.sequence),
        }
    }
    fn body(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend(self.request.store.as_bytes());
        out.extend(self.request.operation.as_bytes());
        for bytes in [
            self.request.space.as_bytes(),
            self.request.local.as_str().as_bytes(),
            self.birthday.as_bytes(),
            &self.raw,
        ] {
            put_blob(&mut out, bytes)
        }
        out.extend(self.reservation.to_be_bytes());
        out.extend(self.observed.to_be_bytes());
        out.push(u8::from(self.binding.mapping.is_some()));
        if let Some((revision, provenance)) = self.binding.mapping {
            out.extend(revision.to_be_bytes());
            out.extend(provenance.to_be_bytes())
        }
        out.push(u8::from(self.binding.row.is_some()));
        if let Some((profile, created)) = &self.binding.row {
            put_blob(&mut out, profile.as_bytes());
            put_blob(&mut out, created)
        }
        out
    }
    fn response(&self) -> Option<Vec<u8>> {
        self.completion.as_ref().map(|c| {
            let mut out = vec![];
            for n in [c.revision, c.sequence, c.wall] {
                out.extend(n.to_be_bytes())
            }
            put_blob(&mut out, &c.raw);
            if let Some(p) = &self.purge {
                for n in [p.revision, p.sequence, p.wall] {
                    out.extend(n.to_be_bytes());
                }
                put_blob(&mut out, p.server_id.as_deref().unwrap_or("").as_bytes());
                out.extend(p.server_version.to_be_bytes());
                out.extend((p.removed_rules.len() as u64).to_be_bytes());
                for id in &p.removed_rules {
                    put_blob(&mut out, id);
                }
            }
            out
        })
    }
    fn digest(&self, body: &[u8], response: Option<&[u8]>) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(MAGIC);
        for n in [self.mount, self.security, self.epoch, self.stage as i64] {
            h.update(n.to_be_bytes())
        }
        for b in [body, response.unwrap_or_default()] {
            h.update((b.len() as u64).to_be_bytes());
            h.update(b)
        }
        h.finalize().into()
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        let mut body = self.body();
        let response = self.response();
        body.extend(self.digest(&body, response.as_deref()));
        if body.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let op = self.request.operation.as_bytes().as_slice();
        db.execute("INSERT INTO host_effects(effect_uuid,operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,scope_generation,stage,request,reconciliation_policy,attempt_count,response) VALUES(?,?,5,?,?,?,?,?,?,NULL,?,?,1,1,?) ON CONFLICT(effect_uuid) DO UPDATE SET format_version=excluded.format_version,stage=excluded.stage,request=excluded.request,response=excluded.response",params![op,op,if self.purge.is_some(){2}else{1},self.request.local.as_str().as_bytes(),self.mount,self.security,self.epoch,self.binding.mapping.map(|m|m.0),self.stage as i64,body,response])?;
        Ok(())
    }
}
fn incoming(raw: &[u8], space: &SpaceUuid) -> Result<updates::Entity, Error> {
    let e = updates::decode_entity(raw).map_err(|_| Error::InvalidData)?;
    if !e.deleted
        || e.id.is_empty()
        || e.version <= 0
        || e.tag != key(space).tag().map_err(|_| Error::InvalidData)?
    {
        return Err(Error::InvalidData);
    }
    Ok(e)
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Record>, Error> {
    let mut q=db.prepare("SELECT operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,scope_generation,stage,request,reconciliation_policy,attempt_count,response FROM host_effects WHERE effect_uuid=?")?;
    let mut rows = q.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, Vec<u8>>(0)? != operation.as_bytes()
        || row.get::<_, i64>(1)? != 5
        || !matches!(row.get::<_, i64>(2)?, 1 | 2)
        || row.get::<_, Option<i64>>(8)?.is_some()
        || row.get::<_, i64>(11)? != 1
        || row.get::<_, i64>(12)? != 1
    {
        return Err(Error::InvalidData);
    }
    let bytes: Vec<u8> = row.get(10)?;
    if bytes.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = bytes.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = StoreId::from_bytes(take(&mut input)?);
    let op = OperationId::from_bytes(take(&mut input)?);
    let space = SpaceUuid::new(string(&mut input)?).map_err(|_| Error::InvalidData)?;
    let local = LocalSpaceId::new(string(&mut input)?).map_err(|_| Error::InvalidData)?;
    let birthday = string(&mut input)?;
    let raw = blob(&mut input)?;
    let reservation = integer(&mut input)?;
    let observed = integer(&mut input)?;
    let mapping = if boolean(&mut input)? {
        Some((integer(&mut input)?, integer(&mut input)?))
    } else {
        None
    };
    let model = if boolean(&mut input)? {
        Some((string(&mut input)?, blob(&mut input)?))
    } else {
        None
    };
    let digest = take::<32>(&mut input)?;
    let stage = match row.get::<_, i64>(9)? {
        2 => Stage::Unknown,
        3 => Stage::Applied,
        4 => Stage::Refused,
        _ => return Err(Error::InvalidData),
    };
    let response: Option<Vec<u8>> = row.get(13)?;
    let mut purge = None;
    let completion = response
        .as_deref()
        .map(|mut input| {
            let c = Completion {
                revision: integer(&mut input)?,
                sequence: integer(&mut input)?,
                wall: integer(&mut input)?,
                raw: blob(&mut input)?,
            };
            if row.get::<_, i64>(2)? == 2 {
                let mut p = Purge {
                    revision: integer(&mut input)?,
                    sequence: integer(&mut input)?,
                    wall: integer(&mut input)?,
                    removed_rules: vec![],
                    server_id: {
                        let id = string(&mut input)?;
                        if id.is_empty() { None } else { Some(id) }
                    },
                    server_version: integer(&mut input)?,
                };
                let count = u64::from_be_bytes(take(&mut input)?);
                if count > input.len() as u64 / 8 {
                    return Err(Error::InvalidData);
                }
                for _ in 0..count {
                    p.removed_rules.push(blob(&mut input)?);
                }
                purge = Some(p);
            }
            if !input.is_empty() {
                return Err(Error::InvalidData);
            }
            Ok(c)
        })
        .transpose()?;
    let r = Record {
        request: Request {
            store,
            operation: op,
            space,
            local,
        },
        stage,
        mount: row.get(4)?,
        security: row.get(5)?,
        epoch: row.get(6)?,
        reservation,
        observed,
        binding: Binding {
            mapping,
            row: model,
        },
        birthday,
        raw,
        completion,
        purge,
    };
    let (revision, sequence) = header(db)?;
    let stored: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if !input.is_empty()
        || store.as_bytes() != stored.as_slice()
        || op != operation
        || row.get::<_, Vec<u8>>(3)? != r.request.local.as_str().as_bytes()
        || row.get::<_, Option<i64>>(7)? != mapping.map(|m| m.0)
        || r.mount < 0
        || r.security < 0
        || r.epoch < 1
        || r.observed < 0
        || r.reservation < 1
        || r.reservation > revision
        || r.birthday.is_empty()
        || (stage == Stage::Unknown) != r.completion.is_none()
        || mapping.is_none() != (r.request.space.as_str() == DEFAULT)
        || (r.request.space.as_str() == DEFAULT && r.request.local.as_str() != DEFAULT)
        || mapping.is_some_and(|(v, p)| v < 0 || v > r.reservation || !(1..=4).contains(&p))
        || (r.binding.row.is_none() && r.request.space.as_str() != DEFAULT)
        || digest != r.digest(&r.body(), response.as_deref())
    {
        return Err(Error::InvalidData);
    }
    let original = incoming(&r.raw, &r.request.space)?;
    if let Some((profile, created)) = &r.binding.row {
        LocalProfileId::new(profile.clone()).map_err(|_| Error::InvalidData)?;
        phi_core::timestamp::LocalTimestamp::decode(created).map_err(|_| Error::InvalidData)?;
    }
    if let Some(c) = &r.completion {
        if c.revision <= r.reservation
            || c.revision > revision
            || c.sequence < 1
            || c.sequence > sequence
            || c.wall < 0
        {
            return Err(Error::InvalidData);
        }
        if incoming(&c.raw, &r.request.space)?.version < original.version {
            return Err(Error::InvalidData);
        }
    }
    if let Some(p) = &r.purge {
        let c = r.completion.as_ref().ok_or(Error::InvalidData)?;
        if r.stage != Stage::Applied
            || p.revision <= c.revision
            || p.revision > revision
            || p.sequence <= c.sequence
            || p.sequence > sequence
            || p.wall < 0
            || p.wall.saturating_sub(c.wall) <= phi_core::sync::space_deletion::RETENTION_MS
            || p.removed_rules.windows(2).any(|ids| ids[0] >= ids[1])
            || p.server_version < 0
            || (p.server_version > 0 && p.server_id.is_none())
        {
            return Err(Error::InvalidData);
        }
        for id in &p.removed_rules {
            phi_core::ids::RuleUuid::from_utf8(id).map_err(|_| Error::InvalidData)?;
        }
    } else if row.get::<_, i64>(2)? != 1 {
        return Err(Error::InvalidData);
    }
    Ok(Some(r))
}
fn records(db: &Connection) -> Result<Vec<Record>, Error> {
    let mut q =
        db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=5 ORDER BY effect_uuid")?;
    q.query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|op| {
            read(
                db,
                OperationId::from_bytes(op?.try_into().map_err(|_| Error::InvalidData)?),
            )?
            .ok_or(Error::InvalidData)
        })
        .collect()
}
fn history(db: &Connection, r: &Record) -> Result<(), Error> {
    for raw in std::iter::once(&r.raw).chain(r.completion.as_ref().map(|c| &c.raw)) {
        let e = incoming(raw, &r.request.space)?;
        let stored:Option<(String,Vec<u8>)>=db.query_row("SELECT birthday,envelope FROM unreadable_arrivals WHERE tag_hash=? AND server_version=? AND ((reason=5 AND disposition IN (2,7)) OR (reason=4 AND disposition IN (2,8)))",params![e.tag,e.version],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let Some((birthday, body)) = stored else {
            return Err(Error::InvalidData);
        };
        if birthday != r.birthday || !sync::arrivals::decode(&body)?.iter().any(|e| e.raw == *raw) {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    local::validate(db, security)?;
    let mut pending = std::collections::BTreeSet::new();
    for r in records(db)? {
        if r.security > security {
            return Err(Error::InvalidData);
        }
        if !current_epoch(db, &r)? {
            if r.stage == Stage::Unknown || !retirement::covered(db, r.epoch)? {
                return Err(Error::InvalidData);
            }
            continue;
        }
        history(db, &r)?;
        if let Some(purged) = purged_binding(db, &r.request.space, &r.binding)? {
            if r.stage == Stage::Unknown
                || r.completion
                    .as_ref()
                    .is_none_or(|c| c.revision >= purged.revision)
            {
                return Err(Error::InvalidData);
            }
            let c = tombstones::current(db, &key(&r.request.space))?;
            if c.purged != Some(purged.wall)
                || !c.hidden
                || c.deleted.is_none()
                || (r.stage == Stage::Applied && c.deleted != r.completion.as_ref().map(|v| v.wall))
                || c.id != purged.server_id
                || c.version != purged.server_version
                || !sync::metadata::space_retention::absent(db, r.request.local.as_str())?
                || db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=?)",
                    [r.request.space.as_bytes()],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(Error::InvalidData);
            }
            continue;
        }
        if profile_link::binding_removed(db, &r)? {
            let c = tombstones::current(db, &key(&r.request.space))?;
            if !c.hidden
                || c.pending_tombstone
                || (r.stage == Stage::Applied && c.deleted != r.completion.as_ref().map(|v| v.wall))
                || db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=?)",
                    [r.request.space.as_bytes()],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(Error::InvalidData);
            }
            continue;
        }
        if binding(db, &r.request)? != r.binding {
            return Err(Error::InvalidData);
        }
        let c = tombstones::current(db, &key(&r.request.space))?;
        let visibility: Option<i64> = db
            .query_row(
                "SELECT visibility FROM spaces WHERE local_id=?",
                [r.request.local.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        match r.stage {
            Stage::Unknown
                if !pending.insert(r.request.local.clone())
                    || !c.pending_tombstone
                    || c.hidden
                    || visibility.is_some_and(|v| v != 0) =>
            {
                return Err(Error::InvalidData);
            }
            Stage::Applied
                if !c.hidden
                    || c.pending_tombstone
                    || c.deleted != r.completion.as_ref().map(|c| c.wall)
                    || visibility.is_some_and(|v| v != 1) =>
            {
                return Err(Error::InvalidData);
            }
            _ => {}
        }
    }
    Ok(())
}
pub(super) fn hidden(db: &Connection, k: &EntityKey, deleted: i64) -> Result<bool, Error> {
    for r in records(db)? {
        if key(&r.request.space) == *k
            && r.stage == Stage::Applied
            && current_epoch(db, &r)?
            && r.completion.as_ref().is_some_and(|c| c.wall == deleted)
        {
            history(db, &r)?;
            return Ok(true);
        }
    }
    Ok(false)
}
pub(super) fn writable(db: &Connection, local: &str) -> Result<bool, Error> {
    if !self::local::writable(db, local)? {
        return Ok(false);
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND local_claim=? AND (hidden<>0 OR deleted_at_ms IS NOT NULL OR purged_at_ms IS NOT NULL))",[local],|r|r.get::<_,bool>(0))? {
        return Ok(false);
    }
    let mut q = db.prepare("SELECT stage,enrollment_epoch FROM host_effects WHERE kind=5 AND stage IN (2,3) AND target_identity=?")?;
    for row in q.query_map([local.as_bytes()], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (stage, epoch) = row?;
        // Merely changing epochs is not proof of retirement. Unknown native
        // work always fences writes, including a malformed cross-epoch record.
        if stage == Stage::Unknown as i64 || !retirement::covered(db, epoch)? {
            return Ok(false);
        }
    }
    Ok(true)
}
/// Whether a Space that may still be shown is on its way out, whoever decided
/// it and however far it came. Rows that are put into it now would go with it.
/// Beside what [`writable`] refuses (a hide that is running or done):
/// - the account's deletion is here and waits for the host, or for another
///   Space to be there ([`Deferral::LastDefault`]), or this device owes the
///   account the deletion (`pending_tombstone`, `pending_delete`);
/// - the account's deletion arrived and names a Space that was not known by
///   its identity then (`unmatched_tombstones`).
///
/// A deletion of the owner Profile is not one of them: a Space that is shown
/// and not on its way out itself makes the device keep the Profile
/// (`profile_remote_deletion`, `profile_deletion::decision`), and the Spaces
/// of a Profile that goes were hidden before it.
///
/// An ordinary edit does not ask this: a user may use what they still see.
pub(super) fn doomed(db: &Connection, local: &str) -> Result<bool, Error> {
    if !writable(db, local)? {
        return Ok(true);
    }
    let (kind, id) = if local == DEFAULT {
        (0, "")
    } else {
        (1, local)
    };
    let mut identities = db
        .prepare("SELECT CAST(global_uuid AS BLOB) FROM space_mappings WHERE local_ref_kind=? AND local_ref_id=? UNION SELECT identity FROM entity_cursors WHERE kind=2 AND local_claim=?")?
        .query_map(params![kind, id, local], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
    if local == DEFAULT {
        // Reserved: it names the Space before any mapping does.
        identities.insert(DEFAULT.as_bytes().to_vec());
    }
    for identity in identities {
        let key = EntityKey {
            kind: phi_core::projection::Kind::Space,
            identity,
        };
        if tombstones::blocked(db, &key)? {
            return Ok(true);
        }
        let tag = key.tag().map_err(|_| Error::InvalidData)?;
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?1 AND server_version>coalesce((SELECT server_version FROM entity_cursors WHERE kind=2 AND identity=?2),0))",
            params![tag, key.identity],
            |r| r.get(0),
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}
fn dispatchable(db: &Connection, request: &Request) -> Result<(), Error> {
    if !writable(db, request.local.as_str())? {
        return Err(Error::Busy);
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=1 AND c.kind=2 AND c.identity=?)",[request.space.as_bytes()],|r|r.get::<_,bool>(0))? {return Err(Error::RecoveryRequired)}
    if let Some((profile, _)) = binding(db, request)?.row
        && !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0)",
            [profile],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}
fn last_default(db: &Connection, request: &Request) -> Result<bool, Error> {
    if request.space.as_str() != DEFAULT {
        return Ok(false);
    }
    let mut live = std::collections::BTreeSet::new();
    let mut q=db.prepare("SELECT s.local_id,s.name,s.color_hex,s.icon_name FROM spaces s WHERE s.visibility=0 AND NOT EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind=2 AND c.local_claim=s.local_id AND (c.hidden<>0 OR c.deleted_at_ms IS NOT NULL OR c.purged_at_ms IS NOT NULL))")?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        if id == "incognito-space" || id.starts_with("space.incognito") {
            continue;
        }
        let e = wire::SpaceEntity {
            name: Some(wire::SettingValue::string(&r.get::<_, String>(1)?, 0)),
            color_hex: Some(wire::SettingValue::string(&r.get::<_, String>(2)?, 0)),
            icon_name: Some(wire::SettingValue::string(&r.get::<_, String>(3)?, 0)),
            ..Default::default()
        };
        if !phi_core::merge::space_refuses(&e) {
            live.insert(id);
        }
    }
    Ok(live == std::collections::BTreeSet::from([DEFAULT.to_owned()]))
}
impl Store<'_, '_> {
    fn space_hide_time(&mut self, now: u64) -> Result<(), Error> {
        if self
            .space_deletion_session
            .clock
            .is_some_and(|old| now < old)
        {
            return Err(Error::InvalidData);
        }
        now.checked_add(120000).ok_or(Error::Exhausted)?;
        self.space_deletion_session.clock = Some(now);
        Ok(())
    }
    fn space_hide_owner(&mut self, operation: OperationId, now: u64) -> Result<Owner, Error> {
        self.space_hide_time(now)?;
        let nonce = Arc::new(());
        self.space_deletion_session
            .nonces
            .insert(operation, nonce.clone());
        Ok(Owner {
            mount: self.token,
            operation,
            nonce,
            deadline: now + 120000,
        })
    }
    fn consume_space_hide_owner(&mut self, owner: &Owner, now: u64) -> Result<(), Error> {
        self.ready(owner.mount)?;
        if self
            .space_deletion_session
            .nonces
            .get(&owner.operation)
            .is_none_or(|n| !Arc::ptr_eq(n, &owner.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.space_hide_time(now)?;
        self.space_deletion_session.nonces.remove(&owner.operation);
        if now >= owner.deadline {
            return Err(Error::StaleSession);
        }
        Ok(())
    }
    pub fn begin_sync_space_hide(
        &mut self,
        token: MountToken,
        handle: &sync::Handle,
        operation: OperationId,
        space: SpaceUuid,
        now: u64,
    ) -> Result<Review, Error> {
        self.round_step(|store| {
            store.begin_sync_space_hide_step(token, handle, operation, space, now)
        })
    }
    fn begin_sync_space_hide_step(
        &mut self,
        token: MountToken,
        handle: &sync::Handle,
        operation: OperationId,
        space: SpaceUuid,
        now: u64,
    ) -> Result<Review, Error> {
        self.ready(token)?;
        self.admit_remote_native_deletion(handle)?;
        unused(&self.db, operation)?;
        let (birthday, raw) = tombstones::source(&self.db, &key(&space), false)?;
        let local =
            tombstones::attachment(&self.db, space.as_bytes())?.ok_or(Error::RecoveryRequired)?;
        let request = Request {
            store: token.store,
            operation,
            space,
            local: LocalSpaceId::new(local).map_err(|_| Error::InvalidData)?,
        };
        dispatchable(&self.db, &request)?;
        let binding = binding(&self.db, &request)?;
        Ok(Review {
            owner: self.space_hide_owner(operation, now)?,
            handle: handle.clone(),
            request,
            revision: header(&self.db)?.0,
            binding,
            birthday,
            raw,
        })
    }
    pub fn finish_sync_space_hide_review(
        &mut self,
        a: Review,
        observation: Observation,
        now: u64,
        wall_ms: i64,
    ) -> Result<Decision, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| {
            store.finish_sync_space_hide_review_step(a, observation, now, wall_ms)
        })
    }
    fn finish_sync_space_hide_review_step(
        &mut self,
        a: Review,
        observation: Observation,
        now: u64,
        wall_ms: i64,
    ) -> Result<Decision, Error> {
        self.a23_dispatch_guard()?;
        self.consume_space_hide_owner(&a.owner, now)?;
        self.admit_remote_native_deletion(&a.handle)?;
        if wall_ms < 0 {
            return Err(Error::InvalidData);
        }
        let Observation::Present { local, importing } = observation else {
            return Err(Error::RecoveryRequired);
        };
        if local != a.request.local
            || header(&self.db)?.0 != a.revision
            || binding(&self.db, &a.request)? != a.binding
            || tombstones::source(&self.db, &key(&a.request.space), false)?
                != (a.birthday.clone(), a.raw.clone())
        {
            return Err(Error::StaleSession);
        }
        dispatchable(&self.db, &a.request)?;
        if importing {
            return Ok(Decision::Deferred(Deferral::Importing));
        }
        if last_default(&self.db, &a.request)? {
            return Ok(Decision::Deferred(Deferral::LastDefault));
        }
        let r = Record {
            request: a.request,
            stage: Stage::Unknown,
            mount: self.token.generation,
            security: self.token.security,
            epoch: sync::read_state(&self.db)?
                .ok_or(Error::InvalidData)?
                .enrollment_epoch,
            reservation: a.revision.checked_add(1).ok_or(Error::Exhausted)?,
            observed: wall_ms,
            binding: a.binding,
            birthday: a.birthday,
            raw: a.raw,
            completion: None,
            purge: None,
        };
        // The record of the dispatch, which no family shows.
        self.commit_lifecycle_as(
            read::Families::NONE,
            |db| {
                unused(db, r.request.operation)?;
                dispatchable(db, &r.request)?;
                r.write(db)
            },
            |_| Ok(()),
        )?;
        Ok(Decision::Dispatch(Attempt {
            owner: self.space_hide_owner(r.request.operation, now)?,
            request: r.request,
            lookup: false,
        }))
    }
    /// The Space hides that wait for the host. It reads durable state only
    /// and grants nothing.
    pub fn pending_sync_space_hides(&self, token: MountToken) -> Result<PendingHides, Error> {
        self.ready(token)?;
        let mut pending = PendingHides::default();
        let mut waiting = std::collections::BTreeSet::new();
        for r in records(&self.db)? {
            if r.stage == Stage::Unknown && current_epoch(&self.db, &r)? {
                waiting.insert(r.request.space.as_bytes().to_vec());
                pending.unanswered.push(r.request.operation);
            }
        }
        let mut q = self.db.prepare(
            "SELECT identity FROM entity_cursors WHERE kind=2 AND pending_tombstone<>0 ORDER BY identity",
        )?;
        for identity in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            let identity = identity?;
            if !waiting.contains(&identity) {
                pending
                    .spaces
                    .push(SpaceUuid::from_utf8(&identity).map_err(|_| Error::InvalidData)?);
            }
        }
        Ok(pending)
    }
    pub fn lookup_sync_space_hide(
        &mut self,
        token: MountToken,
        operation: OperationId,
        now: u64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| store.lookup_sync_space_hide_step(token, operation, now))
    }
    fn lookup_sync_space_hide_step(
        &mut self,
        token: MountToken,
        operation: OperationId,
        now: u64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let r = read(&self.db, operation)?.ok_or(Error::RecoveryRequired)?;
        if r.stage != Stage::Unknown {
            return Ok(Work::Done(r.public()));
        }
        Ok(Work::Lookup(Attempt {
            owner: self.space_hide_owner(operation, now)?,
            request: r.request,
            lookup: true,
        }))
    }
    pub fn finish_sync_space_hide(
        &mut self,
        a: Attempt,
        outcome: Outcome,
        now: u64,
        wall_ms: i64,
    ) -> Result<Operation, Error> {
        self.round_step(|store| store.finish_sync_space_hide_step(a, outcome, now, wall_ms))
    }
    fn finish_sync_space_hide_step(
        &mut self,
        a: Attempt,
        outcome: Outcome,
        now: u64,
        wall_ms: i64,
    ) -> Result<Operation, Error> {
        self.consume_space_hide_owner(&a.owner, now)?;
        if wall_ms < 0 {
            return Err(Error::InvalidData);
        }
        let mut r = read(&self.db, a.request.operation)?.ok_or(Error::InvalidData)?;
        if r.stage != Stage::Unknown
            || r.request != a.request
            || !current_epoch(&self.db, &r)?
            || binding(&self.db, &r.request)? != r.binding
        {
            return Err(Error::StaleSession);
        }
        if outcome == Outcome::Unknown {
            return Ok(r.public());
        }
        history(&self.db, &r)?;
        let (birthday, mut raw) = match tombstones::source(&self.db, &key(&r.request.space), true) {
            Ok(source) => source,
            Err(Error::RecoveryRequired) => (r.birthday.clone(), r.raw.clone()),
            Err(e) => return Err(e),
        };
        if birthday != r.birthday {
            return Err(Error::StaleSession);
        }
        // Quarantining the original source cannot demote an issued operation to
        // an older matched tombstone. Its exact historical source still settles it.
        if incoming(&raw, &r.request.space)?.version < incoming(&r.raw, &r.request.space)?.version {
            raw = r.raw.clone();
        }
        let (revision, sequence) = header(&self.db)?;
        r.stage = if outcome == Outcome::Hidden {
            Stage::Applied
        } else {
            Stage::Refused
        };
        r.completion = Some(Completion {
            revision: revision.checked_add(1).ok_or(Error::Exhausted)?,
            sequence: sequence.checked_add(1).ok_or(Error::Exhausted)?,
            wall: wall_ms,
            raw: raw.clone(),
        });
        // A hidden Space leaves the strip with its tree, Pins and rules.
        self.commit_lifecycle_as(
            read::SPACE_TOMBSTONES,
            |db| {
                if r.stage == Stage::Applied {
                    tombstones::finish_hide(db, &key(&r.request.space), &raw, wall_ms)?;
                    db.execute(
                        "UPDATE spaces SET visibility=1,revision=? WHERE local_id=?",
                        params![revision + 1, r.request.local.as_str()],
                    )?;
                }
                r.write(db)
            },
            |_| Ok(()),
        )?;
        Ok(r.public())
    }
}

fn purged_binding(
    db: &Connection,
    space: &SpaceUuid,
    binding: &Binding,
) -> Result<Option<Purge>, Error> {
    for r in records(db)? {
        if &r.request.space == space
            && &r.binding == binding
            && current_epoch(db, &r)?
            && let Some(p) = r.purge
        {
            return Ok(Some(p));
        }
    }
    Ok(None)
}
pub(super) fn record_purge(
    db: &Connection,
    key: &EntityKey,
    wall: i64,
    removed_rules: Vec<Vec<u8>>,
) -> Result<(), Error> {
    if local::record_purge(db, key, wall, &removed_rules)? {
        return Ok(());
    }
    let (revision, sequence) = header(db)?;
    for mut r in records(db)? {
        if r.request.space.as_bytes() == key.identity
            && r.stage == Stage::Applied
            && current_epoch(db, &r)?
        {
            if r.purge.is_some()
                || (!profile_link::removed(db, &r)? && binding(db, &r.request)? != r.binding)
            {
                return Err(Error::InvalidData);
            }
            let cursor = tombstones::current(db, key)?;
            r.purge = Some(Purge {
                revision: revision.checked_add(1).ok_or(Error::Exhausted)?,
                sequence: sequence.checked_add(1).ok_or(Error::Exhausted)?,
                wall,
                removed_rules,
                server_id: cursor.id,
                server_version: cursor.version,
            });
            return r.write(db);
        }
    }
    Err(Error::RecoveryRequired)
}
pub(super) fn purged(db: &Connection, key: &EntityKey, wall: i64) -> Result<bool, Error> {
    for r in records(db)? {
        if r.request.space.as_bytes() == key.identity
            && current_epoch(db, &r)?
            && r.purge.as_ref().is_some_and(|p| p.wall == wall)
        {
            return Ok(true);
        }
    }
    Ok(false)
}
// Either exact strict-retention evidence or a completed parent cascade can
// account for a physically absent rule. Parent removal is not a retention date.
pub(super) fn removed_rule_from(db: &Connection, id: &[u8], parent: &str) -> Result<bool, Error> {
    if profile_deletion::space_cascade::removed_rule(db, id, parent)? {
        return Ok(true);
    }
    if local::purged_rule(db, id, parent)? {
        return Ok(true);
    }
    for r in records(db)? {
        if current_epoch(db, &r)?
            && parent == r.request.local.as_str()
            && r.purge.as_ref().is_some_and(|p| {
                p.removed_rules
                    .binary_search_by(|v| v.as_slice().cmp(id))
                    .is_ok()
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn purged_association(
    db: &Connection,
    key: &EntityKey,
    id: Option<&str>,
    version: i64,
    wall: i64,
) -> Result<bool, Error> {
    for r in records(db)? {
        if r.request.space.as_bytes() == key.identity
            && current_epoch(db, &r)?
            && r.purge.as_ref().is_some_and(|p| {
                p.wall == wall && p.server_id.as_deref() == id && p.server_version == version
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}
