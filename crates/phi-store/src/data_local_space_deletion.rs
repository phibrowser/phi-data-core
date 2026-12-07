//! Local user intent has its own window receipt. It never fabricates a remote
//! tombstone. Unknown dispatches fence the whole domain until exact lookup.
use super::*;
use phi_core::ids::LocalTabId;
const LOCAL_MAGIC: &[u8] = b"phi-local-space-delete-v1\0";
#[path = "data_local_space_profile_link.rs"]
pub(in crate::data) mod profile_link;

fn parent_removed(db: &Connection, r: &Record) -> Result<bool, Error> {
    if r.stage != Stage::Applied {
        return Ok(false);
    }
    profile_deletion::space_cascade::removed(db, r.request.operation, profile_link::proof(r)?)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub store: StoreId,
    pub operation: OperationId,
    pub local: LocalSpaceId,
    pub profile: LocalProfileId,
    pub created: LocalTimestamp,
    pub space: Option<SpaceUuid>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub request: Request,
    pub stage: Stage,
    pub completed_revision: Option<i64>,
    pub completed_sequence: Option<i64>,
}
#[derive(Debug)]
pub enum Start {
    Review(Review),
    Existing(Operation),
}
#[derive(Debug)]
pub enum Decision {
    Dispatch(Attempt),
    Importing,
    LastUserSpace,
}
#[derive(Debug)]
pub enum Work {
    Lookup(Attempt),
    Done(Operation),
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Retention {
    pub examined: usize,
    pub purged: usize,
    pub deferred: usize,
    pub more: bool,
    pub after: Option<OperationId>,
}
#[derive(Debug)]
pub struct Review {
    owner: Owner,
    request: Request,
    mapping: Option<(i64, i64)>,
    revision: i64,
}
#[cfg(test)]
impl Review {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            owner: Owner::a23_probe(mount),
            request: Request {
                store: StoreId::from_bytes([0xA2; 16]),
                operation: OperationId::from_bytes([0xA2; 16]),
                local: LocalSpaceId::new("a23".into()).unwrap(),
                profile: LocalProfileId::new("Default".into()).unwrap(),
                created: LocalTimestamp::from_unix_milliseconds(0),
                space: None,
            },
            mapping: None,
            revision: 0,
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
    request: Box<Request>,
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
#[derive(Clone)]
struct Completion {
    revision: i64,
    sequence: i64,
    date: LocalTimestamp,
    stamp: i64,
}
#[derive(Clone)]
pub(in crate::data) struct Purge {
    pub revision: i64,
    pub sequence: i64,
    pub wall: i64,
    pub deleted: i64,
    pub server_id: Option<String>,
    pub version: i64,
    pub rules: Vec<Vec<u8>>,
}
struct Record {
    request: Request,
    mapping: Option<(i64, i64)>,
    mount: i64,
    security: i64,
    epoch: i64,
    reservation: i64,
    stage: Stage,
    completion: Option<Completion>,
    purge: Option<Purge>,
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
        let mut b = LOCAL_MAGIC.to_vec();
        b.extend(self.request.store.as_bytes());
        b.extend(self.request.operation.as_bytes());
        for s in [self.request.local.as_str(), self.request.profile.as_str()] {
            put_blob(&mut b, s.as_bytes());
        }
        put_blob(&mut b, &self.request.created.encode());
        b.push(u8::from(self.request.space.is_some()));
        if let Some(s) = &self.request.space {
            put_blob(&mut b, s.as_bytes());
        }
        b.push(u8::from(self.mapping.is_some()));
        if let Some((r, p)) = self.mapping {
            b.extend(r.to_be_bytes());
            b.extend(p.to_be_bytes());
        }
        b.extend(self.reservation.to_be_bytes());
        b
    }
    fn response(&self) -> Option<Vec<u8>> {
        self.completion.as_ref().map(|c| {
            let mut b = vec![];
            for n in [c.revision, c.sequence, c.stamp] {
                b.extend(n.to_be_bytes());
            }
            put_blob(&mut b, &c.date.encode());
            if let Some(p) = &self.purge {
                for n in [p.revision, p.sequence, p.wall, p.deleted, p.version] {
                    b.extend(n.to_be_bytes());
                }
                put_blob(&mut b, p.server_id.as_deref().unwrap_or("").as_bytes());
                b.extend((p.rules.len() as u64).to_be_bytes());
                for rule in &p.rules {
                    put_blob(&mut b, rule);
                }
            }
            b
        })
    }
    fn digest(&self, body: &[u8], response: Option<&[u8]>) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(LOCAL_MAGIC);
        for n in [self.mount, self.security, self.epoch, self.stage as i64] {
            h.update(n.to_be_bytes());
        }
        h.update((body.len() as u64).to_be_bytes());
        h.update(body);
        h.update([u8::from(response.is_some())]);
        if let Some(r) = response {
            h.update((r.len() as u64).to_be_bytes());
            h.update(r);
        }
        h.finalize().into()
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        let mut b = self.body();
        let response = self.response();
        b.extend(self.digest(&b, response.as_deref()));
        if b.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let op = self.request.operation.as_bytes().as_slice();
        db.execute("INSERT INTO host_effects(effect_uuid,operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,scope_generation,stage,request,reconciliation_policy,attempt_count,response) VALUES(?,?,6,?,?,?,?,?,?,NULL,?,?,1,1,?) ON CONFLICT(effect_uuid) DO UPDATE SET format_version=excluded.format_version,stage=excluded.stage,request=excluded.request,response=excluded.response",params![op,op,if self.purge.is_some(){2}else{1},self.request.local.as_str().as_bytes(),self.mount,self.security,self.epoch,self.mapping.map(|m|m.0),self.stage as i64,b,response])?;
        Ok(())
    }
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Record>, Error> {
    let mut q=db.prepare("SELECT operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,scope_generation,stage,request,reconciliation_policy,attempt_count,response FROM host_effects WHERE effect_uuid=?")?;
    let mut rows = q.query([operation.as_bytes().as_slice()])?;
    let Some(r) = rows.next()? else {
        return Ok(None);
    };
    if r.get::<_, i64>(1)? != 6 {
        return Err(Error::OperationIdConflict);
    }
    if r.get::<_, Vec<u8>>(0)? != operation.as_bytes()
        || ![1, 2].contains(&r.get::<_, i64>(2)?)
        || r.get::<_, Option<i64>>(8)?.is_some()
        || r.get::<_, i64>(11)? != 1
        || r.get::<_, i64>(12)? != 1
    {
        return Err(Error::InvalidData);
    }
    let body: Vec<u8> = r.get(10)?;
    if body.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut b = body.strip_prefix(LOCAL_MAGIC).ok_or(Error::InvalidData)?;
    let store = StoreId::from_bytes(take(&mut b)?);
    let op = OperationId::from_bytes(take(&mut b)?);
    let local = LocalSpaceId::new(string(&mut b)?).map_err(|_| Error::InvalidData)?;
    let profile = LocalProfileId::new(string(&mut b)?).map_err(|_| Error::InvalidData)?;
    let created = LocalTimestamp::decode(&blob(&mut b)?).map_err(|_| Error::InvalidData)?;
    let space = if boolean(&mut b)? {
        Some(SpaceUuid::new(string(&mut b)?).map_err(|_| Error::InvalidData)?)
    } else {
        None
    };
    let mapping = if boolean(&mut b)? {
        Some((integer(&mut b)?, integer(&mut b)?))
    } else {
        None
    };
    let reservation = integer(&mut b)?;
    let digest = take::<32>(&mut b)?;
    if !b.is_empty() {
        return Err(Error::InvalidData);
    }
    let stage = match r.get::<_, i64>(9)? {
        2 => Stage::Unknown,
        3 => Stage::Applied,
        4 => Stage::Refused,
        _ => return Err(Error::InvalidData),
    };
    let response: Option<Vec<u8>> = r.get(13)?;
    let mut purge = None;
    let completion = response
        .as_deref()
        .map(|mut b| {
            let c = Completion {
                revision: integer(&mut b)?,
                sequence: integer(&mut b)?,
                stamp: integer(&mut b)?,
                date: LocalTimestamp::decode(&blob(&mut b)?).map_err(|_| Error::InvalidData)?,
            };
            if r.get::<_, i64>(2)? == 2 {
                let mut p = Purge {
                    revision: integer(&mut b)?,
                    sequence: integer(&mut b)?,
                    wall: integer(&mut b)?,
                    deleted: integer(&mut b)?,
                    version: integer(&mut b)?,
                    server_id: {
                        let id = string(&mut b)?;
                        (!id.is_empty()).then_some(id)
                    },
                    rules: vec![],
                };
                let count = u64::from_be_bytes(take(&mut b)?);
                if count > b.len() as u64 / 8 {
                    return Err(Error::InvalidData);
                }
                for _ in 0..count {
                    p.rules.push(blob(&mut b)?);
                }
                purge = Some(p);
            }
            if !b.is_empty() {
                return Err(Error::InvalidData);
            }
            Ok(c)
        })
        .transpose()?;
    let record = Record {
        request: Request {
            store,
            operation: op,
            local,
            profile,
            created,
            space,
        },
        mapping,
        mount: r.get(4)?,
        security: r.get(5)?,
        epoch: r.get(6)?,
        reservation,
        stage,
        completion,
        purge,
    };
    let (revision, sequence) = header(db)?;
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if actual != store.as_bytes()
        || op != operation
        || r.get::<_, Vec<u8>>(3)? != record.request.local.as_str().as_bytes()
        || r.get::<_, Option<i64>>(7)? != mapping.map(|m| m.0)
        || record.mount < 0
        || record.security < 0
        || record.epoch < 0
        || reservation < 1
        || reservation > revision
        || record.completion.is_some() != (stage != Stage::Unknown)
        || mapping.is_some_and(|(r, p)| r < 0 || r > reservation || !(0..=3).contains(&p))
        || (record.request.space.is_some() && record.epoch == 0)
        || (mapping.is_some()
            != (record
                .request
                .space
                .as_ref()
                .is_some_and(|s| s.as_str() != DEFAULT)))
        || (record
            .request
            .space
            .as_ref()
            .is_some_and(|s| s.as_str() == DEFAULT)
            && record.request.local.as_str() != DEFAULT)
        || digest != record.digest(&record.body(), response.as_deref())
    {
        return Err(Error::InvalidData);
    }
    if let Some(c) = &record.completion
        && (c.revision <= reservation
            || c.revision > revision
            || c.sequence < 1
            || c.sequence > sequence
            || c.stamp < 0
            || c.date
                .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                .map_err(|_| Error::InvalidData)?
                < 0
            || (stage == Stage::Applied && c.stamp == 0))
    {
        return Err(Error::InvalidData);
    }
    if let Some(p) = &record.purge {
        let c = record.completion.as_ref().ok_or(Error::InvalidData)?;
        if stage != Stage::Applied
            || p.revision <= c.revision
            || p.revision > revision
            || p.sequence <= c.sequence
            || p.sequence > sequence
            || p.deleted < 0
            || p.wall.saturating_sub(p.deleted) <= phi_core::sync::space_deletion::RETENTION_MS
            || p.version < 0
            || (p.version > 0 && p.server_id.is_none())
            || p.rules.windows(2).any(|ids| ids[0] >= ids[1])
        {
            return Err(Error::InvalidData);
        }
        for id in &p.rules {
            phi_core::ids::RuleUuid::from_utf8(id).map_err(|_| Error::InvalidData)?;
        }
        if record.request.space.is_none()
            && (p.server_id.is_some()
                || p.version != 0
                || p.deleted
                    != c.date
                        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                        .map_err(|_| Error::InvalidData)?)
        {
            return Err(Error::InvalidData);
        }
    } else if r.get::<_, i64>(2)? != 1 {
        return Err(Error::InvalidData);
    }
    Ok(Some(record))
}
fn records(db: &Connection) -> Result<Vec<Record>, Error> {
    db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=6 ORDER BY effect_uuid")?
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|r| {
            read(
                db,
                OperationId::from_bytes(r?.try_into().map_err(|_| Error::InvalidData)?),
            )?
            .ok_or(Error::InvalidData)
        })
        .collect()
}
/// The stage of the local Space deletion under `operation`, if one is
/// recorded. Read-only; the user's deletion of a Profile (M5 slice K4) reads
/// its derived operations with it.
pub(in crate::data) fn stage_of(
    db: &Connection,
    operation: OperationId,
) -> Result<Option<Stage>, Error> {
    Ok(read(db, operation)?.map(|r| r.stage))
}
/// The operation of a deletion of the Space `local` of `profile` whose
/// dispatch has no answer, under whatever operation it was asked.
pub(in crate::data) fn open_operation(
    db: &Connection,
    profile: &str,
    local: &str,
) -> Result<Option<OperationId>, Error> {
    Ok(records(db)?
        .into_iter()
        .find(|r| {
            r.stage == Stage::Unknown
                && r.request.local.as_str() == local
                && r.request.profile.as_str() == profile
        })
        .map(|r| r.request.operation))
}
/// Whether the accepted deletion admits the Space now: its capture and its
/// guard, unchanged and read-only (M5 slice K4). The operation plays no part
/// in either.
pub(in crate::data) fn admissible(
    db: &Connection,
    store: StoreId,
    local: &LocalSpaceId,
) -> Result<(), Error> {
    let (request, _) = capture(db, store, OperationId::from_bytes([0; 16]), local.clone())?;
    guard(db, &request)
}
fn epoch(db: &Connection) -> Result<i64, Error> {
    Ok(sync::read_state(db)?.map_or(0, |s| s.enrollment_epoch))
}
// Cleanup can reset sync_state entirely. Its old epoch alone cannot cover
// offline effects reserved after the actual metadata retirement transaction.
fn retired(db: &Connection, r: &Record) -> Result<bool, Error> {
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=10 AND stage IN(7,8,9,10,11) AND enrollment_epoch>=? AND expected_revision>?)", params![r.epoch,r.reservation], |row| row.get(0))?)
}
pub(in crate::data) struct Disposition {
    pub local: String,
    pub completed: bool,
    pub revision: i64,
    pub stamp: Option<i64>,
    pub wall: Option<i64>,
    pub purge: Option<Purge>,
    pub parent_removed: bool,
}
pub(in crate::data) fn disposition(
    db: &Connection,
    identity: &[u8],
) -> Result<Option<Disposition>, Error> {
    let current = epoch(db)?;
    let mut found = None;
    for r in records(db)? {
        if r.stage == Stage::Refused
            || r.epoch != current
            || retired(db, &r)?
            || r.request
                .space
                .as_ref()
                .is_none_or(|s| s.as_bytes() != identity)
        {
            continue;
        }
        let d = Disposition {
            local: r.request.local.as_str().into(),
            completed: r.stage == Stage::Applied,
            revision: r.completion.as_ref().map_or(r.reservation, |c| c.revision),
            stamp: r.completion.as_ref().map(|c| c.stamp),
            wall: r
                .completion
                .as_ref()
                .map(|c| {
                    c.date
                        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                        .map_err(|_| Error::InvalidData)
                })
                .transpose()?,
            purge: r.purge.clone(),
            parent_removed: parent_removed(db, &r)?,
        };
        if found.replace(d).is_some() {
            return Err(Error::InvalidData);
        }
    }
    Ok(found)
}
pub(super) fn record_purge(
    db: &Connection,
    key: &EntityKey,
    wall: i64,
    rules: &[Vec<u8>],
) -> Result<bool, Error> {
    let current = epoch(db)?;
    for mut r in records(db)? {
        if r.stage != Stage::Applied
            || r.epoch != current
            || retired(db, &r)?
            || r.request
                .space
                .as_ref()
                .is_none_or(|s| s.as_bytes() != key.identity)
        {
            continue;
        }
        if r.purge.is_some()
            || (!parent_removed(db, &r)? && (!same_model(db, &r)? || !same_mapping(db, &r)?))
        {
            return Err(Error::InvalidData);
        }
        let cursor = sync::metadata::space_tombstones::current(db, key)?;
        let deleted = cursor.deleted.ok_or(Error::InvalidData)?;
        if wall.saturating_sub(deleted) <= phi_core::sync::space_deletion::RETENTION_MS {
            return Err(Error::InvalidData);
        }
        let (revision, sequence) = header(db)?;
        r.purge = Some(Purge {
            revision: revision.checked_add(1).ok_or(Error::Exhausted)?,
            sequence: sequence.checked_add(1).ok_or(Error::Exhausted)?,
            wall,
            deleted,
            server_id: cursor.id,
            version: cursor.version,
            rules: rules.to_vec(),
        });
        r.write(db)?;
        return Ok(true);
    }
    Ok(false)
}
pub(super) fn purged_rule(db: &Connection, id: &[u8], parent: &str) -> Result<bool, Error> {
    for r in records(db)? {
        if !retired(db, &r)?
            && parent == r.request.local.as_str()
            && r.purge
                .as_ref()
                .is_some_and(|p| p.rules.binary_search_by(|v| v.as_slice().cmp(id)).is_ok())
        {
            return Ok(true);
        }
    }
    Ok(false)
}
fn capture(
    db: &Connection,
    store: StoreId,
    operation: OperationId,
    local: LocalSpaceId,
) -> Result<(Request, Option<(i64, i64)>), Error> {
    let (profile, created): (String, TimestampValue) = db
        .query_row(
            "SELECT profile_id,created_at FROM spaces WHERE local_id=? AND visibility=0",
            [local.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(Error::RecoveryRequired)?;
    let m:Option<(Vec<u8>,i64,i64)>=db.query_row("SELECT global_uuid,mapping_revision,provenance FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",[local.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let enrolled = sync::read_state(db)?
        .is_some_and(|s| s.enrollment_epoch > 0 && s.enrollment_token.is_some());
    let space = if local.as_str() == DEFAULT && enrolled {
        Some(SpaceUuid::new(DEFAULT.into()).map_err(|_| Error::InvalidData)?)
    } else {
        m.as_ref()
            .map(|m| SpaceUuid::from_utf8(&m.0).map_err(|_| Error::InvalidData))
            .transpose()?
    };
    if m.is_some() && !enrolled {
        return Err(Error::RecoveryRequired);
    }
    Ok((
        Request {
            store,
            operation,
            local,
            profile: LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?,
            created: created.0,
            space,
        },
        m.map(|m| (m.1, m.2)),
    ))
}
fn same_model(db: &Connection, r: &Record) -> Result<bool, Error> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=? AND profile_id=? AND created_at=?)",
        params![
            r.request.local.as_str(),
            r.request.profile.as_str(),
            TimestampValue(r.request.created)
        ],
        |r| r.get(0),
    )
    .map_err(Into::into)
}
fn same_mapping(db: &Connection, r: &Record) -> Result<bool, Error> {
    let current:Option<(Vec<u8>,i64,i64)>=db.query_row("SELECT global_uuid,mapping_revision,provenance FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",[r.request.local.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let expected = r.mapping.map(|(revision, provenance)| {
        (
            r.request
                .space
                .as_ref()
                .map(|s| s.as_bytes().to_vec())
                .unwrap_or_default(),
            revision,
            provenance,
        )
    });
    Ok(current == expected)
}
// Retired account evidence may collect its original never-mapped shell, but
// must not acquire a replacement, a later edit, or a newly mapped local model.
fn retained_unmapped_shell(db: &Connection, r: &Record) -> Result<bool, Error> {
    let Some(c) = &r.completion else {
        return Ok(false);
    };
    if r.stage != Stage::Applied
        || r.request.space.is_some()
        || !same_model(db, r)?
        || !same_mapping(db, r)?
    {
        return Ok(false);
    }
    let (kind, id) = if r.request.local.as_str() == DEFAULT {
        (0, "")
    } else {
        (1, r.request.local.as_str())
    };
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=?1 AND visibility=1 AND revision=?2)
         AND NOT EXISTS(SELECT 1 FROM tab_rows WHERE space_ref_kind=?3 AND coalesce(space_id,'')=?4)
         AND NOT EXISTS(SELECT 1 FROM bookmark_roots WHERE space_ref_kind=?3 AND space_ref_id=?4)
         AND NOT EXISTS(SELECT 1 FROM space_preferences WHERE space_id=?1)
         AND NOT EXISTS(SELECT 1 FROM url_rules WHERE target_kind=?3 AND coalesce(space_id,'')=?4 AND (deleted_at IS NULL OR revision>?2))",
        params![r.request.local.as_str(), c.revision, kind, id],
        |r| r.get(0),
    )?)
}
pub(in crate::data) fn writable(db: &Connection, local: &str) -> Result<bool, Error> {
    for r in records(db)? {
        if r.request.local.as_str() != local || !matches!(r.stage, Stage::Unknown | Stage::Applied)
        {
            continue;
        }
        if r.stage == Stage::Unknown
            || !retired(db, &r)?
            || db.query_row(
                "SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=? AND visibility<>0)",
                [local],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Ok(false);
        }
    }
    Ok(true)
}
fn guard(db: &Connection, r: &Request) -> Result<(), Error> {
    if r.local.as_str() == "incognito-space"
        || r.local.as_str().starts_with("space.incognito")
        || !super::writable(db, r.local.as_str())?
    {
        return Err(Error::RecoveryRequired);
    }
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0)",
        [r.profile.as_str()],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::RecoveryRequired);
    }
    if let Some(space) = &r.space {
        let key = EntityKey {
            kind: phi_core::projection::Kind::Space,
            identity: space.as_bytes().to_vec(),
        };
        let tag = key.tag().map_err(|_| Error::InvalidData)?;
        // Cursor loss does not erase evidence of an earlier live association.
        // A root request with zero attempts is proven unsent, including an
        // already withdrawn reservation. Otherwise the deletion reservation
        // fences dispatch before the hidden receipt commits. Split history
        // still carries an attempted ancestor and retains its existing guard.
        if db.query_row("SELECT NOT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=?1 AND server_id IS NOT NULL AND server_version>0) AND (EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=?2) OR EXISTS(SELECT 1 FROM prepared_commits p JOIN prepared_batches b ON b.batch_uuid=p.batch_uuid WHERE p.kind=2 AND p.identity=?1 AND NOT(b.status IN (0,7) AND b.attempt_number=0 AND b.parent_batch_uuid IS NULL)) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=?1 AND (server_payload IS NOT NULL OR reconciled_payload IS NOT NULL)))",params![key.identity,tag],|r|r.get::<_,bool>(0))? {return Err(Error::RecoveryRequired)}
        if sync::metadata::space_retention::guarded(db, &key, Some(r.local.as_str()))?
            || sync::metadata::space_tombstones::blocked(db, &key)?
        {
            return Err(Error::RecoveryRequired);
        }
    }
    let (kind, id) = if r.local.as_str() == DEFAULT {
        (0, "")
    } else {
        (1, r.local.as_str())
    };
    let rows = db
        .prepare(
            "SELECT local_id FROM tab_rows WHERE space_ref_kind=? AND coalesce(space_id,'')=?",
        )?
        .query_map(params![kind, id], |r| r.get::<_, String>(0))?
        .map(|r| phi_core::ids::LocalTabId::new(r?).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, _>>()?;
    if repairs::load(db, header(db)?.0)?
        .footprint(&rows, &[])
        .is_some()
    {
        return Err(Error::RecoveryRequired);
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid JOIN entity_cursors c ON c.kind=p.kind AND c.identity=p.identity WHERE b.status=1 AND ((c.kind IN(3,4) AND c.local_claim IN(SELECT local_id FROM tab_rows WHERE space_ref_kind=?1 AND coalesce(space_id,'')=?2)) OR (c.kind=5 AND c.identity IN(SELECT sync_uuid FROM url_rules WHERE target_kind=?1 AND coalesce(space_id,'')=?2))))",params![kind,id],|r|r.get::<_,bool>(0))? {return Err(Error::RecoveryRequired)}
    Ok(())
}
pub(in crate::data) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let mut pending = std::collections::BTreeSet::new();
    for r in records(db)? {
        if r.security > security {
            return Err(Error::InvalidData);
        }
        if r.stage != Stage::Unknown && retired(db, &r)? {
            continue;
        }
        if r.request.space.is_some() && r.epoch != epoch(db)? {
            return Err(Error::InvalidData);
        }
        // A completed mapped child retains its current cursor even when its
        // exact parent disposition has removed the physical attachment.
        if r.stage == Stage::Applied
            && let Some(space) = &r.request.space
        {
            sync::metadata::space_tombstones::current(db, &key(space))?;
        }
        if let Some(p) = &r.purge {
            if !sync::metadata::space_retention::absent(db,r.request.local.as_str())?
                || db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?)",[r.request.local.as_str()],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData)}
            if let Some(space) = &r.request.space {
                let c = sync::metadata::space_tombstones::current(db, &key(space))?;
                if c.purged != Some(p.wall)
                    || c.deleted != Some(p.deleted)
                    || c.id != p.server_id
                    || c.version != p.version
                {
                    return Err(Error::InvalidData);
                }
            }
            continue;
        }
        if parent_removed(db, &r)? {
            continue;
        }
        if r.stage != Stage::Refused && !same_model(db, &r)? {
            return Err(Error::InvalidData);
        }
        if (r.stage == Stage::Unknown
            || (r.stage == Stage::Applied && epoch(db)? == r.epoch && !retired(db, &r)?))
            && !same_mapping(db, &r)?
        {
            return Err(Error::InvalidData);
        }
        if r.stage == Stage::Unknown {
            if !pending.insert(r.request.local.clone())
                || epoch(db)? != r.epoch
                || !db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=? AND visibility=0)",
                    [r.request.local.as_str()],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(Error::InvalidData);
            }
        } else if r.stage == Stage::Applied {
            if !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=? AND visibility=1)",
                [r.request.local.as_str()],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(Error::InvalidData);
            }
            let (kind, id) = if r.request.local.as_str() == DEFAULT {
                (0, "")
            } else {
                (1, r.request.local.as_str())
            };
            if db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE space_ref_kind=?1 AND coalesce(space_id,'')=?2) OR EXISTS(SELECT 1 FROM bookmark_roots WHERE space_ref_kind=?1 AND space_ref_id=?2) OR EXISTS(SELECT 1 FROM url_rules WHERE target_kind=?1 AND coalesce(space_id,'')=?2 AND deleted_at IS NULL) OR EXISTS(SELECT 1 FROM space_preferences WHERE space_id=?3)",params![kind,id,r.request.local.as_str()],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData)}
        }
    }
    Ok(())
}

impl Store<'_, '_> {
    /// Offline retention for completed, never-mapped local deletions. Mapped
    /// identities use the account retention worker and its permanent cursor.
    pub fn sweep_local_space_retention(
        &mut self,
        token: MountToken,
        after: Option<OperationId>,
        wall: i64,
    ) -> Result<Retention, Error> {
        self.ready(token)?;
        self.require_sync_available()?;
        if wall < 0 {
            return Err(Error::InvalidData);
        }
        let ids=self.db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=6 AND stage=3 AND format_version=1 AND effect_uuid>? ORDER BY effect_uuid LIMIT 26")?.query_map([after.map(|id|id.as_bytes().to_vec()).unwrap_or_default()],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
        let mut result = Retention {
            more: ids.len() > 25,
            ..Default::default()
        };
        let mut candidates = vec![];
        for id in ids.into_iter().take(25) {
            let id = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
            result.examined += 1;
            result.after = Some(id);
            let r = read(&self.db, id)?.ok_or(Error::InvalidData)?;
            if parent_removed(&self.db, &r)? {
                continue;
            }
            let retired = retired(&self.db, &r)?;
            if r.request.space.is_some() || (retired && !retained_unmapped_shell(&self.db, &r)?) {
                continue;
            }
            let c = r.completion.as_ref().ok_or(Error::InvalidData)?;
            let deleted = c
                .date
                .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                .map_err(|_| Error::InvalidData)?;
            if wall.saturating_sub(deleted) <= phi_core::sync::space_deletion::RETENTION_MS {
                continue;
            }
            candidates.push((r, deleted, retired));
        }
        if candidates.is_empty() {
            return Ok(result);
        }
        let security = self.token.security;
        self.commit_lifecycle_checked(|db|{
            let(revision,sequence)=header(db)?;
            let revision=revision.checked_add(1).ok_or(Error::Exhausted)?;
            let sequence=sequence.checked_add(1).ok_or(Error::Exhausted)?;
            let gates=repairs::load(db,revision-1)?;
            for(mut r,deleted,retired) in candidates {
                if db.query_row("SELECT EXISTS(SELECT 1 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE s.local_id=? AND p.availability<>0)",[r.request.local.as_str()],|r|r.get::<_,bool>(0))? {result.deferred+=1;continue}
                if retired && !retained_unmapped_shell(db,&r)? {result.deferred+=1;continue}
                let(rows,rules)=sync::metadata::space_retention::footprint(db,r.request.local.as_str())?;
                // Unmapped history has no account owner identity with which to
                // prove exclusion. Defer while any owned request is uncertain.
                if gates.footprint(&rows,&[]).is_some()
                    || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid WHERE b.status=1 AND p.kind IN(3,4,5))",[],|r|r.get::<_,bool>(0))? {result.deferred+=1;continue}
                if !same_model(db,&r)? || !same_mapping(db,&r)? {return Err(Error::InvalidData)}
                sync::metadata::space_retention::cascade(db,r.request.local.as_str(),revision)?;
                r.purge=Some(Purge{revision,sequence,wall,deleted,server_id:None,version:0,rules});
                r.write(db)?;result.purged+=1;
            }
            Ok(())
        },|db|{validate_local_subset(db)?;validate(db,security)})?;
        Ok(result)
    }
    pub fn request_local_space_deletion(
        &mut self,
        token: MountToken,
        operation: OperationId,
        local: LocalSpaceId,
        now: u64,
    ) -> Result<Start, Error> {
        self.ready(token)?;
        if let Some(r) = read(&self.db, operation)? {
            if r.request.local != local {
                return Err(Error::OperationIdConflict);
            }
            return Ok(Start::Existing(r.public()));
        }
        self.require_sync_available()?;
        unused(&self.db, operation)?;
        let (request, mapping) = capture(&self.db, token.store, operation, local)?;
        guard(&self.db, &request)?;
        Ok(Start::Review(Review {
            owner: self.space_hide_owner(operation, now)?,
            request,
            mapping,
            revision: header(&self.db)?.0,
        }))
    }
    pub fn finish_local_space_deletion_review(
        &mut self,
        a: Review,
        observation: Observation,
        now: u64,
    ) -> Result<Decision, Error> {
        self.a23_dispatch_guard()?;
        self.consume_space_hide_owner(&a.owner, now)?;
        self.require_sync_available()?;
        let Observation::Present { local, importing } = observation else {
            return Err(Error::RecoveryRequired);
        };
        if local != a.request.local
            || header(&self.db)?.0 != a.revision
            || capture(
                &self.db,
                a.request.store,
                a.request.operation,
                a.request.local.clone(),
            )? != (a.request.clone(), a.mapping)
        {
            return Err(Error::StaleSession);
        }
        if importing {
            return Ok(Decision::Importing);
        }
        guard(&self.db, &a.request)?;
        let users = settings::default_space::available_users(&self.db)?;
        if users.len() == 1 && users[0] == a.request.local.as_str() {
            return Ok(Decision::LastUserSpace);
        }
        let r = Record {
            request: a.request,
            mapping: a.mapping,
            mount: self.token.generation,
            security: self.token.security,
            epoch: epoch(&self.db)?,
            reservation: a.revision.checked_add(1).ok_or(Error::Exhausted)?,
            stage: Stage::Unknown,
            completion: None,
            purge: None,
        };
        self.commit_lifecycle_checked(
            |db| {
                unused(db, r.request.operation)?;
                guard(db, &r.request)?;
                r.write(db)
            },
            |db| validate(db, r.security),
        )?;
        Ok(Decision::Dispatch(Attempt {
            owner: self.space_hide_owner(r.request.operation, now)?,
            request: Box::new(r.request),
            lookup: false,
        }))
    }
    pub fn lookup_local_space_deletion(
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
            request: Box::new(r.request),
            lookup: true,
        }))
    }
    pub fn finish_local_space_deletion(
        &mut self,
        a: Attempt,
        outcome: Outcome,
        now: u64,
        date: LocalTimestamp,
    ) -> Result<Operation, Error> {
        self.consume_space_hide_owner(&a.owner, now)?;
        let mut r = read(&self.db, a.request.operation)?.ok_or(Error::InvalidData)?;
        if r.stage != Stage::Unknown
            || r.request != *a.request
            || epoch(&self.db)? != r.epoch
            || !same_model(&self.db, &r)?
            || !same_mapping(&self.db, &r)?
        {
            return Err(Error::StaleSession);
        }
        if outcome == Outcome::Unknown {
            return Ok(r.public());
        }
        let wall = date
            .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::Clock)?;
        if wall < 0 {
            return Err(Error::InvalidData);
        }
        let handoff = if outcome == Outcome::Hidden {
            settings::default_space::deletion_handoff(&self.db, r.request.local.as_str())?
        } else {
            None
        };
        let stamp = if outcome == Outcome::Hidden {
            self.control
                .reserve(wall, validate_local_subset(&self.db)?)?
        } else {
            0
        };
        let (revision, sequence) = header(&self.db)?;
        r.stage = if outcome == Outcome::Hidden {
            Stage::Applied
        } else {
            Stage::Refused
        };
        r.completion = Some(Completion {
            revision: revision.checked_add(1).ok_or(Error::Exhausted)?,
            sequence: sequence.checked_add(1).ok_or(Error::Exhausted)?,
            date,
            stamp,
        });
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(
            |db| {
                if r.stage == Stage::Applied {
                    if let Some(Planned {
                        mutation: Mutation::SetDefaultSpace(plan),
                        ..
                    }) = &handoff
                    {
                        settings::default_space::apply_plan(db, plan, Some(stamp), revision + 1)?;
                    }
                    cascade(db, r.request.local.as_str(), date, stamp, revision + 1)?;
                    if let Some(space) = &r.request.space {
                        sync::metadata::local_space_deletion::complete(
                            db,
                            &EntityKey {
                                kind: phi_core::projection::Kind::Space,
                                identity: space.as_bytes().to_vec(),
                            },
                            stamp,
                            wall,
                        )?;
                    }
                }
                #[cfg(test)]
                tests::fail(failure, tests::Failure::Row)?;
                r.write(db)
            },
            |db| {
                validate_local_subset(db)?;
                validate(db, r.security)
            },
        )?;
        Ok(r.public())
    }
}

fn cascade(
    db: &Connection,
    local: &str,
    date: LocalTimestamp,
    stamp: i64,
    revision: i64,
) -> Result<(), Error> {
    let (kind, id) = if local == DEFAULT {
        (0, "")
    } else {
        (1, local)
    };
    let wall = date
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .map_err(|_| Error::Clock)?;
    pins::cascade_space_cursors(db, local, stamp, wall, date, revision)?;
    let decisions:Vec<(String,Vec<u8>)>=db.prepare("SELECT t.local_id,t.sync_uuid FROM tab_rows t JOIN entity_cursors c ON c.kind=3 AND c.identity=t.sync_uuid AND c.local_claim=t.local_id WHERE t.row_kind IN(1,2) AND t.space_ref_kind=? AND coalesce(t.space_id,'')=?")?.query_map(params![kind,id],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<Result<_,_>>()?;
    for (local, identity) in decisions {
        super::deletion::evidence::record(
            db,
            &identity,
            &LocalTabId::new(local).map_err(|_| Error::InvalidData)?,
            date,
            stamp,
            revision,
        )?;
    }
    // Keep exact old cursor baselines; only the local claim and unsent intent
    // disappear. Child-first deletion scheduling consumes these typed intents.
    db.execute("UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL,pending_inbound=NULL,pending_owner_uuid=NULL,pending_delete=(server_id IS NOT NULL OR server_version<>0 OR server_payload IS NOT NULL OR reconciled_payload IS NOT NULL),delete_decided_at=?1,delete_rejections=0,deleted_before_publish=(server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NULL),deleted_at_ms=CASE WHEN server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NULL THEN ?2 ELSE NULL END WHERE kind=3 AND local_claim IN(SELECT local_id FROM tab_rows WHERE space_ref_kind=?3 AND coalesce(space_id,'')=?4)",params![stamp,wall,kind,id])?;
    db.execute(
        "DELETE FROM bookmark_roots WHERE space_ref_kind=? AND space_ref_id=?",
        params![kind, id],
    )?;
    db.execute("DELETE FROM tab_assets WHERE tab_id IN(SELECT local_id FROM tab_rows WHERE space_ref_kind=? AND coalesce(space_id,'')=?)",params![kind,id])?;
    db.execute("UPDATE tab_rows SET split_partner=NULL,revision=? WHERE row_kind<>3 AND split_partner IN(SELECT local_id FROM tab_rows WHERE space_ref_kind=? AND coalesce(space_id,'')=?)",params![revision,kind,id])?;
    db.execute(
        "DELETE FROM tab_rows WHERE space_ref_kind=? AND coalesce(space_id,'')=?",
        params![kind, id],
    )?;
    db.execute("UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL,pending_delete=(server_id IS NOT NULL OR server_version<>0 OR server_payload IS NOT NULL OR reconciled_payload IS NOT NULL),delete_decided_at=?1,delete_rejections=0,deleted_before_publish=(server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NULL),deleted_at_ms=CASE WHEN server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NULL THEN ?2 ELSE NULL END WHERE kind=5 AND identity IN(SELECT sync_uuid FROM url_rules WHERE target_kind=?3 AND coalesce(space_id,'')=?4 AND deleted_at IS NULL)",params![stamp,wall,kind,id])?;
    db.execute("UPDATE url_rules SET deleted_at=?,delete_decided_at=?,revision=? WHERE target_kind=? AND coalesce(space_id,'')=? AND deleted_at IS NULL",params![TimestampValue(date),stamp,revision,kind,id])?;
    db.execute("DELETE FROM space_preferences WHERE space_id=?", [local])?;
    // Local deletion permanently clears the native preference domain. Retiring
    // its authored intent in this transaction prevents stale theme/opacity
    // records from contradicting the now-absent raw values. Exact cursor and
    // prepared request history remain with the deletion owner.
    db.execute("DELETE FROM space_local_state WHERE local_id=?", [local])?;
    db.execute(
        "UPDATE spaces SET visibility=1,revision=? WHERE local_id=?",
        params![revision, local],
    )?;
    Ok(())
}
