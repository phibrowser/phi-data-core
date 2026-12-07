//! Immutable local deletion decisions bound to exact root requests. Physical
//! Bookmark rows are already gone; later incarnations must not reuse this proof.
use super::*;

const MAGIC: &[u8] = b"phi-bookmark-deletion-capture-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Capture {
    pub id: BookmarkUuid,
    pub decision: i64,
    pub revision: i64,
    pub baseline: Option<Vec<u8>>,
    pub source: Option<i64>,
    pub exceptions: Vec<Rejected>,
}
impl Capture {
    pub(super) fn parent(&self) -> Result<Option<BookmarkUuid>, Error> {
        let Some(raw) = &self.baseline else {
            return Ok(None);
        };
        let b = decoded(raw, &self.id)?;
        let parent = value(&b.parent_uuid).str();
        if parent.is_empty() {
            Ok(None)
        } else {
            BookmarkUuid::new(parent.into())
                .map(Some)
                .map_err(|_| Error::InvalidData)
        }
    }
}
pub(super) fn current(db: &Connection, s: &Snapshot) -> Result<Capture, Error> {
    if s.key.kind != Kind::Bookmark
        || !s.deleted
        || s.local_claim.is_some()
        || s.projection.is_some()
        || s.scope_generation.is_some()
        || !s.dependencies.is_empty()
        || s.local_revision < 1
        || s.local_revision > header(db)?.0
    {
        return Err(Error::InvalidData);
    }
    let id = BookmarkUuid::from_utf8(&s.key.identity).map_err(|_| Error::InvalidData)?;
    let c = state::read(db, &id)?.ok_or(Error::StaleSession)?;
    if !c.pending_delete
        || c.local.is_some()
        || c.deleted_at.is_some()
        || c.deleted_before_publish
        || c.blocked
        || c.pending.is_some()
        || !c.comparable()
        || c.server_id != s.base_server_id
        || c.version != s.base_server_version
    {
        return Err(Error::StaleSession);
    }
    let local = local_evidence::latest(db, &id)?.ok_or(Error::RecoveryRequired)?;
    if c.delete_stamp != Some(local.stamp) || s.local_revision != local.revision {
        return Err(Error::StaleSession);
    }
    let capture = Capture {
        id,
        decision: c.delete_stamp.ok_or(Error::InvalidData)?,
        revision: s.local_revision,
        baseline: c.baseline,
        source: c.baseline_source,
        exceptions: graph::exceptions(db, &local.identity)?.ok_or(Error::StaleSession)?,
    };
    validate_capture(&capture)?;
    Ok(capture)
}
fn validate_capture(c: &Capture) -> Result<(), Error> {
    key(&c.id).tag().map_err(|_| Error::InvalidData)?;
    if c.revision < 1 || c.baseline.is_some() != c.source.is_some() {
        return Err(Error::InvalidData);
    }
    if let Some(raw) = &c.baseline {
        decoded(raw, &c.id)?;
        comparison(raw, c.source.ok_or(Error::InvalidData)?)?;
    }
    c.parent()?;
    Ok(())
}
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn take<const N: usize>(raw: &mut &[u8]) -> Result<[u8; N], Error> {
    let out = raw
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *raw = &raw[N..];
    Ok(out)
}
fn bytes(raw: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| Error::InvalidData)?;
    let out = raw.get(..len).ok_or(Error::InvalidData)?.to_vec();
    *raw = &raw[len..];
    Ok(out)
}
fn encode(out: &mut Vec<u8>, c: &Capture) {
    field(out, c.id.as_bytes());
    out.extend_from_slice(&c.decision.to_be_bytes());
    out.extend_from_slice(&c.revision.to_be_bytes());
    out.push(c.source.unwrap_or(0) as u8);
    if let Some(raw) = &c.baseline {
        field(out, raw)
    }
    out.extend_from_slice(&(c.exceptions.len() as u64).to_be_bytes());
    for p in &c.exceptions {
        field(out, p.id.as_bytes());
        out.extend_from_slice(&p.revision.to_be_bytes());
        out.extend_from_slice(&p.decision.to_be_bytes());
        field(out, p.parent.as_ref().map_or(&[], |p| p.as_bytes()));
        for b in p.batches {
            out.extend_from_slice(b.as_bytes());
        }
    }
}
fn decode(raw: &mut &[u8]) -> Result<Capture, Error> {
    let id = BookmarkUuid::from_utf8(&bytes(raw)?).map_err(|_| Error::InvalidData)?;
    let decision = i64::from_be_bytes(take(raw)?);
    let revision = i64::from_be_bytes(take(raw)?);
    let source = match take::<1>(raw)?[0] {
        0 => None,
        v @ 1..=3 => Some(i64::from(v)),
        _ => return Err(Error::InvalidData),
    };
    let baseline = if source.is_some() {
        Some(bytes(raw)?)
    } else {
        None
    };
    let count = usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| Error::InvalidData)?;
    if count > landing::MAX_ROWS || count > raw.len() / 80 {
        return Err(Error::InvalidData);
    }
    let mut exceptions = Vec::with_capacity(count);
    for _ in 0..count {
        let id = BookmarkUuid::from_utf8(&bytes(raw)?).map_err(|_| Error::InvalidData)?;
        let revision = i64::from_be_bytes(take(raw)?);
        let decision = i64::from_be_bytes(take(raw)?);
        let parent = bytes(raw)?;
        let parent = if parent.is_empty() {
            None
        } else {
            Some(BookmarkUuid::from_utf8(&parent).map_err(|_| Error::InvalidData)?)
        };
        if revision < 1 || exceptions.last().is_some_and(|p: &Rejected| p.id >= id) {
            return Err(Error::InvalidData);
        }
        exceptions.push(Rejected {
            id,
            revision,
            decision,
            parent,
            batches: [
                BatchId::from_bytes(take(raw)?),
                BatchId::from_bytes(take(raw)?),
                BatchId::from_bytes(take(raw)?),
            ],
        });
    }
    let capture = Capture {
        id,
        decision,
        revision,
        baseline,
        source,
        exceptions,
    };
    validate_capture(&capture)?;
    Ok(capture)
}
fn operation(j: &journal::Journal) -> OperationId {
    let mut h = Sha256::new();
    h.update(MAGIC);
    h.update(j.artifact.record().context.batch.as_bytes());
    h.update(j.artifact.record().request_digest);
    OperationId::from_bytes(h.finalize()[..16].try_into().expect("digest prefix"))
}
fn root(db: &Connection, j: &journal::Journal) -> Result<journal::Journal, Error> {
    let mut current =
        journal::read(db, j.artifact.record().context.batch)?.ok_or(Error::InvalidData)?;
    for _ in 0..=5 {
        if let Some(parent) = current.artifact.record().context.parent {
            current = journal::read(db, parent)?.ok_or(Error::InvalidData)?;
        } else {
            return Ok(current);
        }
    }
    Err(Error::InvalidData)
}
pub(super) fn fits(db: &Connection, snapshots: &[Snapshot]) -> Result<bool, Error> {
    let mut size = MAGIC.len() + 80;
    for s in snapshots {
        let mut encoded = Vec::new();
        encode(&mut encoded, &current(db, s)?);
        size = size.checked_add(encoded.len()).ok_or(Error::InvalidData)?;
        if size > wire::MAX_MESSAGE_BYTES {
            return Ok(false);
        }
    }
    Ok(true)
}
pub(super) fn record(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    let r = j.artifact.record();
    if db.is_autocommit() || r.context.parent.is_some() {
        return Err(Error::InvalidData);
    }
    let op = operation(j);
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?1 OR effect_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    let mut raw = MAGIC.to_vec();
    raw.extend_from_slice(r.context.store.as_bytes());
    raw.extend_from_slice(r.context.batch.as_bytes());
    raw.extend_from_slice(&r.request_digest);
    raw.extend_from_slice(&r.context.enrollment_epoch.to_be_bytes());
    raw.extend_from_slice(&(r.entries.len() as u64).to_be_bytes());
    for entry in &r.entries {
        encode(&mut raw, &current(db, &entry.snapshot)?)
    }
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,21,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),r.context.enrollment_epoch,r.context.batch.as_bytes().as_slice(),header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?,raw,digest.as_slice()])?;
    Ok(())
}
fn decode_evidence(
    db: &Connection,
    raw: &[u8],
    j: Option<&journal::Journal>,
) -> Result<Vec<Capture>, Error> {
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = take::<16>(&mut input)?;
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let batch = take::<16>(&mut input)?;
    let digest = take::<32>(&mut input)?;
    let epoch = i64::from_be_bytes(take(&mut input)?);
    let count =
        usize::try_from(u64::from_be_bytes(take(&mut input)?)).map_err(|_| Error::InvalidData)?;
    if store.as_slice() != actual || epoch < 1 || !(1..=25).contains(&count) {
        return Err(Error::InvalidData);
    }
    if let Some(j) = j {
        let r = j.artifact.record();
        if r.context.parent.is_some()
            || r.context.batch.as_bytes() != &batch
            || r.request_digest != digest
            || r.context.enrollment_epoch != epoch
            || r.entries.len() != count
        {
            return Err(Error::InvalidData);
        }
    }
    let mut captures = Vec::with_capacity(count);
    let mut ids = BTreeSet::new();
    for index in 0..count {
        let c = decode(&mut input)?;
        let local = local_evidence::at(db, &c.id, c.revision)?.ok_or(Error::InvalidData)?;
        if local.stamp != c.decision {
            return Err(Error::InvalidData);
        }
        if !ids.insert(c.id.clone()) {
            return Err(Error::InvalidData);
        }
        if let Some(j) = j {
            let s = &j.artifact.record().entries[index].snapshot;
            if s.key != key(&c.id)
                || !s.deleted
                || s.local_claim.is_some()
                || s.projection.is_some()
                || s.scope_generation.is_some()
                || !s.dependencies.is_empty()
                || s.local_revision != c.revision
            {
                return Err(Error::InvalidData);
            }
        }
        captures.push(c);
    }
    if !input.is_empty() {
        return Err(Error::InvalidData);
    }
    Ok(captures)
}
fn validate_record(db: &Connection, row: &rusqlite::Row<'_>) -> Result<Vec<Capture>, Error> {
    let target: Vec<u8> = row.get(5)?;
    let batch = BatchId::from_bytes(target.clone().try_into().map_err(|_| Error::InvalidData)?);
    let j = journal::read(db, batch)?;
    let raw: Vec<u8> = row.get(10)?;
    let captures = decode_evidence(db, &raw, j.as_ref())?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let encoded = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let mut hash = Sha256::new();
    hash.update(MAGIC);
    hash.update(&encoded[16..64]);
    let expected = hash.finalize();
    let epoch = i64::from_be_bytes(encoded[64..72].try_into().map_err(|_| Error::InvalidData)?);
    let revision: i64 = row.get(6)?;
    let current_epoch = read_state(db)?.map(|s| s.enrollment_epoch);
    if row.get::<_, Vec<u8>>(0)? != expected[..16]
        || row.get::<_, i64>(1)? != 1
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != epoch
        || row.get::<_, i64>(4)? != 0
        || target != encoded[16..32]
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Vec<u8>>(11)? != digest
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
        || revision < 1
        || revision > header(db)?.0
        || captures.iter().any(|c| c.revision >= revision)
        || current_epoch.is_some_and(|current| epoch > current)
        || (j.is_none() && current_epoch == Some(epoch))
    {
        return Err(Error::InvalidData);
    }
    Ok(captures)
}
pub(super) fn read(db: &Connection, j: &journal::Journal) -> Result<Vec<Capture>, Error> {
    let root = root(db, j)?;
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE operation_uuid=? AND kind=21"
    ))?;
    let mut rows = q.query([operation(&root).as_bytes().as_slice()])?;
    validate_record(db, rows.next()?.ok_or(Error::RecoveryRequired)?)
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=21"
    ))?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let captures = validate_record(db, row)?;
        let epoch = row.get(3)?;
        if read_state(db)?.is_some_and(|s| s.enrollment_epoch == epoch) {
            for c in captures {
                graph::validate(db, &c, epoch)?;
            }
        }
    }
    // A request authored by this typed local-deletion path cannot silently lose
    // its capture. Generic imported artifacts without local decision evidence
    // grant no publication authority and remain outside this attribution.
    let mut q = db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits p ON b.batch_uuid=p.batch_uuid JOIN lifecycle_journals l ON l.kind=20 AND l.target_identity=p.identity AND l.expected_revision=p.local_revision WHERE p.kind=3 AND p.is_deleted=1")?;
    for batch in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let batch = BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?);
        let j = journal::read(db, batch)?.ok_or(Error::InvalidData)?;
        read(db, &j)?;
    }
    Ok(())
}
