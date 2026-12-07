//! Immutable deletion-decision evidence. A late receipt must not erase a later
//! restored row or a different local deletion. Split children keep root evidence.
use super::*;
use crate::data::sync::{journal, read_state};
use phi_core::ids::BatchId;

const MAGIC: &[u8] = b"phi-pin-deletion-capture-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

pub(super) type Capture = local_deletion::Decision;
fn current(db: &Connection, snapshot: &Snapshot) -> Result<Capture, Error> {
    super::current(db, snapshot)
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
fn read_field(raw: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| Error::InvalidData)?;
    let out = raw.get(..len).ok_or(Error::InvalidData)?.to_vec();
    *raw = &raw[len..];
    Ok(out)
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
fn encode(out: &mut Vec<u8>, decision: &Capture) {
    field(out, decision.local.as_str().as_bytes());
    field(out, &decision.identity.encode());
    out.extend_from_slice(&decision.revision.to_be_bytes());
    out.extend_from_slice(&decision.stamp.to_be_bytes());
    field(out, &decision.date.encode());
}
fn decode(raw: &mut &[u8]) -> Result<Capture, Error> {
    let local =
        LocalTabId::new(String::from_utf8(read_field(raw)?).map_err(|_| Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
    let identity = Key::decode(&read_field(raw)?).map_err(|_| Error::InvalidData)?;
    let revision = i64::from_be_bytes(take(raw)?);
    let stamp = i64::from_be_bytes(take(raw)?);
    let date = LocalTimestamp::decode(&read_field(raw)?).map_err(|_| Error::InvalidData)?;
    if revision < 1 || !phi_core::pin_identity::accepts_lineage(identity.lineage()) {
        return Err(Error::InvalidData);
    }
    Ok(Capture {
        local,
        identity,
        revision,
        stamp,
        date,
    })
}
fn operation(j: &journal::Journal) -> OperationId {
    let mut h = Sha256::new();
    h.update(MAGIC);
    h.update(j.artifact.record().context.batch.as_bytes());
    h.update(j.artifact.record().request_digest);
    OperationId::from_bytes(h.finalize()[..16].try_into().expect("digest prefix"))
}
pub(super) fn fits(db: &Connection, snapshots: &[Snapshot]) -> Result<bool, Error> {
    let mut size = MAGIC.len() + 80;
    for s in snapshots {
        let mut bytes = Vec::new();
        encode(&mut bytes, &current(db, s)?);
        size = size.checked_add(bytes.len()).ok_or(Error::InvalidData)?;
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
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(r.context.store.as_bytes());
    bytes.extend_from_slice(r.context.batch.as_bytes());
    bytes.extend_from_slice(&r.request_digest);
    bytes.extend_from_slice(&r.context.enrollment_epoch.to_be_bytes());
    bytes.extend_from_slice(&(r.entries.len() as u64).to_be_bytes());
    for e in &r.entries {
        encode(&mut bytes, &current(db, &e.snapshot)?);
    }
    if bytes.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,25,1,1,?,0,?,?,?, ?,0,1)",params![op.as_bytes().as_slice(),r.context.enrollment_epoch,r.context.batch.as_bytes().as_slice(),header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?,bytes,digest.as_slice()])?;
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
    let mut bytes = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = take::<16>(&mut bytes)?;
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if store.as_slice() != actual {
        return Err(Error::InvalidData);
    }
    let batch = take::<16>(&mut bytes)?;
    let digest = take::<32>(&mut bytes)?;
    let epoch = i64::from_be_bytes(take(&mut bytes)?);
    let count =
        usize::try_from(u64::from_be_bytes(take(&mut bytes)?)).map_err(|_| Error::InvalidData)?;
    if epoch < 1 || !(1..=25).contains(&count) {
        return Err(Error::InvalidData);
    }
    if let Some(j) = j {
        let r = j.artifact.record();
        if r.context.parent.is_some()
            || *r.context.batch.as_bytes() != batch
            || r.request_digest != digest
            || r.context.enrollment_epoch != epoch
            || r.entries.len() != count
        {
            return Err(Error::InvalidData);
        }
    }
    let mut out = Vec::new();
    let mut identities = BTreeSet::new();
    for index in 0..count {
        let c = decode(&mut bytes)?;
        if local_deletion::at(db, &c.identity, c.revision)?.as_ref() != Some(&c) {
            return Err(Error::InvalidData);
        }
        if !identities.insert(c.identity.clone()) {
            return Err(Error::InvalidData);
        }
        if let Some(j) = j {
            let s = &j.artifact.record().entries[index].snapshot;
            if s.key != entity(&c.identity)
                || !s.deleted
                || s.projection.is_some()
                || s.local_claim.is_some()
                || s.local_revision != c.revision
                || s.scope_generation.is_none()
                || !s.dependencies.is_empty()
            {
                return Err(Error::InvalidData);
            }
        }
        out.push(c);
    }
    if !bytes.is_empty() {
        return Err(Error::InvalidData);
    }
    Ok(out)
}
fn validate_record(db: &Connection, row: &rusqlite::Row<'_>) -> Result<Vec<Capture>, Error> {
    let bytes: Vec<u8> = row.get(10)?;
    let target: Vec<u8> = row.get(5)?;
    let epoch: i64 = row.get(3)?;
    let revision: i64 = row.get(6)?;
    let batch = BatchId::from_bytes(
        target
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidData)?,
    );
    let j = journal::read(db, batch)?;
    let captures = decode_evidence(db, &bytes, j.as_ref())?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let raw = bytes.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let mut h = Sha256::new();
    h.update(MAGIC);
    h.update(&raw[16..64]);
    let op = h.finalize();
    let current_epoch = read_state(db)?.map(|s| s.enrollment_epoch);
    if row.get::<_, Vec<u8>>(0)? != op[..16]
        || row.get::<_, i64>(1)? != 1
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Vec<u8>>(11)? != digest
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
        || target != raw[16..32]
        || epoch != i64::from_be_bytes(raw[64..72].try_into().map_err(|_| Error::InvalidData)?)
        || current_epoch.is_some_and(|e| epoch > e)
        || revision < 1
        || revision > header(db)?.0
        || captures.iter().any(|c| c.revision >= revision)
        || (j.is_none() && current_epoch == Some(epoch))
    {
        return Err(Error::InvalidData);
    }
    Ok(captures)
}
pub(super) fn read(db: &Connection, j: &journal::Journal) -> Result<Vec<Capture>, Error> {
    let j = root(db, j)?;
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE operation_uuid=? AND kind=25"
    ))?;
    let mut rows = q.query([operation(&j).as_bytes().as_slice()])?;
    validate_record(db, rows.next()?.ok_or(Error::RecoveryRequired)?)
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=25"
    ))?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        validate_record(db, row)?;
    }
    // Typed authored requests cannot lose their immutable root capture. Imported
    // generic artifacts grant no Pin tombstone authority without local evidence.
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid JOIN lifecycle_journals l ON l.kind=24 AND l.target_identity=p.identity AND l.expected_revision=p.local_revision WHERE p.kind=4 AND p.is_deleted=1")?;
    for batch in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let batch = BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?);
        let j = journal::read(db, batch)?.ok_or(Error::InvalidData)?;
        read(db, &j)?;
    }
    Ok(())
}
