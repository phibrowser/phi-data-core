//! Immutable deletion-decision evidence. A late receipt must not erase a later
//! restored row or a different local deletion. Split children keep root evidence.
use super::super::evidence::{field, read_field, root, take, text};
use super::*;

const MAGIC: &[u8] = b"phi-rule-deletion-capture-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::data::sync::owned_rules) struct Capture {
    pub local: String,
    pub id: RuleUuid,
    pub revision: i64,
    pub decision: i64,
    pub date: LocalTimestamp,
}
fn current(db: &Connection, s: &Snapshot) -> Result<Capture, Error> {
    if s.key.kind != Kind::Rule
        || !s.deleted
        || s.projection.is_some()
        || s.local_claim.is_some()
        || s.scope_generation.is_some()
        || !s.dependencies.is_empty()
    {
        return Err(Error::InvalidData);
    }
    let c = retention::deleted(db, &s.key.identity)?.ok_or(Error::StaleSession)?;
    if c.revision != s.local_revision {
        return Err(Error::StaleSession);
    }
    Ok(c)
}
pub(in crate::data::sync::owned_rules) fn encode(bytes: &mut Vec<u8>, c: &Capture) {
    field(bytes, c.local.as_bytes());
    field(bytes, c.id.as_bytes());
    bytes.extend_from_slice(&c.revision.to_be_bytes());
    bytes.extend_from_slice(&c.decision.to_be_bytes());
    field(bytes, &c.date.encode());
}
pub(in crate::data::sync::owned_rules) fn decode(bytes: &mut &[u8]) -> Result<Capture, Error> {
    let local = text(bytes)?;
    LocalRuleId::new(local.clone()).map_err(|_| Error::InvalidData)?;
    let id = RuleUuid::new(text(bytes)?).map_err(|_| Error::InvalidData)?;
    if !phi_core::pin_identity::accepts_owned_id(id.as_str()) {
        return Err(Error::InvalidData);
    }
    let revision = i64::from_be_bytes(take(bytes)?);
    let decision = i64::from_be_bytes(take(bytes)?);
    let date = LocalTimestamp::decode(&read_field(bytes)?).map_err(|_| Error::InvalidData)?;
    if revision < 0 {
        return Err(Error::InvalidData);
    }
    Ok(Capture {
        local,
        id,
        revision,
        decision,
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
    if r.context.parent.is_some() {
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
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,16,1,1,?,0,?,?,?, ?,0,1)",params![op.as_bytes().as_slice(),r.context.enrollment_epoch,r.context.batch.as_bytes().as_slice(),header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?,bytes,digest.as_slice()])?;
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
    if epoch < 0 || !(1..=25).contains(&count) {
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
        if !identities.insert(c.id.clone()) {
            return Err(Error::InvalidData);
        }
        if let Some(j) = j {
            let s = &j.artifact.record().entries[index].snapshot;
            if s.key != key(&c.id)
                || !s.deleted
                || s.projection.is_some()
                || s.local_claim.is_some()
                || s.local_revision != c.revision
                || s.scope_generation.is_some()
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
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE operation_uuid=? AND kind=16"
    ))?;
    let mut rows = q.query([operation(&j).as_bytes().as_slice()])?;
    validate_record(db, rows.next()?.ok_or(Error::RecoveryRequired)?)
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=16"
    ))?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        validate_record(db, row)?;
    }
    Ok(())
}
