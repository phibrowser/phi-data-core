//! Immutable row clearing captures attached to a root publication reservation.
//! Split children inherit the original capture, never a newly observed row.
use super::*;
use phi_core::rules::guards;

const MAGIC: &[u8] = b"phi-rule-publication-capture-v1\0";
struct Capture {
    local: String,
    identity: RuleUuid,
    revision: i64,
    target: Target,
    projection: guards::Projection,
    sent: Vec<u8>,
}
fn guard_target() -> LocalSpaceId {
    // Typed target equality is checked separately, before the shared guard.
    LocalSpaceId::new("rule-clearing-target".into()).expect("constant identity")
}
fn current(db: &Connection, snapshot: &Snapshot) -> Result<Option<Capture>, Error> {
    let Some(local) = &snapshot.local_claim else {
        return Ok(None);
    };
    let row = db.query_row("SELECT host,path_prefix,ask,target_kind,space_id,content_edited_at,target_edited_at,sort_order,revision FROM url_rules WHERE local_id=? AND sync_uuid=? AND deleted_at IS NULL",params![local,snapshot.key.identity],|r|Ok((Content {host:r.get(0)?,path:r.get(1)?,ask:r.get(2)?},r.get::<_,i64>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<TimestampValue>>(5)?,r.get::<_,Option<TimestampValue>>(6)?,r.get::<_,i64>(7)?,r.get::<_,i64>(8)?))).optional()?;
    let Some((content, kind, space, content_date, target_date, order, revision)) = row else {
        return Ok(None);
    };
    let projection = guards::clearing_projection(&guards::Row {
        content,
        target: guard_target(),
        content_date: content_date.map(|v| v.0),
        target_date: target_date.map(|v| v.0),
        order,
        deleted: false,
    })
    .map_err(|_| Error::RecoveryRequired)?;
    Ok(Some(Capture {
        local: local.clone(),
        identity: RuleUuid::from_utf8(&snapshot.key.identity).map_err(|_| Error::InvalidData)?,
        revision,
        target: local_rules::target(kind, space)?,
        projection,
        sent: snapshot.projection.clone().ok_or(Error::InvalidData)?,
    }))
}
pub(in crate::data::sync::owned_rules) fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}
pub(in crate::data::sync::owned_rules) fn take<const N: usize>(
    bytes: &mut &[u8],
) -> Result<[u8; N], Error> {
    let out = bytes
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *bytes = &bytes[N..];
    Ok(out)
}
pub(in crate::data::sync::owned_rules) fn read_field(bytes: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(bytes)?)).map_err(|_| Error::InvalidData)?;
    let out = bytes.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *bytes = &bytes[n..];
    Ok(out)
}
pub(in crate::data::sync::owned_rules) fn text(bytes: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(read_field(bytes)?).map_err(|_| Error::InvalidData)
}
fn flag(bytes: &mut &[u8]) -> Result<bool, Error> {
    match take::<1>(bytes)?[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidData),
    }
}
fn date(out: &mut Vec<u8>, value: Option<LocalTimestamp>) {
    out.push(u8::from(value.is_some()));
    if let Some(value) = value {
        field(out, &value.encode());
    }
}
fn read_date(bytes: &mut &[u8]) -> Result<Option<LocalTimestamp>, Error> {
    if flag(bytes)? {
        Ok(Some(
            LocalTimestamp::decode(&read_field(bytes)?).map_err(|_| Error::InvalidData)?,
        ))
    } else {
        Ok(None)
    }
}
fn encode(out: &mut Vec<u8>, c: &Capture) {
    field(out, c.local.as_bytes());
    field(out, c.identity.as_bytes());
    out.extend_from_slice(&c.revision.to_be_bytes());
    let (kind, space) = local_rules::target_columns(&c.target);
    out.push(kind as u8);
    field(out, space.unwrap_or_default().as_bytes());
    field(out, c.projection.content.host.as_bytes());
    out.push(u8::from(c.projection.content.path.is_some()));
    if let Some(path) = &c.projection.content.path {
        field(out, path.as_bytes());
    }
    out.push(u8::from(c.projection.content.ask));
    date(out, c.projection.content_date);
    date(out, c.projection.target_date);
    out.extend_from_slice(
        &c.projection
            .order
            .expect("complete row capture")
            .to_be_bytes(),
    );
    field(out, &c.sent);
}
fn decode(bytes: &mut &[u8]) -> Result<Capture, Error> {
    let local = text(bytes)?;
    LocalRuleId::new(local.clone()).map_err(|_| Error::InvalidData)?;
    let identity = RuleUuid::new(text(bytes)?).map_err(|_| Error::InvalidData)?;
    let revision = i64::from_be_bytes(take(bytes)?);
    let kind = take::<1>(bytes)?[0];
    let space = text(bytes)?;
    let target = local_rules::target(kind.into(), (!space.is_empty()).then_some(space))?;
    let host = text(bytes)?;
    let path = if flag(bytes)? {
        Some(text(bytes)?)
    } else {
        None
    };
    let ask = flag(bytes)?;
    let content_date = read_date(bytes)?;
    let target_date = read_date(bytes)?;
    let order = i64::from_be_bytes(take(bytes)?);
    let sent = read_field(bytes)?;
    let rule = decoded(&sent, &identity)?;
    let projection = guards::Projection {
        content: Content { host, path, ask },
        target: Some(guard_target()),
        content_date,
        target_date,
        order: Some(order),
    };
    if revision < 0 || order < 0 || content(&rule) != projection.content {
        return Err(Error::InvalidData);
    }
    Ok(Capture {
        local,
        identity,
        revision,
        target,
        projection,
        sent,
    })
}
pub(super) fn root(db: &Connection, j: &journal::Journal) -> Result<journal::Journal, Error> {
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
fn operation(j: &journal::Journal) -> OperationId {
    let mut hash = Sha256::new();
    hash.update(MAGIC);
    hash.update(j.artifact.record().context.batch.as_bytes());
    hash.update(j.artifact.record().request_digest);
    OperationId::from_bytes(hash.finalize()[..16].try_into().expect("digest prefix"))
}
pub(super) fn record(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    let record = j.artifact.record();
    if record.context.parent.is_some() {
        return Err(Error::InvalidData);
    }
    let op = operation(j);
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?1 OR effect_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))?{return Err(Error::OperationIdConflict)}
    let mut evidence = MAGIC.to_vec();
    evidence.extend_from_slice(record.context.store.as_bytes());
    evidence.extend_from_slice(record.context.batch.as_bytes());
    evidence.extend_from_slice(&record.request_digest);
    evidence.extend_from_slice(&record.context.enrollment_epoch.to_be_bytes());
    evidence.extend_from_slice(&(record.entries.len() as u64).to_be_bytes());
    for entry in &record.entries {
        if entry.snapshot.key.kind != Kind::Rule || entry.snapshot.deleted {
            return Err(Error::InvalidData);
        }
        let c = current(db, &entry.snapshot)?.ok_or(Error::StaleSession)?;
        if c.revision != entry.snapshot.local_revision
            || local_rules::projection::project(db, &c.local)?
                .map(|p| p.encode())
                .as_ref()
                != Some(&c.sent)
        {
            return Err(Error::StaleSession);
        }
        encode(&mut evidence, &c);
    }
    if evidence.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&evidence).into();
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,15,1,1,?,0,?,?,?, ?,0,1)",params![op.as_bytes().as_slice(),record.context.enrollment_epoch,record.context.batch.as_bytes().as_slice(),header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?,evidence,digest.as_slice()])?;
    Ok(())
}
pub(super) fn fits(db: &Connection, snapshots: &[Snapshot]) -> Result<bool, Error> {
    let mut size = MAGIC.len() + 80;
    for snapshot in snapshots {
        let c = current(db, snapshot)?.ok_or(Error::StaleSession)?;
        let mut encoded = Vec::new();
        encode(&mut encoded, &c);
        size = size.checked_add(encoded.len()).ok_or(Error::InvalidData)?;
        if size > wire::MAX_MESSAGE_BYTES {
            return Ok(false);
        }
    }
    Ok(true)
}
fn read(db: &Connection, j: &journal::Journal) -> Result<Vec<Capture>, Error> {
    let j = root(db, j)?;
    let mut q=db.prepare("SELECT operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=? AND kind=15")?;
    let mut rows = q.query([operation(&j).as_bytes().as_slice()])?;
    let row = rows.next()?.ok_or(Error::RecoveryRequired)?;
    validate_record(
        db,
        row,
        read_state(db)?.map(|s| s.enrollment_epoch),
        header(db)?.0,
    )
}
fn decode_evidence(
    db: &Connection,
    evidence: &[u8],
    j: Option<&journal::Journal>,
) -> Result<Vec<Capture>, Error> {
    if evidence.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut bytes = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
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
    if epoch < 0 || count == 0 || count > 25 {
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
    let mut captures = Vec::new();
    let mut identities = BTreeSet::new();
    for index in 0..count {
        let c = decode(&mut bytes)?;
        if !identities.insert(c.identity.clone()) {
            return Err(Error::InvalidData);
        }
        if let Some(j) = j {
            let s = &j.artifact.record().entries[index].snapshot;
            if s.key != key(&c.identity)
                || s.local_claim.as_deref() != Some(&c.local)
                || s.projection.as_ref() != Some(&c.sent)
                || s.local_revision != c.revision
                || s.deleted
            {
                return Err(Error::InvalidData);
            }
        }
        captures.push(c);
    }
    if !bytes.is_empty() {
        return Err(Error::InvalidData);
    }
    Ok(captures)
}
pub(super) fn dispatchable(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    read(db, j).map(|_| ())
}
pub(super) fn clearable(
    db: &Connection,
    j: &journal::Journal,
    snapshot: &Snapshot,
) -> Result<bool, Error> {
    let captures = read(db, j)?;
    let confirmed = captures
        .iter()
        .find(|c| {
            c.identity.as_bytes() == snapshot.key.identity
                && Some(&c.local) == snapshot.local_claim.as_ref()
                && Some(&c.sent) == snapshot.projection.as_ref()
        })
        .ok_or(Error::InvalidData)?;
    let Some(current) = current(db, snapshot)? else {
        return Ok(false);
    };
    if current.target != confirmed.target {
        return Ok(false);
    }
    match guards::clearing_matches(&current.projection, &confirmed.projection) {
        Ok(matches) => Ok(matches),
        // A valid wire stamp can round beyond Int64 in a native Date mirror.
        // Refuse flag clearing, without rolling back a valid transport ACK.
        // Exact equal-intent bookkeeping can clear a retained flag later.
        Err(guards::Error::DateRange) => Ok(false),
        Err(_) => Err(Error::RecoveryRequired),
    }
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let epoch = read_state(db)?.map(|s| s.enrollment_epoch);
    let revision = header(db)?.0;
    let mut q=db.prepare("SELECT operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE kind=15")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        validate_record(db, row, epoch, revision)?;
    }
    Ok(())
}
fn validate_record(
    db: &Connection,
    row: &rusqlite::Row<'_>,
    epoch: Option<i64>,
    revision: i64,
) -> Result<Vec<Capture>, Error> {
    let evidence: Vec<u8> = row.get(10)?;
    let target: Vec<u8> = row.get(5)?;
    let recorded_epoch: i64 = row.get(3)?;
    let captured_revision: i64 = row.get(6)?;
    let batch = BatchId::from_bytes(
        target
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidData)?,
    );
    let j = journal::read(db, batch)?;
    let captures = decode_evidence(db, &evidence, j.as_ref())?;
    let digest: [u8; 32] = Sha256::digest(&evidence).into();
    let raw = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let mut hash = Sha256::new();
    hash.update(MAGIC);
    hash.update(&raw[16..64]);
    let expected = hash.finalize();
    if row.get::<_, Vec<u8>>(0)? != expected[..16]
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
        || recorded_epoch
            != i64::from_be_bytes(raw[64..72].try_into().map_err(|_| Error::InvalidData)?)
        || epoch.is_some_and(|e| recorded_epoch > e)
        || captured_revision < 1
        || captured_revision > revision
        || captures.iter().any(|c| c.revision >= captured_revision)
        || (j.is_none() && epoch == Some(recorded_epoch))
    {
        return Err(Error::InvalidData);
    }
    Ok(captures)
}
