//! Native section 9.1 local finalization. This is a policy receipt, not a server death.
use super::*;
use crate::data::sync::read_state;

const MAGIC: &[u8] = b"phi-pin-unassociated-deletion-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Source {
    batch: BatchId,
    server: String,
    version: i64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::data) struct Pending {
    decision: local_deletion::Decision,
    source: Source,
}
struct Finalized {
    pending: Pending,
    epoch: i64,
    wall: i64,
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
    let n = usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| Error::InvalidData)?;
    let out = raw.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *raw = &raw[n..];
    Ok(out)
}
fn source(
    db: &Connection,
    decision: &local_deletion::Decision,
    batch: BatchId,
) -> Result<Option<Source>, Error> {
    let Some(j) = journal::read(db, batch)? else {
        return Ok(None);
    };
    let state = read_state(db)?.ok_or(Error::InvalidData)?;
    if j.status != journal::Status::Processed
        || j.artifact.record().context.enrollment_epoch != state.enrollment_epoch
        || Some(j.artifact.request().birthday()) != state.birthday.as_deref()
    {
        return Ok(None);
    }
    let outcomes = j
        .artifact
        .request()
        .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
        .map_err(|_| Error::InvalidData)?;
    for (entry, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
        let s = &entry.snapshot;
        if s.key == entity(&decision.identity)
            && !s.deleted
            && s.local_claim.as_deref() == Some(decision.local.as_str())
            && s.local_revision < decision.revision
            && s.base_server_version > 0
            && outcome == commits::Outcome::InvalidMessage
            && let Some(server) = &s.base_server_id
        {
            return Ok(Some(Source {
                batch,
                server: server.clone(),
                version: s.base_server_version,
            }));
        }
    }
    Ok(None)
}
fn pending(db: &Connection, key: &Key) -> Result<Option<Pending>, Error> {
    if context(db)?.is_none() {
        return Ok(None);
    }
    let eligible:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND pending_delete=1 AND local_claim IS NULL AND server_id IS NULL AND server_version=0 AND server_payload IS NULL AND pending_outbound IS NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND deleted_before_publish=0 AND deleted_at_ms IS NULL AND hidden=0 AND refused=0 AND purged=0)",[key.encode()],|r|r.get(0))?;
    if !eligible || crate::data::sync::arrivals::held_for_key(db,&entity(key))?
        || crate::data::repairs::load(db,header(db)?.0)?.footprint(&[],std::slice::from_ref(key)).is_some()
        || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=1 AND c.kind=4 AND c.identity=?)",[key.encode()],|r|r.get::<_,bool>(0))?
    { return Ok(None) }
    let Some(decision) = local_deletion::latest(db, key)? else {
        return Ok(None);
    };
    let stamp: Option<i64> = db.query_row(
        "SELECT delete_decided_at FROM entity_cursors WHERE kind=4 AND identity=?",
        [key.encode()],
        |r| r.get(0),
    )?;
    if stamp != Some(decision.stamp) {
        return Err(Error::InvalidData);
    }
    Ok(find_source(db, &decision)?.map(|source| Pending { decision, source }))
}
fn find_source(
    db: &Connection,
    decision: &local_deletion::Decision,
) -> Result<Option<Source>, Error> {
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid,c.local_revision,c.base_server_version FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=2 AND c.kind=4 AND c.identity=? AND c.is_deleted=0 ORDER BY c.local_revision DESC,c.base_server_version DESC,b.batch_uuid")?;
    for raw in q.query_map([decision.identity.encode()], |r| r.get::<_, Vec<u8>>(0))? {
        let batch = BatchId::from_bytes(raw?.try_into().map_err(|_| Error::InvalidData)?);
        if let Some(source) = source(db, decision, batch)? {
            return Ok(Some(source));
        }
    }
    Ok(None)
}
/// Retain the original INVALID receipt across a scope transition. These bytes
/// provide no policy-finalization permit; pending()/apply() retain their gates.
pub(in crate::data::pins) fn retained_source(
    db: &Connection,
    decision: &local_deletion::Decision,
) -> Result<Option<Vec<u8>>, Error> {
    Ok(find_source(db, decision)?.map(|s| {
        let mut raw = s.batch.as_bytes().to_vec();
        field(&mut raw, s.server.as_bytes());
        raw.extend(s.version.to_be_bytes());
        raw
    }))
}
fn decode_retained_source(raw: &[u8]) -> Result<Source, Error> {
    let mut input = raw;
    let batch = BatchId::from_bytes(take(&mut input)?);
    let server = String::from_utf8(read_field(&mut input)?).map_err(|_| Error::InvalidData)?;
    let version = i64::from_be_bytes(take(&mut input)?);
    if !input.is_empty() || server.is_empty() || version < 1 {
        return Err(Error::InvalidData);
    }
    Ok(Source {
        batch,
        server,
        version,
    })
}
pub(in crate::data::pins) fn retained_source_shape(raw: &[u8]) -> Result<(), Error> {
    decode_retained_source(raw).map(|_| ())
}
pub(in crate::data::pins) fn retained_source_bound(raw: &[u8]) -> Result<(String, i64), Error> {
    let s = decode_retained_source(raw)?;
    Ok((s.server, s.version))
}
pub(in crate::data::pins) fn verify_retained_source(
    db: &Connection,
    decision: &local_deletion::Decision,
    raw: &[u8],
) -> Result<(), Error> {
    let expected = decode_retained_source(raw)?;
    if source(db, decision, expected.batch)?.as_ref() != Some(&expected) {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(in crate::data) fn candidates(db: &Connection) -> Result<Vec<Pending>, Error> {
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=4 AND pending_delete=1 AND server_id IS NULL AND server_version=0 ORDER BY identity")?;
    let mut out = Vec::new();
    for raw in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = Key::decode(&raw?).map_err(|_| Error::InvalidData)?;
        if let Some(pending) = pending(db, &key)? {
            out.push(pending)
        }
        if out.len() == 25 {
            break;
        }
    }
    Ok(out)
}
pub(in crate::data) fn apply(
    db: &Connection,
    plans: &[Pending],
    wall: i64,
    mut after: impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    if db.is_autocommit() || wall < 0 {
        return Err(Error::InvalidData);
    }
    let state = read_state(db)?.ok_or(Error::InvalidData)?;
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    for plan in plans {
        if pending(db, &plan.decision.identity)?.as_ref() != Some(plan) {
            return Err(Error::StaleSession);
        }
        let mut raw = MAGIC.to_vec();
        raw.extend_from_slice(&store);
        raw.extend_from_slice(&state.enrollment_epoch.to_be_bytes());
        raw.extend_from_slice(&revision.to_be_bytes());
        raw.extend_from_slice(&wall.to_be_bytes());
        raw.extend_from_slice(&plan.decision.revision.to_be_bytes());
        field(&mut raw, &plan.decision.identity.encode());
        raw.extend_from_slice(plan.source.batch.as_bytes());
        field(&mut raw, plan.source.server.as_bytes());
        raw.extend_from_slice(&plan.source.version.to_be_bytes());
        if raw.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::UnsupportedState);
        }
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        let op = OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"));
        if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,26,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),state.enrollment_epoch,plan.decision.identity.encode(),revision,raw,digest.as_slice()])?;
        after()?;
        db.execute("UPDATE entity_cursors SET pending_delete=0,reconciled_payload=NULL,reconciled_provenance=NULL,server_payload=NULL,server_provenance=NULL,deleted_at_ms=? WHERE kind=4 AND identity=?",params![wall,plan.decision.identity.encode()])?;
        after()?;
    }
    Ok(())
}

fn decode(db: &Connection, row: &rusqlite::Row<'_>) -> Result<Finalized, Error> {
    let raw: Vec<u8> = row.get(10)?;
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut bytes = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = take::<16>(&mut bytes)?;
    let epoch = i64::from_be_bytes(take(&mut bytes)?);
    let revision = i64::from_be_bytes(take(&mut bytes)?);
    let wall = i64::from_be_bytes(take(&mut bytes)?);
    let original = i64::from_be_bytes(take(&mut bytes)?);
    let key = Key::decode(&read_field(&mut bytes)?).map_err(|_| Error::InvalidData)?;
    let batch = BatchId::from_bytes(take(&mut bytes)?);
    let server = String::from_utf8(read_field(&mut bytes)?).map_err(|_| Error::InvalidData)?;
    let version = i64::from_be_bytes(take(&mut bytes)?);
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let decision = local_deletion::at(db, &key, original)?.ok_or(Error::InvalidData)?;
    let state = read_state(db)?;
    let pending = Pending {
        decision,
        source: Source {
            batch,
            server,
            version,
        },
    };
    if !bytes.is_empty()
        || actual != store
        || epoch < 1
        || wall < 0
        || original >= revision
        || revision > header(db)?.0
        || version <= 0
        || pending.source.server.is_empty()
        || row.get::<_, Vec<u8>>(0)? != digest[..16]
        || row.get::<_, i64>(1)? != 1
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != epoch
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Vec<u8>>(5)? != key.encode()
        || row.get::<_, i64>(6)? != revision
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Vec<u8>>(11)? != digest
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
        || state.as_ref().is_some_and(|s| epoch > s.enrollment_epoch)
    {
        return Err(Error::InvalidData);
    }
    if state.as_ref().is_some_and(|s| s.enrollment_epoch == epoch)
        && source(db, &pending.decision, batch)?.as_ref() != Some(&pending.source)
    {
        return Err(Error::InvalidData);
    }
    Ok(Finalized {
        pending,
        epoch,
        wall,
    })
}
fn current(db: &Connection, key: &Key) -> Result<Option<Finalized>, Error> {
    let Some(state) = read_state(db)? else {
        return Ok(None);
    };
    type State = (Option<i64>, Option<i64>, bool);
    let saved:Option<State>=db.query_row("SELECT deleted_at_ms,delete_decided_at,pending_delete=0 AND local_claim IS NULL AND server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND deleted_before_publish=0 AND hidden=0 AND refused=0 AND purged=0 AND delete_rejections=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let Some((Some(wall), Some(stamp), true)) = saved else {
        return Ok(None);
    };
    let Some(decision) = local_deletion::latest(db, key)? else {
        return Ok(None);
    };
    if decision.stamp != stamp {
        return Err(Error::InvalidData);
    }
    let mut q=db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=26 AND target_identity=? AND enrollment_epoch=?"))?;
    let mut rows = q.query(params![key.encode(), state.enrollment_epoch])?;
    let mut found = None;
    while let Some(row) = rows.next()? {
        let receipt = decode(db, row)?;
        if receipt.pending.decision == decision && receipt.wall == wall {
            if found.is_some() {
                return Err(Error::InvalidData);
            }
            found = Some(receipt);
        }
    }
    Ok(found)
}
pub(in crate::data) fn current_terminal(db: &Connection, key: &Key) -> Result<bool, Error> {
    Ok(current(db, key)?.is_some())
}
pub(in crate::data) fn prior(db: &Connection, key: &Key) -> Result<Option<(String, i64)>, Error> {
    Ok(current(db, key)?.map(|r| (r.pending.source.server, r.pending.source.version)))
}
pub(in crate::data) fn validate(db: &Connection) -> Result<(), Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=26"
    ))?;
    let mut rows = q.query([])?;
    let mut seen = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let receipt = decode(db, row)?;
        if !seen.insert((
            receipt.pending.decision.identity,
            receipt.pending.decision.revision,
            receipt.epoch,
        )) {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

/// An exact completed policy record remains readable after cursor removal.
pub(in crate::data) fn historical(
    db: &Connection,
    key: &Key,
    original: i64,
    wall: i64,
) -> Result<Option<(String, i64)>, Error> {
    let Some(state) = read_state(db)? else {
        return Ok(None);
    };
    let mut q=db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=26 AND target_identity=? AND enrollment_epoch=?"))?;
    let mut rows = q.query(params![key.encode(), state.enrollment_epoch])?;
    let mut found = None;
    while let Some(row) = rows.next()? {
        let receipt = decode(db, row)?;
        if receipt.pending.decision.revision == original && receipt.wall == wall {
            if found.is_some() {
                return Err(Error::InvalidData);
            }
            found = Some((
                receipt.pending.source.server,
                receipt.pending.source.version,
            ));
        }
    }
    Ok(found)
}
