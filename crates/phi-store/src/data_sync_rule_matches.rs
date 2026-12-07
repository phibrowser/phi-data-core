//! Immutable M1 match evidence. No lifecycle/dispatch permission is restored
//! from a completed match; subsequent row edits and account cleanup are valid.
use super::*;

const MAGIC: &[u8] = b"phi-rule-identity-match-v1\0";
fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let out = bytes
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *bytes = &bytes[N..];
    Ok(out)
}
fn field(bytes: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(bytes)?)).map_err(|_| Error::InvalidData)?;
    let out = bytes.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *bytes = &bytes[n..];
    Ok(out)
}
fn text(bytes: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(field(bytes)?).map_err(|_| Error::InvalidData)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record(
    db: &Connection,
    epoch: i64,
    revision: i64,
    pair: &adoption::Pair,
    original: &[u8],
    inbound: &[u8],
    merged: &adoption::Merge,
    batches: &[BatchId],
) -> Result<(), Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut evidence = MAGIC.to_vec();
    evidence.extend_from_slice(&store);
    evidence.extend_from_slice(&epoch.to_be_bytes());
    evidence.extend_from_slice(&revision.to_be_bytes());
    for bytes in [
        pair.local.as_str().as_bytes(),
        pair.previous.as_bytes(),
        pair.identity.as_bytes(),
        original,
        inbound,
        &merged.bytes,
    ] {
        blob(&mut evidence, bytes)
    }
    evidence.push(u8::from(pair.retire_prepared));
    evidence.extend_from_slice(&(batches.len() as u64).to_be_bytes());
    for id in batches {
        let j = journal::read(db, *id)?.ok_or(Error::InvalidData)?;
        if j.status != journal::Status::WithdrawnUnsent {
            return Err(Error::InvalidData);
        }
        evidence.extend_from_slice(id.as_bytes());
        evidence.extend_from_slice(&j.artifact.record().request_digest);
    }
    if evidence.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let digest: [u8; 32] = Sha256::digest(&evidence).into();
    let op = OperationId::from_bytes(digest[..16].try_into().map_err(|_| Error::InvalidData)?);
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some()
        || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?1 OR effect_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,14,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),epoch,pair.identity.as_bytes(),revision,evidence,digest.as_slice()])?;
    Ok(())
}

pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let epoch = read_state(db)?.map(|s| s.enrollment_epoch);
    let revision = header(db)?.0;
    let mut q=db.prepare("SELECT operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE kind=14 ORDER BY operation_uuid")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let evidence: Vec<u8> = row.get(10)?;
        if evidence.len() > wire::MAX_MESSAGE_BYTES
            || row.get::<_, i64>(1)? != 1
            || row.get::<_, i64>(2)? != 1
            || row.get::<_, i64>(4)? != 0
            || row.get::<_, Option<String>>(7)?.is_some()
            || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
            || row.get::<_, Option<String>>(9)?.is_some()
            || row.get::<_, i64>(12)? != 0
            || row.get::<_, Option<i64>>(13)? != Some(1)
        {
            return Err(Error::InvalidData);
        }
        let digest: [u8; 32] = Sha256::digest(&evidence).into();
        if row.get::<_, Vec<u8>>(0)? != digest[..16] || row.get::<_, Vec<u8>>(11)? != digest {
            return Err(Error::InvalidData);
        }
        let mut bytes = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
        if take::<16>(&mut bytes)?.as_slice() != store {
            return Err(Error::InvalidData);
        }
        let recorded_epoch = i64::from_be_bytes(take(&mut bytes)?);
        let recorded_revision = i64::from_be_bytes(take(&mut bytes)?);
        if recorded_epoch < 0
            || epoch.is_some_and(|e| recorded_epoch > e)
            || recorded_epoch != row.get::<_, i64>(3)?
            || recorded_revision < 1
            || recorded_revision > revision
            || Some(recorded_revision) != row.get::<_, Option<i64>>(6)?
        {
            return Err(Error::InvalidData);
        }
        let local = LocalRuleId::new(text(&mut bytes)?).map_err(|_| Error::InvalidData)?;
        let previous = RuleUuid::new(text(&mut bytes)?).map_err(|_| Error::InvalidData)?;
        let identity = RuleUuid::new(text(&mut bytes)?).map_err(|_| Error::InvalidData)?;
        if row.get::<_, Vec<u8>>(5)? != identity.as_bytes() {
            return Err(Error::InvalidData);
        }
        let original = field(&mut bytes)?;
        let inbound = field(&mut bytes)?;
        let expected = field(&mut bytes)?;
        let retire_prepared = match take::<1>(&mut bytes)?[0] {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidData),
        };
        let pair = adoption::Pair {
            local,
            previous,
            identity,
            retire_prepared,
        };
        let merged =
            adoption::merge_claim(&pair, &original, &inbound).map_err(|_| Error::InvalidData)?;
        if merged.bytes != expected {
            return Err(Error::InvalidData);
        }
        let n = usize::try_from(u64::from_be_bytes(take(&mut bytes)?))
            .map_err(|_| Error::InvalidData)?;
        if n > 200_000 || retire_prepared != (n != 0) {
            return Err(Error::InvalidData);
        }
        let mut seen = BTreeSet::new();
        for _ in 0..n {
            let id = take::<16>(&mut bytes)?;
            let digest = take::<32>(&mut bytes)?;
            if !seen.insert(id) {
                return Err(Error::InvalidData);
            }
            let journal = journal::read(db, BatchId::from_bytes(id))?;
            if let Some(j) = journal {
                if j.status != journal::Status::WithdrawnUnsent
                    || j.artifact.record().request_digest != digest
                    || !j
                        .artifact
                        .record()
                        .entries
                        .iter()
                        .any(|e| e.snapshot.key == key(&pair.previous))
                {
                    return Err(Error::InvalidData);
                }
            } else if epoch == Some(recorded_epoch) {
                return Err(Error::InvalidData);
            }
        }
        if !bytes.is_empty() {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
