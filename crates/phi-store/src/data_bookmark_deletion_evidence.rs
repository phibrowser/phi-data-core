//! Local deletion incarnations survive physical row removal. HLC timestamps
//! saturate and are not unique; the committed Store revision distinguishes them.
use super::*;
use phi_core::ids::{BookmarkUuid, LocalTabId};

const MAGIC: &[u8] = b"phi-bookmark-local-deletion-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::data) struct Decision {
    pub identity: BookmarkUuid,
    pub local: LocalTabId,
    pub revision: i64,
    pub stamp: i64,
    pub date: LocalTimestamp,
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
fn field_bytes(raw: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| Error::InvalidData)?;
    let bytes = raw.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *raw = &raw[n..];
    Ok(bytes)
}
fn text(raw: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(field_bytes(raw)?).map_err(|_| Error::InvalidData)
}
fn decode(db: &Connection, row: &rusqlite::Row<'_>) -> Result<Decision, Error> {
    let evidence: Vec<u8> = row.get(10)?;
    if evidence.len() > phi_core::wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut bytes = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = take::<16>(&mut bytes)?;
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let revision = i64::from_be_bytes(take(&mut bytes)?);
    let stamp = i64::from_be_bytes(take(&mut bytes)?);
    let date = LocalTimestamp::decode(&field_bytes(&mut bytes)?).map_err(|_| Error::InvalidData)?;
    let local = LocalTabId::new(text(&mut bytes)?).map_err(|_| Error::InvalidData)?;
    let identity =
        BookmarkUuid::from_utf8(&field_bytes(&mut bytes)?).map_err(|_| Error::InvalidData)?;
    let digest: [u8; 32] = Sha256::digest(&evidence).into();
    if !bytes.is_empty()
        || store.as_slice() != actual
        || revision < 1
        || revision > header(db)?.0
        || row.get::<_, Vec<u8>>(0)? != digest[..16]
        || row.get::<_, i64>(1)? != 1
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != 0
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Vec<u8>>(5)? != identity.as_bytes()
        || row.get::<_, i64>(6)? != revision
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Vec<u8>>(11)? != digest
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
    {
        return Err(Error::InvalidData);
    }
    Ok(Decision {
        identity,
        local,
        revision,
        stamp,
        date,
    })
}
pub(in crate::data) fn record(
    db: &Connection,
    identity: &[u8],
    local: &LocalTabId,
    date: LocalTimestamp,
    stamp: i64,
    revision: i64,
) -> Result<(), Error> {
    if db.is_autocommit() || header(db)?.0.checked_add(1) != Some(revision) {
        return Err(Error::InvalidData);
    }
    let identity = BookmarkUuid::from_utf8(identity).map_err(|_| Error::InvalidData)?;
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows t JOIN entity_cursors c ON c.kind=3 AND c.identity=t.sync_uuid AND c.local_claim=t.local_id WHERE t.local_id=? AND t.sync_uuid=? AND t.row_kind IN(1,2))",params![local.as_str(),identity.as_bytes()],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData)}
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut raw = MAGIC.to_vec();
    raw.extend_from_slice(&store);
    raw.extend_from_slice(&revision.to_be_bytes());
    raw.extend_from_slice(&stamp.to_be_bytes());
    field(&mut raw, &date.encode());
    field(&mut raw, local.as_str().as_bytes());
    field(&mut raw, identity.as_bytes());
    if raw.len() > phi_core::wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let op = OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"));
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,20,1,1,0,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),identity.as_bytes(),revision,raw,digest.as_slice()])?;
    Ok(())
}

/// The record of a local deletion that a legacy client decided and had not
/// published (M6-4): the import's build writes it for a carried pending
/// deletion, in the same format as [`record`], whose row the legacy client
/// had already removed, so that the core publishes the deletion as its own.
/// `local` names no row of the target; it keeps the record's format and
/// distinguishes no incarnation. `revision` is the build's revision, which
/// the build's transaction gives the store.
pub(in crate::data) fn record_imported(
    db: &Connection,
    identity: &[u8],
    local: &str,
    date: LocalTimestamp,
    stamp: i64,
    revision: i64,
) -> Result<(), Error> {
    // The build writes the store's revision at the end of its transaction.
    if db.is_autocommit() || revision < 1 {
        return Err(Error::InvalidData);
    }
    let identity = BookmarkUuid::from_utf8(identity).map_err(|_| Error::InvalidData)?;
    let local = LocalTabId::new(local.into()).map_err(|_| Error::InvalidData)?;
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut raw = MAGIC.to_vec();
    raw.extend_from_slice(&store);
    raw.extend_from_slice(&revision.to_be_bytes());
    raw.extend_from_slice(&stamp.to_be_bytes());
    field(&mut raw, &date.encode());
    field(&mut raw, local.as_str().as_bytes());
    field(&mut raw, identity.as_bytes());
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let op = OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"));
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,20,1,1,0,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),identity.as_bytes(),revision,raw,digest.as_slice()])?;
    Ok(())
}
pub(in crate::data) fn latest(
    db: &Connection,
    identity: &BookmarkUuid,
) -> Result<Option<Decision>, Error> {
    let mut q=db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=20 AND target_identity=? ORDER BY expected_revision DESC LIMIT 1"))?;
    let mut rows = q.query([identity.as_bytes()])?;
    rows.next()?.map(|r| decode(db, r)).transpose()
}
pub(in crate::data) fn at(
    db: &Connection,
    identity: &BookmarkUuid,
    revision: i64,
) -> Result<Option<Decision>, Error> {
    let mut q = db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=20 AND target_identity=? AND expected_revision=?"))?;
    let mut rows = q.query(params![identity.as_bytes(), revision])?;
    let decision = rows.next()?.map(|r| decode(db, r)).transpose()?;
    if rows.next()?.is_some() {
        return Err(Error::InvalidData);
    }
    Ok(decision)
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=20"
    ))?;
    let mut rows = q.query([])?;
    let mut seen = std::collections::BTreeSet::new();
    while let Some(row) = rows.next()? {
        let record = decode(db, row)?;
        if !seen.insert((record.identity, record.revision)) {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
