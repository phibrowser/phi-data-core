//! Immutable terminal identity history; it is never a current merge baseline.
use super::*;
const MAGIC: &[u8] = b"phi-bookmark-cursor-expiry-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

pub(super) struct Proof {
    pub revision: i64,
    pub removed_at: i64,
    pub cursor: state::Cursor,
    pub rejections: u8,
    pub decision_revision: Option<i64>,
}
pub(super) fn field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}
pub(super) fn take<const N: usize>(raw: &mut &[u8]) -> Result<[u8; N], Error> {
    let out = raw
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *raw = &raw[N..];
    Ok(out)
}
pub(super) fn bytes(raw: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| Error::InvalidData)?;
    let out = raw.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *raw = &raw[n..];
    Ok(out)
}
pub(super) fn flag(raw: &mut &[u8]) -> Result<bool, Error> {
    match take::<1>(raw)? {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Error::InvalidData),
    }
}
fn read(db: &Connection, r: &rusqlite::Row<'_>) -> Result<(i64, BookmarkUuid, Proof), Error> {
    let raw: Vec<u8> = r.get(10)?;
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = take::<16>(&mut input)?;
    let epoch = i64::from_be_bytes(take(&mut input)?);
    let revision = i64::from_be_bytes(take(&mut input)?);
    let wall = i64::from_be_bytes(take(&mut input)?);
    let deleted = i64::from_be_bytes(take(&mut input)?);
    let id = BookmarkUuid::from_utf8(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let owner = if flag(&mut input)? {
        Some(bytes(&mut input)?)
    } else {
        None
    };
    if let Some(owner) = &owner {
        SpaceUuid::from_utf8(owner).map_err(|_| Error::InvalidData)?;
    }
    let server_id = if flag(&mut input)? {
        Some(String::from_utf8(bytes(&mut input)?).map_err(|_| Error::InvalidData)?)
    } else {
        None
    };
    let version = i64::from_be_bytes(take(&mut input)?);
    let [rejections] = take::<1>(&mut input)?;
    let unpublished = flag(&mut input)?;
    let decision = if unpublished || rejections == 3 {
        Some((
            i64::from_be_bytes(take(&mut input)?),
            i64::from_be_bytes(take(&mut input)?),
        ))
    } else {
        None
    };
    let local_decision_valid = if let Some((original, stamp)) = decision {
        let local =
            crate::data::deletion::evidence::at(db, &id, original)?.ok_or(Error::InvalidData)?;
        original < revision && local.stamp == stamp
    } else {
        true
    };
    let terminal = if unpublished {
        server_id.is_none() && version == 0 && rejections == 0
    } else {
        server_id.as_ref().is_some_and(|s| !s.is_empty())
            && version > 0
            && matches!(rejections, 0 | 3)
    };
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    if !input.is_empty()
        || !terminal
        || !local_decision_valid
        || store.as_slice() != actual
        || epoch < 1
        || revision < 1
        || revision > header(db)?.0
        || read_state(db)?.is_some_and(|s| epoch > s.enrollment_epoch)
        || !tombstone_expired(Some(deleted), wall).map_err(|_| Error::InvalidData)?
        || r.get::<_, Vec<u8>>(0)? != digest[..16]
        || r.get::<_, i64>(1)? != 1
        || r.get::<_, i64>(2)? != 1
        || r.get::<_, i64>(3)? != epoch
        || r.get::<_, i64>(4)? != 0
        || r.get::<_, Vec<u8>>(5)? != id.as_bytes()
        || r.get::<_, i64>(6)? != revision
        || r.get::<_, Option<String>>(7)?.is_some()
        || r.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || r.get::<_, Option<String>>(9)?.is_some()
        || r.get::<_, Vec<u8>>(11)? != digest
        || r.get::<_, i64>(12)? != 0
        || r.get::<_, Option<i64>>(13)? != Some(1)
    {
        return Err(Error::InvalidData);
    }
    let cursor = state::Cursor {
        server_id,
        version,
        owner,
        delete_stamp: decision.map(|(_, stamp)| stamp),
        deleted_at: Some(deleted),
        deleted_before_publish: unpublished,
        ..Default::default()
    };
    if rejections == 3 && read_state(db)?.is_some_and(|s| s.enrollment_epoch == epoch) {
        tombstones::validate_expired_rejection(
            db,
            &id,
            decision.ok_or(Error::InvalidData)?.0,
            &cursor,
        )?;
    }
    Ok((
        epoch,
        id,
        Proof {
            revision,
            removed_at: deleted,
            cursor,
            rejections,
            decision_revision: decision.map(|(revision, _)| revision),
        },
    ))
}
pub(super) fn record(
    db: &Connection,
    id: &BookmarkUuid,
    c: &state::Cursor,
    rejections: i64,
    epoch: i64,
    wall: i64,
) -> Result<(), Error> {
    if db.is_autocommit() {
        return Err(Error::InvalidData);
    }
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut raw = MAGIC.to_vec();
    raw.extend_from_slice(&store);
    for n in [
        epoch,
        revision,
        wall,
        c.deleted_at.ok_or(Error::InvalidData)?,
    ] {
        raw.extend_from_slice(&n.to_be_bytes());
    }
    field(&mut raw, id.as_bytes());
    raw.push(u8::from(c.owner.is_some()));
    if let Some(owner) = &c.owner {
        field(&mut raw, owner);
    }
    raw.push(u8::from(c.server_id.is_some()));
    if let Some(server) = &c.server_id {
        field(&mut raw, server.as_bytes());
    }
    raw.extend_from_slice(&c.version.to_be_bytes());
    raw.push(u8::try_from(rejections).map_err(|_| Error::InvalidData)?);
    raw.push(u8::from(c.deleted_before_publish));
    if c.deleted_before_publish || rejections == 3 {
        let d = crate::data::deletion::evidence::latest(db, id)?.ok_or(Error::RecoveryRequired)?;
        if c.delete_stamp != Some(d.stamp) {
            return Err(Error::InvalidData);
        }
        raw.extend_from_slice(&d.revision.to_be_bytes());
        raw.extend_from_slice(&d.stamp.to_be_bytes());
    } else if c.delete_stamp.is_some() {
        return Err(Error::InvalidData);
    }
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let op = OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"));
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?1 OR effect_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict);}
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,22,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),epoch,id.as_bytes(),revision,raw,digest.as_slice()])?;
    Ok(())
}
pub(super) fn proofs(db: &Connection) -> Result<BTreeMap<BookmarkUuid, Proof>, Error> {
    let epoch = read_state(db)?.map_or(0, |s| s.enrollment_epoch);
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=22"
    ))?;
    let mut rows = q.query([])?;
    let mut out = BTreeMap::<BookmarkUuid, Proof>::new();
    let mut seen = BTreeSet::new();
    let mut size = 0usize;
    while let Some(row) = rows.next()? {
        let (recorded, id, p) = read(db, row)?;
        if !seen.insert((id.clone(), p.revision)) {
            return Err(Error::InvalidData);
        }
        if recorded != epoch || out.get(&id).is_some_and(|old| old.revision >= p.revision) {
            continue;
        }
        let footprint = |p: &Proof| {
            id.as_bytes().len()
                + p.cursor.server_id.as_ref().map_or(0, String::len)
                + p.cursor.owner.as_ref().map_or(0, Vec::len)
        };
        if let Some(old) = out.get(&id) {
            size -= footprint(old);
        }
        size = size
            .checked_add(footprint(&p))
            .ok_or(Error::RecoveryRequired)?;
        if size > landing::MAX_INPUT_BYTES
            || (!out.contains_key(&id) && out.len() >= landing::MAX_ROWS)
        {
            return Err(Error::RecoveryRequired);
        }
        out.insert(id, p);
    }
    Ok(out)
}
