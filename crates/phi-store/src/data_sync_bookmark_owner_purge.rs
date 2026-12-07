//! Owner-driven removal is not cursor-age expiry or server deletion acceptance.
use super::*;
use evidence::{Proof, bytes, field, flag, take};
use phi_core::ids::BatchId;

const MAGIC: &[u8] = b"phi-bookmark-owner-purge-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

/// Called after the Space's permanent purge state is written, in that same
/// transaction. Unknown/oversized requests and held input retain their cursor.
pub(in crate::data::sync) fn record(db: &Connection, id: &BookmarkUuid) -> Result<bool, Error> {
    if db.is_autocommit() {
        return Err(Error::InvalidData);
    }
    let c = state::read(db, id)?.ok_or(Error::InvalidData)?;
    if c.local.is_some() || c.pending.is_some() || c.blocked
        || metadata::publication::held(db, &key(id))?
        || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON b.batch_uuid=p.batch_uuid WHERE b.status IN(1,3) AND p.kind=3 AND p.identity=?)", [id.as_bytes()], |r| r.get::<_,bool>(0))?
    { return Ok(false); }
    let owner = c.owner.as_ref().ok_or(Error::InvalidData)?;
    let wall: i64 = db.query_row(
        "SELECT purged_at_ms FROM entity_cursors WHERE kind=2 AND identity=?",
        [owner],
        |r| r.get(0),
    )?;
    let epoch = read_state(db)?.ok_or(Error::InvalidData)?.enrollment_epoch;
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let count: i64 = db.query_row(
        "SELECT delete_rejections FROM entity_cursors WHERE kind=3 AND identity=?",
        [id.as_bytes()],
        |r| r.get(0),
    )?;
    let decision = if let Some(stamp) = c.delete_stamp {
        let d = crate::data::deletion::evidence::latest(db, id)?.ok_or(Error::InvalidData)?;
        if d.stamp != stamp {
            return Err(Error::InvalidData);
        }
        Some(d)
    } else {
        None
    };
    // The whole unsent request is withdrawn; unrelated entries retain intent.
    let batches=db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits p ON b.batch_uuid=p.batch_uuid WHERE b.status=0 AND p.kind=3 AND p.identity=?")?.query_map([id.as_bytes()],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
    for batch in batches {
        journal::withdraw_unsent(
            db,
            BatchId::from_bytes(batch.try_into().map_err(|_| Error::InvalidData)?),
            |_| Ok(()),
        )?;
    }
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut raw = MAGIC.to_vec();
    raw.extend_from_slice(&store);
    for n in [epoch, revision, wall] {
        raw.extend_from_slice(&n.to_be_bytes());
    }
    field(&mut raw, id.as_bytes());
    field(&mut raw, owner);
    raw.push(u8::from(c.server_id.is_some()));
    if let Some(server) = &c.server_id {
        field(&mut raw, server.as_bytes());
    }
    raw.extend_from_slice(&c.version.to_be_bytes());
    raw.push(u8::from(c.deleted_at.is_some()));
    if let Some(deleted) = c.deleted_at {
        raw.extend_from_slice(&deleted.to_be_bytes());
    }
    raw.push(u8::from(c.pending_delete));
    raw.push(u8::from(c.deleted_before_publish));
    raw.push(u8::try_from(count).map_err(|_| Error::InvalidData)?);
    raw.push(u8::from(decision.is_some()));
    if let Some(d) = decision {
        raw.extend_from_slice(&d.revision.to_be_bytes());
        raw.extend_from_slice(&d.stamp.to_be_bytes());
    }
    let baseline = c.baseline.as_ref().filter(|_| c.pending_delete);
    raw.push(u8::from(baseline.is_some()));
    if let Some(b) = baseline {
        field(&mut raw, b);
        raw.extend_from_slice(&c.baseline_source.ok_or(Error::InvalidData)?.to_be_bytes());
    }
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let op = OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"));
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE operation_uuid=?1 OR effect_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict);}
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,23,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),epoch,id.as_bytes(),revision,raw,digest.as_slice()])?;
    Ok(true)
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
    let id = BookmarkUuid::from_utf8(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let owner = SpaceUuid::from_utf8(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let server_id = if flag(&mut input)? {
        Some(String::from_utf8(bytes(&mut input)?).map_err(|_| Error::InvalidData)?)
    } else {
        None
    };
    let version = i64::from_be_bytes(take(&mut input)?);
    let deleted = if flag(&mut input)? {
        Some(i64::from_be_bytes(take(&mut input)?))
    } else {
        None
    };
    let pending_delete = flag(&mut input)?;
    let unpublished = flag(&mut input)?;
    let [rejections] = take(&mut input)?;
    let decision = if flag(&mut input)? {
        Some((
            i64::from_be_bytes(take(&mut input)?),
            i64::from_be_bytes(take(&mut input)?),
        ))
    } else {
        None
    };
    let (baseline, source) = if flag(&mut input)? {
        (
            Some(bytes(&mut input)?),
            Some(i64::from_be_bytes(take(&mut input)?)),
        )
    } else {
        (None, None)
    };
    if let Some(b) = &baseline {
        decoded(b, &id)?;
        comparison(b, source.ok_or(Error::InvalidData)?)?;
    }
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let current = read_state(db)?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let local_valid = if let Some((rev, stamp)) = decision {
        let d = crate::data::deletion::evidence::at(db, &id, rev)?.ok_or(Error::InvalidData)?;
        rev < revision && d.stamp == stamp
    } else {
        !pending_delete && !unpublished && rejections == 0
    };
    let pair = match &server_id {
        Some(s) => !s.is_empty() && version > 0,
        None => version == 0,
    };
    if !input.is_empty()
        || store.as_slice() != actual
        || epoch < 1
        || revision < 1
        || revision > header(db)?.0
        || wall < 0
        || current.as_ref().is_some_and(|s| epoch > s.enrollment_epoch)
        || !pair
        || !local_valid
        || deleted.is_some_and(|d| d < 0)
        || rejections > 3
        || (rejections > 0
            && (server_id.is_none()
                || pending_delete != (rejections < 3)
                || deleted.is_some() != (rejections == 3)))
        || (pending_delete && (deleted.is_some() || unpublished))
        || (unpublished && (server_id.is_some() || deleted.is_none() || rejections != 0))
        || (baseline.is_some() && !pending_delete)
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
        owner: Some(owner.as_bytes().to_vec()),
        baseline,
        baseline_source: source,
        pending_delete,
        delete_stamp: decision.map(|(_, s)| s),
        deleted_at: if pending_delete {
            None
        } else {
            Some(deleted.unwrap_or(wall))
        },
        deleted_before_publish: unpublished,
        ..Default::default()
    };
    if current
        .as_ref()
        .is_some_and(|s| s.enrollment_epoch == epoch)
    {
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=? AND purged_at_ms=?)",params![owner.as_bytes(),wall],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData);}
        if rejections > 0 {
            tombstones::validate_historical_rejections(
                db,
                &id,
                decision.ok_or(Error::InvalidData)?.0,
                &cursor,
                i64::from(rejections),
            )?;
        }
    }
    Ok((
        epoch,
        id,
        Proof {
            revision,
            cursor,
            rejections,
            decision_revision: decision.map(|(r, _)| r),
            removed_at: wall,
        },
    ))
}

pub(super) fn proofs(db: &Connection) -> Result<BTreeMap<BookmarkUuid, Proof>, Error> {
    let epoch = read_state(db)?.map_or(0, |s| s.enrollment_epoch);
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=23"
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
                + p.cursor.owner.as_ref().map_or(0, Vec::len)
                + p.cursor.server_id.as_ref().map_or(0, String::len)
                + p.cursor.baseline.as_ref().map_or(0, Vec::len)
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
