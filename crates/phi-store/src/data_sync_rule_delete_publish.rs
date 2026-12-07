//! Tombstone snapshots and receipts retain a separate local deletion decision.
use super::*;

#[path = "data_sync_rule_delete_capture.rs"]
pub(in crate::data::sync::owned_rules) mod capture;

/// Native tombstone bookkeeping discards owner-shape parking for an explicit
/// deletion unless a live nonquiescent transfer partner still needs that input.
/// Use one coherent partner snapshot, including soft sources, for the chunk.
pub(super) fn unblocked_pending(
    db: &Connection,
    identities: &[Vec<u8>],
) -> Result<Vec<RuleUuid>, Error> {
    let mut candidates = Vec::new();
    for bytes in identities {
        let id = RuleUuid::from_utf8(bytes).map_err(|_| Error::InvalidData)?;
        let Some(c) = read_cursor(db, &id)? else {
            continue;
        };
        if !comparable(&c)
            || !c.pending_delete
            || c.pending.is_none()
            || c.tombstone
            || c.local.is_some()
            || c.baseline.is_none()
            || c.server_id.is_none()
            || c.version <= 0
            || metadata::publication::held(db, &key(&id))?
            || metadata::publication::unknown(db, &key(&id))?
        {
            continue;
        }
        let Some(capture) = retention::deleted(db, bytes)? else {
            continue;
        };
        if c.delete_stamp != Some(capture.decision) {
            return Err(Error::InvalidData);
        }
        candidates.push(id);
    }
    if !candidates.is_empty() {
        let selected = prepass::select(db, &rows(db)?, &cursors(db)?, &owners(db)?)?;
        candidates.retain(|id| !selected.selection.busy.contains(id));
    }
    Ok(candidates)
}

pub(super) fn settle_pending(db: &Connection, ids: &[RuleUuid]) -> Result<(), Error> {
    let keys: Vec<_> = ids.iter().map(|id| id.as_bytes().to_vec()).collect();
    if unblocked_pending(db, &keys)? != ids {
        return Err(Error::StaleSession);
    }
    for id in ids {
        // Keep raw arrival history, baselines, transport association, original
        // decision and provenance. Only the superseded apply intent is cleared.
        db.execute("UPDATE entity_cursors SET pending_inbound=NULL,pending_owner_uuid=NULL WHERE kind=5 AND identity=?",[id.as_bytes()])?;
    }
    Ok(())
}

pub(super) fn snapshot(
    db: &Connection,
    k: &EntityKey,
    c: &Cursor,
) -> Result<Option<Snapshot>, Error> {
    if !c.pending_delete
        || c.tombstone
        || c.pending.is_some()
        || c.local.is_some()
        || c.server_id.is_none()
        || c.version <= 0
        || metadata::publication::held(db, k)?
    {
        return Ok(None);
    }
    let Some(row) = retention::deleted(db, &k.identity)? else {
        return Ok(None);
    };
    if c.delete_stamp != Some(row.decision) {
        return Err(Error::InvalidData);
    }
    Ok(Some(Snapshot {
        key: k.clone(),
        local_claim: None,
        projection: None,
        local_revision: row.revision,
        base_server_id: c.server_id.clone(),
        base_server_version: c.version,
        scope_generation: None,
        deleted: true,
        dependencies: vec![],
    }))
}
pub(super) fn record(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    capture::record(db, j)
}
pub(super) fn fits(db: &Connection, s: &[Snapshot]) -> Result<bool, Error> {
    capture::fits(db, s)
}
pub(super) fn dispatchable(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    capture::read(db, j).map(|_| ())
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    capture::validate(db)?;
    let mut q=db.prepare("SELECT identity,delete_rejections,deleted_at_ms FROM entity_cursors WHERE kind=5 AND delete_rejections<>0")?;
    for item in q.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Option<i64>>(2)?,
        ))
    })? {
        let (id, count, deleted) = item?;
        let id = RuleUuid::from_utf8(&id).map_err(|_| Error::InvalidData)?;
        let c = read_cursor(db, &id)?.ok_or(Error::InvalidData)?;
        if !(1..=3).contains(&count)
            || c.local.is_some()
            || c.server_id.is_none()
            || c.version <= 0
            || c.delete_stamp.is_none()
            || c.pending_delete != (count < 3)
            || deleted.is_some() != (count == 3)
            || deleted.is_some_and(|v| v < 0)
            || (count == 3
                && (c.baseline.is_some()
                    || c.outbound.is_some()
                    || (c.server.is_some() && c.pending.is_none())
                    || c.tombstone))
            || invalid_receipts(db, &id, &c)? < count
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

fn captured(
    db: &Connection,
    j: &journal::Journal,
    s: &Snapshot,
) -> Result<capture::Capture, Error> {
    capture::read(db, j)?
        .into_iter()
        .find(|c| c.id.as_bytes() == s.key.identity && c.revision == s.local_revision)
        .ok_or(Error::InvalidData)
}
fn matches_row(db: &Connection, c: &capture::Capture) -> Result<bool, Error> {
    Ok(retention::deleted(db, c.id.as_bytes())?.as_ref() == Some(c))
}

pub(super) fn invalid(
    db: &Connection,
    j: &journal::Journal,
    s: &Snapshot,
    now: i64,
) -> Result<(), Error> {
    let captured = captured(db, j, s)?;
    let mut c = read_cursor(db, &captured.id)?.ok_or(Error::InvalidData)?;
    if !c.pending_delete
        || c.tombstone
        || c.version != s.base_server_version
        || c.server_id != s.base_server_id
        || c.delete_stamp != Some(captured.decision)
        || !matches_row(db, &captured)?
    {
        return Ok(());
    }
    let count: i64 = db.query_row(
        "SELECT delete_rejections FROM entity_cursors WHERE kind=5 AND identity=?",
        [captured.id.as_bytes()],
        |r| r.get(0),
    )?;
    if !(0..3).contains(&count) {
        return Err(Error::InvalidData);
    }
    let count = count + 1;
    if count == 3 {
        c.pending_delete = false;
        c.server = None;
        c.baseline = None;
        c.outbound = None;
        c.pending = None;
        c.pending_owner = None;
        put(db, &captured.id, &c)?;
    }
    db.execute(
        "UPDATE entity_cursors SET delete_rejections=?,deleted_at_ms=? WHERE kind=5 AND identity=?",
        params![
            count,
            (count == 3).then_some(now.max(0)),
            captured.id.as_bytes()
        ],
    )?;
    Ok(())
}

fn invalid_receipts(db: &Connection, id: &RuleUuid, c: &Cursor) -> Result<i64, Error> {
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits p ON b.batch_uuid=p.batch_uuid WHERE b.status=2 AND p.kind=5 AND p.identity=? AND p.is_deleted=1")?;
    let mut count = 0;
    for batch in q.query_map([id.as_bytes()], |r| r.get::<_, Vec<u8>>(0))? {
        let j = journal::read(
            db,
            BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (e, o) in j.artifact.record().entries.iter().zip(outcomes) {
            if e.snapshot.key == key(id)
                && e.snapshot.deleted
                && o == commits::Outcome::InvalidMessage
            {
                let captured = captured(db, &j, &e.snapshot)?;
                if c.delete_stamp == Some(captured.decision) && matches_row(db, &captured)? {
                    count += 1;
                }
            }
        }
    }
    Ok(count)
}

pub(super) fn accepted(
    db: &Connection,
    j: &journal::Journal,
    s: &Snapshot,
    server: &commits::ServerIdentity,
    now: i64,
) -> Result<(), Error> {
    let captured = captured(db, j, s)?;
    let id = &captured.id;
    let mut c = read_cursor(db, id)?.ok_or(Error::InvalidData)?;
    if c.version > server.version {
        return Ok(());
    }
    if c.version == server.version
        && (c.server.is_some() || c.server_id.as_ref().is_some_and(|id| id != &server.id))
    {
        return Err(Error::RecoveryRequired);
    }
    let row:Option<(String,i64,Option<i64>,Option<TimestampValue>)>=db.query_row("SELECT local_id,revision,delete_decided_at,deleted_at FROM url_rules WHERE sync_uuid=?",[id.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    let terminal = row
        .as_ref()
        .is_none_or(|(local, revision, decision, date)| {
            local == &captured.local
                && *revision == captured.revision
                && *decision == Some(captured.decision)
                && date.as_ref().is_some_and(|d| d.0 == captured.date)
        });
    let current = c
        .local
        .as_deref()
        .map(|local| local_rules::projection::project(db, local))
        .transpose()?
        .flatten()
        .map(|p| p.encode());
    c.server_id = Some(server.id.clone());
    c.version = server.version;
    c.server = None;
    c.tombstone = false;
    c.pending = None;
    c.pending_owner = None;
    if terminal {
        db.execute("DELETE FROM url_rules WHERE sync_uuid=?", [id.as_bytes()])?;
        c.local = None;
        c.baseline = None;
        c.outbound = None;
        c.pending_delete = false;
        c.delete_stamp = None;
    } else if c.local.is_some() {
        c.outbound = current.or(c.outbound);
    }
    put(db, id, &c)?;
    db.execute("UPDATE entity_cursors SET deleted_at_ms=?,deleted_before_publish=0,delete_rejections=0 WHERE kind=5 AND identity=?",params![terminal.then_some(now.max(0)),id.as_bytes()])?;
    Ok(())
}

/// A processed exact tombstone response validates retained deletion state. A
/// generic synthetic transport artifact without a typed capture grants none.
pub(in crate::data::sync) fn association(
    db: &Connection,
    k: &EntityKey,
    id: Option<&str>,
    version: i64,
) -> Result<bool, Error> {
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON b.batch_uuid=c.batch_uuid WHERE b.status=2 AND c.kind=5 AND c.identity=? AND c.status=1")?;
    for batch in q.query_map([&k.identity], |r| r.get::<_, Vec<u8>>(0))? {
        let j = journal::read(
            db,
            BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        if j.artifact.record().entries.iter().zip(outcomes).any(|(e,o)|e.snapshot.key==*k && e.snapshot.deleted && matches!(o,commits::Outcome::Accepted(server) if Some(server.id.as_str())==id && server.version==version)) {
            capture::read(db,&j)?;
            return Ok(true);
        }
    }
    Ok(false)
}
