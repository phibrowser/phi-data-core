//! Permanent containing-Space removal; captured state is history, not a baseline.
use super::*;
use crate::data::sync::journal;
use phi_core::ids::BatchId;

const MAGIC: &[u8] = b"phi-pin-owner-purge-v1\0";

#[derive(Clone)]
pub(super) struct OwnerProof {
    key: Key,
    epoch: i64,
    revision: i64,
    wall: i64,
    server: Option<String>,
    version: i64,
    accepted: Option<Vec<u8>>,
    baseline: Option<Vec<u8>>,
    accepted_source: Option<i64>,
    baseline_source: Option<i64>,
    decision: Option<(i64, i64)>,
    pending: bool,
    unpublished: bool,
    deleted: Option<i64>,
    rejections: u8,
    origin: Option<(String, i64)>,
}
fn shape(p: &OwnerProof) -> bool {
    matches!(p.key.owner(), PinOwner::Space(_))
        && p.server
            .as_ref()
            .map_or(p.version == 0, |s| !s.is_empty() && p.version > 0)
        && p.deleted.is_none_or(|d| d >= 0)
        && p.rejections <= 3
        && p.accepted.is_some() == p.accepted_source.is_some()
        && p.baseline.is_some() == p.baseline_source.is_some()
        && p.accepted_source.is_none_or(|s| (1..=3).contains(&s))
        && p.baseline_source.is_none_or(|s| (1..=3).contains(&s))
        && (!p.pending || (p.decision.is_some() && p.deleted.is_none() && !p.unpublished))
        && (!p.unpublished
            || (p.decision.is_some()
                && p.server.is_none()
                && p.deleted.is_some()
                && p.rejections == 0
                && p.accepted.is_none()
                && p.baseline.is_none()))
        && (p.rejections == 0
            || (p.decision.is_some()
                && p.server.is_some()
                && p.pending == (p.rejections < 3)
                && p.deleted.is_some() == (p.rejections == 3)))
        && (p.deleted.is_none() || (p.accepted.is_none() && p.baseline.is_none()))
        && p.origin
            .as_ref()
            .is_none_or(|(s, v)| !s.is_empty() && *v > 0)
}
fn source_valid(db: &Connection, p: &OwnerProof) -> Result<bool, Error> {
    if !shape(p) {
        return Ok(false);
    }
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=? AND purged_at_ms=?)",params![p.key.owner_key().as_bytes(),p.wall],|r|r.get::<_,bool>(0))? {return Ok(false)}
    if let Some((revision, stamp)) = p.decision
        && (revision >= p.revision
            || local_deletion::at(db, &p.key, revision)?.is_none_or(|d| d.stamp != stamp))
    {
        return Ok(false);
    }
    for raw in p.accepted.iter().chain(&p.baseline) {
        cursors::payload(raw, &p.key)?;
    }
    if p.rejections > 0 {
        let (revision, stamp) = p.decision.ok_or(Error::InvalidData)?;
        if !publication::tombstones::historical_rejections(
            db,
            &p.key,
            revision,
            stamp,
            p.server.as_deref().ok_or(Error::InvalidData)?,
            p.version,
            p.rejections,
        )? {
            return Ok(false);
        }
    }
    if let Some(deleted) = p.deleted {
        if p.unpublished {
            return Ok(true);
        }
        let Some((server, version)) = &p.origin else {
            return Ok(false);
        };
        if p.server.is_none() {
            let Some((revision, _)) = p.decision else {
                return Ok(false);
            };
            return Ok(publication::tombstones::unassociated::historical(
                db, &p.key, revision, deleted,
            )?
            .as_ref()
                == Some(&(server.clone(), *version)));
        }
        if let Some((revision, stamp)) = p.decision {
            return publication::tombstones::historical_terminal(
                db,
                &p.key,
                revision,
                stamp,
                server,
                p.version,
                p.rejections,
            );
        }
        return Ok(orphans::historical(db, &p.key, server, *version, deleted)?
            .is_some_and(|r| r < p.revision)
            || deletions::proven_at(db, &p.key, server, *version)?);
    }
    if let Some((server, version)) = &p.origin
        && !deletions::proven_at(db, &p.key, server, *version)?
    {
        return Ok(false);
    }
    Ok(true)
}
pub(in crate::data) fn record(db: &Connection, key: &Key) -> Result<bool, Error> {
    if db.is_autocommit() || !matches!(key.owner(), PinOwner::Space(_)) {
        return Err(Error::InvalidData);
    }
    let entity = entity_key(key);
    let guarded:bool=db.query_row("SELECT local_claim IS NOT NULL OR pending_inbound IS NOT NULL OR pending_tombstone<>0 OR pending_outbound IS NOT NULL OR pending_owner_uuid IS NOT NULL OR pending_partner_lineage IS NOT NULL OR hidden<>0 OR refused<>0 OR purged<>0 FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|r.get(0))?;
    if guarded || crate::data::sync::arrivals::held_for_key(db,&entity)?
        || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status IN(1,3) AND c.kind=4 AND c.identity=?)",[key.encode()],|r|r.get::<_,bool>(0))?
    {return Ok(false)}
    let wall: i64 = db.query_row(
        "SELECT purged_at_ms FROM entity_cursors WHERE kind=2 AND identity=?",
        [key.owner_key().as_bytes()],
        |r| r.get(0),
    )?;
    type Current = (
        Option<String>,
        i64,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<i64>,
        bool,
        bool,
        Option<i64>,
        i64,
        Vec<u8>,
        Option<i64>,
        Option<i64>,
    );
    let (server,version,accepted,baseline,stamp,pending,unpublished,deleted,count,owner,accepted_source,baseline_source):Current=db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload,delete_decided_at,pending_delete,deleted_before_publish,deleted_at_ms,delete_rejections,owner_uuid,server_provenance,reconciled_provenance FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?,r.get(11)?)))?;
    if owner != key.owner_key().as_bytes() {
        return Err(Error::InvalidData);
    }
    let decision = stamp
        .map(|stamp| -> Result<_, Error> {
            let d = local_deletion::latest(db, key)?.ok_or(Error::InvalidData)?;
            if d.stamp != stamp {
                return Err(Error::InvalidData);
            }
            Ok((d.revision, stamp))
        })
        .transpose()?;
    let origin = deletions::origin(db, key)?.map(|o| (o.server, o.version));
    let p = OwnerProof {
        key: key.clone(),
        epoch: read_state(db)?.ok_or(Error::InvalidData)?.enrollment_epoch,
        revision: header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?,
        wall,
        server,
        version,
        accepted,
        baseline,
        accepted_source,
        baseline_source,
        decision,
        pending,
        unpublished,
        deleted,
        rejections: u8::try_from(count).map_err(|_| Error::InvalidData)?,
        origin,
    };
    if !source_valid(db, &p)? {
        return Err(Error::InvalidData);
    }
    let batches=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=0 AND c.kind=4 AND c.identity=?")?.query_map([key.encode()],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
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
    for n in [p.epoch, p.revision, p.wall, p.version] {
        raw.extend_from_slice(&n.to_be_bytes())
    }
    field(&mut raw, &key.encode());
    raw.push(u8::from(p.server.is_some()));
    if let Some(s) = &p.server {
        field(&mut raw, s.as_bytes())
    }
    for (b, source) in [
        (&p.accepted, p.accepted_source),
        (&p.baseline, p.baseline_source),
    ] {
        raw.push(u8::from(b.is_some()));
        if let Some(b) = b {
            field(&mut raw, b);
            raw.extend_from_slice(&source.ok_or(Error::InvalidData)?.to_be_bytes());
        }
    }
    raw.push(u8::from(p.decision.is_some()));
    if let Some((r, s)) = p.decision {
        raw.extend_from_slice(&r.to_be_bytes());
        raw.extend_from_slice(&s.to_be_bytes())
    }
    raw.extend_from_slice(&[
        u8::from(p.pending),
        u8::from(p.unpublished),
        p.rejections,
        u8::from(p.deleted.is_some()),
    ]);
    if let Some(d) = p.deleted {
        raw.extend_from_slice(&d.to_be_bytes())
    }
    raw.push(u8::from(p.origin.is_some()));
    if let Some((s, v)) = &p.origin {
        field(&mut raw, s.as_bytes());
        raw.extend_from_slice(&v.to_be_bytes())
    }
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::RecoveryRequired);
    }
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let op = OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"));
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,29,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),p.epoch,key.encode(),p.revision,raw,digest.as_slice()])?;
    Ok(true)
}
fn decode(db: &Connection, row: &rusqlite::Row<'_>) -> Result<OwnerProof, Error> {
    let raw: Vec<u8> = row.get(10)?;
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = take::<16>(&mut input)?;
    let epoch = i64::from_be_bytes(take(&mut input)?);
    let revision = i64::from_be_bytes(take(&mut input)?);
    let wall = i64::from_be_bytes(take(&mut input)?);
    let version = i64::from_be_bytes(take(&mut input)?);
    let key = Key::decode(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let server = if flag(&mut input)? {
        Some(text(&mut input)?)
    } else {
        None
    };
    let (accepted, accepted_source) = if flag(&mut input)? {
        (
            Some(bytes(&mut input)?),
            Some(i64::from_be_bytes(take(&mut input)?)),
        )
    } else {
        (None, None)
    };
    let (baseline, baseline_source) = if flag(&mut input)? {
        (
            Some(bytes(&mut input)?),
            Some(i64::from_be_bytes(take(&mut input)?)),
        )
    } else {
        (None, None)
    };
    let decision = if flag(&mut input)? {
        Some((
            i64::from_be_bytes(take(&mut input)?),
            i64::from_be_bytes(take(&mut input)?),
        ))
    } else {
        None
    };
    let pending = flag(&mut input)?;
    let unpublished = flag(&mut input)?;
    let [rejections] = take(&mut input)?;
    let deleted = if flag(&mut input)? {
        Some(i64::from_be_bytes(take(&mut input)?))
    } else {
        None
    };
    let origin = if flag(&mut input)? {
        Some((text(&mut input)?, i64::from_be_bytes(take(&mut input)?)))
    } else {
        None
    };
    let p = OwnerProof {
        key,
        epoch,
        revision,
        wall,
        server,
        version,
        accepted,
        baseline,
        accepted_source,
        baseline_source,
        decision,
        pending,
        unpublished,
        deleted,
        rejections,
        origin,
    };
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let state = read_state(db)?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    if !input.is_empty()
        || !shape(&p)
        || actual != store
        || epoch < 1
        || revision < 1
        || revision > header(db)?.0
        || wall < 0
        || state.as_ref().is_some_and(|s| epoch > s.enrollment_epoch)
        || row.get::<_, Vec<u8>>(0)? != digest[..16]
        || row.get::<_, i64>(1)? != 1
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != epoch
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Vec<u8>>(5)? != p.key.encode()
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
    for b in p.accepted.iter().chain(&p.baseline) {
        cursors::payload(b, &p.key)?;
    }
    if let Some((r, s)) = p.decision
        && (r >= revision || local_deletion::at(db, &p.key, r)?.is_none_or(|d| d.stamp != s))
    {
        return Err(Error::InvalidData);
    }
    if state.as_ref().is_some_and(|s| s.enrollment_epoch == epoch) && !source_valid(db, &p)? {
        return Err(Error::InvalidData);
    }
    Ok(p)
}
fn proofs(db: &Connection, key: Option<&Key>) -> Result<BTreeMap<Key, OwnerProof>, Error> {
    let epoch = read_state(db)?.map(|s| s.enrollment_epoch);
    let mut q=db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=29 AND (?1 IS NULL OR target_identity=?1)"))?;
    let mut rows = q.query([key.map(Key::encode)])?;
    let mut out = BTreeMap::<Key, OwnerProof>::new();
    let mut seen = BTreeSet::new();
    let mut size = 0usize;
    let footprint = |p: &OwnerProof| {
        p.key.encode().len()
            + p.server.as_ref().map_or(0, String::len)
            + p.accepted.as_ref().map_or(0, Vec::len)
            + p.baseline.as_ref().map_or(0, Vec::len)
            + p.origin.as_ref().map_or(0, |(s, _)| s.len())
    };
    while let Some(row) = rows.next()? {
        let p = decode(db, row)?;
        if !seen.insert((p.epoch, p.key.clone(), p.revision)) {
            return Err(Error::InvalidData);
        }
        if Some(p.epoch) != epoch
            || out
                .get(&p.key)
                .is_some_and(|old| old.revision >= p.revision)
        {
            continue;
        }
        if let Some(old) = out.get(&p.key) {
            size -= footprint(old)
        }
        size = size
            .checked_add(footprint(&p))
            .ok_or(Error::RecoveryRequired)?;
        if size > landing::MAX_INPUT_BYTES
            || (!out.contains_key(&p.key) && out.len() >= landing::MAX_ROWS)
        {
            return Err(Error::RecoveryRequired);
        }
        out.insert(p.key.clone(), p);
    }
    Ok(out)
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    proofs(db, None)?;
    Ok(())
}
pub(in crate::data::pins) fn reservations(
    db: &Connection,
    cutoff: Option<StoreRevision>,
) -> Result<Vec<crate::data::pins::retired_history::Reference>, Error> {
    crate::data::pins::retired_history::read(db, 29, cutoff, |db, row| {
        let p = decode(db, row)?;
        Ok((p.epoch, p.revision, p.key))
    })
}
pub(super) fn retained_keys(db: &Connection) -> Result<Vec<EntityKey>, Error> {
    Ok(proofs(db, None)?.keys().map(entity_key).collect())
}

fn current(db: &Connection, key: &Key) -> Result<Option<OwnerProof>, Error> {
    if !absent(db, key)? {
        return Ok(None);
    }
    let Some(mut p) = proofs(db, Some(key))?.remove(key) else {
        return Ok(None);
    };
    let newer:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=28 AND enrollment_epoch=? AND target_identity=? AND expected_revision>?)",params![p.epoch,key.encode(),p.revision],|r|r.get(0))?;
    if newer || local_deletion::latest(db, key)?.is_some_and(|d| d.revision > p.revision) {
        return Ok(None);
    }
    let server = p
        .server
        .as_ref()
        .or_else(|| p.origin.as_ref().map(|(s, _)| s))
        .cloned();
    if let Some(server) = server {
        let death:Option<i64>=db.query_row("SELECT max(server_version) FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_id=? AND reason=5 AND disposition=7 AND server_version>=?",params![entity_key(key).tag().map_err(|_|Error::InvalidData)?,server,p.version],|r|r.get(0))?;
        if let Some(version) = death {
            p.server = Some(server.clone());
            p.version = version;
            p.origin = Some((server, version));
            p.accepted = None;
            p.baseline = None;
            p.accepted_source = None;
            p.baseline_source = None;
            p.pending = false;
            p.unpublished = false;
            p.decision = None;
            p.rejections = 0;
            p.deleted = Some(p.wall);
        }
    }
    Ok(Some(p))
}
pub(super) fn history(db: &Connection) -> Result<BTreeMap<Key, History>, Error> {
    let mut out = BTreeMap::new();
    for key in proofs(db, None)?.keys() {
        if let Some(p) = current(db, key)? {
            out.insert(
                key.clone(),
                History {
                    id: p.server,
                    version: p.version,
                    blocked: true,
                    ..Default::default()
                },
            );
        }
    }
    Ok(out)
}
pub(super) fn can_admit(db: &Connection, key: &Key, next: &updates::Entity) -> Result<bool, Error> {
    let Some(p) = current(db, key)? else {
        return Ok(false);
    };
    if p.server.is_none() {
        return Ok(next.version > 0);
    }
    if p.server.as_deref() != Some(next.id.as_str()) {
        return Ok(false);
    }
    if let Some((_, floor)) = p.origin {
        return Ok(next.version > floor && next.version >= p.version);
    }
    // A harvested CAS association has not yet supplied its actual payload.
    let harvested = p.accepted.is_none()
        && p.baseline.is_some()
        && publication::detached(db, &entity_key(key), p.server.as_deref(), p.version)?;
    Ok(next.version > p.version || (harvested && next.version == p.version))
}
pub(super) fn detached_keys(db: &Connection) -> Result<Vec<EntityKey>, Error> {
    let mut out = Vec::new();
    for key in proofs(db, None)?.keys() {
        if current(db, key)?.is_some_and(|p| p.server.is_none() && p.version == 0) {
            out.push(entity_key(key))
        }
    }
    Ok(out)
}
pub(super) fn validate_receipt(
    db: &Connection,
    key: &Key,
    server: &str,
    version: i64,
) -> Result<bool, Error> {
    let Some(p) = proofs(db, Some(key))?.remove(key) else {
        return Ok(false);
    };
    if p.origin
        .as_ref()
        .is_some_and(|(s, v)| s == server && *v >= version)
        && p.server.is_some()
    {
        return Ok(true);
    }
    if p.server.as_deref() == Some(server)
        && p.version > version
        && (p.accepted.is_some() || p.baseline.is_some())
    {
        return Ok(true);
    }
    // Historical acceptance remains evidence after a later INVALID reset.
    // This lookup does not authorize a current baseline or a fresh request.
    if accepted_after(db, key, server, version)? {
        return Ok(true);
    }
    let tag = entity_key(key).tag().map_err(|_| Error::InvalidData)?;
    if db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_id=? AND server_version>? AND reason=3 AND inferred_kind=4 AND disposition IN(2,10))",params![tag,server,version],|r|r.get::<_,bool>(0))?{return Ok(true)}
    let associated = p
        .server
        .as_deref()
        .or_else(|| p.origin.as_ref().map(|(s, _)| s.as_str()));
    Ok(associated==Some(server)&&db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_id=? AND server_version>=? AND server_version>=? AND reason=5 AND disposition=7)",params![tag,server,version,p.version],|r|r.get::<_,bool>(0))?)
}
pub(super) fn consume_deaths(
    db: &Connection,
    gates: &crate::data::repairs::Gates,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    for key in proofs(db, None)?.keys() {
        let Some(p) = current(db, key)? else { continue };
        let Some(server) = p
            .server
            .as_ref()
            .or_else(|| p.origin.as_ref().map(|(s, _)| s))
        else {
            continue;
        };
        if gates.footprint(&[],std::slice::from_ref(key)).is_some()
            || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status IN(0,1,3) AND c.kind=4 AND c.identity=?)",[key.encode()],|r|r.get::<_,bool>(0))?{continue}
        let tag = entity_key(key).tag().map_err(|_| Error::InvalidData)?;
        let raw:Option<(String,String,i64,i64,i64)>=db.query_row("SELECT birthday,server_id,server_version,reason,disposition FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? ORDER BY server_version DESC LIMIT 1",[&tag],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
        let Some((birthday, actual, version, 5, disposition)) = raw else {
            continue;
        };
        if actual != *server
            || version < p.version
            || !matches!(disposition, 3 | 7)
            || (version == p.version && p.accepted.is_some())
        {
            continue;
        }
        db.execute("UPDATE unreadable_arrivals SET disposition=7 WHERE birthday=? AND tag_hash=? AND server_version=? AND reason=5 AND disposition=3",params![birthday,tag,version])?;
        after()?;
        db.execute("DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",params![birthday,tag,version])?;
        after()?;
        db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version<?",params![version,birthday,tag,version])?;
        after()?;
    }
    Ok(())
}

fn accepted_after(db: &Connection, key: &Key, server: &str, version: i64) -> Result<bool, Error> {
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid JOIN sync_state s ON s.singleton=1 WHERE b.status=2 AND b.birthday=s.birthday AND b.enrollment_epoch=s.enrollment_epoch AND c.kind=4 AND c.identity=? AND c.is_deleted=0 AND c.status=1")?;
    for id in q.query_map([key.encode()], |r| r.get::<_, Vec<u8>>(0))? {
        let j = journal::read(
            db,
            BatchId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        if j.artifact.record().entries.iter().zip(outcomes).any(|(entry,outcome)| {
            !entry.snapshot.deleted && entry.snapshot.key==entity_key(key)
                && matches!(outcome,wire::commits::Outcome::Accepted(s) if s.id==server && s.version>version)
        }) {return Ok(true)}
    }
    Ok(false)
}
