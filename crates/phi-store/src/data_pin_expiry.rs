//! Completion-time Pin cursor retirement. Captures are history, never baselines.
use super::*;
use crate::data::sync::read_state;
use phi_core::{ids::OperationId, sync::owned_retention::tombstone_expired};
use sha2::{Digest, Sha256};
#[path = "data_pin_owner_purge.rs"]
pub(in crate::data) mod owner_purge;
#[path = "data_pin_terminal.rs"]
pub(in crate::data) mod terminal;

const MAGIC: &[u8] = b"phi-pin-cursor-expiry-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

#[derive(Clone)]
enum Cause {
    NeverPublished,
    MissingAssociation,
    DeadOwner,
    DeathOrRequest,
}
#[derive(Clone)]
pub(in crate::data) struct Proof {
    key: Key,
    epoch: i64,
    revision: i64,
    deleted: i64,
    server: Option<String>,
    version: i64,
    decision: Option<(i64, i64)>,
    rejections: u8,
    origin: Option<(String, i64)>,
    cause: Cause,
}
fn field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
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
fn bytes(raw: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| Error::InvalidData)?;
    let out = raw.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *raw = &raw[n..];
    Ok(out)
}
fn text(raw: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes(raw)?).map_err(|_| Error::InvalidData)
}
fn flag(raw: &mut &[u8]) -> Result<bool, Error> {
    match take::<1>(raw)? {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Error::InvalidData),
    }
}
fn shape(p: &Proof) -> bool {
    let zero = p.server.is_none() && p.version == 0 && p.rejections == 0;
    let linked = p.origin.as_ref().is_some_and(|(s, v)| {
        !s.is_empty() && *v > 0 && p.server.as_ref() == Some(s) && p.version >= *v
    });
    match p.cause {
        Cause::NeverPublished => zero && p.decision.is_some() && p.origin.is_none(),
        Cause::MissingAssociation => {
            zero && p.decision.is_some()
                && p.origin
                    .as_ref()
                    .is_some_and(|(s, v)| !s.is_empty() && *v > 0)
        }
        Cause::DeadOwner => {
            linked
                && p.decision.is_none()
                && p.rejections == 0
                && p.origin.as_ref().is_some_and(|(_, v)| *v == p.version)
        }
        Cause::DeathOrRequest => {
            linked && matches!(p.rejections, 0 | 3) && (p.rejections == 0 || p.decision.is_some())
        }
    }
}
fn source_valid(db: &Connection, p: &Proof) -> Result<bool, Error> {
    if !shape(p) {
        return Ok(false);
    }
    let original = p.decision.map(|(revision, _)| revision);
    if let Some((revision, stamp)) = p.decision
        && (revision >= p.revision
            || local_deletion::at(db, &p.key, revision)?.is_none_or(|d| d.stamp != stamp))
    {
        return Ok(false);
    }
    Ok(match p.cause {
        Cause::NeverPublished => {
            original.is_some()
                && p.server.is_none()
                && p.version == 0
                && p.rejections == 0
                && p.origin.is_none()
        }
        Cause::MissingAssociation => {
            let Some(original) = original else {
                return Ok(false);
            };
            p.server.is_none()
                && p.version == 0
                && p.rejections == 0
                && p.origin.is_some()
                && publication::tombstones::unassociated::historical(
                    db, &p.key, original, p.deleted,
                )? == p.origin
        }
        Cause::DeadOwner => {
            p.decision.is_none()
                && p.rejections == 0
                && p.origin
                    .as_ref()
                    .is_some_and(|(s, v)| Some(s) == p.server.as_ref() && *v == p.version)
                && orphans::historical(
                    db,
                    &p.key,
                    p.server.as_deref().ok_or(Error::InvalidData)?,
                    p.version,
                    p.deleted,
                )?
                .is_some_and(|r| r < p.revision)
        }
        Cause::DeathOrRequest => {
            let Some((server, version)) = &p.origin else {
                return Ok(false);
            };
            if p.server.as_ref() != Some(server)
                || p.version < *version
                || *version <= 0
                || !deletions::proven_at(db, &p.key, server, *version)?
            {
                return Ok(false);
            }
            if let Some((revision, stamp)) = p.decision {
                publication::tombstones::historical_terminal(
                    db,
                    &p.key,
                    revision,
                    stamp,
                    server,
                    p.version,
                    p.rejections,
                )?
            } else {
                p.rejections == 0
            }
        }
    })
}

/// Shared terminal classification. An absent age cutoff captures obligations
/// only; it never grants retirement or changes the original retention deadline.
fn classify_terminal(
    db: &Connection,
    key: &Key,
    wall: Option<i64>,
) -> Result<Option<Proof>, Error> {
    type Current = (
        Option<String>,
        i64,
        Option<i64>,
        Option<i64>,
        i64,
        bool,
        bool,
    );
    let current:Current=db.query_row("SELECT server_id,server_version,deleted_at_ms,delete_decided_at,delete_rejections,deleted_before_publish,local_claim IS NULL AND pending_delete=0 AND pending_inbound IS NULL AND pending_tombstone=0 AND pending_outbound IS NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_owner_uuid IS NULL AND pending_partner_lineage IS NULL AND hidden=0 AND refused=0 AND purged=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?)))?;
    let (server, version, Some(deleted), stamp, rejections, unpublished, true) = current else {
        return Ok(None);
    };
    if let Some(wall) = wall
        && !tombstone_expired(Some(deleted), wall).map_err(|_| Error::InvalidData)?
    {
        return Ok(None);
    }
    let decision = if let Some(stamp) = stamp {
        let Some(d) = local_deletion::latest(db, key)? else {
            return Ok(None);
        };
        if d.stamp != stamp {
            return Err(Error::InvalidData);
        }
        Some((d.revision, stamp))
    } else {
        None
    };
    let (cause, origin) = if unpublished {
        (Cause::NeverPublished, None)
    } else if publication::tombstones::unassociated::current_terminal(db, key)? {
        (
            Cause::MissingAssociation,
            publication::tombstones::unassociated::prior(db, key)?,
        )
    } else if let Some(origin) = orphans::current(db, key)? {
        (Cause::DeadOwner, Some(origin))
    } else if let Some(origin) = deletions::origin(db, key)? {
        (Cause::DeathOrRequest, Some((origin.server, origin.version)))
    } else {
        return Ok(None);
    };
    let p = Proof {
        key: key.clone(),
        epoch: read_state(db)?.ok_or(Error::InvalidData)?.enrollment_epoch,
        revision: header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?,
        deleted,
        server,
        version,
        decision,
        rejections: u8::try_from(rejections).map_err(|_| Error::InvalidData)?,
        origin,
        cause,
    };
    if !source_valid(db, &p)? {
        return Err(Error::InvalidData);
    }
    Ok(Some(p))
}

/// The caller owns strict age admission, scope and request/repair gates.
/// Capture only a physically absent, fully terminal current cursor.
pub(in crate::data) fn record(db: &Connection, key: &Key, wall: i64) -> Result<bool, Error> {
    if db.is_autocommit() || wall < 0 {
        return Err(Error::InvalidData);
    }
    let Some(p) = classify_terminal(db, key, Some(wall))? else {
        return Ok(false);
    };
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut raw = MAGIC.to_vec();
    raw.extend_from_slice(&store);
    for n in [p.epoch, p.revision, wall, p.deleted, p.version] {
        raw.extend_from_slice(&n.to_be_bytes())
    }
    field(&mut raw, &key.encode());
    raw.push(u8::from(p.server.is_some()));
    if let Some(server) = &p.server {
        field(&mut raw, server.as_bytes())
    }
    raw.push(u8::from(p.decision.is_some()));
    if let Some((revision, stamp)) = p.decision {
        raw.extend_from_slice(&revision.to_be_bytes());
        raw.extend_from_slice(&stamp.to_be_bytes())
    }
    raw.push(p.rejections);
    raw.push(match p.cause {
        Cause::NeverPublished => 0,
        Cause::MissingAssociation => 1,
        Cause::DeadOwner => 2,
        Cause::DeathOrRequest => 3,
    });
    raw.push(u8::from(p.origin.is_some()));
    if let Some((server, version)) = &p.origin {
        field(&mut raw, server.as_bytes());
        raw.extend_from_slice(&version.to_be_bytes())
    }
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let op = OperationId::from_bytes(digest[..16].try_into().expect("digest prefix"));
    if enrollment::contains(db,op)? || read_receipt(db,op)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1)",[op.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,28,1,1,?,0,?,?,?,?,0,1)",params![op.as_bytes().as_slice(),p.epoch,key.encode(),p.revision,raw,digest.as_slice()])?;
    Ok(true)
}
fn decode(db: &Connection, row: &rusqlite::Row<'_>) -> Result<Proof, Error> {
    let raw: Vec<u8> = row.get(10)?;
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = take::<16>(&mut input)?;
    let epoch = i64::from_be_bytes(take(&mut input)?);
    let revision = i64::from_be_bytes(take(&mut input)?);
    let wall = i64::from_be_bytes(take(&mut input)?);
    let deleted = i64::from_be_bytes(take(&mut input)?);
    let version = i64::from_be_bytes(take(&mut input)?);
    let key = Key::decode(&bytes(&mut input)?).map_err(|_| Error::InvalidData)?;
    let server = if flag(&mut input)? {
        Some(text(&mut input)?)
    } else {
        None
    };
    let decision = if flag(&mut input)? {
        Some((
            i64::from_be_bytes(take(&mut input)?),
            i64::from_be_bytes(take(&mut input)?),
        ))
    } else {
        None
    };
    let [rejections] = take::<1>(&mut input)?;
    let cause = match take::<1>(&mut input)? {
        [0] => Cause::NeverPublished,
        [1] => Cause::MissingAssociation,
        [2] => Cause::DeadOwner,
        [3] => Cause::DeathOrRequest,
        _ => return Err(Error::InvalidData),
    };
    let origin = if flag(&mut input)? {
        Some((text(&mut input)?, i64::from_be_bytes(take(&mut input)?)))
    } else {
        None
    };
    let p = Proof {
        key,
        epoch,
        revision,
        deleted,
        server,
        version,
        decision,
        rejections,
        origin,
        cause,
    };
    let actual: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let state = read_state(db)?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let pair = match &p.server {
        Some(s) => !s.is_empty() && version > 0,
        None => version == 0,
    };
    if !shape(&p)
        || !input.is_empty()
        || actual != store
        || epoch < 1
        || revision < 1
        || revision > header(db)?.0
        || state.as_ref().is_some_and(|s| epoch > s.enrollment_epoch)
        || !pair
        || !matches!(rejections, 0 | 3)
        || !tombstone_expired(Some(deleted), wall).map_err(|_| Error::InvalidData)?
        || p.origin
            .as_ref()
            .is_some_and(|(s, v)| s.is_empty() || *v <= 0)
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
    // Cleanup removes current transport authority; completed local decisions
    // and the canonical capture remain historical evidence across enrollments.
    if let Some((revision, stamp)) = p.decision
        && (revision >= p.revision
            || local_deletion::at(db, &p.key, revision)?.is_none_or(|d| d.stamp != stamp))
    {
        return Err(Error::InvalidData);
    }
    if state.as_ref().is_some_and(|s| s.enrollment_epoch == epoch) && !source_valid(db, &p)? {
        return Err(Error::InvalidData);
    }
    Ok(p)
}
fn proofs(db: &Connection, key: Option<&Key>) -> Result<BTreeMap<Key, Proof>, Error> {
    let epoch = read_state(db)?.map(|s| s.enrollment_epoch);
    let mut q=db.prepare(&format!("SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=28 AND (?1 IS NULL OR target_identity=?1)"))?;
    let mut rows = q.query([key.map(Key::encode)])?;
    let mut out = BTreeMap::<Key, Proof>::new();
    let mut seen = BTreeSet::new();
    let mut total = 0usize;
    let footprint = |p: &Proof| {
        p.key.encode().len()
            + p.server.as_ref().map_or(0, String::len)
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
            total -= footprint(old)
        }
        total = total
            .checked_add(footprint(&p))
            .ok_or(Error::RecoveryRequired)?;
        if total > landing::MAX_INPUT_BYTES
            || (!out.contains_key(&p.key) && out.len() >= landing::MAX_ROWS)
        {
            return Err(Error::RecoveryRequired);
        }
        out.insert(p.key.clone(), p);
    }
    Ok(out)
}
pub(in crate::data) fn validate(db: &Connection) -> Result<(), Error> {
    proofs(db, None)?;
    owner_purge::validate(db)?;
    Ok(())
}
pub(in crate::data::pins) fn reservations(
    db: &Connection,
    cutoff: Option<StoreRevision>,
) -> Result<Vec<crate::data::pins::retired_history::Reference>, Error> {
    crate::data::pins::retired_history::read(db, 28, cutoff, |db, row| {
        let p = decode(db, row)?;
        Ok((p.epoch, p.revision, p.key))
    })
}
pub(in crate::data) fn retained_keys(db: &Connection) -> Result<Vec<EntityKey>, Error> {
    let mut keys: Vec<_> = proofs(db, None)?.keys().map(entity_key).collect();
    keys.extend(owner_purge::retained_keys(db)?);
    Ok(keys)
}
fn absent(db: &Connection, key: &Key) -> Result<bool, Error> {
    Ok(!db.query_row(
        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?)",
        [key.encode()],
        |r| r.get::<_, bool>(0),
    )?)
}
fn current(db: &Connection, key: &Key) -> Result<Option<Proof>, Error> {
    if !absent(db, key)? {
        return Ok(None);
    }
    let Some(mut p) = proofs(db, Some(key))?.remove(key) else {
        return Ok(None);
    };
    let newer:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=29 AND enrollment_epoch=? AND target_identity=? AND expected_revision>?)",params![p.epoch,key.encode(),p.revision],|r|r.get(0))?;
    if newer || local_deletion::latest(db, key)?.is_some_and(|d| d.revision > p.revision) {
        return Ok(None);
    }
    let original = p
        .server
        .as_ref()
        .or_else(|| p.origin.as_ref().map(|(s, _)| s))
        .cloned();
    if let Some(server) = original {
        let death:Option<i64>=db.query_row("SELECT max(server_version) FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_id=? AND reason=5 AND disposition=7 AND server_version>=?",params![entity_key(key).tag().map_err(|_|Error::InvalidData)?,server,p.version],|r|r.get(0))?;
        if let Some(version) = death {
            p.server = Some(server.clone());
            p.version = version;
            p.origin = Some((server.clone(), version));
            p.cause = Cause::DeathOrRequest;
        }
    }
    Ok(Some(p))
}
pub(super) fn history(db: &Connection) -> Result<BTreeMap<Key, History>, Error> {
    let mut out = owner_purge::history(db)?;
    for key in proofs(db, None)?.keys() {
        if let Some(p) = current(db, key)?
            && out
                .insert(
                    key.clone(),
                    History {
                        id: p.server,
                        version: p.version,
                        blocked: true,
                        ..Default::default()
                    },
                )
                .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(out)
}
pub(super) fn can_revive(
    db: &Connection,
    key: &Key,
    next: &updates::Entity,
) -> Result<bool, Error> {
    let Some(p) = current(db, key)? else {
        return owner_purge::can_admit(db, key, next);
    };
    Ok(match p.cause {
        Cause::NeverPublished | Cause::MissingAssociation => next.version > 0,
        _ => {
            p.server.as_deref() == Some(next.id.as_str())
                && next.version >= p.version
                && p.origin.is_some_and(|(_, v)| next.version > v)
        }
    })
}
pub(in crate::data) fn detached_keys(db: &Connection) -> Result<Vec<EntityKey>, Error> {
    let mut out = owner_purge::detached_keys(db)?;
    for key in proofs(db, None)?.keys() {
        if current(db, key)?.is_some_and(|p| matches!(p.cause, Cause::MissingAssociation)) {
            out.push(entity_key(key))
        }
    }
    Ok(out)
}
/// Historical raw receipt validation never grants new local publication.
pub(super) fn validate_receipt(
    db: &Connection,
    key: &Key,
    server: &str,
    version: i64,
) -> Result<bool, Error> {
    let Some(p) = proofs(db, Some(key))?.remove(key) else {
        return owner_purge::validate_receipt(db, key, server, version);
    };
    if p.origin
        .as_ref()
        .is_some_and(|(s, v)| s == server && *v >= version)
        && !matches!(p.cause, Cause::MissingAssociation)
    {
        return Ok(true);
    }
    let associated = p
        .server
        .as_deref()
        .or_else(|| p.origin.as_ref().map(|(s, _)| s.as_str()));
    Ok((associated==Some(server) && db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_id=? AND server_version>=? AND server_version>=? AND reason=5 AND disposition=7)",params![entity_key(key).tag().map_err(|_|Error::InvalidData)?,server,version,p.version],|r|r.get::<_,bool>(0))?) || owner_purge::validate_receipt(db, key, server, version)?)
}
pub(super) fn consume_deaths(
    db: &Connection,
    gates: &crate::data::repairs::Gates,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    owner_purge::consume_deaths(db, gates, after)?;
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
            || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON b.batch_uuid=c.batch_uuid WHERE b.status IN(0,1,3) AND c.kind=4 AND c.identity=?)",[key.encode()],|r|r.get::<_,bool>(0))? {continue}
        let tag = entity_key(key).tag().map_err(|_| Error::InvalidData)?;
        let raw:Option<(String,String,i64,i64,i64)>=db.query_row("SELECT birthday,server_id,server_version,reason,disposition FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? ORDER BY server_version DESC LIMIT 1",[&tag],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
        let Some((birthday, actual, version, 5, disposition)) = raw else {
            continue;
        };
        if actual != *server || version < p.version || !matches!(disposition, 3 | 7) {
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
