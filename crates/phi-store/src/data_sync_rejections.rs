//! Durable live repair bounds. The caller updates this and the processed batch
//! attempt in one transaction; a repeated callback cannot count a second time.
use super::*;
use phi_core::{
    projection::Kind,
    sync::prepared::{EntityKey, EntryRecord},
};

pub(super) struct Rejection {
    generation: i64,
    digest: Vec<u8>,
    count: i64,
    blocked: Option<i64>,
    pull: bool,
}
fn read(db: &Connection, key: &EntityKey) -> Result<Option<Rejection>, Error> {
    db.query_row("SELECT repair_generation,intent_digest,rejection_count,blocked_reason,requires_pull FROM live_rejections WHERE kind=? AND identity=?",params![key.kind as u8,key.identity],|r|Ok(Rejection {generation:r.get(0)?,digest:r.get(1)?,count:r.get(2)?,blocked:r.get(3)?,pull:r.get(4)?})).optional().map_err(Into::into)
}
fn put(db: &Connection, key: &EntityKey, r: &Rejection) -> Result<(), Error> {
    db.execute("INSERT INTO live_rejections(kind,identity,repair_generation,intent_digest,rejection_count,blocked_reason,requires_pull) VALUES(?,?,?,?,?,?,?) ON CONFLICT(kind,identity) DO UPDATE SET repair_generation=excluded.repair_generation,intent_digest=excluded.intent_digest,rejection_count=excluded.rejection_count,blocked_reason=excluded.blocked_reason,requires_pull=excluded.requires_pull",params![key.kind as u8,key.identity,r.generation,r.digest,r.count,r.blocked,r.pull])?;
    Ok(())
}
fn valid(r: &Rejection) -> bool {
    r.generation >= 1
        && r.digest.len() == 32
        && (0..=3).contains(&r.count)
        && r.blocked == (r.count == 3).then_some(1)
}
/// An exact unchanged obligation, never a permit to publish or reset policy.
/// The enclosing terminal snapshot supplies the account and entity key.
pub(in crate::data) fn capture_retained(
    db: &Connection,
    key: &EntityKey,
) -> Result<Option<Vec<u8>>, Error> {
    let Some(r) = read(db, key)? else {
        return Ok(None);
    };
    if !valid(&r) {
        return Err(Error::InvalidData);
    }
    let mut raw = r.generation.to_be_bytes().to_vec();
    raw.extend(r.digest);
    raw.push(r.count as u8);
    raw.push(u8::from(r.pull));
    Ok(Some(raw))
}
pub(in crate::data) fn validate_retained(raw: &[u8]) -> Result<(), Error> {
    if raw.len() != 42
        || i64::from_be_bytes(raw[..8].try_into().map_err(|_| Error::InvalidData)?) < 1
        || raw[40] > 3
        || raw[41] > 1
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn blocked(
    db: &Connection,
    snapshot: &phi_core::sync::prepared::Snapshot,
) -> Result<bool, Error> {
    let digest = snapshot.intent_digest().map_err(|_| Error::InvalidData)?;
    Ok(read(db, &snapshot.key)?.is_some_and(|r| r.blocked.is_some() && r.digest == digest))
}
pub(super) fn invalid(db: &Connection, entry: &EntryRecord) -> Result<bool, Error> {
    let key = &entry.snapshot.key;
    let previous = read(db, key)?;
    let continuing = previous
        .as_ref()
        .is_some_and(|r| r.digest == entry.intent_digest);
    let mut next = match previous {
        Some(old) if old.digest == entry.intent_digest => old,
        old => Rejection {
            generation: old.map_or(Ok(1), |r| {
                r.generation.checked_add(1).ok_or(Error::Exhausted)
            })?,
            digest: entry.intent_digest.to_vec(),
            count: 0,
            blocked: None,
            pull: true,
        },
    };
    // The invalid versioned update starts repair. Only subsequent same-intent
    // repair failures consume the budget even if a conflict/pull rediscovered
    // the rejected association. Rediscovery cannot restart initial repair.
    if entry.snapshot.base_server_version == 0 || continuing {
        next.count = (next.count + 1).min(3);
    }
    next.blocked = (next.count == 3).then_some(1);
    next.pull = true;
    put(db, key, &next)?;
    Ok(next.blocked.is_some())
}
pub(super) fn after_pull(db: &Connection, entry: &EntryRecord) -> Result<bool, Error> {
    let key = &entry.snapshot.key;
    let Some(mut old) = read(db, key)? else {
        return Ok(true);
    };
    if old.digest != entry.intent_digest {
        old.generation = old.generation.checked_add(1).ok_or(Error::Exhausted)?;
        old.digest = entry.intent_digest.to_vec();
        old.count = 0;
        old.blocked = None;
    }
    old.pull = false;
    put(db, key, &old)?;
    Ok(old.blocked.is_none())
}
pub(super) fn accepted(db: &Connection, entry: &EntryRecord) -> Result<(), Error> {
    db.execute(
        "DELETE FROM live_rejections WHERE kind=? AND identity=? AND intent_digest=?",
        params![
            entry.snapshot.key.kind as u8,
            entry.snapshot.key.identity,
            entry.intent_digest.as_slice()
        ],
    )?;
    Ok(())
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let mut q = db.prepare("SELECT kind,identity FROM live_rejections")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = EntityKey {
            kind: Kind::from_number(row.get(0)?).map_err(|_| Error::InvalidData)?,
            identity: row.get(1)?,
        };
        key.tag().map_err(|_| Error::InvalidData)?;
        let r = read(db, &key)?.ok_or(Error::InvalidData)?;
        if !valid(&r)
            || read_state(db)?.is_none_or(|s| s.enrollment_token.is_none() || s.birthday.is_none())
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
pub(super) fn retire(db: &Connection) -> Result<(), Error> {
    db.execute("DELETE FROM live_rejections", [])?;
    Ok(())
}
