//! Nonrecursive immutable remote child proofs. Mutable cursor/retention evidence
//! stays with the original native deletion owner, outside the parent hash.
use super::*;
use crate::data::profile_deletion::space_cascade::{Child, ChildKind};

fn proof(r: &Record) -> Result<[u8; 32], Error> {
    let c = r.completion.as_ref().ok_or(Error::InvalidData)?;
    let mut completion = vec![];
    for n in [c.revision, c.sequence, c.wall] {
        completion.extend(n.to_be_bytes());
    }
    put_blob(&mut completion, &c.raw);
    let mut h = Sha256::new();
    h.update(b"phi-remote-space-profile-child-v1\0");
    h.update(r.digest(&r.body(), Some(&completion)));
    Ok(h.finalize().into())
}
pub(in crate::data) fn capture(
    db: &Connection,
    profile: &str,
    local: &str,
) -> Result<Child, Error> {
    if local==DEFAULT || !db.query_row("SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=? AND profile_id=? AND visibility=1)",params![local,profile],|r|r.get::<_,bool>(0))?
        || db.query_row("SELECT EXISTS(SELECT 1 FROM host_effects WHERE kind IN(5,6) AND stage=2 AND target_identity=CAST(? AS BLOB))",[local],|r|r.get::<_,bool>(0))? {return Err(Error::RecoveryRequired)}
    let mut found = None;
    for r in records(db)? {
        if r.stage != Stage::Applied
            || r.purge.is_some()
            || r.request.local.as_str() != local
            || r.binding.row.as_ref().is_none_or(|(p, _)| p != profile)
            || !current_epoch(db, &r)?
            || binding(db, &r.request)? != r.binding
        {
            continue;
        }
        history(db, &r)?;
        let c = tombstones::current(db, &key(&r.request.space))?;
        if !c.hidden || c.pending_tombstone || c.deleted != r.completion.as_ref().map(|v| v.wall) {
            return Err(Error::InvalidData);
        }
        let (_, rules) = sync::metadata::space_retention::footprint(db, local)?;
        let child = Child {
            kind: ChildKind::Remote,
            operation: r.request.operation,
            local: local.into(),
            completed_revision: r.completion.as_ref().ok_or(Error::InvalidData)?.revision,
            proof: proof(&r)?,
            rules,
        };
        if found.replace(child).is_some() {
            return Err(Error::InvalidData);
        }
    }
    found.ok_or(Error::RecoveryRequired)
}
pub(in crate::data) fn matches(db: &Connection, profile: &str, c: &Child) -> Result<bool, Error> {
    let Some(r) = read(db, c.operation)? else {
        return Ok(false);
    };
    Ok(r.stage == Stage::Applied
        && r.request.local.as_str() == c.local
        && r.binding.row.as_ref().is_some_and(|(p, _)| p == profile)
        && r.completion
            .as_ref()
            .is_some_and(|v| v.revision == c.completed_revision)
        && proof(&r)? == c.proof)
}
pub(super) fn removed(db: &Connection, r: &Record) -> Result<bool, Error> {
    if r.stage != Stage::Applied {
        return Ok(false);
    }
    profile_deletion::space_cascade::removed(db, r.request.operation, proof(r)?)
}
// Earlier terminal refusals also retain their exact binding. Only a later
// Applied receipt for that same incarnation can release its missing-model check.
pub(super) fn binding_removed(db: &Connection, r: &Record) -> Result<bool, Error> {
    if r.stage == Stage::Applied {
        return removed(db, r);
    }
    if r.stage != Stage::Refused {
        return Ok(false);
    }
    let earlier = r.completion.as_ref().ok_or(Error::InvalidData)?.revision;
    for applied in records(db)? {
        if applied.stage == Stage::Applied
            && applied.epoch == r.epoch
            && applied.request.local == r.request.local
            && applied.request.space == r.request.space
            && applied.binding == r.binding
            && applied
                .completion
                .as_ref()
                .is_some_and(|c| c.revision > earlier)
            && removed(db, &applied)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(in crate::data) fn current_removed(db: &Connection, key: &EntityKey) -> Result<bool, Error> {
    for r in records(db)? {
        if r.request.space.as_bytes() == key.identity && current_epoch(db, &r)? && removed(db, &r)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}
