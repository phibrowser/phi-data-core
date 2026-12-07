//! Leaf proof of a completed local deletion. This does not call
//! the parent validator, so reciprocal history checks cannot recurse.
use super::*;
use crate::data::profile_deletion::space_cascade::{Child, ChildKind};

pub(super) fn proof(r: &Record) -> Result<[u8; 32], Error> {
    let c = r.completion.as_ref().ok_or(Error::InvalidData)?;
    let mut h = Sha256::new();
    h.update(b"phi-local-space-profile-child-v1\0");
    let body = r.body();
    h.update((body.len() as u64).to_be_bytes());
    h.update(body);
    for n in [
        r.mount,
        r.security,
        r.epoch,
        r.stage as i64,
        c.revision,
        c.sequence,
        c.stamp,
    ] {
        h.update(n.to_be_bytes());
    }
    let date = c.date.encode();
    h.update((date.len() as u64).to_be_bytes());
    h.update(date);
    Ok(h.finalize().into())
}
pub(in crate::data) fn capture(
    db: &Connection,
    profile: &str,
    local: &str,
) -> Result<Child, Error> {
    if local == DEFAULT {
        return Err(Error::RecoveryRequired);
    }
    if db.query_row("SELECT NOT EXISTS(SELECT 1 FROM spaces WHERE local_id=?1 AND profile_id=?2 AND visibility=1)
        OR EXISTS(SELECT 1 FROM tab_rows WHERE space_ref_kind=1 AND space_id=?1)
        OR EXISTS(SELECT 1 FROM bookmark_roots WHERE space_ref_kind=1 AND space_ref_id=?1)
        OR EXISTS(SELECT 1 FROM space_preferences WHERE space_id=?1)
        OR EXISTS(SELECT 1 FROM url_rules WHERE target_kind=1 AND space_id=?1 AND deleted_at IS NULL)
        OR EXISTS(SELECT 1 FROM host_effects WHERE kind IN(5,6) AND stage=2 AND target_identity=CAST(?1 AS BLOB))",params![local,profile],|r|r.get::<_,bool>(0))? {return Err(Error::RecoveryRequired)}
    let mut found = None;
    for r in records(db)? {
        if r.request.local.as_str() != local
            || r.request.profile.as_str() != profile
            || r.stage != Stage::Applied
            || r.purge.is_some()
        {
            continue;
        }
        if !same_model(db, &r)?
            || !same_mapping(db, &r)?
            || (retired(db, &r)? && !retained_unmapped_shell(db, &r)?)
            || (r.request.space.is_some() && r.epoch != epoch(db)?)
        {
            continue;
        }
        let (_, rules) = sync::metadata::space_retention::footprint(db, local)?;
        let c = Child {
            kind: ChildKind::Local,
            operation: r.request.operation,
            local: local.into(),
            completed_revision: r.completion.as_ref().ok_or(Error::InvalidData)?.revision,
            proof: proof(&r)?,
            rules,
        };
        if found.replace(c).is_some() {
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
        && r.request.profile.as_str() == profile
        && r.completion
            .as_ref()
            .is_some_and(|v| v.revision == c.completed_revision)
        && proof(&r)? == c.proof)
}
