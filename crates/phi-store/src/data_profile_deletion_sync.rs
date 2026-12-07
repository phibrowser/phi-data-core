//! Exact mapping history retained by a physical deletion. Removing a live FK
//! mapping does not erase its identity/revision/provenance or enrollment epoch.
use super::*;
use phi_core::{ids::ProfileUuid, projection::Kind, sync::prepared::EntityKey};

pub(super) fn binding(db: &Connection, local: &str) -> Result<Option<Mapping>, Error> {
    let value=db.query_row("SELECT m.global_uuid,m.mapping_revision,m.provenance,p.sync_uuid FROM profiles p LEFT JOIN profile_mappings m ON m.local_id=p.local_id WHERE p.local_id=?",[local],|r|Ok((r.get::<_,Option<Vec<u8>>>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,Option<i64>>(2)?,r.get::<_,Option<Vec<u8>>>(3)?))).optional()?;
    let Some((remote, revision, provenance, model_sync)) = value else {
        return Ok(None);
    };
    let Some(remote) = remote else {
        return if model_sync.is_some() {
            Err(Error::RecoveryRequired)
        } else {
            Ok(None)
        };
    };
    Ok(Some(Mapping {
        remote: ProfileUuid::from_utf8(&remote).map_err(|_| Error::InvalidData)?,
        revision: revision.ok_or(Error::InvalidData)?,
        provenance: provenance.ok_or(Error::InvalidData)?,
        model_sync: model_sync
            .map(|b| String::from_utf8(b).map_err(|_| Error::InvalidData))
            .transpose()?,
    }))
}
pub(super) fn records(db: &Connection) -> Result<Vec<Record>, Error> {
    let mut q=db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=13 AND stage IN (1,2,3) ORDER BY operation_uuid")?;
    q.query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|v| {
            let op = OperationId::from_bytes(v?.try_into().map_err(|_| Error::InvalidData)?);
            read(db, op)?.ok_or(Error::InvalidData)
        })
        .collect()
}
pub(super) fn complete(db: &Connection, r: &Record, wall_ms: i64) -> Result<(), Error> {
    let Some(m) = &r.e.mapping else { return Ok(()) };
    if db.execute("DELETE FROM profile_mappings WHERE local_id=? AND global_uuid=? AND mapping_revision=? AND provenance=?",params![r.e.local,m.remote.as_bytes(),m.revision,m.provenance])?!=1 {return Err(Error::StaleSession)}
    sync::metadata::deletion::local_complete(
        db,
        &EntityKey {
            kind: Kind::Profile,
            identity: m.remote.as_bytes().to_vec(),
        },
        wall_ms,
    )
}
pub(super) fn restored(db: &Connection, r: &Record) -> Result<(), Error> {
    if let Some(m) = &r.e.mapping {
        sync::metadata::deletion::restore(db, &m.remote, &r.e.local)?;
    }
    Ok(())
}

pub(super) fn current_epoch(db: &Connection, r: &Record) -> Result<bool, Error> {
    Ok(sync::read_state(db)?
        .is_some_and(|s| s.enrollment_epoch == r.epoch && s.enrollment_token.is_some())
        && !retirement::covered(db, r.epoch)?)
}
