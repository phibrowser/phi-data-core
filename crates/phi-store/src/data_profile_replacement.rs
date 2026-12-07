//! Replacement is proved by a distinct, later native creation, never by a name.
//! Structural receipt reads keep deletion and creation validation nonrecursive.
use super::*;
use phi_core::ids::ProfileUuid;

struct CreationProof {
    profile: Option<ProfileUuid>,
    reservation_revision: i64,
    incarnation: [u8; 32],
}
fn creation_proof(
    db: &Connection,
    local: &str,
    guid: &str,
) -> Result<Option<CreationProof>, Error> {
    let runtime = sync::profiles::claims::native::materialized_incarnation(db, local, guid)?;
    let pairing = pairing::native_profiles::materialized_incarnation(db, local, guid)?;
    let local_proof = profile_creation::materialized_incarnation(db, local, guid)?;
    if usize::from(runtime.is_some())
        + usize::from(pairing.is_some())
        + usize::from(local_proof.is_some())
        > 1
    {
        return Err(Error::InvalidData);
    }
    Ok(runtime
        .or(pairing)
        .map(|p| CreationProof {
            profile: Some(p.profile),
            reservation_revision: p.reservation_revision,
            incarnation: p.incarnation,
        })
        .or_else(|| {
            local_proof.map(|(reservation_revision, incarnation)| CreationProof {
                profile: None,
                reservation_revision,
                incarnation,
            })
        }))
}

pub(in crate::data) fn validate_native_identity(
    db: &Connection,
    local: &str,
    guid: &str,
    identity: [u8; 32],
) -> Result<(), Error> {
    profile_rename::validate_identity(db, local, guid, identity)?;
    if creation_proof(db, local, guid)?.is_some_and(|proof| proof.incarnation != identity) {
        return Err(Error::InvalidData);
    }
    Ok(())
}

fn permits(
    db: &Connection,
    r: &Record,
    global: Option<&ProfileUuid>,
    revision: i64,
    identity: [u8; 32],
) -> Result<bool, Error> {
    Ok(r.stage == Stage::Completed
        && r.e.completed_revision.is_some_and(|old| old < revision)
        && r.e.incarnation != identity
        && !(r
            .e
            .mapping
            .as_ref()
            .is_some_and(|m| Some(&m.remote) == global)
            && mapped::current_epoch(db, r)?
            && r.e.successor.is_none()))
}
pub(in crate::data) fn allows_native_creation(
    db: &Connection,
    local: &LocalProfileId,
    global: &ProfileUuid,
    revision: i64,
    identity: [u8; 32],
) -> Result<bool, Error> {
    let mut matched = false;
    for r in mapped::records(db)? {
        if !phi_core::text::content_equal(&r.e.local, local.as_str()) {
            continue;
        }
        matched = true;
        if r.e.local != local.as_str() || !permits(db, &r, Some(global), revision, identity)? {
            return Ok(false);
        }
    }
    Ok(matched)
}
pub(super) fn validate_model(db: &Connection, r: &Record) -> Result<(), Error> {
    let guid: Option<String> = db
        .query_row(
            "SELECT guid FROM profiles WHERE local_id=?",
            [&r.e.local],
            |row| row.get(0),
        )
        .optional()?;
    let Some(guid) = guid else { return Ok(()) };
    if guid == r.e.guid {
        return Err(Error::InvalidData);
    }
    let proof = creation_proof(db, &r.e.local, &guid)?.ok_or(Error::InvalidData)?;
    if !permits(
        db,
        r,
        proof.profile.as_ref(),
        proof.reservation_revision,
        proof.incarnation,
    )? {
        return Err(Error::InvalidData);
    }
    Ok(())
}

pub(in crate::data) fn allows_local_creation(
    db: &Connection,
    local: &LocalProfileId,
    revision: i64,
    identity: [u8; 32],
) -> Result<bool, Error> {
    let mut matched = false;
    for r in mapped::records(db)? {
        if !phi_core::text::content_equal(&r.e.local, local.as_str()) {
            continue;
        }
        matched = true;
        if r.e.local != local.as_str() || !permits(db, &r, None, revision, identity)? {
            return Ok(false);
        }
    }
    Ok(matched)
}
