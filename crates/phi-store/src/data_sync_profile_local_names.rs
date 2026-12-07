//! Land a completed local native rename without losing a later account winner.
use super::*;
pub(in crate::data) fn completed(db: &Connection, local: &str, actual: &str) -> Result<(), Error> {
    let identity: Option<Vec<u8>> = db
        .query_row(
            "SELECT global_uuid FROM profile_mappings WHERE local_id=?",
            [local],
            |r| r.get(0),
        )
        .optional()?;
    let Some(identity) = identity else {
        return Ok(());
    };
    let key = EntityKey {
        kind: projection::Kind::Profile,
        identity,
    };
    let Some(mut c) = read(db, &key)? else {
        return Ok(());
    };
    c.local_name = Some(actual.into());
    // Preserve the immutable original create until an actual server association
    // exists. The publisher overlays newer completed local intent separately.
    if (c.server.is_none() && c.reconciled.is_none()) || tombstones::blocked(db, &key)? {
        return put(db, &key, &c);
    }
    let mut baseline = None;
    for bytes in [&c.reconciled, &c.outbound, &c.pending, &c.server]
        .into_iter()
        .flatten()
    {
        let next = entity(bytes, &key)?;
        baseline = Some(match baseline {
            Some(old) => merge::envelope(&old, &next).map_err(|_| Error::InvalidData)?,
            None => next,
        });
    }
    let baseline = baseline.ok_or(Error::InvalidData)?;
    let merged = crate::data::profile_content::project(db, local, &baseline)?;
    let remote = c.server.as_deref().map(|b| entity(b, &key)).transpose()?;
    let merged = projection::carry_unknown(&merged, remote.as_ref(), None)
        .map_err(|_| Error::InvalidData)?;
    let Some(EntityKind::Profile(p)) = &merged.kind else {
        return Err(Error::InvalidData);
    };
    let desired = wire::value(&p.name).str();
    let bytes = merged.encode();
    let same = desired.is_empty()
        || phi_core::text::content_equal(desired, actual)
        || crate::data::profile_content::matches_intent(db, local, wire::value(&p.name))?;
    if same {
        let revision = db.query_row(
            "SELECT revision FROM profiles WHERE local_id=?",
            [local],
            |r| r.get(0),
        )?;
        crate::data::profile_content::landed(db, local, &merged, actual, revision)?;
        c.outbound = (c.server.as_deref() != Some(&bytes)).then(|| bytes.clone());
        c.reconciled = Some(bytes);
        c.pending = None;
    } else {
        c.pending = Some(bytes);
        c.outbound = None;
    }
    put(db, &key, &c)
}
