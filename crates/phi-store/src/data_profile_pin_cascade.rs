//! Closed Profile-pin domain, composed with the separate child Space history
//! owner. Bookmark roots and unsupported child dispositions remain gated.
use super::*;
use crate::pin_evidence;
use phi_core::{ids::LocalTabId, pin_identity::Key};

type Capture = (Option<[u8; 32]>, Option<space_cascade::Manifest>);
pub(super) fn capture(db: &Connection, local: &str) -> Result<Capture, Error> {
    if profile_rename::unknown(db, local)? {
        return Err(Error::RecoveryRequired);
    }
    let spaces = space_cascade::capture(db, local)?;
    // Every non-Profile-pin row/root must belong to an exactly admitted child
    // Space. The separate v6 owner binds its entire domain before dispatch.
    if db.query_row("SELECT EXISTS(SELECT 1 FROM bookmark_roots r WHERE r.profile_id=?1 AND NOT(r.space_ref_kind=1 AND EXISTS(SELECT 1 FROM spaces s WHERE s.profile_id=?1 AND s.local_id=r.space_ref_id)))
        OR EXISTS(SELECT 1 FROM tab_rows r WHERE (r.profile_id=?1 OR (r.pin_owner_kind=1 AND r.pin_owner_id=?1)) AND NOT(
            (r.row_kind=3 AND r.pin_owner_kind=1 AND r.pin_owner_id=?1 AND r.profile_id IS ?1 AND r.space_ref_kind IS NULL AND r.space_id IS NULL)
            OR (r.profile_id IS ?1 AND r.space_ref_kind IS 1 AND EXISTS(SELECT 1 FROM spaces s WHERE s.profile_id=?1 AND s.local_id=r.space_id))))
        OR EXISTS(SELECT 1 FROM host_effects WHERE kind=2 AND target_identity IN (SELECT global_uuid FROM profile_mappings WHERE local_id=?1) AND stage=2)",[local],|r|r.get::<_,bool>(0))? {
        return Err(Error::RecoveryRequired);
    }
    let revision = header(db)?.0;
    pins::validate(db, revision)?;
    let rows = db
        .prepare("SELECT local_id FROM tab_rows WHERE profile_id=?1 AND row_kind=3 AND pin_owner_kind=1 AND pin_owner_id=?1 AND space_ref_kind IS NULL ORDER BY local_id")?
        .query_map([local], |r| r.get::<_, String>(0))?
        .map(|r| LocalTabId::new(r?).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, _>>()?;
    let mapping = mapped::binding(db, local)?;
    let global = mapping.as_ref().map(|m| m.remote.as_str());
    let keys = db.prepare("SELECT identity FROM entity_cursors WHERE kind=4 AND (local_claim IN(SELECT local_id FROM tab_rows WHERE profile_id=?1) OR owner_uuid=?2)")?
        .query_map(params![local,global.map(str::as_bytes)],|r|r.get::<_,Vec<u8>>(0))?
        .map(|r|Key::decode(&r?).map_err(|_|Error::InvalidData)).collect::<Result<Vec<_>,_>>()?;
    let all_rows = db
        .prepare("SELECT local_id FROM tab_rows WHERE profile_id=?")?
        .query_map([local], |r| r.get::<_, String>(0))?
        .map(|r| LocalTabId::new(r?).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, _>>()?;
    let child_owners = db.prepare("SELECT m.global_uuid FROM space_mappings m JOIN spaces s ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE s.profile_id=?")?
        .query_map([local], |r|r.get::<_,Vec<u8>>(0))?
        .map(|r|String::from_utf8(r?).map_err(|_|Error::InvalidData)).collect::<Result<Vec<_>,_>>()?;
    let gates = repairs::load(db, revision)?;
    if gates.footprint(&all_rows, &keys).is_some()
        || gates.local_profile_owner(local).is_some()
        || child_owners
            .iter()
            .any(|id| gates.space_owner(id).is_some())
        || global.is_some_and(|id| gates.profile_owner(id).is_some())
    {
        return Err(Error::RecoveryRequired);
    }
    // Match retained request identities too, even if their physical claim moved.
    let unknown = db.prepare("SELECT p.identity,c.local_claim FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid LEFT JOIN entity_cursors c ON c.kind=p.kind AND c.identity=p.identity WHERE b.status=1 AND p.kind=4")?
        .query_map([],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Option<String>>(1)?)))?
        .collect::<Result<Vec<_>,_>>()?;
    for (identity, claim) in unknown {
        let key = Key::decode(&identity).map_err(|_| Error::InvalidData)?;
        if matches!(key.owner(),wire::PinOwner::Profile(id) if Some(id.as_str())==global)
            || claim.is_some_and(|id| rows.iter().any(|r| r.as_str() == id))
        {
            return Err(Error::RecoveryRequired);
        }
    }
    if rows.is_empty() {
        return Ok((profile_content::bind_cascade(db, local, None)?, spaces));
    }
    let store: Vec<u8> = db.query_row("SELECT store_uuid FROM store_meta", [], |r| r.get(0))?;
    let images = pin_evidence::capture_in_view(
        db,
        StoreId::from_bytes(store.try_into().map_err(|_| Error::InvalidData)?),
        StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
        &rows,
    )
    .map_err(|_| Error::InvalidData)?;
    let scope:(i64,i64,i64)=db.query_row("SELECT actual_pin_scope,desired_pin_scope,scope_generation FROM data_settings WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let mut h = Sha256::new();
    h.update(CASCADE_MAGIC);
    for n in [scope.0, scope.1, scope.2] {
        h.update(n.to_be_bytes());
    }
    h.update((images.len() as u64).to_be_bytes());
    for image in images {
        h.update((image.original.len() as u64).to_be_bytes());
        h.update(&image.original);
    }
    Ok((
        profile_content::bind_cascade(db, local, Some(h.finalize().into()))?,
        spaces,
    ))
}

pub(super) fn apply(db: &Connection, local: &str) -> Result<(), Error> {
    // The native diff requires a mapped Profile owner for ordinary missing-row
    // deletion. Keep accepted identities, bytes and any prior delete decision;
    // removing this owner does not mint a new pin tombstone.
    db.execute("UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL,pending_partner_lineage=NULL WHERE kind=4 AND local_claim IN(SELECT local_id FROM tab_rows WHERE profile_id=?)",[local])?;
    db.execute(
        "DELETE FROM tab_assets WHERE tab_id IN(SELECT local_id FROM tab_rows WHERE profile_id=?)",
        [local],
    )?;
    db.execute("DELETE FROM tab_rows WHERE profile_id=?", [local])?;
    db.execute("DELETE FROM profile_local_state WHERE local_id=?", [local])?;
    Ok(())
}
