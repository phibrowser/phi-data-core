//! SQL application of explicit local recursive deletion, never remote landing.
use super::*;
use phi_core::bookmarks::deletion::Deletion;
#[path = "data_bookmark_deletion_evidence.rs"]
pub(in crate::data) mod evidence;

pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    evidence::validate(db)?;
    pins::local_deletion::validate(db)?;
    // A pending local deletion has no live claim and retains its old server
    // identity/baselines. A never-sent cancellation cannot mint a tombstone.
    // Profile deletion has its own native-intent and full-replay validator.
    let invalid=db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind NOT IN(2,6) AND ((pending_delete=1 AND (local_claim IS NOT NULL OR delete_decided_at IS NULL OR deleted_at_ms IS NOT NULL OR deleted_before_publish<>0 OR pending_outbound IS NOT NULL)) OR (deleted_before_publish=1 AND (local_claim IS NOT NULL OR pending_delete<>0 OR delete_decided_at IS NULL OR deleted_at_ms IS NULL OR server_id IS NOT NULL OR server_version<>0 OR server_payload IS NOT NULL OR reconciled_payload IS NOT NULL OR pending_outbound IS NOT NULL))))",[],|r|r.get::<_,bool>(0))?;
    if invalid {
        return Err(Error::InvalidData);
    }
    // A rejected Pin revival can clear the association before the user unpins
    // it. Its actual death and exact rejected request still prove publication.
    let mut q=db.prepare("SELECT kind,identity FROM entity_cursors WHERE kind NOT IN(2,6) AND pending_delete=1 AND server_id IS NULL AND server_version=0 AND server_payload IS NULL AND reconciled_payload IS NULL")?;
    for row in q.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))? {
        let (kind, identity) = row?;
        if kind != 4 || !pins::has_deletion_origin(db, &identity)? {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
/// Whether the local deletion of this bookmark row is published as a
/// tombstone: its cursor has an association with the account. Missing
/// ID/version alone is not proof of never having published: retained
/// baselines also require deletion/harvest by the engine. A row with a sync
/// identity and no claiming cursor fails, as the deletion itself does.
pub(super) fn published(
    db: &Connection,
    identity: &[u8],
    id: &phi_core::ids::LocalTabId,
) -> Result<bool, Error> {
    Ok(db.query_row("SELECT server_id IS NOT NULL OR server_version<>0 OR server_payload IS NOT NULL OR reconciled_payload IS NOT NULL FROM entity_cursors WHERE kind=3 AND identity=? AND local_claim=?",params![identity,id.as_str()],|r|r.get(0))?)
}

pub(super) fn apply(
    db: &Connection,
    plan: &Deletion,
    date: LocalTimestamp,
    stamp: i64,
    revision: i64,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let wall = date
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .map_err(|_| Error::Clock)?;
    for (index, id) in plan.deleted.iter().enumerate() {
        let identity: Option<Vec<u8>> = db.query_row(
            "SELECT sync_uuid FROM tab_rows WHERE local_id=?",
            [id.as_str()],
            |r| r.get(0),
        )?;
        if let Some(identity) = identity {
            evidence::record(db, &identity, id, date, stamp, revision)?;
            let owner = bookmark_projection::containing_owner(db, id.as_str())?;
            let published = published(db, &identity, id)?;
            db.execute("UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL,pending_inbound=NULL,pending_owner_uuid=NULL,pending_delete=?,delete_decided_at=?,delete_rejections=0,deleted_before_publish=?,deleted_at_ms=?,owner_uuid=? WHERE kind=3 AND identity=?",params![published,stamp,!published,if published {None} else {Some(wall)},owner.as_ref().map(|o|o.as_bytes()),identity])?;
        }
        db.execute("DELETE FROM tab_assets WHERE tab_id=?", [id.as_str()])?;
        // In this admitted bookmark subset, split_partner is a local reference,
        // not the synced pin split unit. Remove dangling local links without
        // authoring a content edit. Cross-family pin links are refused at mount;
        // never clear a pin link here even if invalid state somehow reappears.
        db.execute(
            "UPDATE tab_rows SET split_partner=NULL,revision=? WHERE split_partner=? AND row_kind<>3",
            params![revision, id.as_str()],
        )?;
        db.execute("DELETE FROM tab_rows WHERE local_id=?", [id.as_str()])?;
        after_row(index)?;
    }
    for (id, index) in &plan.reindexed {
        db.execute(
            "UPDATE tab_rows SET local_index=?,revision=? WHERE local_id=?",
            params![index, revision, id.as_str()],
        )?;
    }
    Ok(())
}
