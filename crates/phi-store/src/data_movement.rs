//! Typed SQL adapter for the pure batch-move plan. No host-facing raw mutations.
use super::*;
use crate::values::RankValue;
use phi_core::{
    bookmarks::movement::{Owner, Placement, TreeRoot, TreeRow},
    ids::LocalTabId,
    rank::StoredRank,
};

pub(super) struct Snapshot {
    pub rows: Vec<TreeRow>,
    pub roots: Vec<TreeRoot>,
    pub max_stamp: i64,
}
fn owner(profile: String, kind: i64, id: Option<String>) -> Result<Owner, Error> {
    Ok(Owner {
        profile: LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?,
        space: match (kind, id) {
            (0, None) => SpaceRef::Default,
            (1, Some(id)) => {
                SpaceRef::Space(LocalSpaceId::new(id).map_err(|_| Error::InvalidData)?)
            }
            _ => return Err(Error::InvalidData),
        },
    })
}
pub(super) fn snapshot(db: &Connection) -> Result<Snapshot, Error> {
    let mut query=db.prepare("SELECT local_id,parent_id,row_kind,profile_id,space_ref_kind,space_id,local_index,rank,location_stamp,sync_uuid FROM tab_rows WHERE row_kind IN (1,2)")?;
    let mut results = query.query([])?;
    let mut rows = Vec::new();
    let mut max_stamp = i64::MIN;
    while let Some(row) = results.next()? {
        let id = LocalTabId::new(row.get(0)?).map_err(|_| Error::InvalidData)?;
        let mut rank = row.get::<_, Option<RankValue>>(7)?.map(|rank| rank.0);
        if rank.is_none()
            && let Some(identity) = row.get::<_, Option<Vec<u8>>>(9)?
        {
            let bytes:Option<Vec<u8>>=db.query_row("SELECT coalesce(pending_outbound,reconciled_payload,server_payload) FROM entity_cursors WHERE kind=3 AND identity=?",[&identity],|r|r.get(0))?;
            if let Some(bytes) = bytes {
                let entity = bookmark_payload(&bytes, &identity)?;
                if let Some(wire::EntityKind::Bookmark(entity)) = entity.kind {
                    rank = entity.rank.map(StoredRank::from_wire);
                }
            }
        }
        if let Some(rank) = &rank {
            max_stamp = max_stamp.max(rank.stamp());
        }
        if let Some(stamp) = row.get::<_, Option<i64>>(8)? {
            max_stamp = max_stamp.max(stamp);
        }
        rows.push(TreeRow {
            id,
            parent: row
                .get::<_, Option<String>>(1)?
                .map(LocalTabId::new)
                .transpose()
                .map_err(|_| Error::InvalidData)?,
            folder: row.get::<_, i64>(2)? == 2,
            owner: owner(row.get(3)?, row.get(4)?, row.get(5)?)?,
            index: row.get(6)?,
            rank,
        });
    }
    let mut query =
        db.prepare("SELECT root_id,profile_id,space_ref_kind,space_ref_id FROM bookmark_roots")?;
    let mut results = query.query([])?;
    let mut roots = Vec::new();
    while let Some(row) = results.next()? {
        let kind: i64 = row.get(2)?;
        let id: String = row.get(3)?;
        roots.push(TreeRoot {
            id: LocalTabId::new(row.get(0)?).map_err(|_| Error::InvalidData)?,
            owner: owner(row.get(1)?, kind, if kind == 0 { None } else { Some(id) })?,
        });
    }
    Ok(Snapshot {
        rows,
        roots,
        max_stamp,
    })
}

pub(super) fn apply(
    db: &Connection,
    changes: &[Placement],
    date: LocalTimestamp,
    stamp: i64,
    revision: i64,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    for (index, change) in changes.iter().enumerate() {
        let (kind, space) = match &change.owner.space {
            SpaceRef::Default => (0, None),
            SpaceRef::Space(id) => (1, Some(id.as_str())),
        };
        // Decisions come from the core plan. Mechanical neighbor reindexing does
        // not manufacture a location/content edit or a new raw edit date.
        db.execute("UPDATE tab_rows SET parent_id=?,profile_id=?,space_ref_kind=?,space_id=?,local_index=?,revision=?,updated_at=CASE WHEN ? THEN ? ELSE updated_at END,location_stamp=CASE WHEN ? THEN ? ELSE location_stamp END,location_edited_at=CASE WHEN ? THEN ? ELSE location_edited_at END WHERE local_id=?",params![change.parent.as_str(),change.owner.profile.as_str(),kind,space,change.index,revision,change.moved||change.owner_changed||(change.rank_changed&&!change.rank_derived),TimestampValue(date),change.location_changed,stamp,change.location_changed,TimestampValue(date),change.id.as_str()])?;
        if change.rank_changed {
            let old: Option<RankValue> = db.query_row(
                "SELECT rank FROM tab_rows WHERE local_id=?",
                [change.id.as_str()],
                |r| r.get(0),
            )?;
            let mut rank = StoredRank::new(
                change.rank.clone().ok_or(Error::InvalidData)?,
                if change.rank_derived { 0 } else { stamp },
            )
            .map_err(|_| Error::InvalidData)?
            .as_wire()
            .clone();
            if let Some(old) = old {
                rank.unknown.clone_from(&old.0.as_wire().unknown);
            }
            db.execute(
                "UPDATE tab_rows SET rank=? WHERE local_id=?",
                params![RankValue(StoredRank::from_wire(rank)), change.id.as_str()],
            )?;
        }
        // Parent/owner IDs can still await publication claims/mappings. Persist
        // local references + location/rank stamps now; the builder must overlay
        // them before preparing a request, preserving existing pending content.
        after_row(index)?;
    }
    // Cross-owner subtree changes must finish before resolving any descendant.
    // A half-retagged parent is not a valid projection context.
    for change in changes {
        bookmark_projection::refresh(db, change.id.as_str())?;
    }
    Ok(())
}

pub(super) fn apply_selection(
    db: &Connection,
    changes: &[phi_core::bookmarks::selection::Change],
    date: LocalTimestamp,
    stamp: i64,
    revision: i64,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    for (index, change) in changes.iter().enumerate() {
        let (kind, space) = match &change.owner.space {
            SpaceRef::Default => (0, None),
            SpaceRef::Space(id) => (1, Some(id.as_str())),
        };
        db.execute("UPDATE tab_rows SET parent_id=?,profile_id=?,space_ref_kind=?,space_id=?,local_index=?,revision=?,updated_at=CASE WHEN ? THEN ? ELSE updated_at END,location_stamp=CASE WHEN ? THEN ? ELSE location_stamp END,location_edited_at=CASE WHEN ? THEN ? ELSE location_edited_at END WHERE local_id=?",params![change.parent.as_ref().map(LocalTabId::as_str),change.owner.profile.as_str(),kind,space,change.index,revision,change.raw_updated,TimestampValue(date),change.location_changed,stamp,change.raw_location,TimestampValue(date),change.id.as_str()])?;
        if change.rank_changed {
            let old = selection_rank(db, change.id.as_str())?;
            let mut rank = StoredRank::new(
                change.rank.clone().ok_or(Error::InvalidData)?,
                if change.rank_derived { 0 } else { stamp },
            )
            .map_err(|_| Error::InvalidData)?
            .as_wire()
            .clone();
            if let Some(old) = old {
                rank.unknown.clone_from(&old.as_wire().unknown);
            }
            db.execute(
                "UPDATE tab_rows SET rank=? WHERE local_id=?",
                params![RankValue(StoredRank::from_wire(rank)), change.id.as_str()],
            )?;
        }
        after_row(index)?;
    }
    // Root dates and all descendants are applied before projecting any payload.
    for change in changes {
        bookmark_projection::refresh(db, change.id.as_str())?;
    }
    Ok(())
}

fn selection_rank(db: &Connection, id: &str) -> Result<Option<StoredRank>, Error> {
    let (rank, identity): (Option<RankValue>, Option<Vec<u8>>) = db.query_row(
        "SELECT rank,sync_uuid FROM tab_rows WHERE local_id=?",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if let Some(rank) = rank {
        return Ok(Some(rank.0));
    }
    let Some(identity) = identity else {
        return Ok(None);
    };
    let bytes: Option<Vec<u8>> = db.query_row("SELECT coalesce(pending_outbound,reconciled_payload,server_payload) FROM entity_cursors WHERE kind=3 AND identity=?",[&identity],|r|r.get(0))?;
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    let entity = bookmark_payload(&bytes, &identity)?;
    match entity.kind {
        Some(wire::EntityKind::Bookmark(entity)) => Ok(entity.rank.map(StoredRank::from_wire)),
        _ => Err(Error::InvalidData),
    }
}
