//! Bounded transaction-local Bookmark state. No cached or host-owned mutable rows.
#[cfg(test)]
#[path = "data_sync_bookmark_state_tests.rs"]
mod tests;
use super::*;

#[derive(Clone, Default)]
pub(super) struct Cursor {
    pub server_id: Option<String>,
    pub version: i64,
    pub server: Option<Vec<u8>>,
    pub baseline: Option<Vec<u8>>,
    pub pending: Option<Vec<u8>>,
    pub outbound: Option<Vec<u8>>,
    pub local: Option<String>,
    pub owner: Option<Vec<u8>>,
    pub pending_owner: Option<Vec<u8>>,
    pub server_source: Option<i64>,
    pub baseline_source: Option<i64>,
    pub blocked: bool,
    pub pending_delete: bool,
    pub delete_stamp: Option<i64>,
    pub deleted_at: Option<i64>,
    pub deleted_before_publish: bool,
}
impl Cursor {
    pub(super) fn comparable(&self) -> bool {
        (self.server.is_none() || matches!(self.server_source, Some(1..=3)))
            && (self.baseline.is_none() || matches!(self.baseline_source, Some(1..=3)))
    }
}
pub(super) fn cursors(db: &Connection) -> Result<BTreeMap<BookmarkUuid, Cursor>, Error> {
    bounded(
        db,
        "SELECT count(*),coalesce(sum(length(identity)+coalesce(length(CAST(server_id AS BLOB)),0)+coalesce(length(server_payload),0)+coalesce(length(reconciled_payload),0)+coalesce(length(pending_inbound),0)+coalesce(length(pending_outbound),0)+coalesce(length(CAST(local_claim AS BLOB)),0)+coalesce(length(owner_uuid),0)+coalesce(length(pending_owner_uuid),0)),0) FROM entity_cursors WHERE kind=3",
    )?;
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM entity_cursors WHERE kind=3 ORDER BY identity"
    ))?;
    let mut rows = q.query([])?;
    let mut out = BTreeMap::new();
    while let Some(r) = rows.next()? {
        let id =
            BookmarkUuid::from_utf8(&r.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        out.insert(id, cursor(r)?);
    }
    Ok(out)
}
const COLUMNS: &str = "identity,server_id,server_version,server_payload,reconciled_payload,pending_inbound,pending_outbound,local_claim,owner_uuid,pending_owner_uuid,server_provenance,reconciled_provenance,pending_tombstone OR hidden OR refused OR purged,pending_delete,delete_decided_at,deleted_at_ms,deleted_before_publish";
fn cursor(r: &rusqlite::Row<'_>) -> rusqlite::Result<Cursor> {
    Ok(Cursor {
        server_id: r.get(1)?,
        version: r.get(2)?,
        server: r.get(3)?,
        baseline: r.get(4)?,
        pending: r.get(5)?,
        outbound: r.get(6)?,
        local: r.get(7)?,
        owner: r.get(8)?,
        pending_owner: r.get(9)?,
        server_source: r.get(10)?,
        baseline_source: r.get(11)?,
        blocked: r.get(12)?,
        pending_delete: r.get(13)?,
        delete_stamp: r.get(14)?,
        deleted_at: r.get(15)?,
        deleted_before_publish: r.get(16)?,
    })
}
/// Publication rereads a single captured identity through the cursor primary key.
/// It must not materialize the entire forest for every request entry.
pub(super) fn read(db: &Connection, id: &BookmarkUuid) -> Result<Option<Cursor>, Error> {
    db.query_row(
        &format!("SELECT {COLUMNS} FROM entity_cursors WHERE kind=3 AND identity=?"),
        [id.as_bytes()],
        cursor,
    )
    .optional()
    .map_err(Into::into)
}

pub(super) fn put(db: &Connection, id: &BookmarkUuid, c: &Cursor) -> Result<(), Error> {
    if c.blocked || c.deleted_before_publish {
        return Err(Error::InvalidData);
    }
    db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(3,?,0,1,0,0,0,0,0,0,0,0,0) ON CONFLICT(kind,identity) DO NOTHING",[id.as_bytes()])?;
    let n=db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=?,reconciled_payload=?,pending_inbound=?,pending_outbound=?,local_claim=?,owner_uuid=?,pending_owner_uuid=?,server_provenance=?,reconciled_provenance=?,pending_delete=?,delete_decided_at=?,deleted_at_ms=? WHERE kind=3 AND identity=? AND pending_tombstone=0 AND hidden=0 AND refused=0 AND purged=0 AND deleted_before_publish=0",params![c.server_id,c.version,c.server,c.baseline,c.pending,c.outbound,c.local,c.owner,c.pending_owner,c.server_source,c.baseline_source,c.pending_delete,c.delete_stamp,c.deleted_at,id.as_bytes()])?;
    if n != 1 {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn bounded(db: &Connection, sql: &str) -> Result<(), Error> {
    let (rows, bytes): (i64, i64) = db.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    if rows > landing::MAX_ROWS as i64 || bytes > landing::MAX_INPUT_BYTES as i64 {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}
pub(super) fn space_id(space: &SpaceRef) -> Result<LocalSpaceId, Error> {
    match space {
        SpaceRef::Default => {
            LocalSpaceId::new("default-space".into()).map_err(|_| Error::InvalidData)
        }
        SpaceRef::Space(id) => Ok(id.clone()),
    }
}
#[derive(Default)]
pub(super) struct Owners {
    pub landing: BTreeMap<SpaceUuid, landing::Owner>,
    pub physical: BTreeMap<SpaceUuid, movement::Owner>,
    pub forward: BTreeMap<LocalSpaceId, SpaceUuid>,
}
pub(super) fn owners(db: &Connection) -> Result<Owners, Error> {
    bounded(
        db,
        "SELECT count(*),coalesce(sum(length(CAST(local_id AS BLOB))+length(CAST(profile_id AS BLOB))),0) FROM spaces",
    )?;
    bounded(
        db,
        "SELECT count(*),coalesce(sum(length(CAST(local_ref_id AS BLOB))+length(global_uuid)),0) FROM space_mappings",
    )?;
    let mut q=db.prepare("SELECT s.local_id,s.profile_id,CASE WHEN s.local_id='default-space' THEN CAST('default-space' AS BLOB) ELSE m.global_uuid END,s.visibility=0 AND p.availability=0 AND p.scope=0 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id LEFT JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id ORDER BY s.local_id")?;
    let mut rows = q.query([])?;
    let mut out = Owners::default();
    while let Some(r) = rows.next()? {
        let Some(global) = r.get::<_, Option<Vec<u8>>>(2)? else {
            continue;
        };
        let global = SpaceUuid::from_utf8(&global).map_err(|_| Error::InvalidData)?;
        let local = LocalSpaceId::new(r.get(0)?).map_err(|_| Error::InvalidData)?;
        let profile = LocalProfileId::new(r.get(1)?).map_err(|_| Error::InvalidData)?;
        let hidden:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=? AND (hidden OR purged OR pending_tombstone OR pending_delete))",[global.as_bytes()],|r|r.get(0))?;
        let eligible =
            r.get::<_, bool>(3)? && !hidden && space_deletion::writable(db, local.as_str())?;
        let physical = movement::Owner {
            profile,
            space: if local.as_str() == "default-space" {
                SpaceRef::Default
            } else {
                SpaceRef::Space(local.clone())
            },
        };
        if out
            .landing
            .insert(
                global.clone(),
                landing::Owner {
                    local: local.clone(),
                    eligible,
                },
            )
            .is_some()
            || out.physical.insert(global.clone(), physical).is_some()
            || out.forward.insert(local, global).is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(out)
}
pub(super) struct Rows {
    pub physical: Vec<materialization::Row>,
    pub roots: Vec<movement::TreeRoot>,
    pub adoption: Vec<adoption::Local>,
}
pub(super) fn rows(db: &Connection) -> Result<Rows, Error> {
    validate_origins(db)?;
    bound_rows(db)?;
    let tree = crate::data::movement::snapshot(db)?;
    let roots: BTreeSet<_> = tree.roots.iter().map(|r| r.id.clone()).collect();
    let kept = kept_rows_adoptable(db)?;
    let mut by_id: BTreeMap<_, _> = tree.rows.into_iter().map(|r| (r.id.clone(), r)).collect();
    let mut q=db.prepare("SELECT local_id,sync_uuid,title,url,secondary_url,secondary_title,source,created_at,content_stamp,bookmark_adoption_manifest IS NOT NULL FROM tab_rows WHERE row_kind IN(1,2) ORDER BY local_id")?;
    let mut records = q.query([])?;
    let mut physical = Vec::new();
    let mut candidates = Vec::new();
    while let Some(r) = records.next()? {
        let id = LocalTabId::new(r.get(0)?).map_err(|_| Error::InvalidData)?;
        let tree = by_id.remove(&id).ok_or(Error::InvalidData)?;
        let identity = r
            .get::<_, Option<Vec<u8>>>(1)?
            .map(|b| BookmarkUuid::from_utf8(&b).map_err(|_| Error::InvalidData))
            .transpose()?;
        if !roots.contains(&id) {
            let created = r
                .get::<_, TimestampValue>(7)?
                .0
                .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                .map_err(|_| Error::Clock)?;
            candidates.push(adoption::Local {
                id: id.clone(),
                identity: identity.clone(),
                adoptable: r.get::<_, bool>(9)? || kept,
                space: space_id(&tree.owner.space)?,
                parent: tree.parent.clone().filter(|p| !roots.contains(p)),
                index: tree.index,
                folder: tree.folder,
                title: r.get(2)?,
                url: r.get(3)?,
                secondary_url: r.get(4)?,
                secondary_title: r.get(5)?,
                source: r.get(6)?,
                created_at_ms: created,
                content_stamp: r.get(8)?,
            });
        }
        physical.push(materialization::Row { tree, identity });
    }
    if !by_id.is_empty() {
        return Err(Error::InvalidData);
    }
    Ok(Rows {
        physical,
        roots: tree.roots,
        adoption: candidates,
    })
}

/// Rows that a cleanup of the sync setup kept are matched to the account's
/// copies by content in the first replay after the store pairs again (the
/// owner's decision of 2026-11-25, option B; the design is the implementer's):
/// once a cleanup of this store completed, every unsigned row is a candidate of
/// the accepted top-down adoption until the current enrollment's replay is
/// complete. A store that never completed a cleanup is unchanged: only rows of
/// a legacy import are candidates. The window is `cleanup::rejoin_window`,
/// which the Pin page owner shares.
fn kept_rows_adoptable(db: &Connection) -> Result<bool, Error> {
    crate::data::cleanup::rejoin_window(db)
}

/// Only a positively attributed initial legacy import may enable twin matching.
/// Ordinary commands and remote materialization leave this marker absent.
pub(super) fn validate_origins(db: &Connection) -> Result<(), Error> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows t WHERE t.bookmark_adoption_manifest IS NOT NULL AND (EXISTS(SELECT 1 FROM bookmark_roots r WHERE r.root_id=t.local_id) OR NOT EXISTS(SELECT 1 FROM store_meta m WHERE m.singleton=1 AND m.migration_uuid IS NOT NULL AND m.imported_manifest_digest=t.bookmark_adoption_manifest)))",[],|r|r.get::<_,bool>(0))? {
        return Err(Error::InvalidData);
    }
    Ok(())
}

pub(super) fn bound_rows(db: &Connection) -> Result<(), Error> {
    bounded(
        db,
        "SELECT count(*),coalesce(sum(length(CAST(local_id AS BLOB))+coalesce(length(CAST(parent_id AS BLOB)),0)+coalesce(length(sync_uuid),0)+length(CAST(title AS BLOB))+length(CAST(url AS BLOB))+coalesce(length(CAST(secondary_url AS BLOB)),0)+coalesce(length(CAST(secondary_title AS BLOB)),0)+coalesce(length(rank),0)),0) FROM tab_rows WHERE row_kind IN(1,2)",
    )
}
