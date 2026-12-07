//! Read-only current Bookmark projections inside the serialized account owner.
//! Claim/mapping resolution here grants no network or publication eligibility.
use super::*;
use crate::values::RankValue;
use phi_core::{
    bookmarks::projection::{self, Local},
    ids::{BookmarkUuid, SpaceUuid},
    rank::StoredRank,
};

struct Row {
    kind: i64,
    profile: String,
    space_kind: i64,
    space: Option<String>,
    parent: Option<String>,
    identity: Option<Vec<u8>>,
    title: String,
    url: String,
    secondary_url: Option<String>,
    secondary_title: Option<String>,
    rank: Option<RankValue>,
    source: i32,
    created: TimestampValue,
    content_stamp: Option<i64>,
    location_stamp: Option<i64>,
    layout: Option<String>,
    panes: [(Option<String>, Option<String>); 2],
}
struct Carriers {
    pending: Option<Vec<u8>>,
    reconciled: Option<Vec<u8>>,
    server: Option<Vec<u8>>,
    claim: Option<String>,
    held: bool,
}
/// Physical containing ownership is distinct from a descendant's historical
/// diagnostic wire Space and from its parent binding. A missing mapping stays
/// unresolved instead of borrowing the old owner's destructive authority.
pub(super) fn containing_owner(db: &Connection, local: &str) -> Result<Option<SpaceUuid>, Error> {
    let row:Option<(String,i64,Option<String>)>=db.query_row("SELECT profile_id,space_ref_kind,space_id FROM tab_rows WHERE local_id=? AND row_kind IN(1,2)",[local],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let Some((profile, kind, space)) = row else {
        return Ok(None);
    };
    resolve_owner(db, &profile, kind, space.as_deref())
}
fn owner(db: &Connection, row: &Row) -> Result<Option<SpaceUuid>, Error> {
    resolve_owner(db, &row.profile, row.space_kind, row.space.as_deref())
}
fn resolve_owner(
    db: &Connection,
    profile: &str,
    kind: i64,
    space: Option<&str>,
) -> Result<Option<SpaceUuid>, Error> {
    let bytes = match (kind, space) {
        // Native Default roots across Profiles are aliases of this reserved
        // account identity, even without a physical Space/mapping row. This is
        // distinct from the independently movable default-Space role setting.
        (0, None) => Some(b"default-space".to_vec()),
        (1, Some(local)) => db.query_row("SELECT m.global_uuid FROM space_mappings m JOIN spaces s ON s.local_id=m.local_ref_id WHERE m.local_ref_kind=1 AND m.local_ref_id=? AND s.profile_id=?",params![local,profile],|r|r.get(0)).optional()?,
        _ => return Err(Error::InvalidData),
    };
    bytes
        .map(|b| SpaceUuid::from_utf8(&b).map_err(|_| Error::InvalidData))
        .transpose()
}
enum Parent {
    Root,
    Claimed(BookmarkUuid),
    Unresolved,
}
fn parent(db: &Connection, row: &Row) -> Result<Parent, Error> {
    let local = row.parent.as_deref().ok_or(Error::InvalidData)?;
    let parent: (i64,String,i64,Option<String>,Option<Vec<u8>>) = db.query_row("SELECT row_kind,profile_id,space_ref_kind,space_id,sync_uuid FROM tab_rows WHERE local_id=?",[local],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
    if parent.0 != 2
        || parent.1 != row.profile
        || parent.2 != row.space_kind
        || parent.3 != row.space
    {
        return Err(Error::InvalidData);
    }
    let root: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM bookmark_roots WHERE root_id=? AND profile_id=? AND space_ref_kind=? AND space_ref_id=?)",params![local,row.profile,row.space_kind,row.space.as_deref().unwrap_or("")],|r|r.get(0))?;
    if root {
        if parent.4.is_some() {
            return Err(Error::InvalidData);
        }
        return Ok(Parent::Root);
    }
    let Some(identity) = parent.4 else {
        return Ok(Parent::Unresolved);
    };
    let id = BookmarkUuid::from_utf8(&identity).map_err(|_| Error::InvalidData)?;
    let (claim,held):(Option<String>,bool) = db.query_row("SELECT local_claim,pending_delete OR pending_tombstone OR hidden OR refused OR purged FROM entity_cursors WHERE kind=3 AND identity=?",[&identity],|r|Ok((r.get(0)?,r.get(1)?)))?;
    if claim.as_deref() != Some(local) {
        return Err(Error::InvalidData);
    }
    Ok(if held {
        Parent::Unresolved
    } else {
        Parent::Claimed(id)
    })
}

/// Missing ownership, signed parents, ranks or logical attribution hold the
/// projection. Existing content carriers and row location/rank units retain
/// independent stamps; no clock or raw-date reconstruction is performed here.
pub(super) fn project(db: &Connection, local: &str) -> Result<Option<wire::PhiEntity>, Error> {
    project_with_identity(db, local, None)
}

/// Read-only first-publication proposal. It neither reserves the identity nor
/// borrows another cursor's carriers, and still requires attributed local intent.
pub(super) fn initial(
    db: &Connection,
    local: &str,
    proposed: &BookmarkUuid,
) -> Result<Option<wire::PhiEntity>, Error> {
    project_with_identity(db, local, Some(proposed))
}

fn project_with_identity(
    db: &Connection,
    local: &str,
    proposed: Option<&BookmarkUuid>,
) -> Result<Option<wire::PhiEntity>, Error> {
    let row = db.query_row("SELECT row_kind,profile_id,space_ref_kind,space_id,parent_id,sync_uuid,title,url,secondary_url,secondary_title,rank,source,created_at,content_stamp,location_stamp,layout,pane3_url,pane3_title,pane4_url,pane4_title FROM tab_rows WHERE local_id=? AND row_kind IN(1,2)",[local],|r|Ok(Row {
        kind:r.get(0)?,profile:r.get(1)?,space_kind:r.get(2)?,space:r.get(3)?,parent:r.get(4)?,identity:r.get(5)?,title:r.get(6)?,url:r.get(7)?,secondary_url:r.get(8)?,secondary_title:r.get(9)?,rank:r.get(10)?,source:r.get(11)?,created:r.get(12)?,content_stamp:r.get(13)?,location_stamp:r.get(14)?,layout:r.get(15)?,panes:[(r.get(16)?,r.get(17)?),(r.get(18)?,r.get(19)?)]
    })).optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    let identity = match (row.identity.as_deref(), proposed) {
        (Some(identity), None) => identity,
        (None, Some(id)) => id.as_bytes(),
        _ => return Ok(None),
    };
    let id = BookmarkUuid::from_utf8(identity).map_err(|_| Error::InvalidData)?;
    let carriers = if proposed.is_some() {
        Carriers {
            pending: None,
            reconciled: None,
            server: None,
            claim: Some(local.into()),
            held: false,
        }
    } else {
        db.query_row("SELECT pending_outbound,reconciled_payload,server_payload,local_claim,pending_delete OR pending_tombstone OR hidden OR refused OR purged FROM entity_cursors WHERE kind=3 AND identity=?",[identity],|r|Ok(Carriers {pending:r.get(0)?,reconciled:r.get(1)?,server:r.get(2)?,claim:r.get(3)?,held:r.get(4)?}))?
    };
    if carriers.claim.as_deref() != Some(local) {
        return Err(Error::InvalidData);
    }
    if carriers.held {
        return Ok(None);
    }
    let Some(owner) = owner(db, &row)? else {
        return Ok(None);
    };
    let parent = match parent(db, &row)? {
        Parent::Unresolved => return Ok(None),
        Parent::Root => None,
        Parent::Claimed(id) => Some(id),
    };
    let rank = if let Some(rank) = &row.rank {
        Some(rank.0.clone())
    } else {
        carriers
            .pending
            .as_deref()
            .or(carriers.reconciled.as_deref())
            .or(carriers.server.as_deref())
            .map(|b| bookmark_payload(b, identity))
            .transpose()?
            .and_then(|e| match e.kind {
                Some(wire::EntityKind::Bookmark(b)) => b.rank.map(StoredRank::from_wire),
                _ => None,
            })
    };
    let Some(rank) = rank else {
        return Ok(None);
    };
    let panes: Vec<_> = row
        .panes
        .iter()
        .filter_map(|(url, title)| {
            url.clone().map(|url| phi_core::split_wire::ExtraPane {
                url,
                title: title.clone(),
            })
        })
        .collect();
    let local = Local {
        extra_panes: &panes,
        layout: row.layout.as_deref(),
        folder: row.kind == 2,
        owner: &owner,
        parent: parent.as_ref(),
        title: &row.title,
        url: &row.url,
        secondary_url: row.secondary_url.as_deref(),
        secondary_title: row.secondary_title.as_deref(),
        rank: &rank,
        source: row.source,
        created_at_ms: row
            .created
            .0
            .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::Clock)?,
        creation_stamp: row.content_stamp,
        location_stamp: row.location_stamp,
    };
    match projection::project(
        &id,
        local,
        carriers.reconciled.as_deref(),
        carriers.server.as_deref(),
        carriers.pending.as_deref(),
    ) {
        Ok(out) => Ok(Some(out)),
        // Retained unsupported ranks/serialized values do not grant a sync
        // projection, but cannot veto a valid move of their containing folder.
        // The movement planner separately checks ranks it actually reorders.
        Err(projection::Error::MissingIntent | projection::Error::UnsupportedValue) => Ok(None),
        Err(projection::Error::Limit) => Err(Error::UnsupportedState),
        Err(_) => Err(Error::InvalidData),
    }
}

/// Called only after the complete local movement has been applied, inside its
/// existing receipt transaction. Unresolved dependencies preserve old pending
/// content and saved location/rank intent for the eventual owner to retry.
/// A projection byte-identical to the acknowledged server payload is not
/// outbound intent (for example a sibling whose local index alone shifted):
/// publication would report no change and never clear it, so it is recorded as
/// no pending outbound, matching the accepted-response rule.
pub(super) fn refresh(db: &Connection, local: &str) -> Result<(), Error> {
    if let Some(out) = project(db, local)? {
        let changed = db.execute(
            "UPDATE entity_cursors SET pending_outbound=CASE WHEN server_payload IS ?1 THEN NULL ELSE ?1 END WHERE kind=3 AND local_claim=?2",
            params![out.encode(), local],
        )?;
        if changed != 1 {
            return Err(Error::InvalidData);
        }
    }
    let owner = containing_owner(db, local)?;
    db.execute(
        "UPDATE entity_cursors SET owner_uuid=? WHERE kind=3 AND local_claim=?",
        params![owner.as_ref().map(SpaceUuid::as_bytes), local],
    )?;
    Ok(())
}
