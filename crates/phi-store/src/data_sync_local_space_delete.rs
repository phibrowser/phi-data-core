//! Local Space deletion is authorized by the exact durable window receipt.
//! The live model stays fenced while that receipt is unknown; publication uses
//! its completion revision and never manufactures a remote tombstone arrival.
use super::*;
use phi_core::{
    sync::{prepared::Snapshot, space_deletion as policy},
    wire::commits,
};

pub(super) fn evidence(
    db: &Connection,
    key: &EntityKey,
) -> Result<Option<space_deletion::local::Disposition>, Error> {
    if key.kind != projection::Kind::Space {
        return Ok(None);
    }
    space_deletion::local::disposition(db, &key.identity)
}
pub(in crate::data) fn complete(
    db: &Connection,
    key: &EntityKey,
    stamp: i64,
    wall: i64,
) -> Result<(), Error> {
    if key.kind != projection::Kind::Space || stamp <= 0 || wall < 0 {
        return Err(Error::InvalidData);
    }
    db.execute("INSERT OR IGNORE INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(2,?,0,1,0,0,0,0,0,0,0,0,0)",[&key.identity])?;
    let mut p = space_tombstones::current(db, key)?;
    if p.pending_tombstone {
        let (_, raw) = space_tombstones::source(db, key, true)?;
        space_tombstones::finish_hide(db, key, &raw, wall)?;
    } else {
        p.pending_apply = None;
        p.pending_projection = None;
        p.held_global = None;
        p.held_local = None;
        p.refused = None;
        p.delete_rejections = 0;
        if p.id.is_some() && p.version > 0 {
            policy::record_local(&mut p).map_err(|_| Error::InvalidData)?;
        } else {
            // No dispatched request can exist: review fenced unknown global
            // requests, and the reservation prevents later live publication.
            p.id = None;
            p.version = 0;
            p.server = None;
            p.reconciled = None;
            p.hidden = true;
            p.deleted = Some(wall);
            db.execute(
                "UPDATE entity_cursors SET deleted_before_publish=1 WHERE kind=2 AND identity=?",
                [&key.identity],
            )?;
        }
        space_tombstones::put_current(db, key, p)?;
    }
    db.execute("UPDATE entity_cursors SET local_claim=NULL,delete_decided_at=? WHERE kind=2 AND identity=?",params![stamp,key.identity])?;
    Ok(())
}

pub(super) fn land_live(
    db: &Connection,
    key: &EntityKey,
    incoming: &updates::Entity,
    bytes: &[u8],
) -> Result<Option<bool>, Error> {
    let Some(d) = evidence(db, key)? else {
        return Ok(None);
    };
    let Some(mut c) = read(db, key)? else {
        return Ok(None);
    };
    if c.version > incoming.version {
        return Ok(Some(true));
    }
    if c.version == incoming.version
        && (c.server_id.as_ref().is_some_and(|id| id != &incoming.id)
            || c.server.as_deref().is_some_and(|old| old != bytes))
    {
        return Ok(Some(false));
    }
    let remote = entity(bytes, key)?;
    let refused = match &remote.kind {
        Some(EntityKind::Space(s)) => s.space_uuid == "incognito-space" || merge::space_refuses(s),
        _ => return Err(Error::InvalidData),
    };
    let mut p = space_tombstones::current(db, key)?;
    if p.deleted.is_some() {
        return Ok(Some(true));
    }
    // The account layer retains the accepted server carrier before the native
    // early-return policy. Reconciled/outbound still describe the local intent.
    p.server = Some(bytes.to_vec());
    let plan = policy::live(
        p,
        policy::LiveArrival {
            id: &incoming.id,
            version: incoming.version,
            body: bytes,
            locally_deleting: !d.completed,
            from_server: true,
            refused,
        },
        0,
    )
    .map_err(|_| Error::InvalidData)?;
    if !plan.handled {
        return Err(Error::InvalidData);
    }
    let mut p = plan.cursor;
    // Refusal is evaluated before local-deletion harvesting in the native arm.
    // The envelope layer has nevertheless accepted this exact association.
    p.id = Some(incoming.id.clone());
    p.version = incoming.version;
    if refused {
        p.held_global = None;
        p.held_local = None;
    } else {
        p.refused = None;
    }
    if !refused && !d.completed && !p.pending_tombstone {
        let mut merged = remote.clone();
        for old in [
            c.reconciled.as_ref(),
            c.pending.as_ref(),
            c.outbound.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            merged =
                merge::envelope(&entity(old, key)?, &merged).map_err(|_| Error::InvalidData)?;
        }
        p.pending_apply = Some(
            projection::carry_unknown(&merged, Some(&remote), None)
                .map_err(|_| Error::InvalidData)?
                .encode(),
        );
    } else if !refused {
        p.pending_apply = None;
    }
    space_tombstones::put_policy(db, key, &mut c, p)?;
    Ok(Some(true))
}

pub(super) fn snapshot(db: &Connection, key: &EntityKey) -> Result<Option<Snapshot>, Error> {
    let Some(d) = evidence(db, key)?.filter(|d| d.completed) else {
        return Ok(None);
    };
    let p = space_tombstones::current(db, key)?;
    if !p.pending_delete
        || p.pending_tombstone
        || p.deleted.is_some()
        || p.purged.is_some()
        || p.id.is_none()
        || p.version == 0
        || publication::held(db, key)?
    {
        return Ok(None);
    }
    Ok(Some(Snapshot {
        key: key.clone(),
        local_claim: None,
        projection: None,
        local_revision: d.revision,
        base_server_id: p.id,
        base_server_version: p.version,
        scope_generation: None,
        deleted: true,
        dependencies: vec![],
    }))
}
pub(super) fn accepted(
    db: &Connection,
    s: &Snapshot,
    server: &commits::ServerIdentity,
    now: i64,
) -> Result<(), Error> {
    let p = space_tombstones::current(db, &s.key)?;
    if p.version > server.version {
        return Ok(());
    }
    if p.version == server.version && p.id.as_ref().is_some_and(|id| id != &server.id) {
        return Err(Error::RecoveryRequired);
    }
    receipt_owner(db, s)?;
    let result = policy::commit(
        p,
        policy::Commit::Accepted {
            id: server.id.clone(),
            version: server.version,
        },
        true,
        None,
        now,
    )
    .map_err(|_| Error::InvalidData)?;
    space_tombstones::put_current(db, &s.key, result.cursor)
}
pub(super) fn invalid(db: &Connection, s: &Snapshot, now: i64) -> Result<(), Error> {
    receipt_owner(db, s)?;
    let p = space_tombstones::current(db, &s.key)?;
    if !p.pending_delete || p.version > s.base_server_version {
        return Ok(());
    }
    let result = policy::commit(p, policy::Commit::Invalid, true, None, now)
        .map_err(|_| Error::InvalidData)?;
    space_tombstones::put_current(db, &s.key, result.cursor)
}
fn receipt_owner(db: &Connection, s: &Snapshot) -> Result<(), Error> {
    if !s.deleted
        || s.projection.is_some()
        || s.local_claim.is_some()
        || evidence(db, &s.key)?.is_none_or(|d| !d.completed || d.revision != s.local_revision)
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn harvest(
    db: &Connection,
    s: &Snapshot,
    outcome: &commits::Outcome,
) -> Result<bool, Error> {
    if !s.deleted || s.key.kind != projection::Kind::Space {
        return Ok(false);
    }
    receipt_owner(db, s)?;
    let Some((id, version)) = super::super::journal::conflict_pair(s, outcome) else {
        return Ok(true);
    };
    let mut p = space_tombstones::current(db, &s.key)?;
    if p.pending_delete && version > p.version {
        p.id = Some(id);
        p.version = version;
        p.server = None;
        space_tombstones::put_current(db, &s.key, p)?;
    }
    Ok(true)
}

pub(super) fn validate_cursor(db: &Connection, key: &EntityKey, c: &Cursor) -> Result<bool, Error> {
    let Some(d) = evidence(db, key)? else {
        return Ok(false);
    };
    if !d.completed {
        return Ok(false);
    }
    let p = space_tombstones::current(db, key)?;
    let (stamp,unpublished):(Option<i64>,bool) = db.query_row("SELECT delete_decided_at,deleted_before_publish FROM entity_cursors WHERE kind=2 AND identity=?",[&key.identity],|r|Ok((r.get(0)?,r.get(1)?)))?;
    if let Some(purged) = &d.purge {
        if stamp != d.stamp
            || p.purged != Some(purged.wall)
            || p.deleted != Some(purged.deleted)
            || p.id != purged.server_id
            || p.version != purged.version
            || unpublished != (purged.server_id.is_none() && purged.version == 0)
            || !p.hidden
            || p.pending_delete
            || p.pending_tombstone
            || p.delete_rejections != 0
            || p.refused.is_some()
            || c.local.is_some()
            || c.pending.is_some()
            || c.outbound.is_some()
            || c.held_global.is_some()
            || c.held_local.is_some()
            || c.server.is_some()
            || c.reconciled.is_some()
            || !space_retention::absent(db, &d.local)?
            || db.query_row(
                "SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=?)",
                [&key.identity],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::InvalidData);
        }
        return Ok(true);
    }
    if stamp != d.stamp
        || stamp.is_none_or(|s| s <= 0)
        || c.local.is_some()
        || c.pending.is_some()
        || c.outbound.is_some()
        || c.held_global.is_some()
        || c.held_local.is_some()
        || p.pending_tombstone
        || p.delete_rejections > 3
        || p.purged.is_some()
        || p.hidden != p.deleted.is_some()
        || p.pending_delete == p.hidden
        || (p.pending_delete
            && (p.id.is_none() || p.version == 0 || p.delete_rejections >= 3 || unpublished))
        || p.deleted.is_some_and(|wall| wall < 0)
        || (unpublished
            && (p.id.is_some()
                || p.version != 0
                || p.server.is_some()
                || p.reconciled.is_some()
                || p.deleted != d.wall
                || p.delete_rejections != 0))
        || space_tombstones::attachment(db, &key.identity)?.as_deref()
            != if d.parent_removed {
                None
            } else {
                Some(d.local.as_str())
            }
        || (d.parent_removed
            && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=?)",
                [&key.identity],
                |r| r.get::<_, bool>(0),
            )?)
    {
        return Err(Error::InvalidData);
    }
    let (accepted, invalid) = receipt_evidence(db, key, d.revision, c)?;
    if invalid < p.delete_rejections
        || (p.hidden
            && !unpublished
            && !accepted
            && p.delete_rejections != policy::COMMIT_REFUSAL_LIMIT
            && !space_tombstones::proof(db, key, c, false)?)
    {
        return Err(Error::InvalidData);
    }
    Ok(true)
}
fn receipt_evidence(
    db: &Connection,
    key: &EntityKey,
    revision: i64,
    c: &Cursor,
) -> Result<(bool, u64), Error> {
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid WHERE b.status=2 AND p.kind=2 AND p.identity=? AND p.is_deleted=1 AND p.local_revision=?")?;
    let mut accepted = false;
    let mut invalid = 0u64;
    for id in q.query_map(params![key.identity, revision], |r| r.get::<_, Vec<u8>>(0))? {
        let id =
            phi_core::ids::BatchId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?);
        let j = super::super::journal::read(db, id)?.ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (entry, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
            if entry.snapshot.key != *key
                || !entry.snapshot.deleted
                || entry.snapshot.local_revision != revision
            {
                continue;
            }
            match outcome {
                commits::Outcome::Accepted(server)
                    if c.server_id.as_deref() == Some(server.id.as_str())
                        && c.version == server.version =>
                {
                    accepted = true
                }
                commits::Outcome::InvalidMessage => {
                    invalid = invalid.checked_add(1).ok_or(Error::Exhausted)?
                }
                _ => {}
            }
        }
    }
    Ok((accepted, invalid))
}
pub(super) fn validate_flags(db: &Connection) -> Result<(), Error> {
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=2 AND (delete_decided_at IS NOT NULL OR pending_delete<>0 OR delete_rejections<>0 OR deleted_before_publish<>0)")?;
    for id in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = EntityKey {
            kind: projection::Kind::Space,
            identity: id?,
        };
        if !validate_cursor(db, &key, &read(db, &key)?.ok_or(Error::InvalidData)?)? {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
