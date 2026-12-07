//! Profile cursor transitions backed by an exact local physical-deletion record.
use super::*;
use phi_core::sync::{prepared::Snapshot, profile_deletion as policy};
use phi_core::wire::commits;

/// Local physical absence can precede the first data response. It keeps an
/// empty, nonpublishable cursor until replay establishes the server association.
pub(in crate::data::sync) fn validate_before_first_pull(db: &Connection) -> Result<(), Error> {
    if read_state(db)?.is_none_or(|s| {
        s.enrollment_token.is_none()
            || s.birthday.is_some()
            || s.marker.is_some()
            || !s.replay_in_progress
            || s.full_replay_complete
    }) {
        return Err(Error::InvalidData);
    }
    let dispositions = profile_deletion::dispositions(db)?;
    let mut q = db.prepare("SELECT kind,identity FROM entity_cursors WHERE kind IN(1,2,6)")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let identity: Vec<u8> = row.get(1)?;
        if row.get::<_, i64>(0)? != 6
            || dispositions
                .get(&identity)
                .is_none_or(|d| !d.completed || d.remote)
        {
            return Err(Error::InvalidData);
        }
        let key = EntityKey {
            kind: projection::Kind::Profile,
            identity,
        };
        let c = read(db, &key)?.ok_or(Error::InvalidData)?;
        if c.server_id.is_some()
            || c.version != 0
            || c.server.is_some()
            || c.reconciled.is_some()
            || c.pending.is_some()
            || c.outbound.is_some()
            || c.local.is_some()
            || c.local_name.is_some()
            || c.held_global.is_some()
            || c.held_local.is_some()
            || c.refused
            || policy_cursor(db, &key)? != policy::Cursor::default()
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

pub(in crate::data) fn local_complete(
    db: &Connection,
    key: &EntityKey,
    now: i64,
) -> Result<(), Error> {
    if key.kind != projection::Kind::Profile {
        return Err(Error::InvalidData);
    }
    db.execute("INSERT OR IGNORE INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(6,?,0,1,0,0,0,0,0,0,0,0,0)",[&key.identity])?;
    db.execute("UPDATE entity_cursors SET local_claim=NULL,baseline_local_name=NULL,pending_inbound=NULL,pending_outbound=NULL WHERE kind=6 AND identity=?",[&key.identity])?;
    reconcile(db, key, now)
}
pub(in crate::data) fn restore(
    db: &Connection,
    remote: &phi_core::ids::ProfileUuid,
    local: &str,
) -> Result<(), Error> {
    db.execute("UPDATE entity_cursors SET local_claim=?,baseline_local_name=coalesce(baseline_local_name,(SELECT coalesce(display_name,'') FROM profiles WHERE local_id=?)) WHERE kind=6 AND identity=?",params![local,local,remote.as_bytes()])?;
    Ok(())
}
pub(in crate::data) fn policy_cursor(
    db: &Connection,
    key: &EntityKey,
) -> Result<policy::Cursor, Error> {
    db.query_row("SELECT server_id,server_version,server_payload IS NOT NULL,pending_inbound IS NOT NULL,pending_outbound IS NOT NULL,deleted_at_ms,purged_at_ms,first_deferred_at_ms,deleted_before_publish,pending_delete,pending_tombstone,delete_rejections,defer_count FROM entity_cursors WHERE kind=6 AND identity=?",[&key.identity],|r|Ok(policy::Cursor{id:r.get(0)?,version:r.get(1)?,server:r.get(2)?,pending_apply:r.get(3)?,pending_projection:r.get(4)?,deleted:r.get(5)?,purged:r.get(6)?,first_deferred:r.get(7)?,deleted_before_publish:r.get::<_,bool>(8)?.then_some(true),pending_delete:r.get(9)?,pending_tombstone:r.get(10)?,delete_rejections:r.get::<_,i64>(11)? as u64,defer_rounds:r.get::<_,i64>(12)? as u64})).map_err(Into::into)
}
pub(in crate::data) fn put_policy(
    db: &Connection,
    key: &EntityKey,
    c: &policy::Cursor,
) -> Result<(), Error> {
    db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,pending_inbound=CASE WHEN ? THEN pending_inbound ELSE NULL END,pending_outbound=CASE WHEN ? THEN pending_outbound ELSE NULL END,deleted_at_ms=?,purged_at_ms=?,first_deferred_at_ms=?,deleted_before_publish=?,pending_delete=?,pending_tombstone=?,delete_rejections=?,defer_count=? WHERE kind=6 AND identity=?",params![c.id,c.version,c.pending_apply,c.pending_projection,c.deleted,c.purged,c.first_deferred,c.deleted_before_publish.unwrap_or(false),c.pending_delete,c.pending_tombstone,i64::try_from(c.delete_rejections).map_err(|_|Error::Exhausted)?,i64::try_from(c.defer_rounds).map_err(|_|Error::Exhausted)?,key.identity])?;
    Ok(())
}
fn reconcile(db: &Connection, key: &EntityKey, now: i64) -> Result<(), Error> {
    let drained = read_state(db)?.is_some_and(|s| s.full_replay_complete && !s.replay_in_progress)
        && !publication::unknown(db, key)?;
    let cursor = policy_cursor(db, key)?;
    if cursor.pending_tombstone {
        let plan = policy::native_result(cursor, policy::NativeResult::Deleted, now)
            .map_err(|_| Error::InvalidData)?;
        return put_policy(db, key, &plan.cursor);
    }
    let p = policy::reconcile_local(cursor, policy::LocalPresence::Absent, drained, now)
        .map_err(|_| Error::InvalidData)?;
    if p.write {
        put_policy(db, key, &p.cursor)?;
    }
    Ok(())
}
pub(super) fn land_live(
    db: &Connection,
    key: &EntityKey,
    incoming: &updates::Entity,
    payload: &[u8],
) -> Result<Option<bool>, Error> {
    let Some(d) = evidence(db, key)? else {
        return Ok(None);
    };
    let Some(mut c) = read(db, key)? else {
        return Ok(None);
    };
    let p = policy_cursor(db, key)?;
    if d.remote && !d.completed {
        // A remote deletion is not local delete intent. Retain newer live bytes
        // until the exact native outcome determines the surviving incarnation.
        return Ok(Some(incoming.version < c.version));
    }
    if c.version > incoming.version {
        return Ok(Some(true));
    }
    if c.version == incoming.version && c.server_id.as_ref().is_some_and(|id| id != &incoming.id) {
        return Ok(Some(false));
    }
    if d.completed
        && p.deleted.is_some()
        && p.deleted_before_publish != Some(true)
        && !p.pending_delete
    {
        if incoming.version <= c.version {
            return Ok(Some(true));
        }
        // Old uncertain requests must settle before the identity is reused.
        if publication::unknown(db, key)? {
            return Ok(Some(false));
        }
        profile_deletion::recreate(
            db,
            key,
            incoming,
            payload,
            c.version,
            p.deleted.ok_or(Error::InvalidData)?,
        )?;
        db.execute(
            "DELETE FROM entity_cursors WHERE kind=6 AND identity=?",
            [&key.identity],
        )?;
        return Ok(None);
    }
    c.server_id = Some(incoming.id.clone());
    c.version = incoming.version;
    c.pending = None;
    put(db, key, &c)?;
    if p.deleted_before_publish == Some(true) {
        db.execute(
            "UPDATE entity_cursors SET pending_delete=1,purged_at_ms=NULL WHERE kind=6 AND identity=?",
            [&key.identity],
        )?;
    } else if d.completed {
        reconcile(db, key, 0)?;
    }
    Ok(Some(true))
}
pub(in crate::data::sync) fn after_pull(
    db: &Connection,
    now: i64,
    drained: bool,
) -> Result<(), Error> {
    for (identity, disposition) in profile_deletion::dispositions(db)? {
        let key = EntityKey {
            kind: projection::Kind::Profile,
            identity,
        };
        if disposition.completed && !publication::held(db, &key)? {
            let c = policy_cursor(db, &key)?;
            let p = policy::reconcile_local(
                c,
                policy::LocalPresence::Absent,
                drained && !publication::unknown(db, &key)?,
                now.max(0),
            )
            .map_err(|_| Error::InvalidData)?;
            if p.write {
                put_policy(db, &key, &p.cursor)?;
            }
        }
    }
    Ok(())
}
pub(super) fn evidence(
    db: &Connection,
    key: &EntityKey,
) -> Result<Option<profile_deletion::Disposition>, Error> {
    if key.kind != projection::Kind::Profile {
        return Ok(None);
    }
    profile_deletion::disposition(db, &key.identity)
}
pub(super) fn snapshot(db: &Connection, key: &EntityKey) -> Result<Option<Snapshot>, Error> {
    let Some(r) = evidence(db, key)?.filter(|r| r.completed) else {
        return Ok(None);
    };
    let c = policy_cursor(db, key)?;
    if !c.pending_delete
        || c.pending_tombstone
        || (c.deleted.is_some() && c.deleted_before_publish != Some(true))
        || c.purged.is_some()
        || c.id.is_none()
        || c.version == 0
    {
        return Ok(None);
    }
    Ok(Some(Snapshot {
        key: key.clone(),
        local_claim: None,
        projection: None,
        local_revision: r.revision,
        base_server_id: c.id,
        base_server_version: c.version,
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
    let c = policy_cursor(db, &s.key)?;
    if c.version > server.version {
        return Ok(());
    }
    if c.version == server.version && c.id.as_ref().is_some_and(|id| id != &server.id) {
        return Err(Error::RecoveryRequired);
    }
    if evidence(db, &s.key)?.is_none_or(|r| !r.completed) {
        return Err(Error::InvalidData);
    }
    let c = policy::delete_commit(
        c,
        policy::DeleteCommit::Accepted {
            id: server.id.clone(),
            version: server.version,
        },
        now,
    )
    .map_err(|_| Error::InvalidData)?;
    put_policy(db, &s.key, &c)
}
pub(super) fn invalid(db: &Connection, s: &Snapshot, now: i64) -> Result<(), Error> {
    let c = policy_cursor(db, &s.key)?;
    if !c.pending_delete || c.version > s.base_server_version {
        return Ok(());
    }
    if evidence(db, &s.key)?.is_none_or(|r| !r.completed) {
        return Err(Error::InvalidData);
    }
    let c = policy::delete_commit(c, policy::DeleteCommit::Invalid, now)
        .map_err(|_| Error::InvalidData)?;
    put_policy(db, &s.key, &c)
}
pub(super) fn validate(
    db: &Connection,
    key: &EntityKey,
    c: &Cursor,
    disposition: Option<&profile_deletion::Disposition>,
) -> Result<bool, Error> {
    let Some(r) = disposition else {
        return Ok(false);
    };
    let p = policy_cursor(db, key)?;
    policy::reconcile_local(p.clone(), policy::LocalPresence::Unknown, false, 0)
        .map_err(|_| Error::InvalidData)?;
    retention::validate(c, &p)?;
    if r.completed {
        if c.local.is_some()
            || c.local_name.is_some()
            || c.pending.is_some()
            || c.outbound.is_some()
            || p.delete_rejections > 3
            || p.first_deferred.is_some()
            || p.defer_rounds != 0
            || p.pending_tombstone
            || (p.deleted_before_publish == Some(true) && p.deleted.is_none())
            || (p.version > 0 && !p.pending_delete && p.deleted.is_none())
            || (p.deleted.is_some() && p.pending_delete && p.deleted_before_publish != Some(true))
        {
            return Err(Error::InvalidData);
        }
    } else if c.local.as_deref().is_some_and(|id| id != r.local)
        || p.pending_delete
        || p.deleted.is_some()
        || p.purged.is_some()
        || (p.pending_tombstone && !tombstones::has_history(db, key, p.version)?)
        || p.delete_rejections != 0
    {
        return Err(Error::InvalidData);
    }
    Ok(true)
}

/// A retained zero-version create may execute after a peer's tombstone. Its
/// exact late ACK learns a new live server version, so the original physical
/// deletion must publish a tombstone for that version before it is settled.
pub(super) fn late_initial_ack(
    db: &Connection,
    snapshot: &Snapshot,
    server: &commits::ServerIdentity,
) -> Result<(), Error> {
    if snapshot.base_server_version != 0 {
        return Ok(());
    }
    let Some(d) = evidence(db, &snapshot.key)?.filter(|d| d.completed) else {
        return Ok(());
    };
    let c = policy_cursor(db, &snapshot.key)?;
    if server.version > c.version
        && c.deleted.is_some()
        && snapshot.local_claim.as_deref() == Some(d.local.as_str())
        && snapshot.local_revision < d.revision
    {
        db.execute("UPDATE entity_cursors SET pending_delete=1,pending_tombstone=0,deleted_at_ms=NULL,deleted_before_publish=0,delete_rejections=0,first_deferred_at_ms=NULL,defer_count=0 WHERE kind=6 AND identity=?",[&snapshot.key.identity])?;
    }
    Ok(())
}

/// A settled physical deletion may have held a newer live projection while an
/// old request was uncertain. Retry its retained ciphertext after that exact
/// request settles, even when the decoder/key and server marker do not change.
pub(in crate::data::sync) fn retry_tags(
    db: &Connection,
) -> Result<std::collections::BTreeSet<String>, Error> {
    let mut tags = profile_deletion::remote::retry_tags(db)?;
    for (identity, d) in profile_deletion::dispositions(db)? {
        if !d.completed {
            continue;
        }
        let key = EntityKey {
            kind: projection::Kind::Profile,
            identity,
        };
        let c = policy_cursor(db, &key)?;
        if c.deleted.is_some()
            && c.deleted_before_publish != Some(true)
            && !c.pending_delete
            && !publication::unknown(db, &key)?
        {
            tags.insert(key.tag().map_err(|_| Error::InvalidData)?);
        }
    }
    Ok(tags)
}
