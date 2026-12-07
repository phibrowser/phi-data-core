//! Space delete-wins staging. Raw tombstones survive cursor deferral and marker
//! advancement; a staged cursor never proves that native windows were moved.
use super::*;
use phi_core::sync::space_deletion as policy;
use std::collections::BTreeMap;

pub(in crate::data) fn blocked(db: &Connection, key: &EntityKey) -> Result<bool, Error> {
    if key.kind != projection::Kind::Space {
        return Ok(false);
    }
    db.query_row("SELECT pending_tombstone<>0 OR pending_delete<>0 OR hidden<>0 OR deleted_at_ms IS NOT NULL OR purged_at_ms IS NOT NULL FROM entity_cursors WHERE kind=2 AND identity=?",[&key.identity],|r|r.get(0)).optional().map(|v|v.unwrap_or(false)).map_err(Into::into)
}
pub(in crate::data::sync) fn blocked_tags(db: &Connection) -> Result<BTreeSet<String>, Error> {
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=2 AND (pending_tombstone<>0 OR pending_delete<>0 OR hidden<>0 OR deleted_at_ms IS NOT NULL OR purged_at_ms IS NOT NULL)")?;
    q.query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|id| {
            EntityKey {
                kind: projection::Kind::Space,
                identity: id?,
            }
            .tag()
            .map_err(|_| Error::InvalidData)
        })
        .collect()
}
pub(in crate::data) fn attachment(
    db: &Connection,
    identity: &[u8],
) -> Result<Option<String>, Error> {
    // The native mapping manager resolves the reserved identity even when no
    // physical Space row exists. Its deletion domain includes Profile root aliases.
    if identity == b"default-space" {
        return Ok(Some("default-space".into()));
    }
    spaces::local_id(db, identity)
}
fn policy_cursor(db: &Connection, key: &EntityKey, c: &Cursor) -> Result<policy::Cursor, Error> {
    let (pending_tombstone,hidden,deleted,purged,pending_delete,rejections):(bool,bool,Option<i64>,Option<i64>,bool,i64)=db.query_row("SELECT pending_tombstone,hidden,deleted_at_ms,purged_at_ms,pending_delete,delete_rejections FROM entity_cursors WHERE kind=2 AND identity=?",[&key.identity],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
    Ok(policy::Cursor {
        id: c.server_id.clone(),
        version: c.version,
        server: c.server.clone(),
        reconciled: c.reconciled.clone(),
        pending_apply: c.pending.clone(),
        pending_projection: c.outbound.clone(),
        held_global: c
            .held_global
            .as_ref()
            .map(|v| String::from_utf8(v.clone()).map_err(|_| Error::InvalidData))
            .transpose()?,
        held_local: c.held_local.clone(),
        pending_tombstone,
        hidden,
        deleted,
        purged,
        refused: c.refused.then_some(0),
        pending_delete,
        delete_rejections: u64::try_from(rejections).map_err(|_| Error::InvalidData)?,
    })
}
pub(super) fn put_policy(
    db: &Connection,
    key: &EntityKey,
    c: &mut Cursor,
    p: policy::Cursor,
) -> Result<(), Error> {
    c.server_id = p.id;
    c.version = p.version;
    c.server = p.server;
    c.reconciled = p.reconciled;
    c.pending = p.pending_apply;
    c.outbound = p.pending_projection;
    c.held_global = p.held_global.map(String::into_bytes);
    c.held_local = p.held_local;
    c.refused = p.refused.is_some();
    put(db, key, c)?;
    db.execute("UPDATE entity_cursors SET pending_tombstone=?,hidden=?,deleted_at_ms=?,purged_at_ms=?,pending_delete=?,delete_rejections=? WHERE kind=2 AND identity=?",params![p.pending_tombstone,p.hidden,p.deleted,p.purged,p.pending_delete,i64::try_from(p.delete_rejections).map_err(|_|Error::InvalidData)?,key.identity])?;
    Ok(())
}
/// Includes quarantined history, which validates saved state but cannot grant a
/// new native decision. Dispatch additionally requires unheld current evidence.
pub(super) fn proof(
    db: &Connection,
    key: &EntityKey,
    c: &Cursor,
    pending: bool,
) -> Result<bool, Error> {
    let receipt = super::super::journal::has_live_association_receipt(
        db,
        key,
        c.server_id.as_deref(),
        c.version,
        c.server.as_deref(),
    )?;
    let tag = key.tag().map_err(|_| Error::InvalidData)?;
    let mut q=db.prepare("SELECT envelope FROM unreadable_arrivals WHERE tag_hash=? AND ((reason=5 AND disposition IN (2,7)) OR (reason=4 AND disposition IN (2,8))) ORDER BY server_version DESC")?;
    for raw in q.query_map([tag], |r| r.get::<_, Vec<u8>>(0))? {
        for e in super::super::arrivals::decode(&raw?)? {
            if e.deleted
                && (receipt
                    || if pending {
                        e.version >= c.version
                    } else {
                        e.version == c.version && c.server_id.as_deref() == Some(e.id.as_str())
                    })
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
pub(super) fn validate(db: &Connection, key: &EntityKey, c: &Cursor) -> Result<bool, Error> {
    if key.kind != projection::Kind::Space {
        return Ok(false);
    }
    let p = policy_cursor(db, key, c)?;
    if !p.pending_tombstone && !p.hidden && p.deleted.is_none() && p.purged.is_none() {
        return Ok(false);
    }
    if let Some(purged) = p.purged {
        let deleted = p.deleted.ok_or(Error::InvalidData)?;
        if deleted < 0
            || purged.saturating_sub(deleted) <= policy::RETENTION_MS
            || !p.hidden
            || p.pending_tombstone
            || c.refused
            || c.pending.is_some()
            || c.outbound.is_some()
            || c.server.is_some()
            || c.reconciled.is_some()
            || c.local.is_some()
            || c.held_global.is_some()
            || c.held_local.is_some()
            || !(proof(db, key, c, false)?
                || space_deletion::purged_association(
                    db,
                    key,
                    c.server_id.as_deref(),
                    c.version,
                    purged,
                )?)
            || db.query_row(
                "SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=?)",
                [&key.identity],
                |r| r.get::<_, bool>(0),
            )?
            || (key.identity == b"default-space" && !space_deletion::purged(db, key, purged)?)
        {
            return Err(Error::InvalidData);
        }
        return Ok(true);
    }
    let attachment = attachment(db, &key.identity)?;
    let visibility: Option<i64> = attachment
        .as_ref()
        .map(|local| {
            db.query_row(
                "SELECT visibility FROM spaces WHERE local_id=?",
                [local],
                |r| r.get(0),
            )
            .optional()
        })
        .transpose()?
        .flatten();
    if visibility.is_some_and(|v| v != i64::from(p.hidden)) {
        return Err(Error::InvalidData);
    }
    if (p.hidden!=p.deleted.is_some()) || p.deleted.is_some_and(|v|v<0)
        || p.pending_tombstone==p.hidden || c.pending.is_some()
        || c.local!=attachment || !proof(db,key,c,p.pending_tombstone)?
        || (p.pending_tombstone && attachment.is_none())
        // A mapped hidden cursor requires the exact terminal window receipt.
        || (p.hidden && ((attachment.is_some() && !space_deletion::hidden(db,key,p.deleted.ok_or(Error::InvalidData)?)?) || c.outbound.is_some() || c.held_global.is_some() || c.held_local.is_some()))
    {
        return Err(Error::InvalidData);
    }
    Ok(true)
}
pub(in crate::data::sync) fn apply(db: &Connection, now: i64) -> Result<(), Error> {
    let mut keys = BTreeMap::new();
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=2 UNION SELECT global_uuid FROM space_mappings UNION SELECT CAST('default-space' AS BLOB)")?;
    for id in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = EntityKey {
            kind: projection::Kind::Space,
            identity: id?,
        };
        if keys
            .insert(key.tag().map_err(|_| Error::InvalidData)?, key)
            .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    let mut q=db.prepare("SELECT a.birthday,a.tag_hash,a.server_id,a.server_version FROM unreadable_arrivals a JOIN unmatched_tombstones t ON t.birthday=a.birthday AND t.tag_hash=a.tag_hash AND t.server_version=a.server_version AND t.server_id=a.server_id WHERE a.reason=5 AND a.disposition=3 ORDER BY a.tag_hash")?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (birthday, tag, id, version) in rows {
        let Some(key) = keys.get(&tag) else { continue };
        let local = attachment(db, &key.identity)?;
        let mut c = read(db, key)?.unwrap_or(Cursor {
            server_id: None,
            version: 0,
            server: None,
            reconciled: None,
            pending: None,
            outbound: None,
            local: local.clone(),
            local_name: None,
            held_global: None,
            held_local: None,
            refused: false,
        });
        if c.version == version && c.server_id.as_ref().is_some_and(|old| old != &id) {
            continue;
        }
        if read(db, key)?.is_none() {
            put(db, key, &c)?;
        }
        let before = policy_cursor(db, key, &c)?;
        // Import/window observation belongs to the next host-effect owner. The
        // mapped path parks without starting the native work or harvesting ID.
        let completed = local_space_deletion::evidence(db, key)?.is_some_and(|d| d.completed);
        let native = if local.is_some() && !completed {
            policy::Local::Unobserved
        } else {
            policy::Local::Unmapped
        };
        let mut plan = policy::tombstone(before, &policy::Tombstone { id, version }, native, now)
            .map_err(|_| Error::InvalidData)?;
        if plan.action == policy::Action::Ignore {
            continue;
        }
        // A pending delete suppresses earlier inbound live materialization. It
        // retains the current local baseline and outbound stamps until settled.
        if plan.action == policy::Action::Defer {
            plan.cursor.pending_apply = None;
        }
        c.local = if plan.cursor.purged.is_some() || completed {
            None
        } else {
            local
        };
        put_policy(db, key, &mut c, plan.cursor)?;
        db.execute("UPDATE unreadable_arrivals SET disposition=7 WHERE birthday=? AND tag_hash=? AND server_version=? AND disposition=3",params![birthday,tag,version])?;
        db.execute("DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",params![birthday,tag,version])?;
        db.execute(
            "UPDATE kind_sync_state SET had_records=1,replayed_for_empty=0 WHERE kind=2",
            [],
        )?;
    }
    // Replayed older deletions must not recreate unresolved routing work after
    // their newer tombstone has already been matched. This also retains a proof
    // chain when an already hidden identity receives another tombstone.
    for (tag, key) in keys {
        if !blocked(db, &key)? {
            continue;
        }
        let version: Option<i64> = db.query_row("SELECT max(server_version) FROM unreadable_arrivals WHERE tag_hash=? AND reason=5 AND disposition=7",[&tag],|r|r.get(0))?;
        if let Some(version) = version {
            // Rows that this proof chain resolved already are not written
            // again: an equal rewrite on every page named four families in
            // every round (finding 3 of the replica witnesses, 2026-11-23).
            db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE tag_hash=? AND server_version<? AND (disposition<>2 OR resolved_by_version IS NOT ?1)",params![version,tag,version])?;
            db.execute(
                "DELETE FROM unmatched_tombstones WHERE tag_hash=? AND server_version<=?",
                params![tag, version],
            )?;
        }
    }
    Ok(())
}

pub(in crate::data) fn current(db: &Connection, key: &EntityKey) -> Result<policy::Cursor, Error> {
    policy_cursor(db, key, &read(db, key)?.ok_or(Error::InvalidData)?)
}
/// Retained raw deletion is separate from the deferred cursor association.
/// Quarantined evidence may settle an existing exact request, never dispatch one.
pub(in crate::data) fn source(
    db: &Connection,
    key: &EntityKey,
    receipt: bool,
) -> Result<(String, Vec<u8>), Error> {
    let c = current(db, key)?;
    let association_receipt = super::super::journal::has_live_association_receipt(
        db,
        key,
        c.id.as_deref(),
        c.version,
        c.server.as_deref(),
    )?;
    if !c.pending_tombstone || c.hidden || c.deleted.is_some() {
        return Err(Error::RecoveryRequired);
    }
    let tag = key.tag().map_err(|_| Error::InvalidData)?;
    if !receipt && db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND disposition IN (0,8)) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?)",params![tag,tag],|r|r.get::<_,bool>(0))? {return Err(Error::RecoveryRequired)}
    let mut q=db.prepare("SELECT birthday,envelope FROM unreadable_arrivals WHERE tag_hash=? AND reason=5 AND disposition IN (2,7) ORDER BY server_version DESC")?;
    for row in q.query_map([tag], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
    })? {
        let (birthday, body) = row?;
        for e in super::super::arrivals::decode(&body)? {
            if e.deleted && (e.version >= c.version || association_receipt) {
                return Ok((birthday, e.raw));
            }
        }
    }
    Err(Error::RecoveryRequired)
}
pub(in crate::data) fn finish_hide(
    db: &Connection,
    key: &EntityKey,
    raw: &[u8],
    wall: i64,
) -> Result<(), Error> {
    let e = updates::decode_entity(raw).map_err(|_| Error::InvalidData)?;
    let mut c = read(db, key)?.ok_or(Error::InvalidData)?;
    let result = policy::finish_hide(
        policy_cursor(db, key, &c)?,
        &policy::Tombstone {
            id: if c.version > e.version {
                c.server_id.clone().ok_or(Error::InvalidData)?
            } else {
                e.id
            },
            version: c.version.max(e.version),
        },
        policy::HideResult::Hidden,
        wall,
    )
    .map_err(|_| Error::InvalidData)?;
    if result.action != policy::Action::Finalize {
        return Err(Error::RecoveryRequired);
    }
    put_policy(db, key, &mut c, result.cursor)
}

pub(in crate::data) fn put_current(
    db: &Connection,
    key: &EntityKey,
    p: policy::Cursor,
) -> Result<(), Error> {
    let mut c = read(db, key)?.ok_or(Error::InvalidData)?;
    put_policy(db, key, &mut c, p)
}
