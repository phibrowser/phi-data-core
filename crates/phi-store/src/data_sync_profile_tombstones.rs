//! Typed Profile tombstone landing. A matched tombstone is durable decision
//! work, never proof that an existing native Profile was physically removed.
use super::*;
use phi_core::sync::profile_deletion as policy;

pub(super) fn blocked(db: &Connection, key: &EntityKey) -> Result<bool, Error> {
    if key.kind != projection::Kind::Profile {
        return Ok(false);
    }
    db.query_row("SELECT pending_tombstone<>0 OR deleted_at_ms IS NOT NULL OR purged_at_ms IS NOT NULL FROM entity_cursors WHERE kind=6 AND identity=?",[&key.identity],|r|r.get(0)).optional().map(|v|v.unwrap_or(false)).map_err(Into::into)
}
/// Valid retained decision history, including a subsequently quarantined
/// contradiction. Callers must additionally reject held arrivals for dispatch.
pub(super) fn has_exact(db: &Connection, key: &EntityKey) -> Result<bool, Error> {
    if key.kind != projection::Kind::Profile {
        return Ok(false);
    }
    let tag = key.tag().map_err(|_| Error::InvalidData)?;
    let proof:Option<(String,Vec<u8>)>=db.query_row("SELECT c.server_id,a.envelope FROM entity_cursors c JOIN unreadable_arrivals a ON a.server_version=c.server_version WHERE c.kind=6 AND c.identity=? AND a.tag_hash=? AND ((a.reason=5 AND a.disposition IN (2,4,7)) OR (a.reason=4 AND a.disposition IN (2,4,8)))",params![key.identity,tag],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let Some((id, raw)) = proof else {
        return Ok(false);
    };
    Ok(super::super::arrivals::decode(&raw)?
        .iter()
        .any(|e| e.deleted && e.id == id))
}
pub(super) fn has_history(db: &Connection, key: &EntityKey, version: i64) -> Result<bool, Error> {
    let tag = key.tag().map_err(|_| Error::InvalidData)?;
    let mut q=db.prepare("SELECT envelope FROM unreadable_arrivals WHERE tag_hash=? AND ((reason=5 AND disposition IN (2,4,7)) OR (reason=4 AND disposition IN (2,4,8))) AND server_version<=?")?;
    for row in q.query_map(params![tag, version], |r| r.get::<_, Vec<u8>>(0))? {
        if super::super::arrivals::decode(&row?)?
            .iter()
            .any(|e| e.deleted)
        {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(in crate::data::sync) fn apply(db: &Connection, now: i64) -> Result<(), Error> {
    let mut keys = std::collections::BTreeMap::new();
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=6 UNION SELECT global_uuid FROM profile_mappings")?;
    for id in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = EntityKey {
            kind: projection::Kind::Profile,
            identity: id?,
        };
        if keys
            .insert(key.tag().map_err(|_| Error::InvalidData)?, key)
            .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    let mut q=db.prepare("SELECT a.birthday,a.tag_hash,a.server_id,a.server_version,a.disposition FROM unreadable_arrivals a JOIN unmatched_tombstones t ON t.birthday=a.birthday AND t.tag_hash=a.tag_hash AND t.server_version=a.server_version AND t.server_id=a.server_id WHERE a.reason=5 AND a.disposition IN (3,7) ORDER BY a.tag_hash")?;
    let rows = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let intents = profile_deletion::dispositions(db)?;
    for (birthday, tag, id, version, disposition) in rows {
        if disposition == 7 {
            db.execute("DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",params![birthday,tag,version])?;
            continue;
        }
        let Some(key) = keys.get(&tag) else { continue };
        let disposition = intents.get(&key.identity);
        let mapped: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?)",
            [&key.identity],
            |r| r.get(0),
        )?;
        if read(db, key)?.is_none() {
            let local = local(db, key)?;
            put(
                db,
                key,
                &Cursor {
                    server_id: None,
                    version: 0,
                    server: None,
                    reconciled: None,
                    pending: None,
                    outbound: None,
                    local: local.as_ref().map(|(id, _)| id.clone()),
                    local_name: local.map(|(_, name)| name),
                    held_global: None,
                    held_local: None,
                    refused: false,
                },
            )?;
        }
        let mut cursor = deletion::policy_cursor(db, key)?;
        if cursor.version == version && cursor.id.as_ref().is_some_and(|old| old != &id) {
            continue;
        }
        if cursor.version > version {
            // A newer committed live association is sufficient to ignore it;
            // retained arrival validation checks the corresponding raw/receipt.
            continue;
        }
        if let Some(d) = disposition {
            let plan = policy::tombstone(
                cursor,
                &id,
                version,
                policy::Local::Unmapped,
                if d.completed {
                    policy::LocalIntent::Completed
                } else {
                    policy::LocalIntent::InFlight
                },
                now,
            )
            .map_err(|_| Error::InvalidData)?;
            cursor = plan.cursor;
        } else if !mapped {
            cursor = policy::tombstone(
                cursor,
                &id,
                version,
                policy::Local::Unmapped,
                policy::LocalIntent::None,
                now,
            )
            .map_err(|_| Error::InvalidData)?
            .cursor;
        } else {
            // Blocker evaluation needs a fresh native observation. Parking is
            // neither a refusal nor a temporary-blocker clock observation.
            cursor.id = Some(id.clone());
            cursor.version = cursor.version.max(version);
            cursor.pending_apply = false;
            cursor.pending_tombstone = true;
        }
        deletion::put_policy(db, key, &cursor)?;
        db.execute("UPDATE unreadable_arrivals SET disposition=7 WHERE birthday=? AND tag_hash=? AND server_version=? AND disposition=3",params![birthday,tag,version])?;
        db.execute("DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",params![birthday,tag,version])?;
        db.execute(
            "UPDATE kind_sync_state SET had_records=1,replayed_for_empty=0 WHERE kind=6",
            [],
        )?;
    }
    Ok(())
}
pub(super) fn land_live(
    db: &Connection,
    key: &EntityKey,
    incoming: &updates::Entity,
) -> Result<Option<bool>, Error> {
    if !blocked(db, key)? {
        return Ok(None);
    }
    let cursor = deletion::policy_cursor(db, key)?;
    let plan = policy::live(cursor, &incoming.id, incoming.version, false)
        .map_err(|_| Error::InvalidData)?;
    match plan.action {
        policy::LiveAction::Ignore => Ok(Some(true)),
        policy::LiveAction::LocalDeletion => Err(Error::InvalidData), // Requires exact local-intent owner.
        policy::LiveAction::Merge => {
            deletion::put_policy(db, key, &plan.cursor)?;
            Ok(None)
        }
        policy::LiveAction::NewIncarnation => {
            // With no previous physical mapping there is no native identity to
            // retire. Mapped incarnation replacement stays with its own owner.
            let mapped: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?)",
                [&key.identity],
                |r| r.get(0),
            )?;
            if mapped {
                return Ok(Some(false));
            }
            db.execute(
                "DELETE FROM entity_cursors WHERE kind=6 AND identity=?",
                [&key.identity],
            )?;
            Ok(None)
        }
    }
}
pub(super) fn validate(
    db: &Connection,
    key: &EntityKey,
    c: &Cursor,
    local_deleting: bool,
) -> Result<bool, Error> {
    if key.kind != projection::Kind::Profile || local_deleting {
        return Ok(false);
    }
    let p = deletion::policy_cursor(db, key)?;
    policy::reconcile_local(p.clone(), policy::LocalPresence::Unknown, false, 0)
        .map_err(|_| Error::InvalidData)?;
    retention::validate(c, &p)?;
    if !p.pending_tombstone && p.deleted.is_none() {
        return Ok(false);
    }
    let mapped: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?)",
        [&key.identity],
        |r| r.get(0),
    )?;
    let attachment = local(db, key)?;
    if (p.pending_tombstone && c.local.as_deref() != attachment.as_ref().map(|(id, _)| id.as_str()))
        || !has_exact(db, key)?
        || p.pending_delete
        || p.delete_rejections != 0
        || p.deleted_before_publish == Some(true)
        || c.pending.is_some()
        || (p.pending_tombstone && (p.deleted.is_some() || !mapped))
        || (p.deleted.is_some()
            && (mapped || c.local.is_some() || c.local_name.is_some() || c.outbound.is_some()))
    {
        return Err(Error::InvalidData);
    }
    Ok(true)
}

pub(in crate::data::sync) fn reconcile_deleted_versions(db: &Connection) -> Result<(), Error> {
    let mut q=db.prepare("SELECT identity,server_version FROM entity_cursors WHERE kind=6 AND (pending_tombstone=1 OR deleted_at_ms IS NOT NULL) AND server_version>0")?;
    let rows = q
        .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for (identity, version) in rows {
        let key = EntityKey {
            kind: projection::Kind::Profile,
            identity,
        };
        if !has_exact(db, &key)?
            && !super::super::journal::has_accepted_tombstone_version(db, &key, version)?
        {
            continue;
        }
        let tag = key.tag().map_err(|_| Error::InvalidData)?;
        db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE tag_hash=? AND server_version<?",params![version,tag,version])?;
        db.execute(
            "DELETE FROM unmatched_tombstones WHERE tag_hash=? AND server_version<?",
            params![tag, version],
        )?;
    }
    Ok(())
}

/// A validated live ACK is newer live evidence too. It can overtake a staged
/// remote tombstone, but cannot revive a physically deleted local incarnation.
pub(super) fn live_receipt(
    db: &Connection,
    snapshot: &phi_core::sync::prepared::Snapshot,
    server: &phi_core::wire::commits::ServerIdentity,
) -> Result<bool, Error> {
    let key = &snapshot.key;
    if !blocked(db, key)? || deletion::evidence(db, key)?.is_some() {
        return Ok(false);
    }
    let old = deletion::policy_cursor(db, key)?;
    if server.version < old.version {
        return Ok(true);
    }
    if server.version == old.version {
        return Err(Error::RecoveryRequired);
    }
    let p = policy::live(old, &server.id, server.version, false).map_err(|_| Error::InvalidData)?;
    match p.action {
        policy::LiveAction::Merge => {
            deletion::put_policy(db, key, &p.cursor)?;
            Ok(false)
        }
        policy::LiveAction::NewIncarnation => {
            if local(db, key)?.is_some() {
                return Err(Error::RecoveryRequired);
            }
            let body = snapshot
                .projection
                .as_ref()
                .ok_or(Error::InvalidData)?
                .clone();
            entity(&body, key)?;
            db.execute(
                "DELETE FROM entity_cursors WHERE kind=6 AND identity=?",
                [&key.identity],
            )?;
            put(
                db,
                key,
                &Cursor {
                    server_id: Some(server.id.clone()),
                    version: server.version,
                    server: Some(body.clone()),
                    reconciled: None,
                    pending: Some(body),
                    outbound: None,
                    local: None,
                    local_name: None,
                    held_global: None,
                    held_local: None,
                    refused: false,
                },
            )?;
            Ok(true)
        }
        _ => Err(Error::InvalidData),
    }
}

/// Current, unquarantined decision source. The caller still needs current round
/// admission and a fresh exact native observation before any physical dispatch.
pub(in crate::data) fn decision_source(
    db: &Connection,
    profile: &phi_core::ids::ProfileUuid,
) -> Result<(String, Vec<u8>, policy::Cursor), Error> {
    let key = EntityKey {
        kind: projection::Kind::Profile,
        identity: profile.as_bytes().to_vec(),
    };
    if publication::held(db, &key)?
        || publication::unknown(db, &key)?
        || profile_deletion::disposition(db, &key.identity)?.is_some()
    {
        return Err(Error::RecoveryRequired);
    }
    let cursor = deletion::policy_cursor(db, &key)?;
    if !cursor.pending_tombstone
        || cursor.pending_delete
        || cursor.deleted.is_some()
        || cursor.purged.is_some()
    {
        return Err(Error::RecoveryRequired);
    }
    let tag = key.tag().map_err(|_| Error::InvalidData)?;
    let value:Option<(String,Vec<u8>)>=db.query_row("SELECT birthday,envelope FROM unreadable_arrivals WHERE tag_hash=? AND server_version=? AND reason=5 AND disposition=7",params![tag,cursor.version],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let (birthday, raw) = value.ok_or(Error::RecoveryRequired)?;
    let mut entries = super::super::arrivals::decode(&raw)?;
    if entries.len() != 1 {
        return Err(Error::RecoveryRequired);
    }
    let incoming = entries.pop().ok_or(Error::InvalidData)?;
    if !incoming.deleted || cursor.id.as_deref() != Some(incoming.id.as_str()) {
        return Err(Error::RecoveryRequired);
    }
    Ok((birthday, incoming.raw, cursor))
}

/// Exact retained source for a dispatched effect's outcome. Quarantine prevents
/// new dispatch, but must not suppress lookup of an already issued request.
pub(in crate::data) fn receipt_source(
    db: &Connection,
    profile: &phi_core::ids::ProfileUuid,
    cursor: &policy::Cursor,
) -> Result<Vec<u8>, Error> {
    let key = EntityKey {
        kind: projection::Kind::Profile,
        identity: profile.as_bytes().to_vec(),
    };
    let tag = key.tag().map_err(|_| Error::InvalidData)?;
    let raw:Vec<u8>=db.query_row("SELECT envelope FROM unreadable_arrivals WHERE tag_hash=? AND server_version=? AND ((reason=5 AND disposition IN (2,4,7)) OR (reason=4 AND disposition IN (2,4,8)))",params![tag,cursor.version],|r|r.get(0))?;
    let incoming = super::super::arrivals::decode(&raw)?
        .into_iter()
        .find(|e| e.deleted && cursor.id.as_deref() == Some(e.id.as_str()))
        .ok_or(Error::InvalidData)?;
    Ok(incoming.raw)
}
