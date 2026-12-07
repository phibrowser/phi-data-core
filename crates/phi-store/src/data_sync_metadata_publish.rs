//! Profile/Space publication projections and receipt transitions. Prepared bytes
//! and transport authority remain owned by the account publication worker.
use super::*;
use phi_core::{ids::BatchId, sync::prepared::Snapshot, wire::commits};

pub(super) fn detached_evidence(
    db: &Connection,
    key: &EntityKey,
    c: &Cursor,
) -> Result<bool, Error> {
    if profile_deletion::remote::protected(db, key)?
        || initial_profiles::validate_initial(db, key, c)?
        || initial_spaces::validate_initial(db, key, c)?
    {
        return Ok(true);
    }
    if let Some(id) = &c.server_id {
        return super::super::journal::has_conflict_evidence(db, key, id, c.version);
    }
    let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=2 AND c.kind=? AND c.identity=?")?;
    let mut rows = q.query(params![key.kind as u8, key.identity])?;
    while let Some(row) = rows.next()? {
        let id: Vec<u8> = row.get(0)?;
        let id = BatchId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
        let j = super::super::journal::read(db, id)?.ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (entry, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
            if entry.snapshot.key == *key
                && matches!(
                    outcome,
                    commits::Outcome::InvalidMessage | commits::Outcome::Conflict { .. }
                )
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
pub(in crate::data::sync) fn unknown(db: &Connection, key: &EntityKey) -> Result<bool, Error> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON b.batch_uuid=c.batch_uuid WHERE b.status=1 AND c.kind=? AND c.identity=?)",params![key.kind as u8,key.identity],|r|r.get(0)).map_err(Into::into)
}

pub(in crate::data::sync) fn held(db: &Connection, key: &EntityKey) -> Result<bool, Error> {
    super::super::arrivals::held_for_key(db, key)
}
pub(in crate::data::sync) fn confirmed(db: &Connection, key: &EntityKey) -> Result<bool, Error> {
    if held(db, key)? {
        return Ok(false);
    }
    db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=? AND identity=? AND server_id IS NOT NULL AND server_version>0 AND server_payload IS NOT NULL AND pending_tombstone=0 AND pending_delete=0 AND deleted_at_ms IS NULL AND hidden=0 AND refused=0 AND purged=0)",params![key.kind as u8,key.identity],|r|r.get(0)).map_err(Into::into)
}

pub(in crate::data::sync) fn snapshot(
    db: &Connection,
    key: &EntityKey,
) -> Result<Option<Snapshot>, Error> {
    if !matches!(
        key.kind,
        projection::Kind::Profile | projection::Kind::Space
    ) {
        return Err(Error::InvalidData);
    }
    let Some(c) = read(db, key)? else {
        return Ok(None);
    };
    if local_space_deletion::evidence(db, key)?.is_some() {
        return local_space_deletion::snapshot(db, key);
    }
    if let Some(d) = deletion::evidence(db, key)? {
        return if d.completed && !held(db, key)? {
            deletion::snapshot(db, key)
        } else {
            Ok(None)
        };
    }
    if tombstones::blocked(db, key)? || space_tombstones::blocked(db, key)? {
        return Ok(None);
    }
    if c.pending.is_some()
        || c.refused
        || held(db, key)?
        || (c.server_id.is_some()
            && c.server.is_none()
            && !profile_deletion::remote::protected(db, key)?)
    {
        return Ok(None);
    }
    let Some(local) = &c.local else {
        return Ok(None);
    };
    if key.kind == projection::Kind::Profile
        && names::unknown_for_local(
            db,
            &LocalProfileId::new(local.clone()).map_err(|_| Error::InvalidData)?,
        )?
    {
        return Ok(None);
    }
    if key.kind == projection::Kind::Space
        && (crate::data::space_content::binding_parked(db, local)?
            || crate::data::space_content::review_pending(db, local)?)
    {
        return Ok(None);
    }
    // A Space of an absent Profile (open point 21) publishes nothing, also an
    // edit that was made before the Profile left: it waits for the Profile.
    if key.kind == projection::Kind::Space
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE s.local_id=? AND p.availability=2)",
            [local],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(None);
    }
    let revision: Option<i64> = if key.kind == projection::Kind::Profile {
        db.query_row(
            "SELECT revision FROM profiles WHERE local_id=? AND availability=0",
            [local],
            |r| r.get(0),
        )
        .optional()?
    } else {
        db.query_row(
            "SELECT revision FROM spaces WHERE local_id=? AND visibility=0",
            [local],
            |r| r.get(0),
        )
        .optional()?
    };
    let Some(revision) = revision else {
        return Ok(None);
    };
    let Some(bytes) = c.outbound.as_ref().or(c.reconciled.as_ref()) else {
        return Ok(None);
    };
    let own = entity(bytes, key)?;
    let own = if key.kind == projection::Kind::Space {
        if c.server.is_none()
            && c.reconciled.is_none()
            && initial_spaces::validate_initial(db, key, &c)?
        {
            let Some(rank) = crate::data::space_content::rank(db, local)? else {
                return Ok(None);
            };
            let Some(projected) = crate::data::space_content::initial_projection(
                db,
                local,
                std::str::from_utf8(&key.identity).map_err(|_| Error::InvalidData)?,
                rank,
            )?
            else {
                return Ok(None);
            };
            projected
        } else {
            crate::data::space_content::project(db, local, &own, false)?
        }
    } else {
        crate::data::profile_content::project(db, local, &own)?
    };
    let remote = c.server.as_deref().map(|b| entity(b, key)).transpose()?;
    let base = c
        .reconciled
        .as_deref()
        .map(|b| entity(b, key))
        .transpose()?;
    let projected = projection::carry_unknown(&own, remote.as_ref(), base.as_ref())
        .map_err(|_| Error::InvalidData)?;
    let encoding = projection::Encoding {
        source: projection::Source::Core,
        version: 1,
    };
    let bytes = projected.encode();
    if let Some(server) = &c.server
        && projection::comparison(
            server,
            key.kind,
            super::super::legacy_baseline::encoding(super::server_provenance(db, key)?)?,
        )
        .map_err(|_| Error::InvalidData)?
            == projection::comparison(&bytes, key.kind, encoding).map_err(|_| Error::InvalidData)?
    {
        return Ok(None);
    }
    let mut dependencies = vec![];
    if let Some(EntityKind::Space(s)) = &projected.kind
        && s.space_uuid != "default-space"
    {
        let id = wire::value(&s.profile_uuid).str();
        if id.is_empty() {
            return Ok(None);
        }
        dependencies.push(EntityKey {
            kind: projection::Kind::Profile,
            identity: id.as_bytes().to_vec(),
        });
    }
    Ok(Some(Snapshot {
        key: key.clone(),
        local_claim: Some(local.clone()),
        projection: Some(bytes),
        local_revision: revision,
        base_server_id: c.server_id,
        base_server_version: c.version,
        scope_generation: None,
        deleted: false,
        dependencies,
    }))
}

pub(in crate::data::sync) fn accepted(
    db: &Connection,
    snapshot: &Snapshot,
    server: &commits::ServerIdentity,
    now: i64,
) -> Result<(), Error> {
    let key = &snapshot.key;
    if snapshot.deleted {
        if key.kind == projection::Kind::Space {
            return local_space_deletion::accepted(db, snapshot, server, now);
        }
        return deletion::accepted(db, snapshot, server, now);
    }
    if !matches!(
        key.kind,
        projection::Kind::Space | projection::Kind::Profile
    ) {
        return Err(Error::InvalidData);
    }
    if tombstones::live_receipt(db, snapshot, server)? {
        return Ok(());
    }
    let bytes = snapshot.projection.as_deref().ok_or(Error::InvalidData)?;
    entity(bytes, key)?;
    let mut c = read(db, key)?.ok_or(Error::InvalidData)?;
    if c.version > server.version {
        return Ok(());
    }
    if c.version == server.version
        && (c.server_id.as_ref().is_some_and(|id| *id != server.id)
            || c.server.as_ref().is_some_and(|body| body != bytes))
    {
        return Err(Error::RecoveryRequired);
    }
    deletion::late_initial_ack(db, snapshot, server)?;
    c.server_id = Some(server.id.clone());
    c.version = server.version;
    c.server = Some(bytes.to_vec());
    let local_content_accepted = c.local == snapshot.local_claim
        && if key.kind == projection::Kind::Space {
            crate::data::space_content::accepted(db, snapshot)?
        } else {
            crate::data::profile_content::accepted(db, snapshot)?
        };
    // Receipt authority covers only the exact sent intent. A later local edit
    // or pending native effect remains separate and must survive this ACK.
    if (local_content_accepted
        || c.outbound.as_deref() == Some(bytes)
        || (space_tombstones::blocked(db, key)? && c.outbound.is_none()))
        && c.local == snapshot.local_claim
    {
        c.reconciled = Some(bytes.to_vec());
        c.outbound = None;
        if key.kind == projection::Kind::Profile {
            c.local_name = super::observed_local_name(db, key, c.local_name.as_deref())?;
        }
    }
    put(db, key, &c)
}

pub(in crate::data::sync) fn invalid(
    db: &Connection,
    snapshot: &Snapshot,
    now: i64,
) -> Result<(), Error> {
    if snapshot.deleted {
        if snapshot.key.kind == projection::Kind::Space {
            return local_space_deletion::invalid(db, snapshot, now);
        }
        return deletion::invalid(db, snapshot, now);
    }
    if tombstones::blocked(db, &snapshot.key)? {
        return Ok(());
    }
    db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0,server_payload=NULL,server_provenance=NULL WHERE kind=? AND identity=? AND server_version<=? AND server_id IS ?",params![snapshot.key.kind as u8,snapshot.key.identity,snapshot.base_server_version,snapshot.base_server_id])?;
    Ok(())
}
pub(in crate::data::sync) fn harvest(
    db: &Connection,
    snapshot: &Snapshot,
    outcome: &commits::Outcome,
) -> Result<(), Error> {
    if local_space_deletion::harvest(db, snapshot, outcome)? {
        return Ok(());
    }
    if tombstones::blocked(db, &snapshot.key)? || space_tombstones::blocked(db, &snapshot.key)? {
        return Ok(());
    }
    let Some((id, version)) = super::super::journal::conflict_pair(snapshot, outcome) else {
        return Ok(());
    };
    let mut c = read(db, &snapshot.key)?.ok_or(Error::InvalidData)?;
    if c.version > version
        || (c.version == version
            && (c.server_id.as_ref().is_some_and(|old| *old != id)
                || (c.server_id.as_ref() == Some(&id) && c.server.is_some())))
    {
        return Ok(());
    }
    c.server_id = Some(id);
    c.version = version;
    c.server = None;
    put(db, &snapshot.key, &c)
}

pub(in crate::data::sync) fn missing_baseline(
    db: &Connection,
    kind: projection::Kind,
) -> Result<bool, Error> {
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=? AND server_payload IS NULL AND pending_tombstone=0 AND pending_delete=0 AND deleted_at_ms IS NULL")?;
    for id in q.query_map([kind as u8], |r| r.get::<_, Vec<u8>>(0))? {
        let key = EntityKey {
            kind,
            identity: id?,
        };
        if !profile_deletion::remote::protected(db, &key)? {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(in crate::data::sync) fn replay_drained(db: &Connection) -> Result<(), Error> {
    let mut q=db.prepare("SELECT kind,identity FROM entity_cursors WHERE kind IN (2,6) AND server_payload IS NULL AND server_id IS NOT NULL AND pending_tombstone=0 AND pending_delete=0 AND deleted_at_ms IS NULL")?;
    let keys = q
        .query_map([], |r| Ok((r.get::<_, u8>(0)?, r.get::<_, Vec<u8>>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for (kind, identity) in keys {
        let key = EntityKey {
            kind: projection::Kind::from_number(kind).map_err(|_| Error::InvalidData)?,
            identity,
        };
        if !held(db, &key)? && !profile_deletion::remote::protected(db, &key)? {
            db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0 WHERE kind=? AND identity=?",params![kind,key.identity])?;
        }
    }
    Ok(())
}
