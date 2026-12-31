//! Profile/Space cursor ownership. External Profile changes and unresolved Space
//! ownership retain typed inbound work; a cursor is not a native-effect receipt.
use super::*;
use phi_core::{
    merge, projection,
    sync::prepared::EntityKey,
    wire::{EntityKind, PhiEntity},
};
#[path = "data_sync_profile_delete.rs"]
pub(in crate::data) mod deletion;
#[path = "data_sync_profile_seed.rs"]
pub mod initial_profiles;
#[path = "data_sync_space_seed.rs"]
pub(in crate::data) mod initial_spaces;
#[path = "data_sync_profile_local_names.rs"]
pub(in crate::data) mod local_names;
#[path = "data_sync_local_space_delete.rs"]
pub(in crate::data) mod local_space_deletion;
#[path = "data_sync_profile_names.rs"]
pub mod names;
#[path = "data_sync_metadata_publish.rs"]
pub(in crate::data::sync) mod publication;
#[path = "data_sync_profile_purge.rs"]
pub mod retention;
#[path = "data_sync_space_purge.rs"]
pub mod space_retention;
#[path = "data_sync_space_tombstones.rs"]
pub(in crate::data) mod space_tombstones;
#[path = "data_sync_spaces.rs"]
pub mod spaces;
#[path = "data_sync_profile_tombstones.rs"]
pub(in crate::data) mod tombstones;

#[derive(Debug)]
pub struct Pending {
    pub key: EntityKey,
    pub server_id: Option<String>,
    pub server_version: i64,
    pub projection: Vec<u8>,
    pub local_claim: Option<String>,
}

struct Cursor {
    server_id: Option<String>,
    version: i64,
    server: Option<Vec<u8>>,
    reconciled: Option<Vec<u8>>,
    pending: Option<Vec<u8>>,
    outbound: Option<Vec<u8>>,
    local: Option<String>,
    local_name: Option<String>,
    held_global: Option<Vec<u8>>,
    held_local: Option<String>,
    refused: bool,
}
fn read(db: &Connection, key: &EntityKey) -> Result<Option<Cursor>, Error> {
    db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload,pending_inbound,local_claim,baseline_local_name,held_global_profile,held_local_profile,refused,pending_outbound FROM entity_cursors WHERE kind=? AND identity=?",params![key.kind as u8,key.identity],|r|Ok(Cursor{server_id:r.get(0)?,version:r.get(1)?,server:r.get(2)?,reconciled:r.get(3)?,pending:r.get(4)?,local:r.get(5)?,local_name:r.get(6)?,held_global:r.get(7)?,held_local:r.get(8)?,refused:r.get(9)?,outbound:r.get(10)?})).optional().map_err(Into::into)
}
fn entity(bytes: &[u8], key: &EntityKey) -> Result<PhiEntity, Error> {
    let value = PhiEntity::decode(bytes).map_err(|_| Error::InvalidData)?;
    if EntityKey::from_payload(bytes).map_err(|_| Error::InvalidData)? != *key
        || projection::validate_known_scalars(&value).is_err()
    {
        return Err(Error::InvalidData);
    }
    Ok(value)
}
fn local(db: &Connection, key: &EntityKey) -> Result<Option<(String, String)>, Error> {
    if key.kind == projection::Kind::Space {
        return Ok(spaces::local_id(db, &key.identity)?.map(|id| (id, String::new())));
    }
    if key.kind != projection::Kind::Profile {
        return Ok(None);
    }
    // An absent Profile (availability 2, open point 21) keeps its mapping and
    // its claimed cursor: it is the same local Profile, frozen until it is
    // listed again. A Profile under deletion (1) resolves through the
    // deletion's own records.
    db.query_row("SELECT p.local_id,coalesce(p.display_name,'') FROM profiles p JOIN profile_mappings m ON m.local_id=p.local_id WHERE m.global_uuid=? AND p.availability IN (0,2)",[&key.identity],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(Into::into)
}
/// A carrier's provenance follows its bytes: a carrier that `c` keeps
/// unchanged keeps its recorded origin (an imported Mac baseline stays 1), and
/// every carrier the core writes anew is Core (3).
fn put(db: &Connection, key: &EntityKey, c: &Cursor) -> Result<(), Error> {
    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,local_claim,pending_inbound,baseline_local_name,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(?,?,?,?,?,?,?,?,1,?,?,?,0,0,0,0,0,0,0,0,0) ON CONFLICT(kind,identity) DO UPDATE SET server_id=excluded.server_id,server_version=excluded.server_version,server_provenance=CASE WHEN excluded.server_payload IS NULL THEN NULL WHEN server_payload IS excluded.server_payload THEN coalesce(server_provenance,3) ELSE 3 END,reconciled_provenance=CASE WHEN excluded.reconciled_payload IS NULL THEN NULL WHEN reconciled_payload IS excluded.reconciled_payload THEN coalesce(reconciled_provenance,3) ELSE 3 END,server_payload=excluded.server_payload,reconciled_payload=excluded.reconciled_payload,local_claim=excluded.local_claim,pending_inbound=excluded.pending_inbound,baseline_local_name=excluded.baseline_local_name",params![key.kind as u8,key.identity,c.server_id,c.version,c.server,c.reconciled,c.server.as_ref().map(|_|3),c.reconciled.as_ref().map(|_|3),c.local,c.pending,c.local_name])?;
    db.execute("UPDATE entity_cursors SET held_global_profile=?,held_local_profile=?,refused=?,pending_outbound=? WHERE kind=? AND identity=?",params![c.held_global,c.held_local,c.refused,c.outbound,key.kind as u8,key.identity])?;
    Ok(())
}
fn server_provenance(db: &Connection, key: &EntityKey) -> Result<Option<i64>, Error> {
    db.query_row(
        "SELECT server_provenance FROM entity_cursors WHERE kind=? AND identity=?",
        params![key.kind as u8, key.identity],
        |r| r.get(0),
    )
    .optional()
    .map(Option::flatten)
    .map_err(Into::into)
}
pub(super) fn land(
    db: &Connection,
    incoming: &updates::Entity,
    bytes: &[u8],
) -> Result<bool, Error> {
    let key = EntityKey::from_payload(bytes).map_err(|_| Error::InvalidData)?;
    if !matches!(
        key.kind,
        projection::Kind::Profile | projection::Kind::Space
    ) || key.tag().map_err(|_| Error::InvalidData)? != incoming.tag
    {
        return Err(Error::InvalidData);
    }
    let Ok(remote) = entity(bytes, &key) else {
        return Ok(false);
    };
    if let Some(applied) = local_space_deletion::land_live(db, &key, incoming, bytes)? {
        return Ok(applied);
    }
    if let Some(applied) = deletion::land_live(db, &key, incoming, bytes)? {
        return Ok(applied);
    }
    if let Some(applied) = tombstones::land_live(db, &key, incoming)? {
        return Ok(applied);
    }
    if space_tombstones::blocked(db, &key)? {
        return Ok(true);
    }
    let previous = read(db, &key)?;
    if let Some(old) = &previous {
        if old.version > incoming.version {
            return Ok(old.server.is_some());
        }
        if old.version == incoming.version
            && let Some(imported) = &old.server
        {
            let same_id = old.server_id.as_deref() == Some(incoming.id.as_str());
            if !same_id || !matches!(server_provenance(db, &key)?, Some(1 | 2)) {
                return Ok(same_id && old.server.as_deref() == Some(bytes));
            }
            // An imported Mac server carrier met again at its own version
            // (a full replay). Equivalent content: the server's own envelope
            // replaces the legacy bytes, so that no field the server holds is
            // lost, and nothing else of the cursor changes (the reconciled
            // baseline and every pending local edit stay as they are). Other
            // content lands as a changed version would, below.
            if super::legacy_baseline::replay_equivalent(
                server_provenance(db, &key)?,
                key.kind,
                imported,
                bytes,
            )? {
                db.execute("UPDATE entity_cursors SET server_payload=?,server_provenance=3 WHERE kind=? AND identity=?",params![bytes,key.kind as u8,key.identity])?;
                return Ok(true);
            }
        }
        if old.version == incoming.version
            && old.server_id.as_ref().is_some_and(|id| id != &incoming.id)
        {
            return Ok(false);
        }
    }
    let mut baseline = None;
    if let Some(previous) = &previous {
        for bytes in [
            previous.reconciled.as_ref(),
            previous.pending.as_ref(),
            previous.outbound.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            let next = entity(bytes, &key)?;
            baseline = Some(match baseline {
                Some(old) => merge::envelope(&old, &next).map_err(|_| Error::InvalidData)?,
                None => next,
            });
        }
    }
    let merged = if let Some(baseline) = baseline {
        merge::envelope(&baseline, &remote).map_err(|_| Error::InvalidData)?
    } else {
        remote.clone()
    };
    let merged = if key.kind == projection::Kind::Space {
        match local(db, &key)? {
            Some((local, _)) => crate::data::space_content::project(db, &local, &merged, true)?,
            None => merged,
        }
    } else if let Some((local, _)) = local(db, &key)? {
        crate::data::profile_content::project(db, &local, &merged)?
    } else {
        merged
    };
    let merged =
        projection::carry_unknown(&merged, Some(&remote), None).map_err(|_| Error::InvalidData)?;
    let bytes_merged = merged.encode();
    let local = local(db, &key)?;
    let presented = previous
        .as_ref()
        .and_then(|c| c.reconciled.as_ref())
        .map(|b| entity(b, &key))
        .transpose()?;
    let no_effect = match (&merged.kind, &local) {
        (Some(EntityKind::Profile(p)), Some((id, name))) => {
            let presented = match presented.as_ref().and_then(|e| e.kind.as_ref()) {
                Some(EntityKind::Profile(baseline)) => wire::value(&baseline.name).str(),
                _ => previous
                    .as_ref()
                    .and_then(|c| c.local_name.as_ref())
                    .unwrap_or(name),
            };
            wire::value(&p.name).str().is_empty()
                || phi_core::text::content_equal(wire::value(&p.name).str(), presented)
                || phi_core::text::content_equal(wire::value(&p.name).str(), name)
                || crate::data::profile_content::matches_intent(db, id, wire::value(&p.name))?
        }
        _ => false,
    };
    let c = Cursor {
        server_id: Some(incoming.id.clone()),
        version: incoming.version,
        server: Some(bytes.to_vec()),
        reconciled: if no_effect {
            Some(bytes_merged.clone())
        } else {
            previous.as_ref().and_then(|c| c.reconciled.clone())
        },
        pending: (!no_effect).then_some(bytes_merged),
        outbound: if no_effect {
            None
        } else {
            previous.as_ref().and_then(|c| c.outbound.clone())
        },
        local: local.as_ref().map(|(id, _)| id.clone()),
        local_name: if no_effect {
            observed_local_name(
                db,
                &key,
                previous.as_ref().and_then(|c| c.local_name.as_deref()),
            )?
        } else {
            previous.as_ref().and_then(|c| c.local_name.clone())
        },
        held_global: previous.as_ref().and_then(|c| c.held_global.clone()),
        held_local: previous.as_ref().and_then(|c| c.held_local.clone()),
        refused: false,
    };
    if no_effect && let Some((id, actual)) = &local {
        let revision = db.query_row(
            "SELECT revision FROM profiles WHERE local_id=?",
            [id],
            |r| r.get(0),
        )?;
        crate::data::profile_content::landed(db, id, &merged, actual, revision)?;
    }
    put(db, &key, &c)?;
    Ok(true)
}

pub(super) fn validate(db: &Connection) -> Result<i64, Error> {
    let mut high = 0;
    let deletions = profile_deletion::dispositions(db)?;
    let mut q=db.prepare("SELECT kind,identity,server_provenance,reconciled_provenance FROM entity_cursors WHERE kind IN (2,6)")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let kind = projection::Kind::from_number(row.get(0)?).map_err(|_| Error::InvalidData)?;
        let key = EntityKey {
            kind,
            identity: row.get(1)?,
        };
        let c = read(db, &key)?.ok_or(Error::InvalidData)?;
        let local_deleting = deletion::validate(
            db,
            &key,
            &c,
            if kind == projection::Kind::Profile {
                deletions.get(&key.identity)
            } else {
                None
            },
        )?;
        let remote_deleting = tombstones::validate(db, &key, &c, local_deleting)?;
        let local_space_deleting = local_space_deletion::validate_cursor(db, &key, &c)?;
        let space_deleting = local_space_deleting || space_tombstones::validate(db, &key, &c)?;
        let deleting = local_deleting || remote_deleting || space_deleting;
        profile_deletion::remote::validate_cursor(db, &key)?;
        if c.server_id.as_ref().is_some_and(String::is_empty)
            || c.version < 0
            || (c.version > 0 && c.server_id.is_none())
            || (c.server.is_some() && (c.version == 0 || c.server_id.is_none()))
            || !super::legacy_baseline::admitted(c.server.is_some(), row.get(2)?)
            || !super::legacy_baseline::admitted(c.reconciled.is_some(), row.get(3)?)
            || (c.pending.is_none()
                && c.reconciled.is_none()
                && !c.refused
                && !deleting
                && !initial_profiles::validate_initial(db, &key, &c)?
                && !initial_spaces::validate_initial(db, &key, &c)?
                && !profile_deletion::remote::protected(db, &key)?)
        {
            return Err(Error::InvalidData);
        }
        if c.server.is_none() && !deleting && !publication::detached_evidence(db, &key, &c)? {
            return Err(Error::InvalidData);
        }
        for bytes in [
            c.server.as_ref(),
            c.reconciled.as_ref(),
            c.pending.as_ref(),
            c.outbound.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            high = high.max(projection::logical_max(&entity(bytes, &key)?).unwrap_or(0));
        }
        let current = local(db, &key)?;
        // v3 staging cursors legitimately predate Space materialization and
        // have no local claim even when an enrollment mapping already exists.
        let staged_space =
            kind == projection::Kind::Space && c.pending.is_some() && c.local.is_none();
        if (!deleting
            && !staged_space
            && c.local.as_deref() != current.as_ref().map(|(id, _)| id.as_str()))
            || (kind == projection::Kind::Space && c.local_name.is_some())
        {
            return Err(Error::InvalidData);
        }
        if kind == projection::Kind::Profile
            && !deleting
            && c.pending.is_none()
            && c.outbound.is_none()
            && c.local_name != observed_local_name(db, &key, c.local_name.as_deref())?
        {
            return Err(Error::InvalidData);
        }
        if kind == projection::Kind::Space {
            if !space_deleting {
                spaces::validate_cursor(db, &key, &c)?;
            }
        } else if c.held_global.is_some() || c.held_local.is_some() || c.refused {
            return Err(Error::InvalidData);
        }
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind IN (2,6) AND (owner_uuid IS NOT NULL OR pending_owner_uuid IS NOT NULL OR pending_partner_lineage IS NOT NULL OR (kind=6 AND delete_decided_at IS NOT NULL) OR rekey_rejections<>0 OR (kind=6 AND hidden<>0) OR purged<>0 OR converged_local_name IS NOT NULL OR (kind=2 AND (defer_count<>0 OR first_deferred_at_ms IS NOT NULL))))",[],|r|r.get::<_,bool>(0))? {return Err(Error::UnsupportedState);}
    local_space_deletion::validate_flags(db)?;
    high = high.max(db.query_row(
        "SELECT coalesce(max(delete_decided_at),0) FROM entity_cursors WHERE kind=2",
        [],
        |r| r.get::<_, i64>(0),
    )?);
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=6 AND (pending_delete<>0 OR delete_rejections<>0 OR deleted_at_ms IS NOT NULL OR deleted_before_publish<>0)")?;
    for row in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let identity = row?;
        if !deletions.contains_key(&identity)
            && !tombstones::has_exact(
                db,
                &EntityKey {
                    kind: projection::Kind::Profile,
                    identity,
                },
            )?
        {
            return Err(Error::UnsupportedState);
        }
    }
    Ok(high)
}

/// Mapping completion changes attachments, never server identity or retained
/// field intent. A proved creation suffix can satisfy the account's base name.
pub(in crate::data::sync) fn attach_profile(
    db: &Connection,
    key: &EntityKey,
    local_id: &LocalProfileId,
    previous: Option<&phi_core::ids::ProfileUuid>,
    created_base: Option<&str>,
) -> Result<(), Error> {
    if key.kind != projection::Kind::Profile {
        return Err(Error::InvalidData);
    }
    if let Some(previous) = previous {
        if previous.as_bytes() == key.identity {
            return Err(Error::InvalidData);
        }
        detach_profile(db, local_id, previous)?;
    }
    attach_profile_cursor(db, key, local_id, created_base)
}
pub(in crate::data::sync) fn detach_profile(
    db: &Connection,
    local_id: &LocalProfileId,
    previous: &phi_core::ids::ProfileUuid,
) -> Result<(), Error> {
    let old = EntityKey {
        kind: projection::Kind::Profile,
        identity: previous.as_bytes().to_vec(),
    };
    if let Some(mut c) = read(db, &old)? {
        if publication::unknown(db, &old)? {
            return Err(Error::RecoveryRequired);
        }
        if c.local.as_deref().is_some_and(|id| id != local_id.as_str()) {
            return Err(Error::InvalidData);
        }
        if c.server.is_none()
            && c.server_id.is_none()
            && c.reconciled.is_none()
            && c.pending.is_none()
        {
            // No accepted account projection or dispatched uncertain request
            // owns this initial projection. The local metadata remains intact.
            db.execute(
                "DELETE FROM entity_cursors WHERE kind=6 AND identity=?",
                [&old.identity],
            )?;
            spaces::hold_profile_binding(db, previous, local_id)?;
            return Ok(());
        }
        c.local = None;
        c.local_name = None;
        put(db, &old, &c)?;
    }
    spaces::hold_profile_binding(db, previous, local_id)?;
    Ok(())
}
fn observed_local_name(
    db: &Connection,
    key: &EntityKey,
    observed: Option<&str>,
) -> Result<Option<String>, Error> {
    let Some((local, fallback)) = local(db, key)? else {
        return Ok(None);
    };
    let name: Option<String> = db.query_row(
        "SELECT display_name FROM profiles WHERE local_id=?",
        [local],
        |r| r.get(0),
    )?;
    Ok(Some(
        name.or_else(|| observed.map(str::to_owned))
            .unwrap_or(fallback),
    ))
}
fn attach_profile_cursor(
    db: &Connection,
    key: &EntityKey,
    local_id: &LocalProfileId,
    created_base: Option<&str>,
) -> Result<(), Error> {
    let mut c = read(db, key)?.ok_or(Error::InvalidData)?;
    let (current, name) = local(db, key)?.ok_or(Error::InvalidData)?;
    if current != local_id.as_str() {
        return Err(Error::InvalidData);
    }
    let desired = c
        .pending
        .as_ref()
        .or(c.outbound.as_ref())
        .or(c.reconciled.as_ref())
        .or(c.server.as_ref())
        .ok_or(Error::InvalidData)?
        .clone();
    let Some(EntityKind::Profile(profile)) = entity(&desired, key)?.kind else {
        return Err(Error::InvalidData);
    };
    let account_name = wire::value(&profile.name).str();
    let satisfied = account_name.is_empty()
        || phi_core::text::content_equal(account_name, &name)
        || created_base.is_some_and(|base| phi_core::text::content_equal(base, account_name));
    c.local = Some(current);
    c.local_name = Some(name);
    if satisfied {
        c.reconciled = Some(desired);
        c.pending = None;
        c.outbound = None;
    } else {
        c.pending = Some(desired);
    }
    put(db, key, &c)
}
pub(super) fn tags(db: &Connection) -> Result<BTreeSet<(i64, String)>, Error> {
    let mut q = db.prepare("SELECT kind,identity FROM entity_cursors WHERE kind IN (2,6)")?;
    let mut rows = q.query([])?;
    let mut tags = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let kind: i64 = row.get(0)?;
        let key = EntityKey {
            kind: projection::Kind::from_number(kind as u8).map_err(|_| Error::InvalidData)?,
            identity: row.get(1)?,
        };
        if !tags.insert((kind, key.tag().map_err(|_| Error::InvalidData)?)) {
            return Err(Error::InvalidData);
        }
    }
    Ok(tags)
}
impl Store<'_, '_> {
    /// Durable pending metadata, not permission to execute a native effect.
    pub fn pending_sync_metadata(
        &self,
        token: MountToken,
        after: Option<&EntityKey>,
    ) -> Result<Vec<Pending>, Error> {
        self.ready(token)?;
        if let Some(after) = after {
            after.tag().map_err(|_| Error::InvalidData)?;
        }
        let kind = after.map_or(0, |k| k.kind as u8);
        let identity = after.map_or(&[][..], |k| k.identity.as_slice());
        let mut q=self.db.prepare("SELECT kind,identity,server_id,server_version,pending_inbound,local_claim FROM entity_cursors WHERE kind IN (2,6) AND pending_inbound IS NOT NULL AND (kind>? OR (kind=? AND identity>?)) ORDER BY kind,identity LIMIT 25")?;
        let mut rows = q.query(params![kind, kind, identity])?;
        let mut pending = Vec::new();
        let mut size = 0usize;
        while let Some(row) = rows.next()? {
            let projection: Vec<u8> = row.get(4)?;
            let next = size
                .checked_add(projection.len())
                .ok_or(Error::InvalidData)?;
            if next > wire::MAX_MESSAGE_BYTES {
                if pending.is_empty() {
                    return Err(Error::InvalidData);
                }
                break;
            }
            size = next;
            pending.push(Pending {
                key: EntityKey {
                    kind: projection::Kind::from_number(row.get(0)?)
                        .map_err(|_| Error::InvalidData)?,
                    identity: row.get(1)?,
                },
                server_id: row.get(2)?,
                server_version: row.get(3)?,
                projection,
                local_claim: row.get(5)?,
            });
        }
        Ok(pending)
    }
}
