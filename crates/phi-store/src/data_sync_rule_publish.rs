//! Rule publication and exact live/deletion receipt transitions.
use super::*;
use phi_core::{sync::prepared::Snapshot, wire::commits};

#[path = "data_sync_rule_publish_evidence.rs"]
pub(super) mod evidence;
#[path = "data_sync_rule_delete_publish.rs"]
pub(super) mod tombstones;

pub(in crate::data::sync) fn snapshot(
    db: &Connection,
    key: &EntityKey,
) -> Result<Option<Snapshot>, Error> {
    if key.kind != Kind::Rule {
        return Err(Error::InvalidData);
    }
    let id = RuleUuid::from_utf8(&key.identity).map_err(|_| Error::InvalidData)?;
    let Some(c) = read_cursor(db, &id)? else {
        return Ok(None);
    };
    if !comparable(&c) {
        return Ok(None);
    }
    if c.pending_delete {
        return tombstones::snapshot(db, key, &c);
    }
    if c.tombstone
        || c.pending.is_some()
        || metadata::publication::held(db, key)?
        || (c.server_id.is_some() && c.server.is_none() && !deletion::yielded(db, &id, &c)?)
    {
        return Ok(None);
    }
    let Some(local) = &c.local else {
        return Ok(None);
    };
    let Some(projected) = local_rules::projection::project(db, local)? else {
        return Ok(None);
    };
    let Some(EntityKind::UrlRule(rule)) = &projected.kind else {
        return Err(Error::InvalidData);
    };
    let owner = SpaceUuid::new(value(&rule.target_space_uuid).str().into())
        .map_err(|_| Error::InvalidData)?;
    if !eligible_owner(db, &owner)? {
        return Ok(None);
    }
    let bytes = projected.encode();
    if c.server.is_some()
        && comparison(c.server.as_ref(), c.server_source)? == comparison(Some(&bytes), Some(3))?
    {
        return Ok(None);
    }
    let revision = db.query_row(
        "SELECT revision FROM url_rules WHERE local_id=? AND sync_uuid=? AND deleted_at IS NULL",
        params![local, key.identity],
        |r| r.get(0),
    )?;
    let dependencies = if owner.as_str() == "incognito-space" {
        Vec::new()
    } else {
        vec![EntityKey {
            kind: Kind::Space,
            identity: owner.as_bytes().to_vec(),
        }]
    };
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
pub(in crate::data::sync) fn record(db: &Connection, j: &journal::Journal) -> Result<(), Error> {
    if j.artifact
        .record()
        .entries
        .iter()
        .all(|e| e.snapshot.deleted)
    {
        tombstones::record(db, j)
    } else {
        evidence::record(db, j)
    }
}
pub(in crate::data::sync) fn fits(db: &Connection, snapshots: &[Snapshot]) -> Result<bool, Error> {
    if snapshots.iter().all(|s| s.deleted) {
        tombstones::fits(db, snapshots)
    } else {
        evidence::fits(db, snapshots)
    }
}
pub(in crate::data::sync) fn dispatchable(
    db: &Connection,
    j: &journal::Journal,
) -> Result<(), Error> {
    if j.artifact
        .record()
        .entries
        .iter()
        .all(|e| e.snapshot.deleted)
    {
        tombstones::dispatchable(db, j)
    } else {
        evidence::dispatchable(db, j)
    }
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    evidence::validate(db)?;
    tombstones::validate(db)
}

pub(in crate::data::sync) fn unblocked_deletions(
    db: &Connection,
    identities: &[Vec<u8>],
) -> Result<Vec<RuleUuid>, Error> {
    tombstones::unblocked_pending(db, identities)
}
pub(in crate::data::sync) fn settle_deletions(
    db: &Connection,
    ids: &[RuleUuid],
) -> Result<(), Error> {
    tombstones::settle_pending(db, ids)
}

pub(in crate::data::sync) fn equal_intents(
    db: &Connection,
    identities: &[Vec<u8>],
) -> Result<Vec<RuleUuid>, Error> {
    let mut result = Vec::new();
    for bytes in identities {
        let id = RuleUuid::from_utf8(bytes).map_err(|_| Error::InvalidData)?;
        let Some(c) = read_cursor(db, &id)? else {
            continue;
        };
        if !comparable(&c)
            || c.pending.is_some()
            || c.pending_delete
            || c.tombstone
            || metadata::publication::held(db, &key(&id))?
            || metadata::publication::unknown(db, &key(&id))?
        {
            continue;
        }
        let Some((local, server)) = c.local.as_ref().zip(c.server.as_ref()) else {
            continue;
        };
        let Some(current) = local_rules::projection::project(db, local)? else {
            continue;
        };
        let rule = decoded(&current.encode(), &id)?;
        let owner = SpaceUuid::new(value(&rule.target_space_uuid).str().into())
            .map_err(|_| Error::InvalidData)?;
        if !eligible_owner(db, &owner)?
            || comparison(Some(&current.encode()), Some(3))?
                != comparison(Some(server), c.server_source)?
        {
            continue;
        }
        let pending: bool = db.query_row(
            "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
            [local],
            |r| r.get(0),
        )?;
        let rejected: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM live_rejections WHERE kind=5 AND identity=?)",
            [id.as_bytes()],
            |r| r.get(0),
        )?;
        if pending || c.outbound.is_some() || c.baseline.as_ref() != Some(server) || rejected {
            result.push(id)
        }
    }
    Ok(result)
}
pub(in crate::data::sync) fn settle_equal(db: &Connection, ids: &[RuleUuid]) -> Result<(), Error> {
    let keys: Vec<_> = ids.iter().map(|id| id.as_bytes().to_vec()).collect();
    if equal_intents(db, &keys)? != ids {
        return Err(Error::StaleSession);
    }
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    for id in ids {
        db.execute("UPDATE url_rules SET pending_local_edit=0,revision=? WHERE sync_uuid=? AND deleted_at IS NULL",params![revision,id.as_bytes()])?;
        db.execute("UPDATE entity_cursors SET pending_outbound=NULL,reconciled_payload=server_payload,reconciled_provenance=server_provenance WHERE kind=5 AND identity=?",[id.as_bytes()])?;
        db.execute(
            "DELETE FROM live_rejections WHERE kind=5 AND identity=?",
            [id.as_bytes()],
        )?;
    }
    Ok(())
}

pub(in crate::data::sync) fn accepted(
    db: &Connection,
    j: &journal::Journal,
    snapshot: &Snapshot,
    server: &commits::ServerIdentity,
    now: i64,
) -> Result<(), Error> {
    if snapshot.deleted {
        return tombstones::accepted(db, j, snapshot, server, now);
    }
    if snapshot.key.kind != Kind::Rule {
        return Err(Error::UnsupportedState);
    }
    let id = RuleUuid::from_utf8(&snapshot.key.identity).map_err(|_| Error::InvalidData)?;
    let bytes = snapshot.projection.as_deref().ok_or(Error::InvalidData)?;
    let accepted_rule = decoded(bytes, &id)?;
    let mut c = read_cursor(db, &id)?.ok_or(Error::InvalidData)?;
    if c.version > server.version {
        return Ok(());
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=? AND reason IN (4,5))",params![snapshot.key.tag().map_err(|_|Error::InvalidData)?,server.version],|r|r.get::<_,bool>(0))? {
        return Err(Error::RecoveryRequired);
    }
    if c.version == server.version
        && (c.server_id.as_ref().is_some_and(|s| s != &server.id)
            || c.server.as_deref().is_some_and(|s| s != bytes))
    {
        return Err(Error::RecoveryRequired);
    }
    let clear = c.local == snapshot.local_claim && evidence::clearable(db, j, snapshot)?;
    // A newer acknowledged version supersedes older unresolved inbound bytes;
    // their encrypted originals remain in the arrival ledger.
    if server.version > c.version {
        c.pending = None;
        c.pending_owner = None;
        c.tombstone = false;
    }
    c.server_id = Some(server.id.clone());
    c.version = server.version;
    c.server = Some(bytes.to_vec());
    c.baseline = Some(bytes.to_vec());
    // The accepted target Space owns the Rule cursor, as when a peer lands the
    // same version, so owner-keyed readers (Space purge sweep) see the
    // originator's cursor too.
    c.owner = Some(
        value(&accepted_rule.target_space_uuid)
            .str()
            .as_bytes()
            .to_vec(),
    );
    c.server_source = Some(3);
    c.baseline_source = Some(3);
    put(db, &id, &c)?;
    // Native clearing path (a): applied live publication clears the hint even
    // if a newer edit or local deletion prevents clearing pendingLocalEdit.
    // Equal-intent cleanup is path (b) and deliberately leaves the hint alone.
    db.execute("UPDATE url_rules SET merge_partner_uuid=NULL,revision=? WHERE sync_uuid=? AND local_id=? AND merge_partner_uuid IS NOT NULL",params![header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?,id.as_bytes(),snapshot.local_claim])?;
    if let Some(local) = &c.local {
        let current = local_rules::projection::project(db, local)?.map(|e| e.encode());
        let exact = current.as_deref() == Some(bytes);
        c.outbound = if exact { None } else { current.or(c.outbound) };
        // Native Date mirrors may coincide for successive Core logical stamps.
        // The captured row guard cannot clear a newer accepted logical intent.
        if clear && exact {
            db.execute("UPDATE url_rules SET pending_local_edit=0,revision=? WHERE local_id=? AND sync_uuid=? AND deleted_at IS NULL",params![header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?,local,id.as_bytes()])?;
        }
    }
    put(db, &id, &c)?;
    db.execute("UPDATE entity_cursors SET pending_delete=1,deleted_before_publish=0,deleted_at_ms=NULL WHERE kind=5 AND identity=? AND local_claim IS NULL AND deleted_before_publish=1",[id.as_bytes()])?;
    Ok(())
}
pub(in crate::data::sync) fn invalid(
    db: &Connection,
    j: &journal::Journal,
    snapshot: &Snapshot,
    now: i64,
) -> Result<(), Error> {
    if snapshot.deleted {
        return tombstones::invalid(db, j, snapshot, now);
    }
    db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0,server_payload=NULL,server_provenance=NULL WHERE kind=5 AND identity=? AND server_version<=? AND server_id IS ?",params![snapshot.key.identity,snapshot.base_server_version,snapshot.base_server_id])?;
    Ok(())
}
pub(in crate::data::sync) fn harvest(
    db: &Connection,
    snapshot: &Snapshot,
    outcome: &commits::Outcome,
) -> Result<(), Error> {
    let Some((server, version)) = journal::conflict_pair(snapshot, outcome) else {
        return Ok(());
    };
    let id = RuleUuid::from_utf8(&snapshot.key.identity).map_err(|_| Error::InvalidData)?;
    let mut c = read_cursor(db, &id)?.ok_or(Error::InvalidData)?;
    if c.version > version
        || (c.version == version
            && (c.server_id.as_ref().is_some_and(|old| old != &server)
                || (c.server_id.as_ref() == Some(&server) && c.server.is_some())))
    {
        return Ok(());
    }
    if c.pending.is_some() {
        // Keep the original arrival eligible for re-evaluation under the new
        // association. It can never land as an older replacement of that base.
        db.execute("UPDATE unreadable_arrivals SET disposition=0 WHERE tag_hash=? AND inferred_kind=5 AND reason=3 AND disposition=10",[snapshot.key.tag().map_err(|_|Error::InvalidData)?])?;
        c.pending = None;
        c.pending_owner = None;
    }
    c.server_id = Some(server);
    c.version = version;
    c.server = None;
    put(db, &id, &c)
}
pub(in crate::data::sync) fn replay_drained(db: &Connection) -> Result<(), Error> {
    for (id, c) in cursors(db)? {
        if c.server.is_none()
            && c.server_id.is_some()
            && !c.pending_delete
            && !c.tombstone
            && db.query_row(
                "SELECT deleted_at_ms IS NULL FROM entity_cursors WHERE kind=5 AND identity=?",
                [id.as_bytes()],
                |r| r.get::<_, bool>(0),
            )?
            && !deletion::yielded(db, &id, &c)?
            && !metadata::publication::held(db, &key(&id))?
        {
            db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0 WHERE kind=5 AND identity=?",[id.as_bytes()])?;
        }
    }
    Ok(())
}

fn eligible_owner(db: &Connection, owner: &SpaceUuid) -> Result<bool, Error> {
    if owner.as_str() == "incognito-space" {
        return Ok(true);
    }
    // The default Space's reserved identity without a mapping row is the
    // alias of the device's default Space (`default_alias`).
    if owner.as_str() == DEFAULT_SPACE_ALIAS
        && let Some(eligible) = default_alias(db)?
    {
        return Ok(eligible);
    }
    db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings m JOIN spaces s ON s.local_id=CASE WHEN m.local_ref_kind=0 THEN 'default-space' ELSE m.local_ref_id END JOIN profiles p ON p.local_id=s.profile_id WHERE m.global_uuid=? AND s.visibility=0 AND p.availability=0 AND p.scope=0 AND NOT EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind=2 AND c.identity=m.global_uuid AND (c.hidden=1 OR c.purged=1)))",[owner.as_bytes()],|r|r.get(0)).map_err(Into::into)
}
