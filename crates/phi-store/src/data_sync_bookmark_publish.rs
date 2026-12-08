//! Exact live publication and read-only first-claim proposals. Claims commit
//! with the prepared request, never implicitly from transport or an ACK.
use super::*;
use phi_core::{sync::prepared::Snapshot, wire::commits};

pub(in crate::data::sync) struct Selection {
    pub identities: Vec<Vec<u8>>,
    pub fresh: BTreeMap<Vec<u8>, Snapshot>,
    pub blocked: Option<publish::Block>,
    pub deletion_slice: Option<BTreeSet<Vec<u8>>>,
}

/// Revisit children after each confirmed parent response. Candidates are bounded
/// by the same forest limits as landing; per-identity rereads use primary keys.
/// A priority choice never substitutes for the dispatch-time dependency check.
pub(in crate::data::sync) fn candidates(
    db: &Connection,
    attempted: &BTreeSet<Vec<u8>>,
    retry: Option<&BTreeSet<Vec<u8>>>,
    budget: usize,
    context: &claims::Context<'_>,
    reserved: Option<&BTreeSet<Vec<u8>>>,
    allow_overflow: bool,
) -> Result<Selection, Error> {
    use phi_core::sync::owned_queue::{self, Graph};
    let mut graph = Graph::default();
    let mut parents = BTreeMap::new();
    let mut ancestry = BTreeMap::new();
    let mut blocked = None;
    let (mut tombstones, mut held) =
        tombstones::candidates(db, attempted, retry, budget, reserved, allow_overflow)?;
    if tombstones.is_empty() && reserved.is_some() && budget > 0 {
        (tombstones, held) = tombstones::candidates(db, attempted, retry, budget, None, false)?;
    }
    if held {
        blocked = Some(publish::Block::Dependency);
    }
    if !tombstones.is_empty() {
        return Ok(Selection {
            deletion_slice: Some(tombstones.iter().cloned().collect()),
            identities: tombstones.into_iter().take(26).collect(),
            fresh: BTreeMap::new(),
            blocked,
        });
    }
    for (id, c) in state::cursors(db)? {
        if c.pending_delete {
            continue;
        }
        if attempted.contains(id.as_bytes())
            || retry.is_some_and(|keys| !keys.contains(id.as_bytes()))
        {
            continue;
        }
        let Some(s) = snapshot_with_ancestry(db, &key(&id), &mut ancestry)? else {
            continue;
        };
        if s.deleted {
            continue;
        }
        let mut ready = true;
        for dependency in &s.dependencies {
            ready &= metadata::publication::confirmed(db, dependency)?;
        }
        if !ready {
            blocked = Some(publish::Block::Dependency);
            continue;
        }
        if rejections::blocked(db, &s)? {
            blocked = Some(publish::Block::RepairRequired);
            continue;
        }
        if let Some(parent) = s.dependencies.iter().find(|k| k.kind == Kind::Bookmark) {
            parents.insert(
                id.as_str().to_owned(),
                String::from_utf8(parent.identity.clone()).map_err(|_| Error::InvalidData)?,
            );
        }
        graph.candidates.push(id.as_str().to_owned());
    }
    let proposed = if retry.is_none() {
        claims::candidates(db, context)?
    } else {
        BTreeMap::new()
    };
    for (id, proposal) in &proposed {
        let id = String::from_utf8(id.clone()).map_err(|_| Error::InvalidData)?;
        if let Some(parent) = &proposal.parent {
            parents.insert(
                id.clone(),
                String::from_utf8(parent.clone()).map_err(|_| Error::InvalidData)?,
            );
        }
        graph.candidates.push(id);
    }
    let included: BTreeSet<_> = graph.candidates.iter().cloned().collect();
    graph.parents = parents
        .into_iter()
        .filter(|(_, parent)| included.contains(parent))
        .collect();
    let selected = owned_queue::select(&graph, &Graph::default(), &BTreeMap::new(), budget)
        .map_err(|_| Error::RecoveryRequired)?;
    let identities: Vec<_> = selected
        .live
        .into_iter()
        .take(26)
        .map(String::into_bytes)
        .collect();
    let mut fresh = BTreeMap::new();
    for id in &identities {
        if let Some(proposal) = proposed.get(id) {
            let identity = BookmarkUuid::from_utf8(id).map_err(|_| Error::InvalidData)?;
            let s = initial_snapshot(db, &proposal.local, &identity, &mut ancestry)?
                .ok_or(Error::StaleSession)?;
            fresh.insert(id.clone(), s);
        }
    }
    Ok(Selection {
        deletion_slice: None,
        identities,
        fresh,
        blocked,
    })
}

pub(in crate::data::sync) fn snapshot(
    db: &Connection,
    key: &EntityKey,
) -> Result<Option<Snapshot>, Error> {
    snapshot_with_ancestry(db, key, &mut BTreeMap::new())
}

/// Native snapshot eligibility covers every physical ancestor, not only the
/// direct wire dependency. Memoization is transaction-local; an ACK/arrival
/// invalidates the entire view before the next selection or dispatch.
fn ancestors(
    db: &Connection,
    local: &str,
    cache: &mut BTreeMap<String, bool>,
) -> Result<bool, Error> {
    let mut next: Option<String> = db.query_row(
        "SELECT parent_id FROM tab_rows WHERE local_id=?",
        [local],
        |r| r.get(0),
    )?;
    let mut path = Vec::new();
    let mut seen = BTreeSet::new();
    let ready = loop {
        let Some(parent) = next else { break false };
        if let Some(ready) = cache.get(&parent) {
            break *ready;
        }
        if path.len() == landing::MAX_ROWS || !seen.insert(parent.clone()) {
            return Err(Error::RecoveryRequired);
        }
        type Node = (Option<String>, Option<Vec<u8>>, bool, bool);
        let node: Option<Node> = db.query_row("SELECT t.parent_id,t.sync_uuid,EXISTS(SELECT 1 FROM bookmark_roots r WHERE r.root_id=t.local_id AND r.profile_id=t.profile_id AND r.space_ref_kind=t.space_ref_kind AND r.space_ref_id=coalesce(t.space_id,'')),EXISTS(SELECT 1 FROM tab_rows p WHERE p.local_id=t.parent_id AND p.row_kind=2 AND p.profile_id=t.profile_id AND p.space_ref_kind=t.space_ref_kind AND p.space_id IS t.space_id) FROM tab_rows t WHERE t.local_id=? AND t.row_kind=2",[&parent],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        let Some((above, identity, root, edge)) = node else {
            break false;
        };
        path.push(parent.clone());
        if root {
            if above.is_some() || identity.is_some() {
                return Err(Error::InvalidData);
            }
            break true;
        }
        if above.is_none() {
            break false;
        }
        if !edge {
            return Err(Error::InvalidData);
        }
        let Some(identity) = identity else {
            break false;
        };
        let id = BookmarkUuid::from_utf8(&identity).map_err(|_| Error::InvalidData)?;
        let c = state::read(db, &id)?.ok_or(Error::InvalidData)?;
        if c.local.as_deref() != Some(parent.as_str()) {
            return Err(Error::InvalidData);
        }
        if !c.comparable()
            || c.pending.is_some()
            || c.deleted_before_publish
            || !metadata::publication::confirmed(db, &key(&id))?
        {
            break false;
        }
        next = above;
    };
    for node in path {
        cache.insert(node, ready);
    }
    Ok(ready)
}

fn snapshot_with_ancestry(
    db: &Connection,
    key: &EntityKey,
    ancestry: &mut BTreeMap<String, bool>,
) -> Result<Option<Snapshot>, Error> {
    if key.kind != Kind::Bookmark {
        return Err(Error::InvalidData);
    }
    let id = BookmarkUuid::from_utf8(&key.identity).map_err(|_| Error::InvalidData)?;
    let Some(c) = state::read(db, &id)? else {
        return Ok(None);
    };
    if c.pending_delete {
        return tombstones::snapshot(db, key, &c);
    }
    let yielded = deletion::yielded(db, &id, &c)?;
    if !c.comparable()
        || c.blocked
        || c.pending_delete
        || c.deleted_before_publish
        || (c.deleted_at.is_some() && !yielded)
        || c.pending.is_some()
        || metadata::publication::held(db, key)?
        || (c.server_id.is_some() && c.server.is_none() && !yielded)
    {
        return Ok(None);
    }
    let Some(local) = c.local.as_deref() else {
        return Ok(None);
    };
    row_snapshot(db, key, local, &c, false, ancestry)
}

pub(super) fn initial_snapshot(
    db: &Connection,
    local: &str,
    id: &BookmarkUuid,
    ancestry: &mut BTreeMap<String, bool>,
) -> Result<Option<Snapshot>, Error> {
    row_snapshot(
        db,
        &key(id),
        local,
        &state::Cursor::default(),
        true,
        ancestry,
    )
}

fn row_snapshot(
    db: &Connection,
    key: &EntityKey,
    local: &str,
    c: &state::Cursor,
    initial: bool,
    ancestry: &mut BTreeMap<String, bool>,
) -> Result<Option<Snapshot>, Error> {
    let id = BookmarkUuid::from_utf8(&key.identity).map_err(|_| Error::InvalidData)?;
    let persisted_identity = (!initial).then_some(key.identity.as_slice());
    // Default Space roots may belong to different local Profiles. Test the real
    // row Profile, not the physical default-space row's Profile or the wire alias.
    let eligible: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows t JOIN profiles p ON p.local_id=t.profile_id WHERE t.local_id=? AND t.row_kind IN(1,2) AND t.sync_uuid IS ? AND p.availability=0 AND p.scope=0 AND (t.space_ref_kind=0 OR EXISTS(SELECT 1 FROM spaces s WHERE s.local_id=t.space_id AND s.profile_id=t.profile_id AND s.visibility=0)))", params![local,persisted_identity], |r|r.get(0))?;
    if !eligible || !ancestors(db, local, ancestry)? {
        return Ok(None);
    }
    let current = if initial {
        bookmark_projection::initial(db, local, &id)?
    } else {
        bookmark_projection::project(db, local)?
    };
    let Some(current) = current else {
        return Ok(None);
    };
    let bytes = current.encode();
    let b = decoded(&bytes, &id)?;
    // A descendant's wire Space is historical diagnostic data. Its current
    // containing Space, including after subtree moves, owns admission instead.
    let local_space: Option<String> = db.query_row("SELECT CASE WHEN space_ref_kind=0 THEN 'default-space' ELSE space_id END FROM tab_rows WHERE local_id=?",[local],|r|r.get(0))?;
    if !space_deletion::writable(db, local_space.as_deref().ok_or(Error::InvalidData)?)? {
        return Ok(None);
    }
    let owner = EntityKey {
        kind: Kind::Space,
        identity: bookmark_projection::containing_owner(db, local)?
            .ok_or(Error::InvalidData)?
            .as_bytes()
            .to_vec(),
    };
    let dead: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=? AND (hidden OR refused OR purged OR pending_tombstone OR pending_delete OR deleted_at_ms IS NOT NULL))",[&owner.identity],|r|r.get(0))?;
    if dead {
        return Ok(None);
    }
    if let Some(server) = &c.server
        && comparison(server, c.server_source.ok_or(Error::InvalidData)?)? == comparison(&bytes, 3)?
    {
        return Ok(None);
    }
    let mut dependencies = vec![owner];
    let parent = value(&b.parent_uuid).str();
    if !parent.is_empty() {
        dependencies.push(EntityKey {
            kind: Kind::Bookmark,
            identity: parent.as_bytes().to_vec(),
        });
    }
    let revision = db.query_row(
        "SELECT revision FROM tab_rows WHERE local_id=? AND sync_uuid IS ?",
        params![local, persisted_identity],
        |r| r.get(0),
    )?;
    Ok(Some(Snapshot {
        key: key.clone(),
        local_claim: Some(local.into()),
        projection: Some(bytes),
        local_revision: revision,
        base_server_id: c.server_id.clone(),
        base_server_version: c.version,
        scope_generation: None,
        deleted: false,
        dependencies,
    }))
}

pub(in crate::data::sync) fn accepted(
    db: &Connection,
    sent: &Snapshot,
    server: &commits::ServerIdentity,
) -> Result<(), Error> {
    if sent.key.kind != Kind::Bookmark || sent.deleted {
        return Err(Error::UnsupportedState);
    }
    let id = BookmarkUuid::from_utf8(&sent.key.identity).map_err(|_| Error::InvalidData)?;
    let bytes = sent.projection.as_deref().ok_or(Error::InvalidData)?;
    decoded(bytes, &id)?;
    let c = state::read(db, &id)?.ok_or(Error::InvalidData)?;
    if c.version > server.version {
        return Ok(());
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=? AND reason IN(4,5))",params![sent.key.tag().map_err(|_|Error::InvalidData)?,server.version],|r|r.get::<_,bool>(0))?
        || (c.version == server.version && (c.server_id.as_ref().is_some_and(|old|old != &server.id) || c.server.as_deref().is_some_and(|old|old != bytes)))
    { return Err(Error::RecoveryRequired) }
    // A physical deletion after dispatch keeps its original decision stamp. An
    // accepted create turns never-published retention into an ordinary pending
    // delete; no row or identity is recreated by a response.
    let owner = if let Some(local) = c.local.as_deref() {
        bookmark_projection::containing_owner(db, local)?.map(|o| o.as_bytes().to_vec())
    } else {
        c.owner.clone()
    };
    db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=?,server_provenance=3,reconciled_payload=?,reconciled_provenance=3,pending_inbound=NULL,pending_owner_uuid=NULL,owner_uuid=?,pending_tombstone=0,pending_delete=CASE WHEN deleted_before_publish=1 THEN 1 ELSE pending_delete END,deleted_before_publish=0,deleted_at_ms=NULL WHERE kind=3 AND identity=?",params![server.id,server.version,bytes,bytes,owner,id.as_bytes()])?;
    if !c.pending_delete
        && !c.deleted_before_publish
        && let Some(local) = c.local.as_deref()
    {
        let current = crate::data::bookmark_projection::project(db, local)?.map(|e| e.encode());
        let pending = if current.as_deref() == Some(bytes) {
            None
        } else {
            current.or(c.outbound)
        };
        db.execute(
            "UPDATE entity_cursors SET pending_outbound=? WHERE kind=3 AND identity=?",
            params![pending, id.as_bytes()],
        )?;
    }
    Ok(())
}

pub(in crate::data::sync) fn invalid(db: &Connection, sent: &Snapshot) -> Result<(), Error> {
    if sent.key.kind != Kind::Bookmark || sent.deleted {
        return Err(Error::UnsupportedState);
    }
    db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0,server_payload=NULL,server_provenance=NULL WHERE kind=3 AND identity=? AND server_version<=? AND server_id IS ?",params![sent.key.identity,sent.base_server_version,sent.base_server_id])?;
    Ok(())
}

pub(in crate::data::sync) fn harvest(
    db: &Connection,
    sent: &Snapshot,
    outcome: &commits::Outcome,
) -> Result<(), Error> {
    if sent.key.kind != Kind::Bookmark || sent.deleted {
        return Err(Error::UnsupportedState);
    }
    let Some((server, version)) = journal::conflict_pair(sent, outcome) else {
        return Ok(());
    };
    let id = BookmarkUuid::from_utf8(&sent.key.identity).map_err(|_| Error::InvalidData)?;
    let c = state::read(db, &id)?.ok_or(Error::InvalidData)?;
    if c.version > version
        || (c.version == version
            && (c.server_id.as_ref().is_some_and(|old| old != &server)
                || (c.server_id.as_ref() == Some(&server) && c.server.is_some())))
    {
        return Ok(());
    }
    if c.pending.is_some() {
        db.execute("UPDATE unreadable_arrivals SET disposition=0 WHERE tag_hash=? AND inferred_kind=3 AND reason=3 AND disposition=10",[sent.key.tag().map_err(|_|Error::InvalidData)?])?;
    }
    db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=NULL,server_provenance=NULL,pending_inbound=NULL,pending_owner_uuid=NULL,pending_delete=CASE WHEN deleted_before_publish=1 THEN 1 ELSE pending_delete END,deleted_at_ms=CASE WHEN deleted_before_publish=1 THEN NULL ELSE deleted_at_ms END,deleted_before_publish=0 WHERE kind=3 AND identity=?",params![server,version,id.as_bytes()])?;
    Ok(())
}

pub(in crate::data::sync) fn replay_drained(db: &Connection) -> Result<(), Error> {
    for (id, c) in state::cursors(db)? {
        if c.server_id.is_some()
            && c.server.is_none()
            && !c.blocked
            && !c.pending_delete
            && c.deleted_at.is_none()
            && !c.deleted_before_publish
            && !metadata::publication::held(db, &key(&id))?
        {
            db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0 WHERE kind=3 AND identity=?",[id.as_bytes()])?;
        }
    }
    Ok(())
}
