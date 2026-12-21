//! Serialized Bookmark landing and confirmed remote tombstones. Publication
//! remains a separate transition; held evidence grants no destructive authority.
use super::*;
use phi_core::{
    bookmarks::{adoption, landing, materialization, movement},
    ids::{BookmarkUuid, LocalTabId, SpaceUuid},
    merge,
    projection::{self, Kind},
    sync::prepared::EntityKey,
    wire::{BookmarkEntity, EntityKind, value},
};
use std::collections::BTreeMap;
#[path = "data_sync_bookmark_claims.rs"]
pub(super) mod claims;
#[path = "data_sync_bookmark_deletion.rs"]
mod deletion;
#[path = "data_sync_bookmark_cursor_expiry.rs"]
pub(super) mod expiry;
#[path = "data_sync_bookmark_local_delete.rs"]
mod local_delete;
#[path = "data_sync_bookmark_orphans.rs"]
mod orphans;
#[path = "data_sync_bookmark_revival.rs"]
pub(super) mod revival;
#[path = "data_sync_bookmark_delete_publish.rs"]
pub(super) mod tombstones;
pub(super) use expiry::retained_keys;
#[path = "data_sync_bookmark_publish.rs"]
pub(super) mod publication;
#[cfg(test)]
pub(in crate::data) fn publication_snapshot(
    db: &Connection,
    key: &EntityKey,
) -> Result<Option<phi_core::sync::prepared::Snapshot>, Error> {
    publication::snapshot(db, key)
}

#[cfg(test)]
pub(in crate::data) fn revocation_candidates(
    db: &Connection,
) -> Result<BTreeSet<BookmarkUuid>, Error> {
    revival::revocations(db)
}

#[cfg(test)]
pub(in crate::data) fn initial_publication_snapshot(
    db: &Connection,
    local: &str,
    id: &BookmarkUuid,
) -> Result<Option<phi_core::sync::prepared::Snapshot>, Error> {
    publication::initial_snapshot(db, local, id, &mut BTreeMap::new())
}
#[path = "data_sync_bookmark_repair.rs"]
mod repair;
#[path = "data_sync_bookmark_state.rs"]
mod state;
#[path = "data_sync_bookmark_ties.rs"]
pub(super) mod ties;
pub(super) use repair::Clock as RepairClock;
#[path = "data_sync_bookmark_write.rs"]
mod write;
pub(super) use write::space_root;

pub(super) struct Incoming {
    pub transport: updates::Entity,
    pub plaintext: Vec<u8>,
}
/// Both planners describe the same captured page and transaction-local forest.
struct PagePlan<'a> {
    logical: &'a landing::Plan,
    physical: &'a materialization::Plan,
}
fn key(id: &BookmarkUuid) -> EntityKey {
    EntityKey {
        kind: Kind::Bookmark,
        identity: id.as_bytes().to_vec(),
    }
}
fn decoded(raw: &[u8], id: &BookmarkUuid) -> Result<BookmarkEntity, Error> {
    let Some(EntityKind::Bookmark(b)) = bookmark_payload(raw, id.as_bytes())?.kind else {
        return Err(Error::InvalidData);
    };
    Ok(b)
}
fn identity(raw: &[u8]) -> Result<BookmarkUuid, Error> {
    let key = EntityKey::from_payload(raw).map_err(|_| Error::InvalidData)?;
    if key.kind != Kind::Bookmark {
        return Err(Error::InvalidData);
    }
    let id = BookmarkUuid::from_utf8(&key.identity).map_err(|_| Error::InvalidData)?;
    decoded(raw, &id)?;
    Ok(id)
}
fn binding(b: &BookmarkEntity) -> Option<Vec<u8>> {
    let parent = value(&b.parent_uuid).str();
    let owner = if parent.is_empty() {
        value(&b.space_uuid).str()
    } else {
        parent
    };
    (!owner.is_empty()).then(|| owner.as_bytes().to_vec())
}
fn comparison(bytes: &[u8], source: i64) -> Result<projection::Comparison, Error> {
    let source = match source {
        1 => projection::Source::Mac,
        2 => projection::Source::Windows,
        3 => projection::Source::Core,
        _ => return Err(Error::UnsupportedState),
    };
    projection::comparison(
        bytes,
        Kind::Bookmark,
        projection::Encoding { source, version: 1 },
    )
    .map_err(|_| Error::InvalidData)
}
/// A newer unreadable/contradictory value or unmatched death cannot be replaced
/// by an older readable/parked value. Full deletion transitions are not implicit.
fn blocked(db: &Connection, id: &BookmarkUuid, version: i64, death: bool) -> Result<bool, Error> {
    let tag = key(id).tag().map_err(|_| Error::InvalidData)?;
    let held:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=? AND server_version>=? AND NOT ?) OR EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND disposition IN(0,8) AND server_version>=? AND (reason<>3 OR server_version>?))",params![tag,version,death,tag,version,version],|r|r.get(0))?;
    Ok(held || metadata::publication::unknown(db, &key(id))?)
}

pub(super) fn apply(
    db: &Connection,
    incoming: &[Incoming],
    observed_deaths: &BTreeSet<(String, i64)>,
    clock: RepairClock,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<Option<i64>, Error> {
    let mut ordinal = 0;
    let mut after = || {
        after_row(ordinal)?;
        ordinal += 1;
        Ok(())
    };
    let owners = state::owners(db)?;
    let rows = state::rows(db)?;
    let mut cursors = state::cursors(db)?;
    let retired_deaths = expiry::consume_deaths(db, &cursors, &mut after)?;
    let expired = expiry::restore_history(db, &mut cursors, &retired_deaths)?;
    orphans::restore_history(db, &mut cursors, &expired.covered)?;
    let deaths = deletion::capture(db, incoming, observed_deaths, &retired_deaths, &mut cursors)?;
    let mut input = landing::Input {
        owners: owners.landing.clone(),
        dead_owners: orphans::dead_owners(db)?,
        // Eligibility controls writes, not existence. Hidden/orphan roots still
        // own their real identities and cannot become dead-owner discards.
        live_identities: rows
            .physical
            .iter()
            .filter_map(|r| r.identity.clone())
            .collect(),
        ..Default::default()
    };
    let mut observed = BTreeMap::<BookmarkUuid, i64>::new();
    for item in incoming {
        if let Ok(id) = identity(&item.plaintext) {
            let v = observed.entry(id).or_default();
            *v = (*v).max(item.transport.version);
        }
    }
    let mut eligible = BTreeSet::new();
    for (id, c) in &cursors {
        if !c.blocked
            && !c.deleted_before_publish
            && (c.comparable() || (c.local.is_none() && deaths.contains_key(id)))
            && !blocked(
                db,
                id,
                c.version.max(observed.get(id).copied().unwrap_or(0)),
                deaths.contains_key(id),
            )?
        {
            eligible.insert(id.clone());
        }
    }
    // Merge against the current accepted row, never the old baseline alone.
    for row in &rows.adoption {
        let Some(id) = &row.identity else {
            continue;
        };
        let owner = owners.forward.get(&row.space);
        if !owner.is_some_and(|o| owners.landing[o].eligible) {
            eligible.remove(id);
            continue;
        }
        if !eligible.contains(id) {
            continue;
        }
        let Some(local) = bookmark_projection::project(db, row.id.as_str())? else {
            eligible.remove(id);
            continue;
        };
        input.local.insert(id.clone(), local.encode());
        input.live_identities.insert(id.clone());
        if row.folder {
            input.live_parents.insert(id.clone());
        }
    }
    for (id, c) in &cursors {
        if !eligible.contains(id) {
            continue;
        }
        input.cursors.insert(
            id.clone(),
            landing::Cursor {
                baseline: c.baseline.clone(),
                pending_delete: c.pending_delete,
                delete_decided_at: c.delete_stamp.unwrap_or(0),
                deleted_at: c.deleted_at,
                owner: c
                    .owner
                    .as_deref()
                    .map(SpaceUuid::from_utf8)
                    .transpose()
                    .map_err(|_| Error::InvalidData)?,
            },
        );
        if let Some(p) = &c.pending {
            input.parked.insert(
                id.clone(),
                landing::Parked {
                    payload: p.clone(),
                    owner: c
                        .pending_owner
                        .as_ref()
                        .map(|s| String::from_utf8(s.clone()).map_err(|_| Error::InvalidData))
                        .transpose()?,
                },
            );
        }
    }
    let mut admitted = BTreeMap::<BookmarkUuid, Vec<&updates::Entity>>::new();
    deletion::attach(&mut input, &deaths, &eligible, &cursors)?;
    input.deleted_subtree = local_delete::descendants(&rows.physical, &input.tombstones);
    let mut positions = BTreeMap::<BookmarkUuid, usize>::new();
    for next in incoming {
        let Ok(id) = identity(&next.plaintext) else {
            continue;
        };
        if retired_deaths
            .get(&id)
            .is_some_and(|version| next.transport.version <= *version)
        {
            continue;
        }
        if deaths.contains_key(&id) {
            continue;
        }
        if cursors.contains_key(&id) && !eligible.contains(&id) {
            continue;
        }
        if blocked(db, &id, next.transport.version, false)? {
            continue;
        }
        let c = cursors.entry(id.clone()).or_default();
        if c.server_id
            .as_ref()
            .is_some_and(|old| old != &next.transport.id)
            || next.transport.version < c.version
            || (next.transport.version == c.version
                && c.server.as_ref().is_some_and(|b| b != &next.plaintext))
        {
            continue;
        }
        let arrival = landing::Arrival {
            payload: next.plaintext.clone(),
            server_id: next.transport.id.clone(),
            version: next.transport.version,
        };
        if let Some(index) = positions.get(&id) {
            input.arrivals[*index] = arrival;
        } else {
            positions.insert(id.clone(), input.arrivals.len());
            input.arrivals.push(arrival);
        }
        c.server_id = Some(next.transport.id.clone());
        c.version = next.transport.version;
        c.server = Some(next.plaintext.clone());
        c.server_source = Some(3);
        admitted.entry(id).or_default().push(&next.transport);
    }
    let mut adoption_payloads: BTreeMap<_, _> = input
        .parked
        .iter()
        .map(|(id, p)| (id.clone(), p.payload.clone()))
        .collect();
    for a in &input.arrivals {
        adoption_payloads.insert(identity(&a.payload)?, a.payload.clone());
    }
    let adopted = adoption::plan(&adoption::Input {
        locals: rows.adoption.clone(),
        arrivals: adoption_payloads.into_values().collect(),
        owners: owners.forward.clone(),
        local_spaces: owners
            .landing
            .iter()
            .map(|(g, o)| (g.clone(), o.local.clone()))
            .collect(),
    })
    .map_err(|_| Error::RecoveryRequired)?;
    input.pairs = adopted.pairs;
    input.adopted = adopted.merges;
    input.adopted_field_writes = adopted.field_writes;
    let mut plan = landing::plan(&input).map_err(|_| Error::RecoveryRequired)?;
    local_delete::land_equal_baselines(&mut plan, &cursors)?;
    local_delete::enforce_deleted_destination(&mut plan, &input.deleted_subtree)?;
    local_delete::recreate_timestamp_only(&mut plan, &cursors)?;
    let mut physical = materialization::Input {
        rows: rows.physical.clone(),
        roots: rows.roots.clone(),
        steps: plan.steps.clone(),
        yielded: plan.yielded_tombstones.clone(),
        pending_delete: cursors
            .iter()
            .filter(|(_, c)| c.pending_delete)
            .map(|(id, _)| id.clone())
            .collect(),
        owners: owners
            .physical
            .iter()
            .filter(|(id, _)| owners.landing[*id].eligible)
            .map(|(id, o)| (id.clone(), o.clone()))
            .collect(),
        baselines: cursors
            .iter()
            .filter_map(|(id, c)| c.baseline.as_ref().map(|b| (id.clone(), b.clone())))
            .collect(),
        ..Default::default()
    };
    let claims: BTreeSet<_> = rows
        .physical
        .iter()
        .filter_map(|r| r.identity.clone())
        .collect();
    for step in &physical.steps {
        if (matches!(step.action, landing::Action::Create { .. })
            || (!matches!(step.action, landing::Action::Delete)
                && physical.pending_delete.contains(&step.identity)))
            && !claims.contains(&step.identity)
        {
            physical
                .reserved
                .entry(step.identity.clone())
                .or_insert(write::landed_bookmark_id(db, step.identity.as_bytes())?);
        }
    }
    let roots = write::roots(db, &mut physical, &owners)?;
    let forest = materialization::plan(&physical).map_err(|_| Error::RecoveryRequired)?;
    let mut payloads = plan.rebaselined.clone();
    for step in &plan.steps {
        let payload = match &step.action {
            landing::Action::Claim { payload, .. }
            | landing::Action::Create { payload, .. }
            | landing::Action::Move { payload, .. }
            | landing::Action::Update { payload } => payload,
            landing::Action::Delete => continue,
        };
        payloads.insert(step.identity.clone(), payload.clone());
    }
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    write::apply(
        db,
        &rows.physical,
        &forest,
        &roots,
        &payloads,
        revision,
        &mut after,
    )?;
    let final_rows: BTreeMap<_, _> = forest
        .rows
        .iter()
        .filter_map(|r| r.identity.as_ref().map(|id| (id.clone(), r)))
        .collect();
    let mut touched: BTreeSet<_> = admitted
        .keys()
        .chain(input.parked.keys())
        .chain(plan.rebaselined.keys())
        .chain(forest.applied.iter())
        .cloned()
        .collect();
    for (id, p) in &plan.rebaselined {
        if forest.applied.contains(id) || forest.parked.contains(id) || forest.refused.contains(id)
        {
            continue;
        }
        if let Some(row) = final_rows.get(id) {
            write::payload(db, row.tree.id.as_str(), &decoded(p, id)?, revision)?;
            after()?;
        }
    }
    for (id, p) in &plan.parked {
        let c = cursors.entry(id.clone()).or_default();
        c.pending = Some(p.payload.clone());
        c.pending_owner = binding(&decoded(&p.payload, id)?);
    }
    for id in &forest.parked {
        let raw = payloads.get(id).ok_or(Error::InvalidData)?;
        let c = cursors.entry(id.clone()).or_default();
        c.pending = Some(raw.clone());
        c.pending_owner = binding(&decoded(raw, id)?);
    }
    for refused in &plan.refused {
        if let Ok(id) = BookmarkUuid::new(refused.identity.clone()) {
            touched.remove(&id);
        }
    }
    for id in &forest.refused {
        touched.remove(id);
    }
    let previous_owners: BTreeMap<_, _> = rows
        .physical
        .iter()
        .filter(|row| row.identity.is_some())
        .map(|row| (&row.tree.id, &row.tree.owner))
        .collect();
    for (id, row) in &final_rows {
        if previous_owners
            .get(&row.tree.id)
            .is_none_or(|old| **old == row.tree.owner)
        {
            continue;
        }
        let c = cursors.get_mut(id).ok_or(Error::InvalidData)?;
        if c.local.as_deref() != Some(row.tree.id.as_str()) {
            return Err(Error::InvalidData);
        }
        c.owner = owners
            .forward
            .get(&state::space_id(&row.tree.owner.space)?)
            .map(|owner| owner.as_bytes().to_vec());
        // An ancestor move retags descendants mechanically. Keep their saved
        // content, pending work, baseline and individual location stamps intact.
        db.execute(
            "UPDATE entity_cursors SET owner_uuid=? WHERE kind=3 AND identity=?",
            params![c.owner, id.as_bytes()],
        )?;
        after()?;
    }
    for id in touched {
        if input.tombstones.contains(&id) || plan.discarded_for_dead_owner.contains_key(&id) {
            continue;
        }
        let c = cursors.entry(id.clone()).or_default();
        let cancelled = plan.cancelled_deletes.contains(&id) && forest.applied.contains(&id);
        let mut restored = false;
        if plan.superseded_by_delete.contains(&id) {
            // Harvest the newer server triple without turning the old baseline
            // into live outbound intent. The existing local delete still owns it.
            c.pending = None;
            c.pending_owner = None;
            c.outbound = None;
        } else if !plan.parked.contains_key(&id) && !forest.parked.contains(&id) {
            if c.pending_delete && !cancelled {
                return Err(Error::InvalidData);
            }
            // A new live value can reconstruct a terminal three-INVALID row.
            // Only actual materialization ends that old deletion incarnation;
            // parked input must keep its original count and decision.
            restored = c.deleted_at.is_some() && final_rows.contains_key(&id);
            if let Some(p) = payloads.get(&id) {
                c.baseline = Some(p.clone());
                c.baseline_source = Some(3);
            }
            if let Some(row) = final_rows.get(&id) {
                c.local = Some(row.tree.id.as_str().into());
                c.owner = owners
                    .forward
                    .get(&state::space_id(&row.tree.owner.space)?)
                    .map(|o| o.as_bytes().to_vec());
            }
            c.pending = None;
            c.pending_owner = None;
            c.deleted_at = None;
            if cancelled || restored {
                c.pending_delete = false;
                c.delete_stamp = None;
            }
            let owed = match c.baseline.as_ref().zip(c.server.as_ref()) {
                Some((local, server)) => {
                    comparison(local, c.baseline_source.ok_or(Error::InvalidData)?)?
                        != comparison(server, c.server_source.ok_or(Error::InvalidData)?)?
                }
                None => false,
            } || adopted.must_republish.contains(&id)
                || plan.must_republish.contains(&id);
            c.outbound = if owed { c.baseline.clone() } else { None };
        }
        state::put(db, &id, c)?;
        if cancelled || restored {
            db.execute(
                "UPDATE entity_cursors SET delete_rejections=0 WHERE kind=3 AND identity=?",
                [id.as_bytes()],
            )?;
        }
        after()?;
        if let Some(entries) = admitted.get(&id) {
            for e in entries {
                db.execute("UPDATE unreadable_arrivals SET disposition=10 WHERE tag_hash=? AND server_version=? AND reason=3 AND disposition=0",params![e.tag,e.version])?;
                after()?;
            }
        }
    }
    let page_plan = PagePlan {
        logical: &plan,
        physical: &forest,
    };
    let new_yields = deletion::finish(
        db,
        &input,
        &page_plan,
        &deaths,
        &mut cursors,
        clock.wall,
        &mut after,
    )?;
    orphans::finish(db, &page_plan, &mut cursors, clock.wall, &mut after)?;
    expiry::retain_parked_rejections(db, &expired, &mut after)?;
    let repaired = repair::apply(
        db,
        &page_plan,
        &new_yields,
        &owners,
        clock,
        revision,
        &mut after,
    )?;
    let high = plan.cycle_stamp.max(repaired.unwrap_or(0));
    Ok((high != 0).then_some(high))
}

pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    expiry::validate(db)?;
    state::validate_origins(db)?;
    tombstones::validate(db)?;
    deletion::validate(db)?;
    for (id, c) in state::cursors(db)? {
        for bytes in [&c.server, &c.baseline, &c.pending, &c.outbound]
            .into_iter()
            .flatten()
        {
            decoded(bytes, &id)?;
        }
        if let Some(p) = &c.pending {
            if c.blocked
                || c.deleted_before_publish
                || !c.comparable()
                || c.server.is_none()
                || c.server_id.is_none()
                || c.version <= 0
                || c.pending_owner != binding(&decoded(p, &id)?)
            {
                return Err(Error::InvalidData);
            }
            if c.server_source == Some(3) {
                // Core-created parking must retain its exact transport origin.
                // A later equal-version contradiction holds the parked value;
                // it does not erase the original envelope or invalidate mount.
                let tag = key(&id).tag().map_err(|_| Error::InvalidData)?;
                let raw: Option<Vec<u8>> = db.query_row(
                    "SELECT envelope FROM unreadable_arrivals WHERE tag_hash=? AND server_version=?",
                    params![tag, c.version], |r| r.get(0)
                ).optional()?;
                let proof = raw.as_deref().map(arrivals::decode).transpose()?;
                if !proof.is_some_and(|entries| {
                    entries.iter().any(|e| {
                        !e.deleted
                            && Some(&e.id) == c.server_id.as_ref()
                            && e.version == c.version
                            && e.tag == tag
                    })
                }) {
                    return Err(Error::InvalidData);
                }
            }
        } else if c.pending_owner.is_some() {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
