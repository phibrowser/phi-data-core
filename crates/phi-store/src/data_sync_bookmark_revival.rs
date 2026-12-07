//! Historical proof for a yielded Bookmark whose attempted revival was rejected.
//! A receipt explains a detached cursor; it does not authorize a new publication.
use super::*;
use phi_core::{ids::BatchId, sync::prepared::Snapshot, wire::commits::Outcome};

pub(super) fn detached_evidence(
    db: &Connection,
    id: &BookmarkUuid,
    c: &state::Cursor,
) -> Result<bool, Error> {
    if c.deleted_at.is_none()
        || c.local.is_some() != c.outbound.is_some()
        || c.server.is_some()
        || c.baseline.is_some()
        || c.pending.is_some()
        || c.blocked
        || c.pending_delete
        || c.deleted_before_publish
    {
        return Ok(false);
    }
    let key = key(id);
    // Journal restoration verifies immutable request/entry/response binding.
    // Security generations may advance after settlement; enrollment and birthday
    // may not. The ordinary mount validator also checks those context boundaries.
    let mut q = db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid JOIN sync_state s ON s.singleton=1 WHERE b.status=2 AND b.birthday=s.birthday AND b.enrollment_epoch=s.enrollment_epoch AND c.kind=3 AND c.identity=? AND c.is_deleted=0 AND c.local_claim IS NOT NULL AND (?2 IS NULL OR c.local_claim=?2) AND c.status IN(2,4)")?;
    let mut rows = q.query(params![id.as_bytes(), c.local])?;
    while let Some(row) = rows.next()? {
        let raw: Vec<u8> = row.get(0)?;
        let batch = BatchId::from_bytes(raw.try_into().map_err(|_| Error::InvalidData)?);
        let j = journal::read(db, batch)?.ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        for (entry, outcome) in j.artifact.record().entries.iter().zip(outcomes) {
            let sent = &entry.snapshot;
            // Space-driven revocation can remove the row after settlement. Its
            // terminal cursor retains the same death/receipt chain, without
            // reacquiring a local claim or any publication authority.
            if sent.key != key
                || sent.deleted
                || sent.local_claim.is_none()
                || (c.local.is_some() && sent.local_claim != c.local)
            {
                continue;
            }
            let matches = match &outcome {
                Outcome::InvalidMessage => c.server_id.is_none() && c.version == 0,
                Outcome::Conflict { .. } => {
                    journal::conflict_pair(sent, &outcome).is_some_and(|(server, version)| {
                        c.server_id.as_ref() == Some(&server) && c.version == version
                    })
                }
                _ => false,
            };
            if matches && original_death(db, sent)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Recheck actual containing ownership, not a descendant's diagnostic wire
/// Space. Temporary mapping/profile/pending-work failures preserve the survivor.
pub(in crate::data::sync) fn revocations(db: &Connection) -> Result<BTreeSet<BookmarkUuid>, Error> {
    let mut out = BTreeSet::new();
    for (id, c) in state::cursors(db)? {
        let Some(local) = &c.local else { continue };
        if c.deleted_at.is_none()
            || c.baseline.is_some()
            || c.server.is_some()
            || c.pending.is_some()
            || c.outbound.is_none()
            || c.blocked
            || c.pending_delete
            || c.deleted_before_publish
            || c.server_id.is_none()
            || c.version <= 0
            || metadata::publication::held(db, &key(&id))?
            || metadata::publication::unknown(db, &key(&id))?
            || (!deletion::yielded(db, &id, &c)? && !detached_evidence(db, &id, &c)?)
        {
            continue;
        }
        let Some(owner) = bookmark_projection::containing_owner(db, local)? else {
            continue;
        };
        if db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=? AND (hidden=1 OR purged=1))",[owner.as_bytes()],|r|r.get::<_,bool>(0))? {
            out.insert(id);
        }
    }
    Ok(out)
}

/// The caller owns one observed-clock transaction after uncertain transports
/// have settled. All surviving descendants are lifted before any row disappears.
pub(in crate::data::sync) fn revoke(
    db: &Connection,
    selected: &BTreeSet<BookmarkUuid>,
    clock: RepairClock,
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<Option<i64>, Error> {
    if db.is_autocommit() || selected.is_empty() || &revocations(db)? != selected {
        return Err(Error::StaleSession);
    }
    let owners = state::owners(db)?;
    let rows = state::rows(db)?;
    let mut cursors = state::cursors(db)?;
    let logical = landing::Plan {
        steps: selected
            .iter()
            .map(|id| landing::Step {
                identity: id.clone(),
                action: landing::Action::Delete,
            })
            .collect(),
        ..Default::default()
    };
    let forest = materialization::plan(&materialization::Input {
        rows: rows.physical.clone(),
        roots: rows.roots.clone(),
        steps: logical.steps.clone(),
        baselines: cursors
            .iter()
            .filter_map(|(id, c)| c.baseline.as_ref().map(|b| (id.clone(), b.clone())))
            .collect(),
        pending_delete: cursors
            .iter()
            .filter(|(_, c)| c.pending_delete)
            .map(|(id, _)| id.clone())
            .collect(),
        ..Default::default()
    })
    .map_err(|_| Error::RecoveryRequired)?;
    if &forest.deleted != selected {
        return Err(Error::RecoveryRequired);
    }
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let mut ordinal = 0;
    let mut step = || {
        after(ordinal)?;
        ordinal += 1;
        Ok(())
    };
    // A never-dispatched multi-entry reservation may be withdrawn as a whole;
    // every other entry's row/cursor intent remains available for replanning.
    let mut batches = BTreeSet::new();
    for id in selected {
        let mut q=db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=0 AND c.kind=3 AND c.identity=?")?;
        for raw in q.query_map([id.as_bytes()], |r| r.get::<_, Vec<u8>>(0))? {
            batches.insert(BatchId::from_bytes(
                raw?.try_into().map_err(|_| Error::InvalidData)?,
            ));
        }
    }
    for batch in batches {
        journal::withdraw_unsent(db, batch, |_| step())?;
    }
    write::apply(
        db,
        &rows.physical,
        &forest,
        &[],
        &BTreeMap::new(),
        revision,
        &mut step,
    )?;
    for id in selected {
        let c = cursors.get_mut(id).ok_or(Error::InvalidData)?;
        c.local = None;
        c.outbound = None;
        c.deleted_at = Some(clock.wall.max(0));
        state::put(db, id, c)?;
        step()?;
    }
    repair::apply(
        db,
        &PagePlan {
            logical: &logical,
            physical: &forest,
        },
        &BTreeSet::new(),
        &owners,
        clock,
        revision,
        &mut step,
    )
}

fn original_death(db: &Connection, sent: &Snapshot) -> Result<bool, Error> {
    let Some(server) = &sent.base_server_id else {
        return Ok(false);
    };
    if sent.base_server_version <= 0 {
        return Ok(false);
    }
    let tag = sent.key.tag().map_err(|_| Error::InvalidData)?;
    let raw: Option<Vec<u8>> = db.query_row("SELECT envelope FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_id=? AND server_version=? AND reason=5 AND disposition IN(2,7)",params![tag,server,sent.base_server_version],|r|r.get(0)).optional()?;
    let Some(raw) = raw else { return Ok(false) };
    // Merely sharing an identity or an older rejection is insufficient. The
    // exact request must have been based on this actual consumed tombstone.
    Ok(arrivals::decode(&raw)?.iter().any(|e| {
        e.deleted && e.tag == tag && &e.id == server && e.version == sent.base_server_version
    }))
}
