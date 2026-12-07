//! A9 keeps the local decision until the actual reconstructed row commits.
use super::*;
use crate::data::sync::journal;
use phi_core::ids::BatchId;

pub(super) fn eligible(
    db: &Connection,
    key: &Key,
    history: Option<&History>,
    next: &updates::Entity,
) -> Result<bool, Error> {
    let Some(h) = history.filter(|h| h.pending_delete && !h.blocked) else {
        return Ok(false);
    };
    if h.baseline.is_some() || h.server.is_some() {
        return Ok(h.id.is_some() && h.version > 0
            || publication::detached(db, &entity_key(key), h.id.as_deref(), h.version)?);
    }
    Ok(deletions::origin(db, key)?.is_some_and(|o| {
        next.version > o.version && next.id == h.id.as_deref().unwrap_or(&o.server)
    }))
}

pub(super) fn reconstruct(
    logical: &landing::Input,
    plan: &landing::Plan,
    physical: &mut materialization::Input,
    arrivals: &BTreeMap<Key, &Incoming>,
) -> Result<(), Error> {
    for key in &plan.cancelled_deletes {
        if physical
            .rows
            .iter()
            .any(|r| r.identity.as_ref() == Some(key))
            || physical.steps.iter().any(|s| &s.key == key)
        {
            continue;
        }
        // Newer equal-value stamps can cancel a deletion without a native value
        // step. The missing row still has to exist before its decision clears.
        let raw = plan
            .rebaselined
            .get(key)
            .or_else(|| logical.cursors.get(key).and_then(|c| c.baseline.as_ref()))
            .or_else(|| arrivals.get(key).map(|a| &a.plaintext))
            .ok_or(Error::InvalidData)?;
        let at = physical
            .steps
            .iter()
            .position(|s| matches!(s.action, landing::Action::Delete))
            .unwrap_or(physical.steps.len());
        physical.steps.insert(
            at,
            landing::Step {
                key: key.clone(),
                action: landing::Action::Update {
                    payload: raw.clone(),
                },
            },
        );
    }
    Ok(())
}

pub(super) fn apply(
    db: &Connection,
    logical: &landing::Plan,
    physical: &materialization::Plan,
    arrivals: &BTreeMap<Key, &Incoming>,
    absent_dead_owners: &BTreeSet<Key>,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    let keys: BTreeSet<_> = logical
        .superseded_by_delete
        .iter()
        .chain(logical.cancelled_deletes.intersection(&physical.applied))
        .collect();
    let mut batches = BTreeSet::new();
    for key in &keys {
        let mut q=db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=0 AND c.kind=4 AND c.identity=?")?;
        for raw in q.query_map([key.encode()], |r| r.get::<_, Vec<u8>>(0))? {
            batches.insert(BatchId::from_bytes(
                raw?.try_into().map_err(|_| Error::InvalidData)?,
            ));
        }
    }
    for batch in batches {
        journal::withdraw_unsent(db, batch, |_| after())?;
    }
    for key in &logical.superseded_by_delete {
        let next = arrivals.get(key).ok_or(Error::InvalidData)?;
        // The actual live payload advances CAS history even when its field
        // stamps lose to the user's local delete. Keep the original decision.
        // A dead owner's absent accepted row also retains actual input until
        // its separate purge capture can retire the cursor. No deletion stamp
        // or publication intent is manufactured by this historical update.
        let changed=db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=?,server_provenance=3 WHERE kind=4 AND identity=? AND (pending_delete=1 OR ?) AND local_claim IS NULL",params![next.transport.id,next.transport.version,next.plaintext,key.encode(),absent_dead_owners.contains(key)])?;
        if changed != 1 {
            return Err(Error::InvalidData);
        }
        after()?;
        db.execute("UPDATE unreadable_arrivals SET disposition=10 WHERE tag_hash=? AND server_version<=? AND reason=3 AND inferred_kind=4 AND disposition=0",params![next.transport.tag,next.transport.version])?;
        after()?;
    }
    Ok(())
}
