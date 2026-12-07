//! Read-only new identity proposals and atomic row/cursor/request reservation.
use super::*;
use phi_core::ids::generate_bookmark_uuid;

pub(in crate::data::sync) struct Proposal {
    pub local: String,
    pub parent: Option<Vec<u8>>,
}

pub(in crate::data::sync) struct Context<'a> {
    pub store: StoreId,
    pub operation: OperationId,
    pub deferred_owners: &'a BTreeSet<Vec<u8>>,
    pub oversized_rows: &'a BTreeSet<String>,
    /// Set when a proposal whose dependencies are confirmed is held back only
    /// by `deferred_owners`: an edit that the next round publishes.
    pub deferred_ready: &'a std::cell::Cell<bool>,
}

fn collision(
    db: &Connection,
    key: &EntityKey,
    retained: &BTreeSet<Vec<u8>>,
) -> Result<bool, Error> {
    let tag = key.tag().map_err(|_| Error::InvalidData)?;
    Ok(retained.contains(&key.identity)
        || db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind IN(1,2) AND sync_uuid=?) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=3 AND identity=?) OR EXISTS(SELECT 1 FROM prepared_commits WHERE kind=3 AND identity=?) OR EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=?) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?) OR EXISTS(SELECT 1 FROM live_rejections WHERE kind=3 AND identity=?)",params![key.identity,key.identity,key.identity,tag,tag,key.identity],|r|r.get::<_,bool>(0))?)
}

/// These proposals are not claims. The caller merges their identities with
/// existing live candidates before applying the common owned queue policy.
pub(in crate::data::sync) fn candidates(
    db: &Connection,
    context: &Context<'_>,
) -> Result<BTreeMap<Vec<u8>, Proposal>, Error> {
    state::bound_rows(db)?;
    state::validate_origins(db)?;
    let retained: BTreeSet<_> = retained_keys(db)?.into_iter().map(|k| k.identity).collect();
    let mut q = db.prepare("SELECT local_id FROM tab_rows t WHERE row_kind IN(1,2) AND sync_uuid IS NULL AND NOT EXISTS(SELECT 1 FROM bookmark_roots r WHERE r.root_id=t.local_id) ORDER BY local_id")?;
    let mut rows = q.query([])?;
    let mut ancestry = BTreeMap::new();
    let mut found = BTreeMap::new();
    let mut ordinal = 0u64;
    let mut bytes = 0usize;
    while let Some(row) = rows.next()? {
        let local: String = row.get(0)?;
        let id = generate_bookmark_uuid(context.store, context.operation, ordinal);
        ordinal = ordinal.checked_add(1).ok_or(Error::Exhausted)?;
        if context.oversized_rows.contains(&local) {
            continue;
        }
        let Some(snapshot) = publication::initial_snapshot(db, &local, &id, &mut ancestry)? else {
            continue;
        };
        let deferred = snapshot
            .dependencies
            .iter()
            .any(|k| k.kind == Kind::Space && context.deferred_owners.contains(&k.identity));
        let mut ready = true;
        for dependency in &snapshot.dependencies {
            ready &= metadata::publication::confirmed(db, dependency)?;
        }
        if deferred {
            // What the deferral holds back is not proposed in this round
            // either way; one whose dependencies are confirmed goes out with
            // the next round.
            if ready {
                context.deferred_ready.set(true);
            }
            continue;
        }
        if !ready {
            continue;
        }
        if collision(db, &snapshot.key, &retained)? {
            return Err(Error::RecoveryRequired);
        }
        let parent = snapshot
            .dependencies
            .iter()
            .find(|k| k.kind == Kind::Bookmark)
            .map(|k| k.identity.clone());
        // Keep identity/ancestry metadata only. Retaining every encoded proposal
        // would make a large valid forest exceed a single request's byte limit.
        bytes = bytes
            .checked_add(id.as_bytes().len() + local.len() + parent.as_ref().map_or(0, Vec::len))
            .ok_or(Error::RecoveryRequired)?;
        if bytes > 2 * landing::MAX_INPUT_BYTES + 36 * landing::MAX_ROWS {
            return Err(Error::RecoveryRequired);
        }
        if found
            .insert(id.as_bytes().to_vec(), Proposal { local, parent })
            .is_some()
        {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(found)
}

/// Called in the exact prepared-request transaction, before journal insertion.
/// Only entries which survived request sizing can gain an identity. Every new
/// row and cursor write participates in the same rollback/unknown-COMMIT result.
pub(in crate::data::sync) fn record(
    db: &Connection,
    j: &journal::Journal,
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let retained: BTreeSet<_> = retained_keys(db)?.into_iter().map(|k| k.identity).collect();
    let mut ancestry = BTreeMap::new();
    for (index, entry) in j.artifact.record().entries.iter().enumerate() {
        let sent = &entry.snapshot;
        if sent.key.kind != Kind::Bookmark {
            return Err(Error::InvalidData);
        }
        let id = BookmarkUuid::from_utf8(&sent.key.identity).map_err(|_| Error::InvalidData)?;
        if state::read(db, &id)?.is_some() {
            if publication::snapshot(db, &sent.key)?.as_ref() != Some(sent) {
                return Err(Error::StaleSession);
            }
            continue;
        }
        let local = sent.local_claim.as_deref().ok_or(Error::InvalidData)?;
        let current = publication::initial_snapshot(db, local, &id, &mut ancestry)?
            .ok_or(Error::StaleSession)?;
        if &current != sent || collision(db, &sent.key, &retained)? {
            return Err(Error::RecoveryRequired);
        }
        for dependency in &sent.dependencies {
            if !metadata::publication::confirmed(db, dependency)? {
                return Err(Error::StaleSession);
            }
        }
        let owner = sent
            .dependencies
            .iter()
            .find(|k| k.kind == Kind::Space)
            .ok_or(Error::InvalidData)?
            .identity
            .clone();
        if db.execute("UPDATE tab_rows SET sync_uuid=? WHERE local_id=? AND row_kind IN(1,2) AND sync_uuid IS NULL AND revision=?",params![id.as_bytes(),local,sent.local_revision])?!=1 {return Err(Error::StaleSession);}
        after(index * 2)?;
        state::put(
            db,
            &id,
            &state::Cursor {
                local: Some(local.into()),
                owner: Some(owner),
                outbound: sent.projection.clone(),
                ..Default::default()
            },
        )?;
        after(index * 2 + 1)?;
    }
    Ok(())
}
