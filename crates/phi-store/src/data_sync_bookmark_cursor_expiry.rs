//! Bookmark cursor completion-time retention, independent of local raw dates.
use super::*;
use phi_core::sync::owned_retention::tombstone_expired;
#[path = "data_sync_bookmark_expiry_evidence.rs"]
mod evidence;
#[path = "data_sync_bookmark_owner_purge.rs"]
pub(in crate::data::sync) mod owner_purge;

fn proofs(db: &Connection) -> Result<BTreeMap<BookmarkUuid, evidence::Proof>, Error> {
    let mut out = evidence::proofs(db)?;
    for (id, p) in owner_purge::proofs(db)? {
        if out.get(&id).is_some_and(|old| old.revision == p.revision) {
            return Err(Error::InvalidData);
        }
        if out.get(&id).is_none_or(|old| old.revision < p.revision) {
            out.insert(id, p);
        }
    }
    let size: usize = out
        .iter()
        .map(|(id, p)| {
            id.as_bytes().len()
                + p.cursor.owner.as_ref().map_or(0, Vec::len)
                + p.cursor.server_id.as_ref().map_or(0, String::len)
                + p.cursor.baseline.as_ref().map_or(0, Vec::len)
        })
        .sum();
    if out.len() > landing::MAX_ROWS || size > landing::MAX_INPUT_BYTES {
        return Err(Error::RecoveryRequired);
    }
    Ok(out)
}

pub(in crate::data::sync) fn retained_keys(db: &Connection) -> Result<Vec<EntityKey>, Error> {
    let mut keys = orphans::retained_keys(db)?;
    keys.extend(proofs(db)?.keys().map(key));
    Ok(keys)
}
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    proofs(db)?;
    Ok(())
}
/// Exhausted descendants stay proof-only after cursor removal. A current row
/// or a later local deletion incarnation always shadows this old witness.
pub(super) fn deletion_history(
    db: &Connection,
    cursors: &BTreeMap<BookmarkUuid, state::Cursor>,
) -> Result<BTreeMap<BookmarkUuid, state::Cursor>, Error> {
    let mut out = BTreeMap::new();
    let discarded = orphans::proofs(db)?;
    for (id, proof) in proofs(db)? {
        if discarded
            .get(&id)
            .is_some_and(|p| p.revision > proof.revision)
        {
            continue;
        }
        let latest:Option<(i64,i64,i64,String)>=db.query_row("SELECT reason,disposition,server_version,server_id FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? ORDER BY server_version DESC LIMIT 1",[key(&id).tag().map_err(|_|Error::InvalidData)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        if latest.is_some_and(|(reason, disposition, version, server)| {
            reason == 5
                && disposition == 7
                && version >= proof.cursor.version
                && proof.cursor.server_id.as_ref() == Some(&server)
        }) {
            continue;
        }
        if (proof.rejections == 3 || proof.cursor.pending_delete)
            && !cursors.contains_key(&id)
            && crate::data::deletion::evidence::latest(db, &id)?
                .is_some_and(|d| Some(d.revision) == proof.decision_revision)
        {
            let mut c = proof.cursor;
            c.blocked=db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_version>? AND reason=3 AND inferred_kind=3 AND disposition IN(2,4,10))",params![key(&id).tag().map_err(|_|Error::InvalidData)?,c.version],|r|r.get(0))?;
            out.insert(id, c);
        }
    }
    Ok(out)
}

/// Newer expiry captures supersede older dead-owner history. These cursors
/// exist only in the current landing view; no cache restoration writes SQL.
pub(super) struct History {
    pub covered: BTreeSet<BookmarkUuid>,
    rejected: BTreeMap<BookmarkUuid, (i64, i64, u8)>,
}
pub(super) fn restore_history(
    db: &Connection,
    cursors: &mut BTreeMap<BookmarkUuid, state::Cursor>,
    deaths: &BTreeMap<BookmarkUuid, i64>,
) -> Result<History, Error> {
    let proofs = proofs(db)?;
    let discarded = orphans::proofs(db)?;
    let mut covered = BTreeSet::new();
    let mut rejected = BTreeMap::new();
    for (id, proof) in proofs {
        if discarded
            .get(&id)
            .is_some_and(|p| p.revision > proof.revision)
        {
            continue;
        }
        covered.insert(id.clone());
        if cursors.contains_key(&id) || proof.cursor.deleted_before_publish {
            continue;
        }
        let tag = key(&id).tag().map_err(|_| Error::InvalidData)?;
        let mut c = proof.cursor;
        if proof.rejections > 0 {
            rejected.insert(
                id.clone(),
                (
                    proof.decision_revision.ok_or(Error::InvalidData)?,
                    c.delete_stamp.ok_or(Error::InvalidData)?,
                    proof.rejections,
                ),
            );
        }
        c.blocked=db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_version>? AND reason=3 AND inferred_kind=3 AND disposition IN(2,4,10))",params![tag,c.version],|r|r.get(0))?;
        if let Some(version) = deaths.get(&id) {
            c.version = *version;
            c.delete_stamp = None;
            c.pending_delete = false;
            c.deleted_at = Some(proof.removed_at);
            c.baseline = None;
            c.baseline_source = None;
        }
        cursors.insert(id, c);
    }
    Ok(History { covered, rejected })
}

/// Actual parked input can create a cursor from the transaction-local history.
/// Persist its original rejection incarnation in that same page transaction;
/// a materialized live value or consumed death has already cleared the stamp.
pub(super) fn retain_parked_rejections(
    db: &Connection,
    history: &History,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    for (id, (revision, stamp, count)) in &history.rejected {
        let Some(c) = state::read(db, id)? else {
            continue;
        };
        if c.local.is_none()
            && c.pending_delete == (*count < 3)
            && c.deleted_at.is_some() == (*count == 3)
            && c.delete_stamp == Some(*stamp)
        {
            if crate::data::deletion::evidence::latest(db, id)?
                .is_none_or(|d| d.revision != *revision)
            {
                return Err(Error::InvalidData);
            }
            db.execute(
                "UPDATE entity_cursors SET delete_rejections=? WHERE kind=3 AND identity=?",
                params![i64::from(*count), id.as_bytes()],
            )?;
            after()?;
        }
    }
    Ok(())
}

/// A repeated account death for a retired, unclaimed identity is already a
/// terminal result. Consume its raw proof without manufacturing a new cursor.
/// The returned version also fences cached live input replayed solely to match
/// that death. It never fences a newer actual resurrection.
pub(super) fn consume_deaths(
    db: &Connection,
    cursors: &BTreeMap<BookmarkUuid, state::Cursor>,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<BTreeMap<BookmarkUuid, i64>, Error> {
    let mut consumed = BTreeMap::new();
    for (id, proof) in proofs(db)? {
        if cursors.contains_key(&id) {
            continue;
        }
        let tag = key(&id).tag().map_err(|_| Error::InvalidData)?;
        let raw:Option<(String,String,i64,i64,i64)>=db.query_row("SELECT birthday,server_id,server_version,reason,disposition FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? ORDER BY server_version DESC LIMIT 1",[&tag],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
        let Some((birthday, server, version, 5, disposition)) = raw else {
            continue;
        };
        if !matches!(disposition, 3 | 7)
            || version < proof.cursor.version
            || proof
                .cursor
                .server_id
                .as_ref()
                .is_some_and(|old| old != &server)
            || metadata::publication::unknown(db, &key(&id))?
        {
            continue;
        }
        db.execute("UPDATE unreadable_arrivals SET disposition=7 WHERE birthday=? AND tag_hash=? AND server_version=? AND reason=5 AND disposition=3",params![birthday,tag,version])?;
        db.execute("DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",params![birthday,tag,version])?;
        db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version<?",params![version,birthday,tag,version])?;
        consumed.insert(id, version);
        after()?;
    }
    Ok(consumed)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub examined: usize,
    pub expired: usize,
    pub deferred: usize,
    pub more: bool,
    after: Option<BookmarkUuid>,
}
impl Store<'_, '_> {
    pub fn sweep_sync_bookmark_cursor_retention(
        &mut self,
        token: MountToken,
        handle: &Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        self.round_step(|store| {
            store.sweep_sync_bookmark_cursor_retention_step(token, handle, wall_ms)
        })
    }
    fn sweep_sync_bookmark_cursor_retention_step(
        &mut self,
        token: MountToken,
        handle: &Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(handle)?;
        publish::gate(&self.db, &active)?;
        if wall_ms < 0 {
            return Err(Error::InvalidData);
        }
        if active.recovery_only {
            return Err(Error::RecoveryRequired);
        }
        if active.bookmark_cursor_retention_done {
            self.sync_session.active = Some(active);
            return Ok(Progress::default());
        }
        let ids = self.db.prepare("SELECT identity FROM entity_cursors WHERE kind=3 AND deleted_at_ms IS NOT NULL AND identity>? ORDER BY identity LIMIT 26")?.query_map([active.bookmark_cursor_retention_after.as_ref().map_or(&[][..],BookmarkUuid::as_bytes)],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
        let mut p = Progress {
            more: ids.len() > 25,
            ..Default::default()
        };
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle_checked(|db| {
            for (index,id) in ids.iter().take(25).enumerate() {
                let id=BookmarkUuid::from_utf8(id).map_err(|_|Error::InvalidData)?;
                p.examined+=1; p.after=Some(id.clone());
                let c=state::read(db,&id)?.ok_or(Error::InvalidData)?;
                if !tombstone_expired(c.deleted_at,wall_ms).map_err(|_|Error::InvalidData)? { continue; }
                let rejections:i64=db.query_row("SELECT delete_rejections FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()],|r|r.get(0))?;
                let retained:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid WHERE b.status IN(0,1,3) AND p.kind=3 AND p.identity=?)",[id.as_bytes()],|r|r.get(0))?;
                if c.local.is_some() || c.pending_delete || c.blocked || c.pending.is_some() || c.server.is_some() || c.baseline.is_some() || c.outbound.is_some() || c.pending_owner.is_some() || retained || metadata::publication::held(db,&key(&id))? {
                    p.deferred+=1; continue;
                }
                evidence::record(db,&id,&c,rejections,active.state.enrollment_epoch,wall_ms)?;
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncBookmarkCursorRetention(index*2))?;
                db.execute("DELETE FROM live_rejections WHERE kind=3 AND identity=?",[id.as_bytes()])?;
                db.execute("DELETE FROM entity_cursors WHERE kind=3 AND identity=?",[id.as_bytes()])?;
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncBookmarkCursorRetention(index*2+1))?;
                #[cfg(not(test))] let _=index;
                p.expired+=1;
            }
            Ok(())
        },|db| super::super::validate(db).map(|_| ()))?;
        active.bookmark_cursor_retention_after = p.after.clone();
        active.bookmark_cursor_retention_done = !p.more;
        self.sync_session.active = Some(active);
        Ok(p)
    }
}
