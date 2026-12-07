//! Typed Bookmark tombstones. Raw pending deaths remain unmatched until a
//! complete plan can consume them; the raw ledger is the durable deferral state.
use super::*;

pub(super) struct Tombstone {
    birthday: String,
    tag: String,
    server_id: String,
    version: i64,
}

/// A durable local survivor can publish against its confirmed tombstone, never
/// as a blind create. A newer unknown/contradictory envelope is not this proof.
pub(super) fn yielded(
    db: &Connection,
    id: &BookmarkUuid,
    c: &state::Cursor,
) -> Result<bool, Error> {
    if c.deleted_at.is_none()
        || c.local.is_none()
        || c.outbound.is_none()
        || c.server.is_some()
        || c.baseline.is_some()
        || c.pending.is_some()
        || c.blocked
        || c.pending_delete
        || c.deleted_before_publish
        || c.server_id.is_none()
        || c.version <= 0
    {
        return Ok(false);
    }
    type Proof = (String, i64, i64, i64);
    let raw:Option<Proof> = db.query_row("SELECT server_id,server_version,reason,disposition FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? ORDER BY server_version DESC LIMIT 1",[key(id).tag().map_err(|_|Error::InvalidData)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
    Ok(raw.is_some_and(|(server, version, reason, disposition)| {
        reason == 5
            && disposition == 7
            && version == c.version
            && c.server_id.as_ref() == Some(&server)
    }))
}
pub(super) fn capture(
    db: &Connection,
    incoming: &[Incoming],
    observed: &BTreeSet<(String, i64)>,
    retired_deaths: &BTreeMap<BookmarkUuid, i64>,
    cursors: &mut BTreeMap<BookmarkUuid, state::Cursor>,
) -> Result<BTreeMap<BookmarkUuid, Tombstone>, Error> {
    let mut ids: BTreeSet<_> = cursors.keys().cloned().collect();
    ids.extend(
        incoming
            .iter()
            .filter_map(|item| identity(&item.plaintext).ok()),
    );
    let mut out = BTreeMap::new();
    for id in ids {
        if retired_deaths.contains_key(&id) {
            continue;
        }
        let tag = key(&id).tag().map_err(|_| Error::InvalidData)?;
        type Raw = (String, String, i64, i64, i64);
        let raw:Option<Raw>=db.query_row("SELECT birthday,server_id,server_version,reason,disposition FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? ORDER BY server_version DESC LIMIT 1",[&tag],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
        let Some((birthday, server_id, version, 5, disposition)) = raw else {
            continue;
        };
        if disposition != 3 && !(disposition == 7 && observed.contains(&(tag.clone(), version))) {
            continue;
        }
        let c = cursors.entry(id.clone()).or_default();
        if c.blocked
            || c.deleted_before_publish
            || version < c.version
            || c.server_id.as_ref().is_some_and(|old| old != &server_id)
            || (version == c.version && c.server.is_some())
        {
            continue;
        }
        out.insert(
            id,
            Tombstone {
                birthday,
                tag,
                server_id,
                version,
            },
        );
    }
    Ok(out)
}

pub(super) fn attach(
    input: &mut landing::Input,
    deaths: &BTreeMap<BookmarkUuid, Tombstone>,
    eligible: &BTreeSet<BookmarkUuid>,
    cursors: &BTreeMap<BookmarkUuid, state::Cursor>,
) -> Result<(), Error> {
    for id in deaths.keys().filter(|id| eligible.contains(*id)) {
        input.tombstones.insert(id.clone());
        let c = &cursors[id];
        let Some(raw) = input.local.get(id) else {
            continue;
        };
        let current = decoded(raw, id)?;
        if let Some(base) = &c.baseline {
            let base = decoded(base, id)?;
            if merge::bookmark_content_signature(&current)
                != merge::bookmark_content_signature(&base)
                || binding(&current) != binding(&base)
            {
                input.edits.insert(id.clone());
            }
        } else if c.deleted_at.is_some() && c.server.is_none() && c.outbound.is_some() {
            // Durable yielded state survives another delivery before publication.
            input.edits.insert(id.clone());
        }
        if let Some((server, baseline)) = c.server.as_ref().zip(c.baseline.as_ref())
            && comparison(server, c.server_source.ok_or(Error::InvalidData)?)?
                != comparison(baseline, c.baseline_source.ok_or(Error::InvalidData)?)?
        {
            input.unpublished.insert(id.clone());
        }
    }
    Ok(())
}

pub(super) fn finish(
    db: &Connection,
    input: &landing::Input,
    plans: &PagePlan<'_>,
    deaths: &BTreeMap<BookmarkUuid, Tombstone>,
    cursors: &mut BTreeMap<BookmarkUuid, state::Cursor>,
    now: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<BTreeSet<BookmarkUuid>, Error> {
    let (plan, forest) = (plans.logical, plans.physical);
    let mut new_yields = BTreeSet::new();
    for id in &input.tombstones {
        if !forest.deleted.contains(id) && !plan.yielded_tombstones.contains(id) {
            continue;
        }
        let t = &deaths[id];
        let c = cursors.get_mut(id).ok_or(Error::InvalidData)?;
        if plan.yielded_tombstones.contains(id) {
            if c.deleted_at.is_none() || c.server.is_some() || c.baseline.is_some() {
                new_yields.insert(id.clone());
            }
            c.outbound = Some(input.local.get(id).ok_or(Error::InvalidData)?.clone());
        } else {
            c.local = None;
            c.outbound = None;
        }
        c.deleted_at = Some(c.deleted_at.unwrap_or(now.max(0)));
        c.server_id = Some(t.server_id.clone());
        c.version = t.version;
        c.server = None;
        c.baseline = None;
        c.server_source = None;
        c.baseline_source = None;
        c.pending = None;
        c.pending_owner = None;
        c.pending_delete = false;
        c.delete_stamp = None;
        state::put(db, id, c)?;
        db.execute(
            "UPDATE entity_cursors SET delete_rejections=0 WHERE kind=3 AND identity=?",
            [id.as_bytes()],
        )?;
        after()?;
        db.execute("UPDATE unreadable_arrivals SET disposition=7 WHERE birthday=? AND tag_hash=? AND server_version=? AND reason=5 AND disposition=3",params![t.birthday,t.tag,t.version])?;
        db.execute("DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",params![t.birthday,t.tag,t.version])?;
        db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version<?",params![t.version,t.birthday,t.tag,t.version])?;
        db.execute(
            "UPDATE kind_sync_state SET had_records=1,replayed_for_empty=0 WHERE kind=3",
            [],
        )?;
        after()?;
    }
    Ok(new_yields)
}

pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    let discards = orphans::proofs(db)?;
    for (id, c) in state::cursors(db)? {
        let Some(date) = c.deleted_at else { continue };
        if c.deleted_before_publish {
            continue;
        }
        let rejected = tombstones::rejected_terminal(db, &id, &c)?;
        if date < 0 || c.pending_delete || (c.delete_stamp.is_some() && !rejected) {
            return Err(Error::InvalidData);
        }
        let tag = key(&id).tag().map_err(|_| Error::InvalidData)?;
        let mut q=db.prepare("SELECT envelope FROM unreadable_arrivals WHERE tag_hash=? AND reason IN(4,5) AND disposition IN(2,7,8) AND server_version<=?")?;
        let mut proof = rejected
            || discards.get(&id).is_some_and(|record| record.matches(&c))
            || tombstones::accepted_association(db, &id, &c)?;
        for raw in q.query_map(params![tag, c.version], |r| r.get::<_, Vec<u8>>(0))? {
            proof |= arrivals::decode(&raw?)?.iter().any(|e| {
                e.deleted
                    && (if c.pending.is_some() {
                        e.version <= c.version
                    } else {
                        e.version == c.version
                    })
                    && c.server_id.as_deref() == Some(e.id.as_str())
            });
        }
        if !proof {
            proof = revival::detached_evidence(db, &id, &c)?;
        }
        if !proof
            || c.baseline.is_some()
            || (c.pending.is_none() && c.server.is_some())
            || (c.local.is_some() != c.outbound.is_some())
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
