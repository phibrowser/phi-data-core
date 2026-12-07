//! Typed matching and consumption of raw Rule tombstones. A held or uncertain
//! source grants no destructive authority. The caller commits rows, cursors,
//! original envelopes and the pull marker in one transaction.
use super::*;

struct Tombstone {
    birthday: String,
    tag: String,
    id: String,
    version: i64,
}
fn latest(db: &Connection, id: &RuleUuid) -> Result<Option<Tombstone>, Error> {
    let tag = key(id).tag().map_err(|_| Error::InvalidData)?;
    // Looking at the greatest retained version also excludes a contradictory
    // tombstone or an unreadable newer live value. Neither is a delete permit.
    type Raw = (String, String, i64, i64, i64);
    let raw: Option<Raw> = db.query_row("SELECT birthday,server_id,server_version,reason,disposition FROM unreadable_arrivals WHERE tag_hash=? ORDER BY server_version DESC LIMIT 1",[&tag],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    Ok(
        raw.and_then(|(birthday, id, version, reason, disposition)| {
            (reason == 5 && matches!(disposition, 3 | 7)).then_some(Tombstone {
                birthday,
                tag,
                id,
                version,
            })
        }),
    )
}
pub(super) fn yielded(db: &Connection, id: &RuleUuid, c: &Cursor) -> Result<bool, Error> {
    Ok(!c.tombstone
        && c.local.is_some()
        && c.server.is_none()
        && (latest(db, id)?
            .is_some_and(|t| c.version == t.version && c.server_id.as_ref() == Some(&t.id))
            || publication::tombstones::association(
                db,
                &key(id),
                c.server_id.as_deref(),
                c.version,
            )?))
}
pub(super) fn live_version(db: &Connection, id: &RuleUuid, version: i64) -> Result<bool, Error> {
    let tag = key(id).tag().map_err(|_| Error::InvalidData)?;
    let tomb:Option<i64>=db.query_row("SELECT max(server_version) FROM unreadable_arrivals WHERE tag_hash=? AND reason IN (4,5) AND disposition IN (3,7,8)",[tag],|r|r.get(0))?;
    Ok(tomb.is_none_or(|v| version > v))
}
pub(super) fn has_tombstone(db: &Connection, id: &RuleUuid, version: i64) -> Result<bool, Error> {
    Ok(latest(db, id)?.is_some_and(|t| t.version >= version))
}
pub(super) fn apply(
    db: &Connection,
    incoming: &[Incoming],
    owners: &BTreeMap<SpaceUuid, landing::Owner>,
    selected: &policy::selection::Selection,
    transfers: &mut Vec<landing::Step>,
    now: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<BTreeSet<Target>, Error> {
    let mut cursors = cursors(db)?;
    // Cursor GC deliberately forgets the merge baseline. Retained raw history
    // must not resurrect it on a later empty pull. A redelivered tombstone is
    // native T1 (no current identity), while its receipt remains auditable.
    let retired = expiry::retired_keys(db)?
        .into_iter()
        .map(|key| RuleUuid::from_utf8(&key.identity).map_err(|_| Error::InvalidData))
        .collect::<Result<BTreeSet<_>, _>>()?;
    for id in &retired {
        if !cursors.contains_key(id)
            && let Some(t) = latest(db, id)?
        {
            consume(db, &t, after)?;
        }
    }
    // A readable old live record can identify a previously unmatched tag even
    // when a newer tombstone has already superseded its plaintext.
    for item in incoming {
        if let Ok(id) = identity(&item.plaintext)
            && decoded(&item.plaintext, &id).is_ok()
            && latest(db, &id)?.is_some()
            && (!retired.contains(&id) || cursors.contains_key(&id))
        {
            cursors.entry(id).or_default();
        }
    }
    let rows = rows(db)?;
    let mut buckets = BTreeSet::new();
    for (id, mut c) in cursors {
        let Some(t) = latest(db, &id)? else { continue };
        if t.version < c.version
            || (t.version == c.version
                && (c.server.is_some() || c.server_id.as_ref().is_some_and(|old| old != &t.id)))
        {
            continue;
        }
        if !c.tombstone
            && c.server.is_none()
            && c.version == t.version
            && c.server_id.as_ref() == Some(&t.id)
        {
            consume(db, &t, after)?;
            continue;
        }
        let row = rows.iter().find(|r| r.identity.as_ref() == Some(&id));
        let live = row.filter(|r| !r.deleted);
        let projection = live
            .map(|r| local_rules::projection::project(db, r.id.as_str()))
            .transpose()?
            .flatten();
        let pending = if let Some(r) = live {
            db.query_row(
                "SELECT pending_local_edit FROM url_rules WHERE local_id=?",
                [r.id.as_str()],
                |r| r.get::<_, bool>(0),
            )?
        } else {
            false
        };
        let uncertain = metadata::publication::unknown(db, &key(&id))?;
        let unresolved = live.is_some_and(|r| owner(owners, &r.target).is_none())
            || (live.is_some() && projection.is_none());
        let mut defer = uncertain || unresolved || !comparable(&c);
        let mut input = landing::Input {
            owners: owners.clone(),
            ..Default::default()
        };
        input.tombstones.insert(id.clone());
        if let Some(p) = &projection {
            input.local.insert(id.clone(), p.encode());
        }
        let content_or_target = if let Some((p, b)) = projection.as_ref().zip(c.baseline.as_ref()) {
            let current = decoded(&p.encode(), &id)?;
            let baseline = decoded(b, &id)?;
            content(&current) != content(&baseline)
                || value(&current.host).updated_at_ms != value(&baseline.host).updated_at_ms
                || current.target_space_uuid != baseline.target_space_uuid
        } else {
            true
        };
        if pending && content_or_target {
            input.edits.insert(id.clone());
        }
        if live.is_some() && owed(&c)? {
            input.unpublished.insert(id.clone());
        }
        if let Some(to) = selected.partners.get(&id) {
            input.partners.insert(id.clone(), to.clone());
        }
        if selected.busy.contains(&id) {
            input.busy.insert(id.clone());
        }
        let plan = landing::plan(&input).map_err(|_| Error::RecoveryRequired)?;
        if !defer {
            if let Some(transfer) = plan
                .steps
                .iter()
                .find(|s| matches!(s.action, landing::Action::Transfer { .. }))
            {
                transfers.push(transfer.clone());
                // The target's same-page live updates must land first. Keep
                // the source and original tombstone evidence until phase 3.
                defer = true;
            }
            defer |= plan.parked_tombstones.contains(&id);
        }
        let yield_delete = !defer && plan.yielded_tombstones.contains(&id);
        c.pending = None;
        c.pending_owner = None;
        if defer {
            c.tombstone = true;
        } else {
            c.server_id = Some(t.id.clone());
            c.version = t.version;
            c.server = None;
            c.tombstone = false;
            c.pending_delete = false;
            c.delete_stamp = None;
            if yield_delete {
                c.outbound = Some(projection.ok_or(Error::InvalidData)?.encode());
            } else {
                if let Some(row) = row {
                    buckets.insert(row.target.clone());
                }
                db.execute("DELETE FROM url_rules WHERE sync_uuid=?", [id.as_bytes()])?;
                after()?;
                c.local = None;
                c.baseline = None;
                c.outbound = None;
            }
        }
        put(db, &id, &c)?;
        after()?;
        if !defer {
            db.execute("UPDATE entity_cursors SET deleted_at_ms=?,deleted_before_publish=0,delete_rejections=0 WHERE kind=5 AND identity=?",params![if yield_delete {None} else {Some(now.max(0))},id.as_bytes()])?;
            after()?;
        }
        consume(db, &t, after)?;
    }
    Ok(buckets)
}

pub(super) fn finish_transfer(
    db: &Connection,
    id: &RuleUuid,
    now: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    let mut c = read_cursor(db, id)?.ok_or(Error::InvalidData)?;
    let t = latest(db, id)?.ok_or(Error::InvalidData)?;
    if !c.tombstone || t.version < c.version {
        return Err(Error::InvalidData);
    }
    db.execute("DELETE FROM url_rules WHERE sync_uuid=?", [id.as_bytes()])?;
    after()?;
    c.server_id = Some(t.id.clone());
    c.version = t.version;
    c.server = None;
    c.local = None;
    c.baseline = None;
    c.outbound = None;
    c.pending = None;
    c.pending_owner = None;
    c.pending_delete = false;
    c.delete_stamp = None;
    c.tombstone = false;
    put(db, id, &c)?;
    after()?;
    db.execute("UPDATE entity_cursors SET deleted_at_ms=?,deleted_before_publish=0,delete_rejections=0 WHERE kind=5 AND identity=?",params![now.max(0),id.as_bytes()])?;
    after()?;
    consume(db, &t, after)
}

fn consume(
    db: &Connection,
    t: &Tombstone,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    db.execute("UPDATE unreadable_arrivals SET disposition=7 WHERE birthday=? AND tag_hash=? AND server_version=? AND reason=5 AND disposition=3",params![t.birthday,t.tag,t.version])?;
    after()?;
    db.execute(
        "DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",
        params![t.birthday, t.tag, t.version],
    )?;
    after()?;
    // A tombstone that a later page brings again is consumed again; rows that
    // already hold its result are not rewritten (finding 3 of the replica
    // witnesses, 2026-11-23: the equal rewrites named Rules in every round
    // after a rule deletion).
    db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version<? AND (disposition<>2 OR resolved_by_version IS NOT ?1)",params![t.version,t.birthday,t.tag,t.version])?;
    after()?;
    db.execute(
        "UPDATE kind_sync_state SET had_records=1,replayed_for_empty=0 WHERE kind=5 AND (had_records<>1 OR replayed_for_empty<>0)",
        [],
    )?;
    after()
}

pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    for (id, c) in cursors(db)? {
        let deleted: Option<i64> = db.query_row(
            "SELECT deleted_at_ms FROM entity_cursors WHERE kind=5 AND identity=?",
            [id.as_bytes()],
            |r| r.get(0),
        )?;
        if c.tombstone || (deleted.is_some() && !c.pending_delete && c.delete_stamp.is_none()) {
            let tag = key(&id).tag().map_err(|_| Error::InvalidData)?;
            let mut proof = !c.tombstone
                && publication::tombstones::association(
                    db,
                    &key(&id),
                    c.server_id.as_deref(),
                    c.version,
                )?;
            let mut q=db.prepare("SELECT envelope FROM unreadable_arrivals WHERE tag_hash=? AND reason IN (4,5) AND disposition IN (2,7,8) AND server_version>=?")?;
            for raw in q.query_map(params![tag, c.version], |r| r.get::<_, Vec<u8>>(0))? {
                proof |= arrivals::decode(&raw?)?.iter().any(|e| {
                    e.deleted
                        && (c.tombstone
                            || (e.version == c.version
                                && c.server_id.as_deref() == Some(e.id.as_str())))
                });
            }
            if !proof
                || c.pending.is_some()
                || deleted.is_some_and(|v| v < 0)
                || (!c.tombstone
                    && (c.local.is_some()
                        || c.server.is_some()
                        || c.baseline.is_some()
                        || c.outbound.is_some()))
            {
                return Err(Error::InvalidData);
            }
        }
    }
    Ok(())
}
