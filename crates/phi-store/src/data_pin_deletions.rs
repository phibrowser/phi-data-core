//! Exact remote Pin deaths and yielded local survivors. The account page owns
//! row changes, request withdrawal, cursor history, raw receipts and the marker.
use super::*;
use crate::data::sync::journal;
use phi_core::{ids::BatchId, merge};
#[path = "data_pin_revival.rs"]
mod revival;
pub(in crate::data::pins) use revival::origin;

pub(super) struct Death {
    birthday: String,
    tag: String,
    server: String,
    version: i64,
}
fn latest(db: &Connection, key: &Key) -> Result<Option<Death>, Error> {
    let tag = entity_key(key).tag().map_err(|_| Error::InvalidData)?;
    type Raw = (String, String, i64, i64, i64);
    let raw:Option<Raw>=db.query_row("SELECT birthday,server_id,server_version,reason,disposition FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? ORDER BY server_version DESC LIMIT 1",[&tag],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    Ok(
        raw.and_then(|(birthday, server, version, reason, disposition)| {
            (reason == 5 && matches!(disposition, 3 | 7)).then_some(Death {
                birthday,
                tag,
                server,
                version,
            })
        }),
    )
}

/// The raw ledger may acknowledge a Pin death only alongside its terminal
/// cursor (or a later version that superseded it). Merely finding the tag is
/// insufficient to turn an unmatched tombstone into a consumed receipt.
pub(in crate::data) fn validate_receipt(
    db: &Connection,
    key: &EntityKey,
    server: &str,
    version: i64,
) -> Result<bool, Error> {
    if key.kind != projection::Kind::Pin {
        return Err(Error::InvalidData);
    }
    let pin = Key::decode(&key.identity).map_err(|_| Error::InvalidData)?;
    let accepted:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND server_version>? AND (server_payload IS NOT NULL OR reconciled_payload IS NOT NULL))",params![key.identity,version],|r|r.get(0))?;
    if accepted {
        return Ok(true);
    }
    // A conflict version alone is not evidence that the original deletion was
    // consumed. Detached revival and subsequent unpin retain the exact chain.
    if origin(db, &pin)?
        .is_some_and(|o| o.version > version || (o.version == version && o.server == server))
    {
        return Ok(true);
    }
    expiry::validate_receipt(db, &pin, server, version)
}

pub(in crate::data) fn yielded(db: &Connection, key: &Key) -> Result<bool, Error> {
    type State = (Option<String>, i64, bool);
    let state:Option<State>=db.query_row("SELECT server_id,server_version,local_claim IS NOT NULL AND pending_outbound IS NOT NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND deleted_at_ms IS NOT NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND pending_delete=0 AND deleted_before_publish=0 AND hidden=0 AND refused=0 AND purged=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let Some((Some(server), version, true)) = state else {
        return Ok(false);
    };
    if publication::tombstones::terminal_at(db, key, &server, version)? {
        return Ok(true);
    }
    let Some(death) = latest(db, key)? else {
        return Ok(false);
    };
    Ok(death.server==server && death.version==version && db.query_row("SELECT disposition=7 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",params![death.birthday,death.tag,death.version],|r|r.get::<_,bool>(0))?)
}

pub(super) fn can_revive(
    db: &Connection,
    key: &Key,
    next: &updates::Entity,
) -> Result<bool, Error> {
    type State = (Option<String>, i64, bool);
    let state:Option<State>=db.query_row("SELECT server_id,server_version,deleted_at_ms IS NOT NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND pending_delete=0 AND deleted_before_publish=0 AND hidden=0 AND refused=0 AND purged=0 FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let Some((server, version, true)) = state else {
        return Ok(false);
    };
    // Native 9.1 retains the missing association and version zero. An actual
    // later delivery compares with that current threshold, not a synthetic
    // server-death version borrowed from the rejected request.
    if publication::tombstones::unassociated::current_terminal(db, key)? {
        return Ok(next.version > version);
    }
    let Some(origin) = origin(db, key)? else {
        return Ok(false);
    };
    Ok(next.id == server.as_deref().unwrap_or(&origin.server)
        && next.version > origin.version
        && next.version >= version)
}

pub(super) fn capture(
    db: &Connection,
    input: &mut landing::Input,
    history: &BTreeMap<Key, History>,
    cursors: &[cursors::Cursor],
    gates: &crate::data::repairs::Gates,
) -> Result<BTreeMap<Key, Death>, Error> {
    let mut out = BTreeMap::new();
    for (key, h) in history {
        let Some(death) = latest(db, key)? else {
            continue;
        };
        if h.version > death.version
            || h.id.as_ref().is_some_and(|id| id != &death.server)
            || (h.version == death.version && h.server.is_some())
            || gates.footprint(&[], std::slice::from_ref(key)).is_some()
            || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=1 AND c.kind=4 AND c.identity=?)",[key.encode()],|r|r.get::<_,bool>(0))?
        {
            continue;
        }
        // A locally reserved first create has no authority over a same-tag
        // remote death. P4 or an actual accepted request must prove ownership.
        let origin = origin(db, key)?;
        if (h.id.is_none() || h.version == 0) && origin.is_none() {
            // A rejected ordinary edit retains its accepted comparison
            // baseline even when INVALID resets the transport association.
            if h.baseline.is_none()
                || h.server.is_some()
                || !publication::detached(db, &entity_key(key), h.id.as_deref(), h.version)?
            {
                continue;
            }
        }
        if h.id.is_none() && origin.as_ref().is_some_and(|o| o.server != death.server) {
            continue;
        }
        if db.query_row("SELECT pending_inbound IS NOT NULL OR hidden OR refused OR purged FROM entity_cursors WHERE kind=4 AND identity=?",[key.encode()],|r|r.get::<_,bool>(0))? {continue;}
        let cursor = cursors
            .iter()
            .find(|c| c.key == *key)
            .ok_or(Error::InvalidData)?;
        // INVALID detached this survivor from its old CAS base. Replaying the
        // already consumed death cannot authorize another identical attempt.
        // A subsequent local unpin may still finish against that known death.
        if cursor.claim.is_some()
            && origin
                .as_ref()
                .is_some_and(|o| h.version < o.version && death.version <= o.version)
        {
            continue;
        }
        if let Some(id) = &cursor.claim {
            if gates.footprint(std::slice::from_ref(id), &[]).is_some() {
                continue;
            }
            // The current physical scope/owner and a complete projection are
            // required to delete or preserve a live claim.
            if !input.local.contains_key(key)
                || !input
                    .owners
                    .iter()
                    .any(|o| o.identity == *key.owner() && o.eligible)
            {
                continue;
            }
            if let Some(raw) = input.local.get(key) {
                if let Some(base) = h.baseline.as_ref().or(h.server.as_ref()) {
                    let local = pin(raw, key)?;
                    let base = pin(base, key)?;
                    if merge::pin_content_signature(&local) != merge::pin_content_signature(&base) {
                        input.edits.insert(key.clone());
                    }
                } else if origin.is_some() {
                    input.edits.insert(key.clone());
                } else {
                    continue;
                }
            }
            // This is the native unpublished-merge predicate, including exact
            // stamp/unknown-carrier differences, independent of local rank edits.
            if h.server
                .as_ref()
                .zip(h.baseline.as_ref())
                .is_some_and(|(a, b)| a != b)
            {
                input.unpublished.insert(key.clone());
            }
        }
        input.tombstones.insert(key.clone());
        out.insert(key.clone(), death);
    }
    Ok(out)
}

pub(super) fn finish(
    db: &Connection,
    input: &landing::Input,
    logical: &landing::Plan,
    physical: &materialization::Plan,
    deaths: &BTreeMap<Key, Death>,
    wall: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    for (key, death) in deaths {
        let survive = logical.yielded_tombstones.contains(key);
        if !survive && !physical.deleted.contains(key) {
            continue;
        }
        let mut q=db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=0 AND c.kind=4 AND c.identity=?")?;
        let batches = q
            .query_map([key.encode()], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(q);
        for b in batches {
            journal::withdraw_unsent(
                db,
                BatchId::from_bytes(b.try_into().map_err(|_| Error::InvalidData)?),
                |_| after(),
            )?;
        }
        let outbound = if survive {
            Some(input.local.get(key).ok_or(Error::InvalidData)?)
        } else {
            None
        };
        // A death that a later page brings again is finished again; rows that
        // already hold its result are not rewritten (finding 3 of the replica
        // witnesses, 2026-11-23: the equal rewrites named Pins and Bookmarks
        // in every round after a pane of a unit was deleted).
        db.execute("UPDATE entity_cursors SET server_id=?1,server_version=?2,server_payload=NULL,server_provenance=NULL,reconciled_payload=NULL,reconciled_provenance=NULL,pending_outbound=?3,local_claim=CASE WHEN ?4 THEN local_claim ELSE NULL END,pending_partner_lineage=CASE WHEN ?5 THEN pending_partner_lineage ELSE NULL END,pending_inbound=NULL,pending_owner_uuid=NULL,pending_tombstone=0,pending_delete=0,deleted_before_publish=0,delete_decided_at=NULL,delete_rejections=0,deleted_at_ms=coalesce(deleted_at_ms,?6) WHERE kind=4 AND identity=?7 AND (server_id IS NOT ?1 OR server_version IS NOT ?2 OR server_payload IS NOT NULL OR server_provenance IS NOT NULL OR reconciled_payload IS NOT NULL OR reconciled_provenance IS NOT NULL OR pending_outbound IS NOT ?3 OR (NOT ?4 AND local_claim IS NOT NULL) OR (NOT ?5 AND pending_partner_lineage IS NOT NULL) OR pending_inbound IS NOT NULL OR pending_owner_uuid IS NOT NULL OR pending_tombstone<>0 OR pending_delete<>0 OR deleted_before_publish<>0 OR delete_decided_at IS NOT NULL OR delete_rejections<>0 OR deleted_at_ms IS NULL)",params![death.server,death.version,outbound,survive,survive,wall.max(0),key.encode()])?;
        after()?;
        db.execute("UPDATE unreadable_arrivals SET disposition=7 WHERE birthday=? AND tag_hash=? AND server_version=? AND reason=5 AND disposition=3",params![death.birthday,death.tag,death.version])?;
        db.execute("DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",params![death.birthday,death.tag,death.version])?;
        db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version<? AND (disposition<>2 OR resolved_by_version IS NOT ?1)",params![death.version,death.birthday,death.tag,death.version])?;
        db.execute(
            "UPDATE kind_sync_state SET had_records=1,replayed_for_empty=0 WHERE kind=4 AND (had_records<>1 OR replayed_for_empty<>0)",
            [],
        )?;
        after()?;
    }
    Ok(())
}

/// Removing a physical partner does not author an unlink register. Preserve
/// the survivor's complete current projection, then replace its physical link
/// with a baseline-bound wait in the same page transaction.
pub(super) fn waits(
    db: &Connection,
    logical: &landing::Input,
    before: &materialization::Input,
    after: &mut materialization::Plan,
    payloads: &mut BTreeMap<Key, Vec<u8>>,
) -> Result<Option<BTreeSet<Key>>, Error> {
    let removed: BTreeSet<_> = before
        .rows
        .iter()
        .filter(|r| {
            r.identity
                .as_ref()
                .is_some_and(|k| after.deleted.contains(k))
        })
        .map(|r| &r.pin.id)
        .collect();
    let mut preserved = BTreeSet::new();
    for row in &after.rows {
        let Some(old) = before.rows.iter().find(|old| old.pin.id == row.pin.id) else {
            continue;
        };
        let Some(partner) = old
            .pin
            .split_partner
            .as_ref()
            .filter(|id| removed.contains(id))
        else {
            continue;
        };
        if row.pin.split_partner.is_some() {
            continue;
        }
        let Some(key) = &row.identity else {
            return Ok(None);
        };
        let target = before
            .rows
            .iter()
            .find(|r| r.pin.id == *partner)
            .and_then(|r| r.identity.as_ref())
            .ok_or(Error::InvalidData)?;
        // The survivor's own actual arrival can land on the same page as its
        // partner's death. Its admitted projection already owns every field;
        // when that projection still names the removed partner, record the
        // same baseline-bound wait that a separate death page would record.
        // Any other split value is left to the coherence check.
        if let Some(raw) = payloads.get(key) {
            let lineage =
                pin_identity::local_lineage_key(value(&pin(raw, key)?.split_partner_uuid).str());
            if pin_identity::local_lineages_equal(&lineage, target.lineage()) {
                after.pending_partners.insert(key.clone(), lineage);
            }
            continue;
        }
        if db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=1 AND c.kind=4 AND c.identity=?)",[key.encode()],|r|r.get::<_,bool>(0))? {return Ok(None)}
        let Some(raw) = logical.local.get(key) else {
            return Ok(None);
        };
        let lineage =
            pin_identity::local_lineage_key(value(&pin(raw, key)?.split_partner_uuid).str());
        if !pin_identity::local_lineages_equal(&lineage, target.lineage()) {
            return Ok(None);
        }
        after.pending_partners.insert(key.clone(), lineage);
        payloads.insert(key.clone(), raw.clone());
        preserved.insert(key.clone());
    }
    Ok(Some(preserved))
}

pub(super) fn preserve_waits(
    db: &Connection,
    keys: &BTreeSet<Key>,
    payloads: &BTreeMap<Key, Vec<u8>>,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    for key in keys {
        let raw = payloads.get(key).ok_or(Error::InvalidData)?;
        let server: Option<Vec<u8>> = db.query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| r.get(0),
        )?;
        let outbound = server
            .as_ref()
            .map(|s| equivalent(s, raw))
            .transpose()?
            .is_none_or(|same| !same)
            .then_some(raw);
        // Existing first reservations/yielded survivors still have no accepted
        // comparison baseline. Their pending projection owns these exact fields.
        db.execute("UPDATE entity_cursors SET reconciled_payload=CASE WHEN reconciled_payload IS NULL AND server_payload IS NULL THEN NULL ELSE ? END,reconciled_provenance=CASE WHEN reconciled_payload IS NULL AND server_payload IS NULL THEN NULL ELSE 3 END,pending_outbound=? WHERE kind=4 AND identity=?",params![raw,outbound,key.encode()])?;
        after()?;
    }
    Ok(())
}

pub(in crate::data::pins) fn proven_at(
    db: &Connection,
    key: &Key,
    server: &str,
    version: i64,
) -> Result<bool, Error> {
    if publication::tombstones::terminal_at(db, key, server, version)? {
        return Ok(true);
    }
    // The retirement capture proves the earlier terminal decision. A later
    // contradictory delivery may temporarily hold this raw version again;
    // that cannot erase its retained actual death or the newer consumed death.
    // This historical check never grants an active cursor's origin authority.
    let tag = entity_key(key).tag().map_err(|_| Error::InvalidData)?;
    let raw:Option<Vec<u8>>=db.query_row("SELECT envelope FROM unreadable_arrivals WHERE birthday=(SELECT birthday FROM sync_state WHERE singleton=1) AND tag_hash=? AND server_version=? AND reason IN(4,5)",params![tag,version],|r|r.get(0)).optional()?;
    Ok(raw
        .as_deref()
        .map(crate::data::sync::arrivals::decode)
        .transpose()?
        .is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e.deleted && e.id == server && e.version == version && e.tag == tag)
        }))
}
