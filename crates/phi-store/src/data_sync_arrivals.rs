//! Lossless page evidence and unmatched deletions. Connected domain handlers
//! consume recognized arrivals in the same transaction; other data stays held.
use super::*;
use phi_core::{keys::open_symmetric, projection};

const MAGIC: &[u8] = b"phi-sync-arrival-v1\0";
pub(in crate::data) fn held_for_key(
    db: &Connection,
    key: &phi_core::sync::prepared::EntityKey,
) -> Result<bool, Error> {
    let tag = key.tag().map_err(|_| Error::InvalidData)?;
    db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=?1 AND disposition IN(0,8)) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?1)", [tag], |r| r.get(0)).map_err(Into::into)
}
// Advance when a previously-held family gains an interpretation path, even if
// the wire decoder itself is unchanged. Otherwise a past marker strands it.
const BUILD: &str = "phi-sync-landing-v13";
const MAX_EVIDENCE: usize = 64 * 1024 * 1024;
const UNREADABLE: i64 = 1;
const UNKNOWN_KIND: i64 = 2;
const LANDING_PENDING: i64 = 3;
const CONTRADICTORY: i64 = 4;
const TOMBSTONE: i64 = 5;
/// A decrypted Pin whose lineage fails the native guard. No client treats it as
/// a Pin; it stays raw (disposition 0) for a later readable version and never
/// joins the pending-scope proof set (owner decision 2026-10-30).
const INVALID_IDENTITY: i64 = 6;

pub(super) struct Plan {
    birthday: String,
    entries: Vec<Arrival>,
    received_count: usize,
    key: [u8; 32],
    now: i64,
    more: bool,
    pub high_water: Option<i64>,
    #[cfg(test)]
    pub failure: Option<tests::Failure>,
}
struct Arrival {
    ordinal: usize,
    entity: updates::Entity,
    kind: Option<i64>,
    reason: i64,
    plaintext: Option<Vec<u8>>,
}
pub(super) fn plan(
    db: &Connection,
    page: &updates::Page,
    key: &SymmetricKey,
    fingerprint: [u8; 32],
    now: i64,
) -> Result<Plan, Error> {
    let mut entries = Vec::new();
    let mut high_water = None;
    let mut observed = page
        .entries
        .iter()
        .map(|e| updates::decode_entity(&e.raw).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, _>>()?;
    // Retry changed decoder/key evidence, context-dependent Settings and settled
    // Profile reincarnations. A later local scope choice can admit held Settings.
    // The marker replay is armed separately before dispatch; retrying the raw
    // envelope here also covers a server that no longer emits that old version.
    let retry_profiles = metadata::deletion::retry_tags(db)?;
    let mut q=db.prepare("SELECT envelope,tag_hash,key_fingerprint,build_discriminator,inferred_kind FROM unreadable_arrivals WHERE (disposition=0 AND reason<>4 AND (key_fingerprint<>? OR build_discriminator<>? OR (inferred_kind IN (1,3,4,5,6) AND reason=3))) OR (disposition=2 AND inferred_kind IN(3,5) AND reason=3 AND EXISTS(SELECT 1 FROM unmatched_tombstones t WHERE t.birthday=unreadable_arrivals.birthday AND t.tag_hash=unreadable_arrivals.tag_hash)) ORDER BY tag_hash,server_version")?;
    let mut rows = q.query(params![fingerprint.as_slice(), BUILD])?;
    let mut bytes = observed.iter().try_fold(0usize, |total, e| {
        total.checked_add(e.raw.len()).ok_or(Error::InvalidData)
    })?;
    if bytes > MAX_EVIDENCE || observed.len() > 200_000 {
        return Err(Error::InvalidData);
    }
    while let Some(row) = rows.next()? {
        if row.get::<_, Vec<u8>>(2)? == fingerprint
            && row.get::<_, String>(3)? == BUILD
            && !matches!(row.get::<_, Option<i64>>(4)?, Some(1 | 3..=5))
            && !retry_profiles.contains(&row.get::<_, String>(1)?)
        {
            continue;
        }
        let raw: Vec<u8> = row.get(0)?;
        let retry = decode(&raw)?;
        let Some(next) = bytes.checked_add(raw.len()).filter(|n| *n <= MAX_EVIDENCE) else {
            break;
        };
        if observed.len() + retry.len() > 200_000 {
            break;
        }
        bytes = next;
        observed.extend(retry);
    }
    for (ordinal, entry) in observed.iter().enumerate() {
        if entry.id.is_empty() || entry.tag.is_empty() || entry.version <= 0 {
            return Err(Error::InvalidData);
        }
        let mut plaintext = None;
        let (kind, reason) = if entry.deleted {
            (None, TOMBSTONE)
        } else {
            match open_symmetric(&entry.ciphertext, key)
                .ok()
                .and_then(|plain| {
                    wire::PhiEntity::decode(plain.expose())
                        .ok()
                        .map(|decoded| (decoded, plain.expose().to_vec()))
                }) {
                None => (None, UNREADABLE),
                Some((plain, bytes)) => match projection::Kind::of(&plain) {
                    Ok(kind) => {
                        if phi_core::sync::prepared::EntityKey::from_payload(&bytes)
                            .ok()
                            .and_then(|key| key.tag().ok())
                            .as_deref()
                            == Some(entry.tag.as_str())
                        {
                            if let Some(stamp) = projection::logical_max(&plain) {
                                high_water =
                                    Some(high_water.map_or(stamp, |old: i64| old.max(stamp)));
                            }
                            plaintext = Some(bytes);
                        }
                        let guard_rejected = matches!(
                            &plain.kind,
                            Some(wire::EntityKind::PinTab(pin))
                                if !phi_core::pin_identity::accepts_lineage(&pin.pin_uuid)
                        );
                        if guard_rejected {
                            plaintext = None;
                            (Some(kind as i64), INVALID_IDENTITY)
                        } else {
                            (Some(kind as i64), LANDING_PENDING)
                        }
                    }
                    Err(_) => (None, UNKNOWN_KIND),
                },
            }
        };
        entries.push(Arrival {
            ordinal,
            entity: updates::decode_entity(&entry.raw).map_err(|_| Error::InvalidData)?,
            kind,
            reason,
            plaintext,
        });
    }
    // A newer tombstone resolves older unreadable retries independent of page
    // order. Equal-version contradictions never become a last-writer winner.
    entries.sort_by(|a, b| {
        (&a.entity.tag, a.entity.version, &a.entity.raw).cmp(&(
            &b.entity.tag,
            b.entity.version,
            &b.entity.raw,
        ))
    });
    Ok(Plan {
        birthday: page.birthday.clone(),
        entries,
        received_count: page.entries.len(),
        key: fingerprint,
        now,
        more: page.more,
        high_water,
        #[cfg(test)]
        failure: None,
    })
}

pub(super) fn rule_work(db: &Connection, plan: &Plan) -> Result<Vec<owned_rules::Incoming>, Error> {
    let mut arrivals: Vec<_> = plan
        .entries
        .iter()
        .filter(|a| a.kind == Some(5) && a.reason == LANDING_PENDING && a.plaintext.is_some())
        .collect();
    arrivals.sort_by_key(|a| a.ordinal);
    let mut out = Vec::new();
    for a in arrivals {
        if db.query_row("SELECT disposition IN (0,2) AND reason=3 AND inferred_kind=5 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",params![plan.birthday,a.entity.tag,a.entity.version],|r|r.get::<_,bool>(0))? {
            out.push(owned_rules::Incoming {transport:updates::decode_entity(&a.entity.raw).map_err(|_|Error::InvalidData)?,plaintext:a.plaintext.clone().ok_or(Error::InvalidData)?});
        }
    }
    Ok(out)
}

pub(super) fn bookmark_work(
    db: &Connection,
    plan: &Plan,
) -> Result<Vec<bookmarks::Incoming>, Error> {
    let mut arrivals: Vec<_> = plan
        .entries
        .iter()
        .filter(|a| a.kind == Some(3) && a.reason == LANDING_PENDING && a.plaintext.is_some())
        .collect();
    arrivals.sort_by_key(|a| a.ordinal);
    let mut out = Vec::new();
    for a in arrivals {
        if db.query_row("SELECT disposition IN(0,2) AND reason=3 AND inferred_kind=3 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",params![plan.birthday,a.entity.tag,a.entity.version],|r|r.get::<_,bool>(0))? {
            out.push(bookmarks::Incoming {transport:updates::decode_entity(&a.entity.raw).map_err(|_|Error::InvalidData)?,plaintext:a.plaintext.clone().ok_or(Error::InvalidData)?});
        }
    }
    Ok(out)
}

pub(super) fn pin_work(db: &Connection, plan: &Plan) -> Result<Vec<pins::PageIncoming>, Error> {
    let mut arrivals: Vec<_> = plan
        .entries
        .iter()
        .filter(|a| a.kind == Some(4) && a.reason == LANDING_PENDING && a.plaintext.is_some())
        .collect();
    arrivals.sort_by_key(|a| a.ordinal);
    let mut out = Vec::new();
    for a in arrivals {
        if db.query_row("SELECT disposition IN(0,2) AND reason=3 AND inferred_kind=4 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",params![plan.birthday,a.entity.tag,a.entity.version],|r|r.get::<_,bool>(0))? {
            out.push(pins::PageIncoming {
                transport:updates::decode_entity(&a.entity.raw).map_err(|_|Error::InvalidData)?,
                plaintext:a.plaintext.clone().ok_or(Error::InvalidData)?,
            });
        }
    }
    Ok(out)
}

/// Only actual arrivals in this round defer new identity proposals. Retried
/// parked evidence must not starve unsigned local rows indefinitely. The wire
/// Space is diagnostic here; it grants no mapping or destructive authority.
pub(super) fn bookmark_deferred(
    plan: &Plan,
    previous: &BTreeSet<Vec<u8>>,
) -> Result<BTreeSet<Vec<u8>>, Error> {
    let mut out = previous.clone();
    let mut bytes = out.iter().try_fold(0usize, |sum, id| {
        sum.checked_add(id.len()).ok_or(Error::RecoveryRequired)
    })?;
    for a in &plan.entries {
        if a.ordinal >= plan.received_count || a.kind != Some(3) {
            continue;
        }
        let Some(plain) = &a.plaintext else { continue };
        let Some(wire::EntityKind::Bookmark(b)) = wire::PhiEntity::decode(plain)
            .map_err(|_| Error::InvalidData)?
            .kind
        else {
            return Err(Error::InvalidData);
        };
        let owner = wire::value(&b.space_uuid).str();
        if owner.is_empty() || out.contains(owner.as_bytes()) {
            continue;
        }
        bytes = bytes
            .checked_add(owner.len())
            .ok_or(Error::RecoveryRequired)?;
        if bytes > MAX_EVIDENCE || out.len() >= 200_000 {
            return Err(Error::RecoveryRequired);
        }
        out.insert(owner.as_bytes().to_vec());
    }
    Ok(out)
}

pub(super) fn tombstone_work(plan: &Plan) -> BTreeSet<(String, i64)> {
    plan.entries
        .iter()
        .filter(|a| a.entity.deleted)
        .map(|a| (a.entity.tag.clone(), a.entity.version))
        .collect()
}

pub(super) fn retry_needed(db: &Connection, fingerprint: &[u8; 32]) -> Result<bool, Error> {
    let changed:bool = db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE disposition=0 AND reason<>4 AND (key_fingerprint<>? OR build_discriminator<>?))",params![fingerprint.as_slice(),BUILD],|r|r.get(0))?;
    if changed {
        return Ok(true);
    }
    for tag in metadata::deletion::retry_tags(db)? {
        if db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE disposition=0 AND reason=3 AND inferred_kind=6 AND tag_hash=?)",[tag],|r|r.get::<_,bool>(0))? { return Ok(true); }
    }
    Ok(false)
}
pub(super) fn encode(envelopes: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    if envelopes.is_empty() || envelopes.len() > 200_000 {
        return Err(Error::InvalidData);
    }
    let mut size = MAGIC.len() + 4;
    for raw in envelopes {
        size = size
            .checked_add(4)
            .and_then(|n| n.checked_add(raw.len()))
            .filter(|n| *n <= MAX_EVIDENCE)
            .ok_or(Error::InvalidData)?;
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(envelopes.len() as u32).to_be_bytes());
    for raw in envelopes {
        out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        out.extend_from_slice(raw);
    }
    Ok(out)
}
fn number(bytes: &mut &[u8]) -> Result<usize, Error> {
    let n = u32::from_be_bytes(
        bytes
            .get(..4)
            .ok_or(Error::InvalidData)?
            .try_into()
            .map_err(|_| Error::InvalidData)?,
    );
    *bytes = &bytes[4..];
    Ok(n as usize)
}
pub(in crate::data) fn decode(raw: &[u8]) -> Result<Vec<updates::Entity>, Error> {
    if raw.len() > MAX_EVIDENCE {
        return Err(Error::InvalidData);
    }
    let mut bytes = raw.strip_prefix(MAGIC).ok_or(Error::UnsupportedState)?;
    let count = number(&mut bytes)?;
    if count == 0 || count > 200_000 || count > bytes.len() / 4 {
        return Err(Error::InvalidData);
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for _ in 0..count {
        let len = number(&mut bytes)?;
        let raw = bytes.get(..len).ok_or(Error::InvalidData)?;
        let entity = updates::decode_entity(raw).map_err(|_| Error::InvalidData)?;
        if !seen.insert(raw) {
            return Err(Error::InvalidData);
        }
        out.push(entity);
        bytes = &bytes[len..];
    }
    if !bytes.is_empty() {
        return Err(Error::InvalidData);
    }
    Ok(out)
}
/// Lands the readable records of a page that the metadata and the settings
/// own and records what stays held. Their landings add the families that
/// they can change to `declared`; the bookkeeping of held input changes none.
pub(super) fn apply(
    db: &Connection,
    state: &State,
    plan: &Plan,
    declared: &std::cell::Cell<read::Families>,
) -> Result<(), Error> {
    legacy_baseline::yield_to(
        db,
        plan.entries
            .iter()
            .filter(|a| a.ordinal < plan.received_count)
            .map(|a| &a.entity),
    )?;
    let mut detached = std::collections::BTreeSet::new();
    let mut q = db.prepare(
        "SELECT kind,identity FROM entity_cursors WHERE kind IN (1,2,3,4,5,6) AND server_payload IS NULL",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let kind: u8 = row.get(0)?;
        let key = phi_core::sync::prepared::EntityKey {
            kind: projection::Kind::from_number(kind).map_err(|_| Error::InvalidData)?,
            identity: row.get(1)?,
        };
        // Only a typed native 9.1 terminal may reopen a previously consumed Pin
        // on actual redelivery. Empty pages cannot reactivate cached input.
        if kind == 4
            && !pins::publication::tombstones::unassociated::current_terminal(
                db,
                &phi_core::pin_identity::Key::decode(&key.identity)
                    .map_err(|_| Error::InvalidData)?,
            )?
        {
            continue;
        }
        detached.insert((i64::from(kind), key.tag().map_err(|_| Error::InvalidData)?));
    }
    drop(rows);
    drop(q);
    for key in pins::expiry::detached_keys(db)? {
        detached.insert((4, key.tag().map_err(|_| Error::InvalidData)?));
    }
    for kind in 1..=6 {
        db.execute("INSERT OR IGNORE INTO kind_sync_state(kind,enabled,replay_required,marker_moved_while_gated,last_enrollment_token,last_drained_birthday,had_records,replayed_for_empty,cursor_loss) VALUES(?,1,?,0,NULL,NULL,0,0,0)",params![kind,state.replay_in_progress])?;
    }
    let mut at = 0;
    while at < plan.entries.len() {
        let arrival = &plan.entries[at];
        let e = &arrival.entity;
        let end = at
            + plan.entries[at..]
                .iter()
                .take_while(|a| a.entity.tag == e.tag && a.entity.version == e.version)
                .count();
        let group = &plan.entries[at..end];
        at = end;
        type Previous = (Vec<u8>, i64, Option<i64>, i64, i64, Option<i64>);
        let previous: Option<Previous> = db.query_row("SELECT envelope,retry_count,inferred_kind,reason,disposition,resolved_by_version FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",params![plan.birthday,e.tag,e.version],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
        let (mut raw, retries) = if let Some((bytes, retries, ..)) = &previous {
            (
                decode(bytes)?
                    .into_iter()
                    .map(|e| e.raw)
                    .collect::<BTreeSet<_>>(),
                retries.checked_add(1).ok_or(Error::Exhausted)?,
            )
        } else {
            (BTreeSet::new(), 0)
        };
        for a in group {
            raw.insert(a.entity.raw.clone());
        }
        let raw: Vec<_> = raw.into_iter().collect();
        let mut reason = if raw.len() > 1 {
            CONTRADICTORY
        } else {
            arrival.reason
        };
        let mut kind = if raw.len() > 1 { None } else { arrival.kind };
        let first = updates::decode_entity(&raw[0]).map_err(|_| Error::InvalidData)?;
        let raw = encode(&raw)?;
        let mut disposition = if reason == TOMBSTONE { 3 } else { 0 };
        let mut resolved = None;
        if reason == CONTRADICTORY && previous.as_ref().is_some_and(|p| matches!(p.4, 7 | 8)) {
            // Keep the already persisted decision history, but withdraw new
            // effect authority until a strictly newer version resolves it.
            disposition = 8;
        }

        if let Some((old, _, old_kind, old_reason, old_disposition, old_resolved)) = &previous
            && old == &raw
            && *old_disposition != 0
            && !(matches!(old_disposition, 1 | 6 | 10)
                && old_kind.is_some_and(|kind| detached.contains(&(kind, e.tag.clone()))))
        {
            // Re-observing the same ciphertext cannot revoke a completed
            // interpretation merely because today's key no longer opens it.
            kind = *old_kind;
            reason = *old_reason;
            disposition = *old_disposition;
            resolved = *old_resolved;
        }
        db.execute("INSERT INTO unreadable_arrivals(birthday,tag_hash,server_version,server_id,envelope,inferred_kind,reason,key_fingerprint,build_discriminator,retry_count,last_seen_ms,disposition,resolved_by_version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(birthday,tag_hash,server_version) DO UPDATE SET server_id=excluded.server_id,envelope=excluded.envelope,inferred_kind=excluded.inferred_kind,reason=excluded.reason,key_fingerprint=excluded.key_fingerprint,build_discriminator=excluded.build_discriminator,retry_count=excluded.retry_count,last_seen_ms=max(last_seen_ms,excluded.last_seen_ms),disposition=excluded.disposition,resolved_by_version=excluded.resolved_by_version",
            params![plan.birthday,e.tag,e.version,first.id,raw,kind,reason,plan.key.as_slice(),BUILD,retries,plan.now,disposition,resolved])?;
        if previous.is_none() && reason == UNKNOWN_KIND && kind.is_none() {
            // Review R-g2-4: unknown-kind input first recorded during a
            // pending Pin scope choice is marked; earlier input is not.
            crate::data::pin_scope::unknown_kind::record(
                db,
                &plan.birthday,
                state.enrollment_epoch,
                &e.tag,
                e.version,
            )?;
        }
        if let Some(kind) = kind {
            db.execute(
                "UPDATE kind_sync_state SET had_records=1,replayed_for_empty=0 WHERE kind=?",
                [kind],
            )?;
        }
        if let Some(deletion) = group.iter().find(|a| a.entity.deleted) {
            let e = &deletion.entity;
            db.execute("INSERT INTO unmatched_tombstones(birthday,tag_hash,server_id,server_version,first_seen_ms,last_seen_ms,replay_generation) VALUES(?,?,?,?,?,?,?) ON CONFLICT(birthday,tag_hash) DO UPDATE SET server_id=CASE WHEN excluded.server_version>server_version THEN excluded.server_id ELSE server_id END,server_version=max(server_version,excluded.server_version),first_seen_ms=min(first_seen_ms,excluded.first_seen_ms),last_seen_ms=max(last_seen_ms,excluded.last_seen_ms),replay_generation=max(replay_generation,excluded.replay_generation)",params![plan.birthday,e.tag,e.id,e.version,plan.now,plan.now,state.replay_generation])?;
        }
        db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=(SELECT server_version FROM unmatched_tombstones t WHERE t.birthday=unreadable_arrivals.birthday AND t.tag_hash=unreadable_arrivals.tag_hash) WHERE birthday=? AND tag_hash=? AND server_version<(SELECT server_version FROM unmatched_tombstones WHERE birthday=? AND tag_hash=?)",params![plan.birthday,e.tag,plan.birthday,e.tag])?;
        if matches!(kind,Some(1|2|6)) && reason == LANDING_PENDING
            && db.query_row("SELECT disposition=0 OR (inferred_kind IN (2,6) AND disposition=2) FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",params![plan.birthday,e.tag,e.version],|r|r.get::<_,bool>(0))?
            && let Some(plain) = &arrival.plaintext
        {
            let revision=header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
            let applied=if kind==Some(1) {read::touched(db,declared,read::SETTINGS_LANDING,|| settings::sync::land(db,e,plain,revision,crate::data::pin_scope::remote::Context {birthday:&plan.birthday,epoch:state.enrollment_epoch}, |_index| {
                #[cfg(test)] tests::fail(plan.failure,tests::Failure::SyncSetting(_index))?;
                Ok(())
            }))?} else {read::touched(db,declared,read::METADATA_LANDING,|| metadata::land(db,e,plain))?};
            if applied {
                db.execute("UPDATE unreadable_arrivals SET disposition=? WHERE birthday=? AND tag_hash=? AND server_version=? AND disposition=0",params![if kind==Some(1){1}else if kind==Some(2) && metadata::space_tombstones::blocked(db,&phi_core::sync::prepared::EntityKey::from_payload(plain).map_err(|_|Error::InvalidData)?)? {9}else{6},plan.birthday,e.tag,e.version])?;
            }
        }
    }
    // Reconcile after the whole page, also when an older tombstone arrives on a
    // later page. A strictly newer successfully interpreted live record wins;
    // an unreadable/new contradictory record cannot authorize this resolution.
    let mut q=db.prepare("SELECT birthday,tag_hash,max(server_version) FROM unreadable_arrivals WHERE disposition IN (1,6) GROUP BY birthday,tag_hash")?;
    let records = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (birthday, tag, version) in records {
        db.execute("UPDATE unreadable_arrivals SET disposition=4,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version<?",params![version,birthday,tag,version])?;
        db.execute(
            "DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<?",
            params![birthday, tag, version],
        )?;
    }
    reconcile_settings_cursor(db)?;
    reconcile_metadata_cursors(db)?;
    read::touched(db, declared, read::PROFILE_TOMBSTONES, || {
        metadata::tombstones::apply(db, plan.now.max(0))
    })?;
    read::touched(db, declared, read::SPACE_TOMBSTONES, || {
        metadata::space_tombstones::apply(db, plan.now.max(0))
    })?;
    let settings_tag = phi_core::merge::client_tag_hash("phi-settings");
    db.execute("DELETE FROM unmatched_tombstones WHERE tag_hash=? AND EXISTS(SELECT 1 FROM unreadable_arrivals a WHERE a.birthday=unmatched_tombstones.birthday AND a.tag_hash=unmatched_tombstones.tag_hash AND a.disposition=5 AND a.server_version>=unmatched_tombstones.server_version)",[&settings_tag])?;
    if latest_settings(db)?.is_none_or(|(_, disposition)| disposition != 3) {
        db.execute("UPDATE sync_state SET settings_heal_rounds=0 WHERE singleton=1 AND settings_heal_rounds<>0",[])?;
    }
    if !plan.more {
        db.execute("UPDATE kind_sync_state SET replay_required=0,last_enrollment_token=?,last_drained_birthday=?,replayed_for_empty=(had_records=0),cursor_loss=0",params![state.enrollment_token,plan.birthday])?;
    }
    Ok(())
}

fn latest_settings(db: &Connection) -> Result<Option<(i64, i64)>, Error> {
    db.query_row("SELECT server_version,disposition FROM unreadable_arrivals WHERE tag_hash=? ORDER BY server_version DESC LIMIT 1",[phi_core::merge::client_tag_hash("phi-settings")],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(Into::into)
}
pub(super) fn reconcile_metadata_cursors(db: &Connection) -> Result<(), Error> {
    let mut q=db.prepare("SELECT kind,identity,server_version FROM entity_cursors WHERE kind IN (2,3,4,5,6) AND server_payload IS NOT NULL AND server_version>0 AND deleted_at_ms IS NULL AND pending_tombstone=0")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = phi_core::sync::prepared::EntityKey {
            kind: projection::Kind::from_number(row.get(0)?).map_err(|_| Error::InvalidData)?,
            identity: row.get(1)?,
        };
        let version: i64 = row.get(2)?;
        let tag = key.tag().map_err(|_| Error::InvalidData)?;
        db.execute("UPDATE unreadable_arrivals SET disposition=4,resolved_by_version=? WHERE tag_hash=? AND server_version<?",params![version,tag,version])?;
        db.execute(
            "DELETE FROM unmatched_tombstones WHERE tag_hash=? AND server_version<?",
            params![tag, version],
        )?;
    }
    metadata::tombstones::reconcile_deleted_versions(db)?;
    Ok(())
}
pub(super) fn reconcile_settings_cursor(db: &Connection) -> Result<(), Error> {
    let version: Option<i64> = db
        .query_row(
            "SELECT server_version FROM entity_cursors WHERE kind=1 AND server_payload IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(version) = version {
        let tag = phi_core::merge::client_tag_hash("phi-settings");
        db.execute("UPDATE unreadable_arrivals SET disposition=4,resolved_by_version=? WHERE tag_hash=? AND server_version<?",params![version,tag,version])?;
        db.execute(
            "DELETE FROM unmatched_tombstones WHERE tag_hash=? AND server_version<?",
            params![tag, version],
        )?;
    }
    if latest_settings(db)?.is_none_or(|(_, disposition)| disposition != 3) {
        db.execute("UPDATE sync_state SET settings_heal_rounds=0 WHERE singleton=1 AND settings_heal_rounds<>0",[])?;
    }
    Ok(())
}
pub(super) fn finish_settings_round(db: &Connection) -> Result<(), Error> {
    let Some((version, 3)) = latest_settings(db)? else {
        return Ok(());
    };
    let rounds = read_state(db)?
        .ok_or(Error::InvalidData)?
        .settings_heal_rounds
        + 1;
    if rounds < 3 {
        db.execute(
            "UPDATE sync_state SET settings_heal_rounds=? WHERE singleton=1",
            [rounds],
        )?;
        return Ok(());
    }
    // A completed qualifying round, never a page or incomplete budget drain,
    // arms recreation after three rounds. Keep account values, pending edits,
    // unknown fields and tombstone proof. At-rest values are not publication
    // intent: the settings planner additionally requires an explicit local edit.
    db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0,server_payload=NULL,server_provenance=NULL WHERE kind=1",[])?;
    let tag = phi_core::merge::client_tag_hash("phi-settings");
    db.execute("UPDATE unreadable_arrivals SET disposition=5 WHERE tag_hash=? AND server_version=? AND disposition=3",params![tag,version])?;
    db.execute(
        "DELETE FROM unmatched_tombstones WHERE tag_hash=? AND server_version<=?",
        params![tag, version],
    )?;
    db.execute(
        "UPDATE sync_state SET settings_heal_rounds=0 WHERE singleton=1",
        [],
    )?;
    Ok(())
}
/// Held work reported to the host. Dormant Pin copies parked for another
/// pinned-tab scope stay in the ledger but are not held work (Mac
/// `parkedForScope`): the host must never show them.
pub(super) fn held(db: &Connection) -> Result<usize, Error> {
    let n: i64 = db.query_row(
        "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN (0,8)",
        [],
        |r| r.get(0),
    )?;
    let dormant = crate::data::pins::dormant::count(db)?;
    usize::try_from(n - dormant).map_err(|_| Error::InvalidData)
}
pub(in crate::data) fn validate(db: &Connection) -> Result<(), Error> {
    let state = read_state(db)?;
    let metadata_tags = metadata::tags(db)?;
    let deleted_space_tags = metadata::space_tombstones::blocked_tags(db)?;
    let mut receipt_keys = std::collections::BTreeMap::new();
    let mut q =
        db.prepare("SELECT kind,identity FROM entity_cursors WHERE kind IN (1,2,3,4,5,6)")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = phi_core::sync::prepared::EntityKey {
            kind: projection::Kind::from_number(row.get(0)?).map_err(|_| Error::InvalidData)?,
            identity: row.get(1)?,
        };
        if receipt_keys
            .insert(key.tag().map_err(|_| Error::InvalidData)?, key)
            .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    drop(rows);
    drop(q);
    for key in owned_rules::expiry::retired_keys(db)?
        .into_iter()
        .chain(bookmarks::retained_keys(db)?)
        .chain(pins::expiry::retained_keys(db)?)
    {
        let tag = key.tag().map_err(|_| Error::InvalidData)?;
        if receipt_keys
            .get(&tag)
            .is_some_and(|current| current != &key)
        {
            return Err(Error::InvalidData);
        }
        receipt_keys.insert(tag, key);
    }
    if state.as_ref().is_some_and(|s| s.settings_heal_rounds > 0)
        && latest_settings(db)?.is_none_or(|(_, disposition)| disposition != 3)
    {
        return Err(Error::InvalidData);
    }
    let mut kinds = db.prepare("SELECT kind,enabled,replay_required,marker_moved_while_gated,last_enrollment_token,last_drained_birthday,had_records,replayed_for_empty,cursor_loss FROM kind_sync_state ORDER BY kind")?;
    let mut rows = kinds.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        count += 1;
        let state = state
            .as_ref()
            .filter(|s| s.enrollment_token.is_some())
            .ok_or(Error::InvalidData)?;
        let token: Option<Vec<u8>> = row.get(4)?;
        let birthday: Option<String> = row.get(5)?;
        if row.get::<_, i64>(0)? != count
            || !row.get::<_, bool>(1)?
            || row.get::<_, bool>(3)?
            || (row.get::<_, bool>(8)? && (count != 1 || !state.cursor_loss))
            || (token.is_some() && token != state.enrollment_token)
            || (birthday.is_some() && birthday != state.birthday)
            || token.is_some() != birthday.is_some()
            || (state.full_replay_complete && (token.is_none() || row.get::<_, bool>(2)?))
            || (row.get::<_, bool>(2)? && !state.replay_in_progress)
            || (row.get::<_, bool>(7)? && row.get::<_, bool>(6)?)
        {
            return Err(Error::InvalidData);
        }
    }
    // A store imported from a legacy client's synced store carries the six
    // rows before its first pull (M6-4), with no token and no drained
    // birthday; the pull keeps them (`INSERT OR IGNORE`).
    if count
        != if state.as_ref().is_some_and(|s| s.birthday.is_some())
            || (count == 6 && crate::data::registration::imported::before_first_pull(db)?)
        {
            6
        } else {
            0
        }
    {
        return Err(Error::InvalidData);
    }
    if state.as_ref().is_some_and(|s| s.cursor_loss)
        != db.query_row(
            "SELECT EXISTS(SELECT 1 FROM kind_sync_state WHERE cursor_loss=1)",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(Error::InvalidData);
    }
    let mut stmt=db.prepare("SELECT birthday,tag_hash,server_version,server_id,envelope,inferred_kind,reason,key_fingerprint,build_discriminator,retry_count,disposition,resolved_by_version FROM unreadable_arrivals")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let state = state
            .as_ref()
            .filter(|s| s.enrollment_token.is_some())
            .ok_or(Error::InvalidData)?;
        let birthday: String = r.get(0)?;
        let tag: String = r.get(1)?;
        let version: i64 = r.get(2)?;
        let id: String = r.get(3)?;
        let entries = decode(&r.get::<_, Vec<u8>>(4)?)?;
        let reason: i64 = r.get(6)?;
        let disposition: i64 = r.get(10)?;
        let resolved: Option<i64> = r.get(11)?;
        if Some(&birthday) != state.birthday.as_ref()
            || tag.is_empty()
            || version <= 0
            || id.is_empty()
            || entries[0].id != id
            || entries
                .iter()
                .any(|e| e.tag != tag || e.version != version || e.id.is_empty())
            || matches!(reason, LANDING_PENDING | INVALID_IDENTITY)
                != r.get::<_, Option<i64>>(5)?.is_some()
            || !(1..=6).contains(&reason)
            || (reason == INVALID_IDENTITY
                && (r.get::<_, Option<i64>>(5)? != Some(4) || disposition != 0))
            || (entries.len() > 1) != (reason == CONTRADICTORY)
            || (reason == TOMBSTONE && !entries[0].deleted)
            || (reason != TOMBSTONE && reason != CONTRADICTORY && entries[0].deleted)
            || r.get::<_, Option<Vec<u8>>>(7)?
                .is_none_or(|v| v.len() != 32)
            || ![
                "phi-sync-landing-v1",
                "phi-sync-landing-v2",
                "phi-sync-landing-v3",
                "phi-sync-landing-v4",
                "phi-sync-landing-v5",
                "phi-sync-landing-v6",
                "phi-sync-landing-v7",
                "phi-sync-landing-v8",
                "phi-sync-landing-v9",
                "phi-sync-landing-v10",
                "phi-sync-landing-v11",
                "phi-sync-landing-v12",
                BUILD,
            ]
            .contains(&r.get::<_, String>(8)?.as_str())
            || r.get::<_, i64>(9)? < 0
            || ![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10].contains(&disposition)
            || matches!(disposition, 2 | 4) != resolved.is_some()
            || (disposition == 3 && reason != TOMBSTONE)
            || (disposition == 5
                && (reason != TOMBSTONE || tag != phi_core::merge::client_tag_hash("phi-settings")))
            || (disposition == 1
                && (reason != LANDING_PENDING
                    || r.get::<_, Option<i64>>(5)? != Some(1)
                    || tag != phi_core::merge::client_tag_hash("phi-settings")))
        {
            return Err(Error::InvalidData);
        }
        if let Some(newer) = resolved {
            let proof:Option<Vec<u8>>=db.query_row("SELECT envelope FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",params![birthday,tag,newer],|r|r.get(0)).optional()?;
            let raw_proof = proof
                .as_deref()
                .map(decode)
                .transpose()?
                .is_some_and(|entries| entries.iter().any(|e| e.deleted == (disposition == 2)));
            let receipt_proof = receipt_keys
                .get(&tag)
                .map(|key| {
                    if disposition == 4 {
                        journal::has_accepted_version(db, key, newer)
                    } else {
                        journal::has_accepted_tombstone_version(db, key, newer)
                    }
                })
                .transpose()?
                .unwrap_or(false);
            if newer <= version || (!raw_proof && !receipt_proof) {
                return Err(Error::InvalidData);
            }
        }
        if disposition == 1 && !db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=1 AND identity=CAST('phi-settings' AS BLOB))",[],|r|r.get::<_,bool>(0))? { return Err(Error::InvalidData); }
        let inferred_kind: Option<i64> = r.get(5)?;
        if disposition == 10
            && (reason != LANDING_PENDING
                || !matches!(inferred_kind, Some(3..=5))
                || receipt_keys
                    .get(&tag)
                    .is_none_or(|key| Some(key.kind as i64) != inferred_kind))
        {
            return Err(Error::InvalidData);
        }
        if disposition == 6
            && (reason != LANDING_PENDING
                || !matches!(r.get::<_, Option<i64>>(5)?, Some(2 | 6))
                || !metadata_tags.contains(&(r.get(5)?, tag.clone())))
        {
            return Err(Error::InvalidData);
        }
        if disposition == 9
            && (reason != LANDING_PENDING
                || r.get::<_, Option<i64>>(5)? != Some(2)
                || !deleted_space_tags.contains(&tag))
        {
            return Err(Error::InvalidData);
        }
        let mut consumed_pin_death = false;
        if matches!(disposition, 7 | 8)
            && let Some(key) = receipt_keys
                .get(&tag)
                .filter(|k| k.kind == projection::Kind::Pin)
        {
            for death in entries.iter().filter(|e| e.deleted) {
                consumed_pin_death |=
                    pins::validate_deletion_receipt(db, key, &death.id, death.version)?;
            }
        }
        if disposition == 8
            && (reason != CONTRADICTORY
                || !(metadata_tags.contains(&(6, tag.clone()))
                    || deleted_space_tags.contains(&tag)
                    || receipt_keys.get(&tag).is_some_and(|k| {
                        matches!(k.kind, projection::Kind::Rule | projection::Kind::Bookmark)
                    })
                    || consumed_pin_death)
                || !entries.iter().any(|e| e.deleted))
        {
            return Err(Error::InvalidData);
        }
        if disposition == 7 && (reason != TOMBSTONE || !(metadata_tags.contains(&(6, tag.clone())) || deleted_space_tags.contains(&tag)
                    || receipt_keys.get(&tag).is_some_and(|k| matches!(k.kind, projection::Kind::Rule | projection::Kind::Bookmark))
                    || consumed_pin_death) || db.query_row("SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?)",params![birthday,tag,version],|r|r.get::<_,bool>(0))?) {return Err(Error::InvalidData);}
        if disposition == 5 && db.query_row("SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?)",params![birthday,tag,version],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData);}
    }
    let mut stmt=db.prepare("SELECT birthday,tag_hash,server_id,server_version,first_seen_ms,last_seen_ms,replay_generation FROM unmatched_tombstones")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let state = state.as_ref().ok_or(Error::InvalidData)?;
        let birthday: String = r.get(0)?;
        let tag: String = r.get(1)?;
        let id: String = r.get(2)?;
        let version: i64 = r.get(3)?;
        if Some(&birthday) != state.birthday.as_ref()
            || tag.is_empty()
            || id.is_empty()
            || version <= 0
            || r.get::<_, i64>(4)? > r.get(5)?
            || r.get::<_, i64>(6)? > state.replay_generation
        {
            return Err(Error::InvalidData);
        }
        let raw:Vec<u8>=db.query_row("SELECT envelope FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",params![birthday,tag,version],|r|r.get(0)).optional()?.ok_or(Error::InvalidData)?;
        if !decode(&raw)?.iter().any(|e| e.deleted && e.id == id) {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
