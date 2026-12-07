//! Late updates of converted Pins (M4 review fix, 2026-11-04; sync-design.md
//! "Late updates of converted Pins"). After this replica applied a scope
//! conversion, a newer server version of a converted source identity (an App
//! Pin under Profile scope, for example) still arrives: a peer's request that
//! was lost and retried after the conversion, or this replica's own accepted
//! write echoed back. Its claim sits on the converted source backup, outside
//! the active scope, so the ordinary page pass cannot land it and it is not a
//! dormant copy either.
//!
//! The recorded kind-31 provenance (each converted target row and its source
//! rows, recomputed from the validated record) is the proof of lineage; the
//! title or URL signature is not consulted. The late payload is rewritten to
//! each live target identity of the active scope and merged by the ordinary
//! per-identity field merge, exactly as a held update of a converting source
//! merges inside the conversion. The target keeps its own server association
//! and publishes only when the merge changes it. Then the source backup takes
//! the late version through the ordinary landing in its own scope, so the
//! source identity's cursor advances to the arriving server version. Every
//! write belongs to the page transaction; nothing new is stored.
use super::*;

/// The newest non-contradictory arrival per key, as the page pass selects it.
fn select(incoming: &[Incoming]) -> Result<BTreeMap<Key, &Incoming>, Error> {
    let mut selected = BTreeMap::<Key, &Incoming>::new();
    let mut contradictory = BTreeSet::new();
    for item in incoming {
        let Ok(envelope) = wire::PhiEntity::decode(&item.plaintext) else {
            continue;
        };
        let Some(EntityKind::PinTab(p)) = envelope.kind else {
            continue;
        };
        let Ok(key) = Key::from_entity(&p) else {
            continue;
        };
        if cursors::payload(&item.plaintext, &key).is_err() {
            continue;
        }
        if let Some(old) = selected.get(&key) {
            if old.transport.id != item.transport.id
                || (old.transport.version == item.transport.version
                    && !equivalent(&old.plaintext, &item.plaintext)?)
            {
                contradictory.insert(key.clone());
            }
            if old.transport.version >= item.transport.version {
                continue;
            }
        }
        selected.insert(key, item);
    }
    selected.retain(|key, _| !contradictory.contains(key));
    Ok(selected)
}

fn live(row: &Row, active: Scope) -> bool {
    !row.dormant && row.owner.scope() == active
}

/// Every live target row of the active scope produced from `source`,
/// following later conversions of a target that is no longer live.
fn targets(
    links: &[(LocalTabId, Vec<LocalTabId>)],
    rows: &[Row],
    source: &LocalTabId,
    active: Scope,
) -> BTreeSet<LocalTabId> {
    let mut out = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut frontier = vec![source.clone()];
    while let Some(id) = frontier.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        for (target, sources) in links {
            if !sources.contains(&id) {
                continue;
            }
            match rows.iter().find(|r| &r.id == target) {
                Some(row) if live(row, active) => {
                    out.insert(target.clone());
                }
                Some(_) => frontier.push(target.clone()),
                None => {}
            }
        }
    }
    out
}

/// The late payload as an update of one converted target identity: target
/// lineage and owner, and a split partner named by its own converted target.
/// None when the partner has no unique converted target under that owner.
fn rewrite(
    raw: &[u8],
    source: &Key,
    target: &Key,
    links: &[(LocalTabId, Vec<LocalTabId>)],
    rows: &[Row],
    cursors: &[cursors::Cursor],
    active: Scope,
) -> Result<Option<Vec<u8>>, Error> {
    let mut entity = wire::PhiEntity::decode(raw).map_err(|_| Error::InvalidData)?;
    let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
        return Err(Error::InvalidData);
    };
    pin.pin_uuid = target.lineage().into();
    pin.owner = target.owner().clone();
    let partner = value(&pin.split_partner_uuid).str().to_owned();
    if !partner.is_empty() {
        let Some(claim) = cursors
            .iter()
            .find(|c| {
                c.key.owner() == source.owner()
                    && pin_identity::local_lineages_equal(c.key.lineage(), &partner)
            })
            .and_then(|c| c.claim.as_ref())
        else {
            return Ok(None);
        };
        let mut lineages = BTreeSet::new();
        for row in targets(links, rows, claim, active) {
            if let Some(c) = cursors.iter().find(|c| c.claim.as_ref() == Some(&row))
                && c.key.owner() == target.owner()
            {
                lineages.insert(c.key.lineage().to_owned());
            }
        }
        let mut lineages = lineages.into_iter();
        let (Some(lineage), None) = (lineages.next(), lineages.next()) else {
            return Ok(None);
        };
        if let Some(v) = &mut pin.split_partner_uuid {
            v.value = Some(wire::Scalar::String(lineage));
        }
    }
    Ok(Some(entity.encode()))
}

/// Targets whose current local projection does not yet contain the late
/// payload under the ordinary per-identity merge. None when a projection is
/// unavailable (the decision waits for a later page).
fn uncontained(
    db: &Connection,
    rewritten: &BTreeMap<Key, Vec<u8>>,
) -> Result<Option<BTreeMap<Key, Vec<u8>>>, Error> {
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let mut out = BTreeMap::new();
    for (key, raw) in rewritten {
        let Some(cursor) = cursors.iter().find(|c| &c.key == key) else {
            return Ok(None);
        };
        let Some(row) = cursor
            .claim
            .as_ref()
            .and_then(|claim| rows.iter().find(|r| &r.id == claim))
        else {
            return Ok(None);
        };
        let local = match arrivals::project(db, &rows, &cursors, row, cursor) {
            Ok(local) => local,
            Err(Error::UnsupportedState) => return Ok(None),
            Err(error) => return Err(error),
        };
        let current = wire::PhiEntity::decode(local.payload()).map_err(|_| Error::InvalidData)?;
        let late = wire::PhiEntity::decode(raw).map_err(|_| Error::InvalidData)?;
        let merged = phi_core::merge::envelope(&current, &late)
            .map_err(|_| Error::InvalidData)?
            .encode();
        if !equivalent(&merged, local.payload())? {
            out.insert(key.clone(), raw.clone());
        }
    }
    Ok(Some(out))
}

/// Synthetic arrivals at each target's own accepted association. None when a
/// target has no accepted association yet.
fn synthetic(
    db: &Connection,
    payloads: &BTreeMap<Key, Vec<u8>>,
) -> Result<Option<Vec<Incoming>>, Error> {
    let mut out = Vec::new();
    for (target, raw) in payloads {
        let association: Option<(Option<String>, i64)> = db
            .query_row(
                "SELECT server_id,server_version FROM entity_cursors WHERE kind=4 AND identity=?",
                [target.encode()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((Some(id), version)) = association else {
            return Ok(None);
        };
        out.push(Incoming {
            transport: updates::Entity {
                raw: Vec::new(),
                id,
                tag: entity_key(target).tag().map_err(|_| Error::InvalidData)?,
                version,
                ciphertext: Vec::new(),
                deleted: false,
            },
            plaintext: raw.clone(),
        });
    }
    Ok(Some(out))
}

/// Lands `items` together, then each one alone that is still not landed: a
/// split pair needs both sides in one pass, an unrelated failure must not
/// hold the others.
fn land_grouped<T>(
    items: &[T],
    landed: &mut dyn FnMut(&T) -> Result<bool, Error>,
    land_items: &mut dyn FnMut(&[&T]) -> Result<(), Error>,
) -> Result<(), Error> {
    let all: Vec<&T> = items.iter().collect();
    if all.len() > 1 {
        land_items(&all)?;
    }
    for item in items {
        if !landed(item)? {
            land_items(&[item])?;
        }
    }
    Ok(())
}

struct Late<'a> {
    next: &'a Incoming,
    scope: Scope,
    /// The rewritten late payload per live converted target identity.
    rewritten: BTreeMap<Key, Vec<u8>>,
}

pub(super) fn merge(
    db: &Connection,
    incoming: &[Incoming],
    active: Scope,
    wall: i64,
    after_row: &mut impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if incoming.is_empty() {
        return Ok(());
    }
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let mut candidates = Vec::new();
    for (key, next) in select(incoming)? {
        // Still held after the ordinary pass; the source claim lies outside
        // the active scope (an ordinary claim is the page pass's own input).
        if !held(db, next)? {
            continue;
        }
        let Some(source) = cursors
            .iter()
            .find(|c| c.key == key)
            .and_then(|c| c.claim.as_ref())
            .and_then(|claim| rows.iter().find(|r| &r.id == claim))
        else {
            continue;
        };
        if live(source, active) || !admissible(db, &key, next)? {
            continue;
        }
        candidates.push((key, next, source.id.clone(), source.owner.scope()));
    }
    if candidates.is_empty() {
        return Ok(());
    }
    let links = crate::data::scope_conversion::links(db)?;
    let mut late = Vec::new();
    'late: for (key, next, source, scope) in candidates {
        let found = targets(&links, &rows, &source, active);
        if found.is_empty() {
            continue;
        }
        let mut rewritten = BTreeMap::new();
        for row in found {
            // An unpublished target has no association to merge into yet.
            let Some(target) = cursors
                .iter()
                .find(|c| c.claim.as_ref() == Some(&row))
                .map(|c| c.key.clone())
            else {
                continue 'late;
            };
            let Some(raw) = rewrite(
                &next.plaintext,
                &key,
                &target,
                &links,
                &rows,
                &cursors,
                active,
            )?
            else {
                continue 'late;
            };
            rewritten.insert(target, raw);
        }
        late.push(Late {
            next,
            scope,
            rewritten,
        });
    }
    // Targets first: every late payload not yet contained in its target,
    // several sources of one target pre-merged by the same field merge.
    let mut combined = BTreeMap::<Key, Vec<u8>>::new();
    for item in &late {
        for (target, raw) in &item.rewritten {
            let next = match combined.get(target) {
                Some(old) => phi_core::merge::envelope(
                    &wire::PhiEntity::decode(old).map_err(|_| Error::InvalidData)?,
                    &wire::PhiEntity::decode(raw).map_err(|_| Error::InvalidData)?,
                )
                .map_err(|_| Error::InvalidData)?
                .encode(),
                None => raw.clone(),
            };
            combined.insert(target.clone(), next);
        }
    }
    if let Some(pending) = uncontained(db, &combined)?
        && !pending.is_empty()
    {
        let pending: Vec<_> = pending.into_iter().collect();
        land_grouped(
            &pending,
            &mut |(target, raw)| {
                Ok(
                    uncontained(db, &BTreeMap::from([(target.clone(), raw.clone())]))?
                        .is_some_and(|left| left.is_empty()),
                )
            },
            &mut |items| {
                let payloads: BTreeMap<_, _> =
                    items.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                if let Some(arrivals) = synthetic(db, &payloads)? {
                    land(
                        db,
                        &arrivals,
                        &[],
                        &[],
                        wall,
                        &mut *after_row,
                        active,
                        Mode::Targets,
                    )?;
                }
                Ok(())
            },
        )?;
    }
    // Then each source whose targets contain it lands on its backup in the
    // backup's own scope; its cursor advances to the arriving version. A
    // target that could not take the merge keeps the update held and a later
    // page retries the whole merge (the target merge is idempotent).
    let mut ready = Vec::<(Scope, Vec<&Incoming>)>::new();
    for item in &late {
        if uncontained(db, &item.rewritten)?.is_some_and(|left| left.is_empty()) {
            match ready.iter_mut().find(|(scope, _)| *scope == item.scope) {
                Some((_, arrivals)) => arrivals.push(item.next),
                None => ready.push((item.scope, vec![item.next])),
            }
        }
    }
    for (scope, arrivals) in ready {
        land_grouped(&arrivals, &mut |next| Ok(!held(db, next)?), &mut |items| {
            let group: Vec<Incoming> = items
                .iter()
                .map(|next| Incoming {
                    transport: updates::Entity {
                        raw: next.transport.raw.clone(),
                        id: next.transport.id.clone(),
                        tag: next.transport.tag.clone(),
                        version: next.transport.version,
                        ciphertext: next.transport.ciphertext.clone(),
                        deleted: next.transport.deleted,
                    },
                    plaintext: next.plaintext.clone(),
                })
                .collect();
            land(
                db,
                &group,
                &[],
                &[],
                wall,
                &mut *after_row,
                scope,
                Mode::Exact,
            )?;
            Ok(())
        })?;
    }
    Ok(())
}

/// The source backup could take this version by the ordinary rule: same
/// server association, not older than its cursor (an equal version only as
/// an exact repeat), no deletion or terminal state, and no newer held input
/// or request in flight. Anything else never reaches the targets.
fn admissible(db: &Connection, key: &Key, next: &Incoming) -> Result<bool, Error> {
    let cursor: (Option<String>, i64, Option<Vec<u8>>, bool) = db.query_row(
        "SELECT server_id,server_version,server_payload,pending_inbound IS NOT NULL OR pending_tombstone OR hidden OR refused OR purged OR deleted_before_publish OR deleted_at_ms IS NOT NULL OR pending_delete FROM entity_cursors WHERE kind=4 AND identity=?",
        [key.encode()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let (id, version, server, fenced) = cursor;
    if fenced
        || id.as_deref() != Some(next.transport.id.as_str())
        || version > next.transport.version
        || blocked(db, key, next.transport.version, false)?
    {
        return Ok(false);
    }
    if version == next.transport.version {
        return Ok(server
            .map(|server| equivalent(&server, &next.plaintext))
            .transpose()?
            .unwrap_or(false));
    }
    Ok(true)
}

fn held(db: &Connection, next: &Incoming) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=? AND server_id=? AND reason=3 AND inferred_kind=4 AND disposition=0)",
        params![next.transport.tag, next.transport.version, next.transport.id],
        |r| r.get::<_, bool>(0),
    )?)
}

/// Late deaths of converted Pins (review R-g2-8, acceptor's ruling
/// 2026-11-10; sync-design.md "Late deaths of converted Pins"). A held remote
/// death whose tuple is claimed by a converted source backup outside the
/// active scope lands on that backup through the ordinary death transaction in
/// the backup's own scope (`Mode::SourceDeaths`), so the backup retires and
/// its cursor advances to the tombstone. Only backups that a recorded kind-31
/// conversion names as a source qualify (whether its converted target is still
/// live, already tombstoned by a peer's propagated deletion, or deleted
/// locally; review R-g2-15), and only when every held death claimed in that
/// scope is such a backup; anything else keeps its hold. The converted target copy is
/// handled afterwards by the late death propagation step, which needs a
/// reserved decision stamp and therefore runs outside the page transaction.
pub(super) fn deaths(
    db: &Connection,
    active: Scope,
    wall: i64,
    after_row: &mut impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut held = BTreeSet::new();
    let mut q =
        db.prepare("SELECT tag_hash FROM unreadable_arrivals WHERE reason=5 AND disposition=3")?;
    for tag in q.query_map([], |r| r.get::<_, String>(0))? {
        held.insert(tag?);
    }
    drop(q);
    if held.is_empty() {
        return Ok(());
    }
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let mut links = None;
    let mut scopes = Vec::<(Scope, bool)>::new();
    for cursor in &cursors {
        let tag = entity_key(&cursor.key)
            .tag()
            .map_err(|_| Error::InvalidData)?;
        if !held.contains(&tag) {
            continue;
        }
        let Some(row) = cursor
            .claim
            .as_ref()
            .and_then(|claim| rows.iter().find(|r| &r.id == claim))
        else {
            continue;
        };
        if live(row, active) {
            continue;
        }
        let links = match &links {
            Some(links) => links,
            None => links.insert(crate::data::scope_conversion::links(db)?),
        };
        // Review R-g2-15: the recorded conversion qualifies the backup, live
        // target or not. A peer's propagated tombstone of the converted copy,
        // or a local deletion of it, may land before this death; the order a
        // replica receives them in never changes the outcome.
        let converted = links.iter().any(|(_, sources)| sources.contains(&row.id));
        match scopes.iter_mut().find(|(s, _)| *s == row.owner.scope()) {
            Some((_, all)) => *all &= converted,
            None => scopes.push((row.owner.scope(), converted)),
        }
    }
    for (scope, converted) in scopes {
        if converted && scope != active {
            land(
                db,
                &[],
                &[],
                &[],
                wall,
                &mut *after_row,
                scope,
                Mode::SourceDeaths,
            )?;
        }
    }
    Ok(())
}
