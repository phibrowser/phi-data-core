//! Initial Pin reservations. A proposal is not a server ownership baseline.
use super::*;
use crate::data::sync::journal;
use phi_core::{
    ids::BatchId,
    pin_identity::{self, Seed},
    text,
};

pub(super) struct Index {
    pub keys: BTreeMap<LocalTabId, Key>,
    pub proposals: BTreeMap<Key, usize>,
    pub collisions: BTreeSet<Key>,
    inbound: BTreeMap<LocalTabId, Vec<LocalTabId>>,
}
pub(super) fn index(
    db: &Connection,
    rows: &[Row],
    cursors: &[cursors::Cursor],
) -> Result<Index, Error> {
    let claims: BTreeMap<_, _> = cursors
        .iter()
        .filter_map(|c| c.claim.as_ref().map(|id| (id, &c.key)))
        .collect();
    let mut out = Index {
        keys: BTreeMap::new(),
        proposals: BTreeMap::new(),
        collisions: BTreeSet::new(),
        inbound: BTreeMap::new(),
    };
    let mut items = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        if let Some(partner) = &row.partner {
            out.inbound
                .entry(partner.clone())
                .or_default()
                .push(row.id.clone());
        }
        let key = if let Some(key) = claims.get(&row.id) {
            (*key).clone()
        } else {
            let Some(owner) = cursors::owner(db, &row.owner)? else {
                continue;
            };
            let lineage = row
                .seed
                .as_ref()
                .map(|s| s.key().lineage().to_owned())
                .unwrap_or_else(|| pin_identity::local_lineage_key(row.lineage.as_str()));
            Key::new(lineage, owner).map_err(|_| Error::InvalidData)?
        };
        out.keys.insert(row.id.clone(), key.clone());
        if !claims.contains_key(&row.id) {
            out.proposals.insert(key.clone(), i);
        }
        items.push((key, Some(row.id.clone())));
    }
    items.extend(cursors.iter().map(|c| (c.key.clone(), c.claim.clone())));
    let retained: BTreeSet<_> = cursors.iter().map(|c| c.key.clone()).collect();
    let mut q = db.prepare("SELECT DISTINCT identity FROM prepared_commits WHERE kind=4")?;
    for identity in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = Key::decode(&identity?).map_err(|_| Error::InvalidData)?;
        if !retained.contains(&key) {
            items.push((key, None));
        }
    }
    for entity in page::expiry::retained_keys(db)? {
        let key = Key::decode(&entity.identity).map_err(|_| Error::InvalidData)?;
        if !retained.contains(&key) {
            items.push((key, None));
        }
    }
    // Compare canonical lookup aliases without rewriting any stored key. Owner
    // kind deliberately does not separate identical legacy wire-tag spellings.
    let mut items: Vec<_> = items
        .into_iter()
        .map(|(key, row)| {
            (
                pin_identity::local_lineage_key(key.lineage()),
                key.owner_key().to_owned(),
                key,
                row,
            )
        })
        .collect();
    let compare = |a: &(String, String, Key, Option<LocalTabId>),
                   b: &(String, String, Key, Option<LocalTabId>)| {
        if !text::content_equal(&a.0, &b.0) {
            text::source_order(&a.0, &b.0)
        } else if !text::content_equal(&a.1, &b.1) {
            text::source_order(&a.1, &b.1)
        } else {
            std::cmp::Ordering::Equal
        }
    };
    items.sort_by(|a, b| compare(a, b).then_with(|| a.2.cmp(&b.2)));
    let mut start = 0;
    while start < items.len() {
        let mut end = start + 1;
        while end < items.len() && compare(&items[start], &items[end]).is_eq() {
            end += 1;
        }
        let first = &items[start];
        if items[start + 1..end].iter().any(|item| {
            item.2 != first.2 || item.3.is_none() || first.3.is_none() || item.3 != first.3
        }) {
            out.collisions
                .extend(items[start..end].iter().map(|item| item.2.clone()));
        }
        start = end;
    }
    let choices = choice_reservations::capture(db)?;
    for (row, key) in &out.keys {
        if choices.blocks(row, key) {
            out.collisions.insert(key.clone());
        }
    }
    Ok(out)
}

fn eligible(
    db: &Connection,
    view: &View,
    context: ScopeContext,
    row: &Row,
    key: &Key,
) -> Result<bool, Error> {
    if row.dormant
        || row.owner.scope() != context.scope
        || !owner_available(db, &row.owner)?
        || view.initial.collisions.contains(key)
        || view
            .gates
            .footprint(std::slice::from_ref(&row.id), std::slice::from_ref(key))
            .is_some()
    {
        return Ok(false);
    }
    let entity = EntityKey {
        kind: Kind::Pin,
        identity: key.encode(),
    };
    if super::super::super::sync::arrivals::held_for_key(db, &entity)? {
        return Ok(false);
    }
    if !view.claims.contains_key(&row.id) && db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?1) OR EXISTS(SELECT 1 FROM prepared_commits WHERE kind=4 AND identity=?1) OR EXISTS(SELECT 1 FROM live_rejections WHERE kind=4 AND identity=?1) OR EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=?2) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?2)",params![entity.identity,entity.tag().map_err(|_|Error::InvalidData)?],|r|r.get::<_,bool>(0))? {return Ok(false);}
    Ok(true)
}

pub(super) fn component(
    db: &Connection,
    view: &View,
    context: ScopeContext,
    row: &Row,
    key: &Key,
) -> Result<bool, Error> {
    if !eligible(db, view, context, row, key)? {
        return Ok(false);
    }
    let incoming = view
        .initial
        .inbound
        .get(&row.id)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if match &row.partner {
        Some(partner) => incoming != [partner.clone()],
        None => !incoming.is_empty(),
    } {
        return Ok(false);
    }
    if let Some(id) = &row.partner {
        let other = view
            .rows_by_id
            .get(id)
            .map(|i| &view.rows[*i])
            .ok_or(Error::InvalidData)?;
        let Some(key) = view.initial.keys.get(id) else {
            return Ok(false);
        };
        if other.partner.as_ref() != Some(&row.id) || !eligible(db, view, context, other, key)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn snapshot(
    db: &Connection,
    view: &View,
    context: ScopeContext,
    entity: &EntityKey,
) -> Result<Option<Snapshot>, Error> {
    let key = key(entity)?;
    let Some(index) = view.initial.proposals.get(&key) else {
        return Ok(None);
    };
    let row = &view.rows[*index];
    if !component(db, view, context, row, &key)? {
        return Ok(None);
    }
    let partner = row
        .partner
        .as_ref()
        .and_then(|id| view.initial.keys.get(id));
    // A validated local copy/transfer retains source carriers. Only this new,
    // unoccupied target tuple is rebound; the source cursor remains untouched.
    let baseline = row
        .seed
        .as_ref()
        .map(|seed| {
            let mut envelope = seed.entity().clone();
            let Some(wire::EntityKind::PinTab(pin)) = &mut envelope.kind else {
                return Err(Error::InvalidData);
            };
            pin.pin_uuid = key.lineage().into();
            pin.owner = key.owner().clone();
            let next = Seed::new(envelope.encode()).map_err(|_| Error::InvalidData)?;
            if seed.awaiting_partner() {
                next.with_awaiting_partner().map_err(|_| Error::InvalidData)
            } else {
                Ok(next)
            }
        })
        .transpose()?;
    let projected = match arrivals::project_local(db, row, &key, baseline.as_ref(), partner) {
        Ok(s) => s,
        Err(Error::UnsupportedState) => return Ok(None),
        Err(e) => return Err(e),
    };
    let dependencies = match key.owner() {
        PinOwner::App => vec![],
        PinOwner::Profile(id) => vec![EntityKey {
            kind: Kind::Profile,
            identity: id.as_bytes().to_vec(),
        }],
        PinOwner::Space(id) => vec![EntityKey {
            kind: Kind::Space,
            identity: id.as_bytes().to_vec(),
        }],
    };
    Ok(Some(Snapshot {
        key: entity.clone(),
        local_claim: Some(row.id.as_str().into()),
        projection: Some(projected.payload().to_vec()),
        local_revision: row.revision,
        base_server_id: None,
        base_server_version: 0,
        scope_generation: Some(context.generation.get()),
        deleted: false,
        dependencies,
    }))
}

/// A retained exact first request proves this local reservation, not that a
/// same-tag server row belongs to it. Processed conflicts still require P4.
/// Withdrawn and abandoned unsent requests retain that local reservation: a
/// subsequent field edit must not mint a different identity for the same row.
pub(super) fn bound(db: &Connection, key: &EntityKey, local: &LocalTabId) -> Result<bool, Error> {
    let mut q=db.prepare("SELECT batch_uuid FROM prepared_commits WHERE kind=4 AND identity=? AND local_claim=? AND base_server_id IS NULL AND base_server_version=0 AND is_deleted=0")?;
    for batch in q.query_map(params![key.identity, local.as_str()], |r| {
        r.get::<_, Vec<u8>>(0)
    })? {
        let j = journal::read(
            db,
            BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        if j.artifact.record().entries.iter().any(|e| {
            e.snapshot.key == *key
                && e.snapshot.local_claim.as_deref() == Some(local.as_str())
                && !e.snapshot.deleted
                && e.snapshot.base_server_id.is_none()
                && e.snapshot.base_server_version == 0
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(in crate::data) fn record(
    db: &Connection,
    j: &journal::Journal,
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let context = context(db)?.ok_or(Error::StaleSession)?;
    let view = View::load(db)?;
    let mut fresh = Vec::new();
    for entry in &j.artifact.record().entries {
        let sent = &entry.snapshot;
        if view.snapshot(db, context, &sent.key)?.as_ref() != Some(sent) {
            return Err(Error::StaleSession);
        }
        if view.cursors_by_key.contains_key(&key(&sent.key)?) {
            continue;
        }
        let id = sent.local_claim.as_ref().ok_or(Error::InvalidData)?;
        let row = view
            .rows_by_id
            .get(&LocalTabId::new(id.clone()).map_err(|_| Error::InvalidData)?)
            .map(|i| &view.rows[*i])
            .ok_or(Error::InvalidData)?;
        let wait = row
            .seed
            .as_ref()
            .filter(|s| s.awaiting_partner())
            .map(|s| {
                let Some(wire::EntityKind::PinTab(p)) = &s.entity().kind else {
                    return Err(Error::InvalidData);
                };
                Ok(pin_identity::local_lineage_key(
                    wire::value(&p.split_partner_uuid).str(),
                ))
            })
            .transpose()?;
        fresh.push((sent, wait));
    }
    for (i, (sent, wait)) in fresh.into_iter().enumerate() {
        let key = key(&sent.key)?;
        db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,local_claim,pending_outbound,owner_uuid,pending_partner_lineage,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,0,1,?,?,?,?,0,0,0,0,0,0,0,0,0)",params![sent.key.identity,sent.local_claim,sent.projection,key.owner_key().as_bytes(),wait.as_ref().map(|s|s.as_bytes())])?;
        after(i)?;
    }
    Ok(())
}
