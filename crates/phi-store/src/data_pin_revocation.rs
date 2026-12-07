//! Revoke a yielded live Pin only when its actual containing Space is hidden.
//! The existing death/request chain remains the cause; no local delete is minted.
use super::*;
use crate::data::sync::{arrivals as raw_arrivals, journal};
use phi_core::ids::BatchId;

pub(in crate::data) struct Plan {
    header: (i64, i64),
    selected: BTreeSet<Key>,
    rows: Vec<Row>,
    input: materialization::Input,
    materialized: materialization::Plan,
    payloads: BTreeMap<Key, Vec<u8>>,
    waits: BTreeSet<Key>,
}
pub(in crate::data) fn plan(db: &Connection) -> Result<Option<Plan>, Error> {
    let header = header(db)?;
    let scope = match scope(db, header.0) {
        Ok(Some((scope, _))) => scope,
        // A pending scope choice holds deletion-only revocation until Apply or
        // Cancel restores a stable scope (owner decision 2026-10-30).
        Ok(None) | Err(Error::UnsupportedState) => return Ok(None),
        Err(e) => return Err(e),
    };
    // Most publication passes have no yielded row. Avoid projecting the whole
    // account when even the coarse terminal/owner predicate has no candidate;
    // exact owner kind, physical claim and proof are still checked below.
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors c JOIN entity_cursors s ON s.kind=2 AND s.identity=c.owner_uuid WHERE c.kind=4 AND c.local_claim IS NOT NULL AND c.deleted_at_ms IS NOT NULL AND c.server_payload IS NULL AND c.reconciled_payload IS NULL AND c.pending_outbound IS NOT NULL AND c.server_id IS NOT NULL AND c.server_version>0 AND (s.hidden=1 OR s.purged_at_ms IS NOT NULL))",[],|r|r.get::<_,bool>(0))? {
        return Ok(None);
    }
    bounded(db)?;
    let rows = read(db)?;
    let mut cursors = cursors::read(db)?;
    cursors.sort_by(|a, b| a.key.cmp(&b.key));
    let gates = crate::data::repairs::load(db, header.0)?;
    let mut selected = BTreeSet::new();
    for c in &cursors {
        let (Some(local), PinOwner::Space(space)) = (&c.claim, c.key.owner()) else {
            continue;
        };
        let Some(row) = rows.iter().find(|r| &r.id == local) else {
            return Err(Error::InvalidData);
        };
        if row.dormant
            || row.owner.scope() != scope
            || cursors::owner(db, &row.owner)?.as_ref() != Some(c.key.owner())
            || gates
                .footprint(std::slice::from_ref(local), std::slice::from_ref(&c.key))
                .is_some()
        {
            continue;
        }
        let eligible:bool=db.query_row("SELECT server_id IS NOT NULL AND server_version>0 AND deleted_at_ms IS NOT NULL AND server_payload IS NULL AND reconciled_payload IS NULL AND pending_outbound IS NOT NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND pending_delete=0 AND deleted_before_publish=0 AND hidden=0 AND refused=0 AND purged=0 FROM entity_cursors WHERE kind=4 AND identity=?",[c.key.encode()],|r|r.get(0))?;
        if !eligible || raw_arrivals::held_for_key(db,&entity_key(&c.key))? || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid WHERE b.status=1 AND p.kind=4 AND p.identity=?)",[c.key.encode()],|r|r.get::<_,bool>(0))? || deletions::origin(db,&c.key)?.is_none(){continue}
        if db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=? AND (hidden=1 OR purged_at_ms IS NOT NULL))",[space.as_bytes()],|r|r.get::<_,bool>(0))? {
            selected.insert(c.key.clone());
            if selected.len()==25 {break}
        }
    }
    if selected.is_empty() {
        return Ok(None);
    }
    let mut input = materialization::Input {
        scope,
        scope_blocked: false,
        rows: Vec::new(),
        owners: Vec::new(),
        baselines: BTreeMap::new(),
        pending_partners: BTreeMap::new(),
        reserved: BTreeMap::new(),
        steps: selected
            .iter()
            .map(|key| landing::Step {
                key: key.clone(),
                action: landing::Action::Delete,
            })
            .collect(),
    };
    let mut logical = landing::Input::default();
    let mut owners = BTreeMap::new();
    for row in &rows {
        let c = cursors.iter().find(|c| c.claim.as_ref() == Some(&row.id));
        input.rows.push(materialization::Row {
            identity: c.map(|c| c.key.clone()),
            pin: pins::Row {
                id: row.id.clone(),
                lineage: row.lineage.clone(),
                owner: row.owner.clone(),
                dormant: row.dormant,
                index: row.index,
                rank: row.rank.clone(),
                split_partner: row.partner.clone(),
                split_unit: row.unit.clone(),
            },
        });
        if let Some(c) = c {
            owners.insert(row.owner.clone(), c.key.owner().clone());
            if let Some(seed) = &c.seed {
                input
                    .baselines
                    .insert(c.key.clone(), seed.payload().to_vec());
            }
            if let Some(wait) = cursors::waiting_lineage(row, &cursors) {
                input.pending_partners.insert(c.key.clone(), wait);
            }
            match arrivals::project(db, &rows, &cursors, row, c) {
                Ok(projected) => {
                    logical
                        .local
                        .insert(c.key.clone(), projected.payload().to_vec());
                }
                Err(Error::UnsupportedState) => {}
                Err(e) => return Err(e),
            }
        }
    }
    for (local, identity) in owners {
        // Rule 3b authorizes these deletion-only steps and mechanical peer
        // preservation despite hidden-owner availability. It grants no live
        // create/update step and no permission for unrelated owners.
        let writable = selected.iter().any(|key| key.owner() == &identity);
        input.owners.push(materialization::OwnerBinding {
            identity,
            local,
            writable,
        });
    }
    let Ok(mut materialized) = materialization::plan(&input) else {
        return Ok(None);
    };
    if materialized.deleted != selected {
        return Ok(None);
    }
    let mut payloads = materialized.payloads.clone();
    let Some(waits) = deletions::waits(db, &logical, &input, &mut materialized, &mut payloads)?
    else {
        return Ok(None);
    };
    if !coherent(&rows, &cursors, &materialized, &payloads)? {
        return Ok(None);
    }
    let changed: Vec<_> = materialized
        .rows
        .iter()
        .filter(|r| input.rows.iter().find(|old| old.pin.id == r.pin.id) != Some(*r))
        .map(|r| r.pin.id.clone())
        .chain(
            input
                .rows
                .iter()
                .filter(|r| r.identity.as_ref().is_some_and(|k| selected.contains(k)))
                .map(|r| r.pin.id.clone()),
        )
        .collect();
    let keys: Vec<_> = selected.iter().chain(payloads.keys()).cloned().collect();
    if gates.footprint(&changed, &keys).is_some() {
        return Ok(None);
    }
    Ok(Some(Plan {
        header,
        selected,
        rows,
        input,
        materialized,
        payloads,
        waits,
    }))
}
pub(in crate::data) fn apply(
    db: &Connection,
    plan: &Plan,
    wall: i64,
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if db.is_autocommit() || wall < 0 || header(db)? != plan.header {
        return Err(Error::StaleSession);
    }
    let revision = plan.header.0.checked_add(1).ok_or(Error::Exhausted)?;
    let mut ordinal = 0;
    let mut step = || {
        after(ordinal)?;
        ordinal += 1;
        Ok(())
    };
    let mut batches = BTreeSet::new();
    for key in &plan.selected {
        let mut q=db.prepare("SELECT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=0 AND c.kind=4 AND c.identity=?")?;
        for raw in q.query_map([key.encode()], |r| r.get::<_, Vec<u8>>(0))? {
            batches.insert(BatchId::from_bytes(
                raw?.try_into().map_err(|_| Error::InvalidData)?,
            ));
        }
    }
    for batch in batches {
        journal::withdraw_unsent(db, batch, |_| step())?;
    }
    write(
        db,
        &plan.rows,
        &plan.input,
        &plan.materialized,
        &plan.payloads,
        revision,
        wall,
        &mut step,
    )?;
    deletions::preserve_waits(db, &plan.waits, &plan.payloads, &mut step)?;
    for (key, wait) in &plan.materialized.pending_partners {
        db.execute(
            "UPDATE entity_cursors SET pending_partner_lineage=? WHERE kind=4 AND identity=?",
            params![(!wait.is_empty()).then_some(wait.as_bytes()), key.encode()],
        )?;
        step()?;
    }
    for key in &plan.selected {
        db.execute("UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL,pending_partner_lineage=NULL,deleted_at_ms=? WHERE kind=4 AND identity=?",params![wall,key.encode()])?;
        step()?;
    }
    Ok(())
}
