//! Held input of exact source-scope claims, consumed by automatic Apply (owner
//! decision 2026-10-30). While a choice is pending the page owner holds every
//! Pin input raw; the conversion that ends the hold first lands the newest held
//! version of each claimed source under the ordinary stable-scope rule in the
//! still-actual source scope, then converts the merged source. Everything is
//! derived from immutable history evidence (source images, cursors and kind-34
//! records), so mount validation reconstructs the same result.
use super::*;
use phi_core::pins::materialization;

pub(super) struct Merged {
    /// The same conversion over merged source images and cursors, without the
    /// consumed input records. Never encoded; history keeps the original plan.
    pub plan: Plan,
    pub claims: Vec<matching::Claim>,
}

pub(super) fn merge(plan: &Plan) -> Result<Option<Merged>, Error> {
    if !matches!(
        plan.version,
        9 | 10 | 11 | 16 | 17 | merge::VERSION | merge::KEPT_VERSION
    ) || plan.source_merged
        || plan.inputs.records.is_empty()
        || plan.runtime.cursors.is_empty()
    {
        return Ok(None);
    }
    // Owner decision 2026-10-31: a decided repair also merges held updates of
    // its own component sources. The attached case is current, so its evidence
    // binds exactly this held set; a newer unbound version makes the case stale
    // and supersedes it instead of merging here.
    let source = plan.pending.intent.source;
    let mut claims = BTreeMap::new();
    for raw in &plan.runtime.cursors {
        let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        claims.insert(cursor.key, cursor.claim);
    }
    let mut held = Vec::new();
    for input in
        input_versions::latest(input_versions::read(plan)?, |key| claims.contains_key(key))?
    {
        let Some(row) = claims.get(input.seed.key()) else {
            continue;
        };
        let image = plan
            .before
            .iter()
            .find(|raw| pin_evidence::decode_original(raw).is_ok_and(|i| i.row() == row.as_str()))
            .ok_or(Error::InvalidData)?;
        // Only an exact claim in the actual scope is a source. A claim in
        // another scope keeps its existing owner (and gate).
        if scope_row(image, plan.version)?.row.owner.scope() != source {
            continue;
        }
        if existing::admitted(plan, &input)?.as_ref() != Some(row) {
            return Err(blocked());
        }
        held.push(input);
    }
    if held.is_empty() {
        return Ok(None);
    }
    let mut consumed = BTreeSet::new();
    for input in &held {
        consumed.insert(input.incoming.raw.clone());
        consumed.extend(input.superseded.iter().map(|old| old.raw.clone()));
    }
    let prepared = existing::prepare(plan, &plan.before, held, source)?;
    let mut images = plan.before.clone();
    let old_keys = matching::keys(plan, &images)?;
    let applied = prepared
        .steps
        .iter()
        .map(|s| s.key.clone())
        .collect::<BTreeSet<_>>();
    let mut baselines = prepared.baselines;
    for claim in &prepared.claims {
        baselines
            .entry(claim.key().clone())
            .or_insert_with(|| claim.merged.reconciled.payload().to_vec());
    }
    let projected = materialization::plan(&materialization::Input {
        scope: source,
        scope_blocked: false,
        rows: images
            .iter()
            .map(|raw| {
                let pin = scope_row(raw, plan.version)?.row;
                let identity = if pin.owner.scope() == source && !pin.dormant {
                    Some(old_keys.get(&pin.id).ok_or(Error::InvalidData)?.clone())
                } else {
                    None
                };
                Ok(materialization::Row { pin, identity })
            })
            .collect::<Result<_, Error>>()?,
        owners: plan
            .runtime
            .bindings
            .iter()
            .filter_map(|(local, wire)| {
                wire.as_ref().map(|identity| materialization::OwnerBinding {
                    local: local.clone(),
                    identity: identity.clone(),
                    writable: true,
                })
            })
            .collect(),
        baselines,
        pending_partners: BTreeMap::new(),
        reserved: BTreeMap::new(),
        steps: prepared.steps,
    })
    .map_err(|_| blocked())?;
    if !projected.parked.is_empty()
        || !projected.deleted.is_empty()
        || projected.pending_partners.values().any(|p| !p.is_empty())
        || projected.rows.len() != images.len()
        || projected.applied != applied
    {
        return Err(blocked());
    }
    let next = plan.view.next().map_err(|_| Error::Exhausted)?;
    let mut merged_rows = BTreeSet::new();
    for raw in images.iter_mut() {
        let old = scope_row(raw, plan.version)?;
        let row = projected
            .rows
            .iter()
            .find(|r| r.pin.id == old.row.id)
            .ok_or(Error::InvalidData)?;
        // A unit broken by the inner landing (slice 4) blocks the conversion.
        if row.pin.split_unit != old.row.split_unit {
            return Err(blocked());
        }
        let clear = projected.clear_layout.contains(&old.row.id);
        let claim = prepared.claims.iter().find(|c| c.row == old.row.id);
        if row.pin.split_partner != old.row.split_partner || claim.is_some() {
            let key = old_keys.get(&old.row.id).ok_or(Error::InvalidData)?;
            let seed = prepared.effective.get(key).ok_or_else(blocked)?;
            let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
                return Err(Error::InvalidData);
            };
            if !pins::coherent_link(
                &projected,
                row,
                wire::value(&pin.split_partner_uuid).str(),
                None,
            ) {
                return Err(blocked());
            }
        }
        let original = raw.clone();
        if row.pin.index != old.row.index || row.pin.split_partner != old.row.split_partner || clear
        {
            *raw = pin_evidence::rewrite_existing_scope_placement(
                raw, &row.pin, clear, next, plan.wall,
            )
            .map_err(invalid)?;
        }
        if let Some(claim) = claim {
            *raw = pin_evidence::merge_existing_scope_projection(
                raw,
                &claim.merged.reconciled,
                next,
                plan.wall,
                applied.contains(claim.key()),
            )
            .map_err(invalid)?;
        }
        if *raw != original {
            merged_rows.insert(old.row.id);
        }
    }
    let mut cursors = plan.runtime.cursors.clone();
    for claim in &prepared.claims {
        let original = claim.original.as_ref().ok_or(Error::InvalidData)?;
        let slot = cursors
            .iter_mut()
            .find(|raw| raw.as_slice() == original.cursor())
            .ok_or(Error::InvalidData)?;
        *slot = crate::pin_repairs::cursor::merged_image(
            original.cursor(),
            &claim.incoming.id,
            claim.incoming.version,
            &claim.plaintext,
            claim.merged.reconciled.payload(),
            claim.merged.owes_publication,
        )
        .map_err(invalid)?;
    }
    let mut merged = plan.clone();
    merged.source_merged = true;
    merged.merged_rows = merged_rows;
    merged.before = images;
    merged.runtime.cursors = cursors;
    merged.inputs = plan.inputs.without(&consumed)?;
    Ok(Some(Merged {
        plan: merged,
        claims: prepared.claims,
    }))
}
