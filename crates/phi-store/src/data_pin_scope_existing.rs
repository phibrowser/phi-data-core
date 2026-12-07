//! Exact existing-claim actions. A key collision is never association authority.
use super::*;
use phi_core::{
    pin_identity::{Key, Seed, projection},
    pins::landing,
};
use std::sync::Arc;

type ProjectedClaims = BTreeMap<LocalTabId, (Vec<u8>, Vec<u8>)>;
pub(super) struct Original {
    cursor: Vec<u8>,
    projection: Arc<ProjectedClaims>,
}
impl Original {
    pub fn cursor(&self) -> &[u8] {
        &self.cursor
    }
    pub fn permits(&self, row: &LocalTabId, before: Option<&[u8]>, after: Option<&[u8]>) -> bool {
        self.projection.get(row).is_some_and(|(old, new)| {
            before == Some(old.as_slice()) && after == Some(new.as_slice())
        })
    }
}
fn equivalent(a: &[u8], b: &[u8]) -> Result<bool, Error> {
    let compare = |raw| {
        phi_core::projection::comparison(
            raw,
            phi_core::projection::Kind::Pin,
            phi_core::projection::Encoding {
                source: phi_core::projection::Source::Core,
                version: 1,
            },
        )
        .map_err(invalid)
    };
    Ok(compare(a)? == compare(b)?)
}
pub(super) fn admitted(plan: &Plan, input: &coupled::Input) -> Result<Option<LocalTabId>, Error> {
    for raw in &plan.runtime.cursors {
        let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        if &cursor.key != input.seed.key() {
            continue;
        }
        if cursor.context != plan.inputs.account()?.ok_or(Error::InvalidData)?
            || cursor.server.as_str() != input.incoming.id
            || cursor.version.get() > input.incoming.version
            || (cursor.version.get() == input.incoming.version
                && !equivalent(&cursor.server_payload, input.seed.payload())?)
        {
            return Err(blocked());
        }
        return Ok(Some(cursor.claim));
    }
    Ok(None)
}
/// Logical decisions only. The coupled owner runs one physical projection for
/// these existing claims and all independent remote creates.
pub(super) struct Prepared {
    pub claims: Vec<matching::Claim>,
    pub steps: Vec<landing::Step>,
    pub baselines: BTreeMap<Key, Vec<u8>>,
    pub effective: BTreeMap<Key, Seed>,
}

pub(super) fn effective(plan: &Plan, images: &[Vec<u8>]) -> Result<BTreeMap<Key, Seed>, Error> {
    let keys = matching::keys(plan, images)?;
    let by_row = images
        .iter()
        .map(|raw| Ok((scope_row(raw, plan.version)?.row.id, raw)))
        .collect::<Result<BTreeMap<_, _>, Error>>()?;
    let mut result = BTreeMap::new();
    for raw in &plan.runtime.cursors {
        let c = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        let image = by_row.get(&c.claim).ok_or(Error::InvalidData)?;
        let row = scope_row(image, plan.version)?.row;
        let partner = row
            .split_partner
            .as_ref()
            .map(|id| keys.get(id).ok_or(Error::InvalidData))
            .transpose()?;
        result.insert(
            c.key.clone(),
            crate::pin_matches::project_image(image, &c.key, partner, Some(&c.seed))
                .map_err(invalid)?,
        );
    }
    Ok(result)
}

/// `scope` is the physical scope whose ordinary landing rule merges the input:
/// the pending target for coupled repair, or the still-actual source scope for
/// held input of an exact source claim consumed by automatic Apply.
pub(super) fn prepare(
    plan: &Plan,
    images: &[Vec<u8>],
    inputs: Vec<coupled::Input>,
    scope: phi_core::pins::Scope,
) -> Result<Prepared, Error> {
    let mut out = Prepared {
        claims: vec![],
        steps: vec![],
        baselines: BTreeMap::new(),
        effective: BTreeMap::new(),
    };
    if inputs.is_empty() {
        return Ok(out);
    }
    out.effective = effective(plan, images)?;
    let mut logical = landing::Input {
        local_scope: Some(scope),
        live_identities: matching::keys(plan, images)?.into_values().collect(),
        ..Default::default()
    };
    for (local, owner) in &plan.runtime.bindings {
        if let Some(owner) = owner {
            logical.owners.push(landing::Owner {
                identity: owner.clone(),
                eligible: local.scope() == scope,
                permanently_deleted: false,
            });
        }
    }
    let mut cursors = BTreeMap::new();
    for raw in &plan.runtime.cursors {
        let c = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        out.baselines
            .insert(c.key.clone(), c.seed.payload().to_vec());
        cursors.insert(c.key.clone(), (raw, c));
    }
    for input in inputs {
        let (cursor_raw, c) = cursors.get(input.seed.key()).ok_or(Error::InvalidData)?;
        if admitted(plan, &input)?.as_ref() != Some(&c.claim) {
            return Err(blocked());
        }
        let local = out.effective.get(&c.key).ok_or(Error::InvalidData)?;
        let merged = projection::merge_arrival(local, &input.seed).map_err(invalid)?;
        logical.local.insert(
            c.key.clone(),
            phi_core::projection::carry_unknown(local.entity(), Some(input.seed.entity()), None)
                .map_err(invalid)?
                .encode(),
        );
        logical.cursors.insert(
            c.key.clone(),
            landing::Cursor {
                baseline: Some(c.baseline.payload().to_vec()),
                pending_delete: false,
                delete_decided_at: 0,
            },
        );
        logical.arrivals.push(landing::Arrival {
            payload: input.seed.payload().to_vec(),
            server_id: input.incoming.id.clone(),
            version: input.incoming.version,
        });
        out.effective
            .insert(c.key.clone(), merged.reconciled.clone());
        out.claims.push(matching::Claim {
            wait: None,
            row: c.claim.clone(),
            incoming: input.incoming,
            superseded: input.superseded,
            plaintext: input.seed.payload().to_vec(),
            merged,
            original: Some(Original {
                cursor: (*cursor_raw).clone(),
                projection: Arc::default(),
            }),
            named: None,
        });
    }
    let planned = landing::plan(&logical).map_err(|_| blocked())?;
    if !planned.parked.is_empty()
        || !planned.refused.is_empty()
        || !planned.superseded_by_delete.is_empty()
        || !planned.discarded_for_dead_owner.is_empty()
    {
        return Err(blocked());
    }
    for claim in &out.claims {
        let payload = planned
            .steps
            .iter()
            .find_map(|step| {
                if &step.key != claim.key() {
                    return None;
                }
                match &step.action {
                    landing::Action::Create { payload, .. }
                    | landing::Action::Move { payload, .. }
                    | landing::Action::Update { payload } => Some(payload),
                    landing::Action::Delete => None,
                }
            })
            .or_else(|| planned.rebaselined.get(claim.key()));
        if payload.is_some_and(|raw| raw != claim.merged.reconciled.payload()) {
            return Err(Error::InvalidData);
        }
    }
    out.steps = planned.steps;
    Ok(out)
}

/// An unchanged exact claim can close a peer reference. Local backups never
/// enter this map; actual arrivals overlay current local intents before closure.
pub(super) fn close(plan: &Plan, incoming: &[&coupled::Input]) -> Result<(), Error> {
    let mut seeds = effective(plan, &plan.before)?;
    let incoming_keys = incoming
        .iter()
        .map(|input| input.seed.key())
        .collect::<BTreeSet<_>>();
    let mut checked = incoming_keys
        .iter()
        .map(|key| (*key).clone())
        .collect::<BTreeSet<_>>();
    // Include inbound established peers before overlaying the arrivals. An
    // unlink of only one endpoint must wait for coherent counterpart evidence,
    // rather than offer a local choice that cannot make the plan applicable.
    for (key, seed) in &seeds {
        let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
            return Err(Error::InvalidData);
        };
        let partner = wire::value(&pin.split_partner_uuid).str();
        if !partner.is_empty()
            && incoming_keys
                .contains(&Key::new(partner.into(), pin.owner.clone()).map_err(invalid)?)
        {
            checked.insert(key.clone());
        }
    }
    for input in incoming {
        let next = if admitted(plan, input)?.is_some() {
            projection::merge_arrival(
                seeds.get(input.seed.key()).ok_or(Error::InvalidData)?,
                &input.seed,
            )
            .map_err(invalid)?
            .reconciled
        } else {
            input.seed.clone()
        };
        seeds.insert(input.seed.key().clone(), next);
    }
    for key in checked {
        let seed = &seeds[&key];
        let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
            return Err(Error::InvalidData);
        };
        let partner = wire::value(&pin.split_partner_uuid).str();
        if partner.is_empty() {
            continue;
        }
        let key = Key::new(partner.into(), pin.owner.clone()).map_err(invalid)?;
        let peer = seeds.get(&key).ok_or_else(blocked)?;
        let Some(wire::EntityKind::PinTab(peer)) = &peer.entity().kind else {
            return Err(Error::InvalidData);
        };
        if key == *seed.key()
            || !phi_core::pin_identity::local_lineages_equal(
                wire::value(&peer.split_partner_uuid).str(),
                seed.key().lineage(),
            )
        {
            return Err(blocked());
        }
    }
    Ok(())
}

/// Seal only exact images produced by the combined ordinary materializer. The
/// intermediate P4 pass may have changed order, never another claim's content.
pub(super) fn seal(
    plan: &Plan,
    initial: &[Vec<u8>],
    images: &[Vec<u8>],
    claims: &mut [matching::Claim],
) -> Result<(), Error> {
    if !claims.iter().any(|c| c.original.is_some()) {
        return Ok(());
    }
    fn index(rows: &[Vec<u8>], version: u8) -> Result<BTreeMap<LocalTabId, &Vec<u8>>, Error> {
        rows.iter()
            .map(|raw| Ok((scope_row(raw, version)?.row.id, raw)))
            .collect()
    }
    let before = index(&plan.before, plan.version)?;
    let initial = index(initial, plan.version)?;
    let after = index(images, plan.version)?;
    let mut changes = BTreeMap::new();
    for raw in &plan.runtime.cursors {
        let c = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        let old = before.get(&c.claim).ok_or(Error::InvalidData)?;
        let staged = initial.get(&c.claim).ok_or(Error::InvalidData)?;
        if old != staged
            && pin_evidence::rewrite_scope_order(
                old,
                scope_row(staged, plan.version)?.row.index,
                plan.wall,
            )
            .map_err(invalid)?
                != **staged
        {
            return Err(blocked());
        }
        let next = after.get(&c.claim).ok_or(Error::InvalidData)?;
        if old != next {
            changes.insert(c.claim, ((*old).clone(), (*next).clone()));
        }
    }
    let changes = Arc::new(changes);
    for claim in claims {
        if let Some(original) = &mut claim.original {
            original.projection = Arc::clone(&changes);
        }
    }
    Ok(())
}
