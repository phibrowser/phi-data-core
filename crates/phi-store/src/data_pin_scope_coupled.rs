//! Coupled explicit scope repair and complete, proven automatic P4 components.
//! Choices dispose only staged local contributions and grant no association.
//! Unmatched remote identities receive independent rows. A kind-35 v5 case
//! evaluates the v9 ordinal-zero rules (`OrdinalZero::Automatic`); a v4 case
//! keeps every ordinal-zero collision in the case (`OrdinalZero::Refuse`).
use super::*;
use phi_core::{
    pin_identity::{self, ConflictIndex, Key, Seed, allocation::OrdinalZero, projection},
    pins::{landing, materialization},
};

pub(super) use input_versions::Input;

fn inputs(plan: &Plan) -> Result<Vec<Input>, Error> {
    let all = input_versions::read(plan)?;
    if all.is_empty() {
        return Err(Error::InvalidData);
    }
    let mut originals = Vec::with_capacity(all.len());
    for input in all {
        let seed = &input.seed;
        let owner = plan
            .runtime
            .bindings
            .iter()
            .filter(|(_, w)| w.as_ref() == Some(seed.key().owner()))
            .map(|(o, _)| o)
            .collect::<Vec<_>>();
        if owner.len() != 1 {
            return Err(blocked());
        }
        // Owner decision 2026-10-30: this conversion consumes only target-scope
        // input. Held input for another mapped scope stays held raw and is
        // replayed by the ordinary page owner under the resulting stable scope.
        if owner[0].scope() != plan.pending.intent.target {
            continue;
        }
        projection::merge_arrival(seed, seed).map_err(|_| blocked())?;
        originals.push(input);
    }
    let result = input_versions::latest(originals, |_| true)?;
    let mut keys = ConflictIndex::default();
    let mut servers = BTreeSet::new();
    for (i, input) in result.iter().enumerate() {
        let key = input.seed.key();
        // Same-owner canonical spellings of one identity are deferred as a
        // whole (see `deferred`); every other conflict refuses the plan.
        let aliased = result[..i]
            .iter()
            .any(|other| canonical(other.seed.key(), key));
        if (keys.conflicts(key) && !aliased) || !servers.insert(&input.incoming.id) {
            return Err(blocked());
        }
        keys.insert(key);
    }
    Ok(result)
}

fn canonical(a: &Key, b: &Key) -> bool {
    phi_core::pin_identity::allocation::canonical_alias(a, b)
}

fn target_key(plan: &Plan, a: &scope::allocation::Allocation) -> Result<Option<Key>, Error> {
    let Some(owner) = plan
        .runtime
        .bindings
        .iter()
        .find(|(o, _)| o == &a.owner)
        .and_then(|(_, w)| w.clone())
    else {
        return Ok(None);
    };
    Key::new(a.target.as_str().into(), owner)
        .map(Some)
        .map_err(invalid)
}

/// Alias shapes this conversion cannot associate (owner decision 2026-10-31):
/// several spellings of one identity, an alias next to the exact tuple, or an
/// aliased ordinal-zero row or alias carrying a split reference. Such input
/// still makes its group a decidable case, is never consumed by the
/// conversion and stays held raw for the stable-scope alias repair owner.
fn deferred(
    plan: &Plan,
    staging: &scope::ScopeStaging,
    proposals: &[scope::allocation::Proposal],
    incoming: &[Input],
) -> Result<BTreeSet<Key>, Error> {
    let mut result = BTreeSet::new();
    for (i, input) in incoming.iter().enumerate() {
        for other in &incoming[i + 1..] {
            if canonical(input.seed.key(), other.seed.key()) {
                result.insert(input.seed.key().clone());
                result.insert(other.seed.key().clone());
            }
        }
    }
    for p in proposals {
        let a = &p.allocation;
        if a.ordinal != 0 {
            continue;
        }
        let Some(target) = target_key(plan, a)? else {
            continue;
        };
        let aliases = incoming
            .iter()
            .filter(|input| canonical(input.seed.key(), &target))
            .collect::<Vec<_>>();
        if aliases.is_empty() {
            continue;
        }
        let candidate = staging
            .candidates
            .get(usize::try_from(a.candidate).map_err(invalid)?)
            .ok_or(Error::InvalidData)?;
        // A unit member counts as split exactly as a partner does (slice 4).
        let partnered = candidate.partners.iter().any(|edge| edge.target.is_some())
            || candidate.units.iter().any(|u| u.panes.is_some());
        let exact = incoming.iter().any(|input| input.seed.key() == &target);
        let referencing = aliases.iter().any(|input| {
            matches!(&input.seed.entity().kind, Some(wire::EntityKind::PinTab(pin))
                if !wire::value(&pin.split_partner_uuid).str().is_empty())
        });
        if aliases.len() > 1 || exact || partnered || referencing {
            result.extend(aliases.into_iter().map(|input| input.seed.key().clone()));
        }
    }
    Ok(result)
}

fn closed(inputs: &[&Input]) -> Result<(), Error> {
    // Only the latest actual payload controls reference closure. Original older
    // references stay in the immutable input proof until their atomic disposition.
    for input in inputs {
        let seed = &input.seed;
        let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
            return Err(Error::InvalidData);
        };
        let partner = wire::value(&pin.split_partner_uuid).str();
        if !partner.is_empty() {
            let key = Key::new(partner.into(), pin.owner.clone()).map_err(invalid)?;
            let Some(peer) = inputs.iter().find(|p| p.seed.key() == &key) else {
                return Err(blocked());
            };
            let Some(wire::EntityKind::PinTab(peer)) = &peer.seed.entity().kind else {
                return Err(Error::InvalidData);
            };
            if key == *seed.key()
                || wire::value(&peer.split_partner_uuid).str() != seed.key().lineage()
            {
                return Err(blocked());
            }
        }
    }
    Ok(())
}

pub(super) struct Impact {
    deferred: BTreeSet<Key>,
    pub members: BTreeSet<u64>,
    pub components: Vec<BTreeSet<u64>>,
    automatic: Vec<(BTreeSet<u64>, BTreeSet<Key>)>,
    incoming: Vec<Input>,
}
impl Impact {
    pub fn validate(&self, plan: &Plan, selected: &BTreeSet<u64>) -> Result<(), Error> {
        let matched = self
            .automatic
            .iter()
            .filter(|(members, _)| members.is_disjoint(selected))
            .flat_map(|(_, keys)| keys)
            .collect::<BTreeSet<_>>();
        // A matched input can refer to its proven local peer without requiring a
        // duplicate remote payload. Independent remote creation still needs all
        // of its own reciprocal peers; choices cannot fabricate those identities.
        let inputs = self
            .incoming
            .iter()
            .filter(|input| !matched.contains(input.seed.key()))
            .filter(|input| !self.deferred.contains(input.seed.key()))
            .collect::<Vec<_>>();
        if inputs
            .iter()
            .map(|input| existing::admitted(plan, input))
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(Option::is_some)
        {
            existing::close(plan, &inputs)
        } else {
            closed(&inputs)
        }
    }
}

fn analysis(
    zero: OrdinalZero,
    plan: &Plan,
    staging: &scope::ScopeStaging,
    proposals: &[scope::allocation::Proposal],
    incoming: &[Input],
) -> Result<matching::Analysis, Error> {
    // Include every original A11 member. Removing chosen members before finite
    // analysis could promote another variant into the base ordinal.
    let mut allocations = Vec::new();
    for proposal in proposals {
        for member in &proposal.members {
            let candidate = staging
                .candidates
                .get(usize::try_from(*member).map_err(invalid)?)
                .ok_or(Error::InvalidData)?;
            let mut allocation = proposal.allocation.clone();
            allocation.candidate = *member;
            allocation.source = candidate.sources.first().ok_or(Error::InvalidData)?.clone();
            allocations.push(allocation);
        }
    }
    // The case policy comes from the immutable kind-35 magic: v4 keeps the
    // original ordinal-zero refusal so its recorded composition recomputes
    // unchanged; v5 applies exactly the v9 rules (a)-(c) and every P4 gate.
    matching::analyze(
        zero,
        plan,
        staging,
        &allocations,
        incoming.iter().map(|input| (&input.incoming, &input.seed)),
    )
}

/// Whether held input collides with a positive-ordinal target, or (under
/// the v5 policy only) with an ordinal-zero target. Component analysis runs
/// exactly when this holds, at capture and at Apply.
fn collision(
    zero: OrdinalZero,
    plan: &Plan,
    proposals: &[scope::allocation::Proposal],
    incoming: &[Input],
) -> Result<bool, Error> {
    for proposal in proposals {
        let a = &proposal.allocation;
        if a.ordinal == 0 && zero == OrdinalZero::Refuse {
            continue;
        }
        let owner = plan
            .runtime
            .bindings
            .iter()
            .find(|(o, _)| o == &a.owner)
            .and_then(|(_, w)| w.clone())
            .ok_or_else(blocked)?;
        let key = Key::new(a.target.as_str().into(), owner).map_err(invalid)?;
        if incoming
            .iter()
            .any(|input| pin_identity::conflicts(&key, input.seed.key()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn affected(
    plan: &Plan,
    staging: &scope::ScopeStaging,
    proposals: &[scope::allocation::Proposal],
    seeds: &BTreeMap<LocalTabId, Option<Seed>>,
    zero: OrdinalZero,
) -> Result<Impact, Error> {
    let incoming = inputs(plan)?;
    let deferred = deferred(plan, staging, proposals, &incoming)?;
    let old_keys = matching::keys(plan, &plan.before)?;
    for input in &incoming {
        let seed = &input.seed;
        // Only an exact existing claim can authorize an ordinary target merge.
        let current = existing::admitted(plan, input)?;
        if old_keys.iter().any(|(row, key)| {
            pin_identity::conflicts(key, seed.key()) && current.as_ref() != Some(row)
        }) {
            return Err(blocked());
        }
    }
    let mut affected = BTreeSet::new();
    for proposal in proposals {
        let a = &proposal.allocation;
        let owner = plan
            .runtime
            .bindings
            .iter()
            .find(|(o, _)| o == &a.owner)
            .and_then(|(_, w)| w.clone())
            .ok_or_else(blocked)?;
        let lineage = seeds
            .get(&a.source)
            .and_then(Option::as_ref)
            .filter(|s| pin_identity::local_lineages_equal(s.key().lineage(), a.target.as_str()))
            .map(|s| s.key().lineage().to_owned())
            .unwrap_or_else(|| pin_identity::local_lineage_key(a.target.as_str()));
        let key = Key::new(lineage, owner).map_err(invalid)?;
        if a.ordinal != 0 {
            continue;
        }
        let mut colliding = incoming
            .iter()
            .filter(|input| pin_identity::conflicts(&key, input.seed.key()))
            .peekable();
        // v4: every ordinal-zero collision is a case member. v5: only an
        // unsupported alias shape joins directly; every other collision joins
        // only if its analysis component (below) has a reason.
        if colliding.peek().is_some()
            && (zero == OrdinalZero::Refuse
                || colliding.any(|input| deferred.contains(input.seed.key())))
        {
            affected.extend(&proposal.members);
        }
    }
    let mut components = Vec::new();
    let mut automatic = Vec::new();
    if collision(zero, plan, proposals, &incoming)? {
        for component in analysis(zero, plan, staging, proposals, &incoming)?.components {
            let members = component
                .bindings
                .iter()
                .map(|b| b.candidate)
                .collect::<BTreeSet<_>>();
            if !component.reasons.is_empty() {
                affected.extend(&members);
            } else {
                automatic.push((
                    members.clone(),
                    component
                        .pins
                        .iter()
                        .filter_map(|pin| {
                            pin.match_arrival
                                .as_ref()
                                .map(|arrival| arrival.key.clone())
                        })
                        .collect(),
                ));
            }
            components.push(members);
        }
    }
    Ok(Impact {
        deferred,
        members: affected,
        components,
        automatic,
        incoming,
    })
}

/// Ordinal-zero targets of a decided case that a held same-owner canonical
/// alias claims (owner decision 2026-10-31, parity with stable-scope alias
/// repair): the converted row is always produced and associated with the
/// incoming tuple; the case's choices cover only extra copies. Keyed by the
/// candidate whose physical row is converted, with its target tuple.
pub(super) fn alias_originals(
    plan: &Plan,
    staging: &scope::ScopeStaging,
    proposals: &[scope::allocation::Proposal],
    selected: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, Key>, Error> {
    let mut result = BTreeMap::new();
    if plan.inputs.records.is_empty() {
        return Ok(result);
    }
    let incoming = inputs(plan)?;
    let skip = deferred(plan, staging, proposals, &incoming)?;
    for p in proposals {
        let a = &p.allocation;
        if a.ordinal != 0 || !p.members.iter().all(|m| selected.contains(m)) {
            continue;
        }
        let Some(target) = target_key(plan, a)? else {
            continue;
        };
        let aliases = incoming
            .iter()
            .filter(|input| canonical(input.seed.key(), &target))
            .filter(|input| !skip.contains(input.seed.key()))
            .count();
        if aliases == 1 {
            result.insert(a.candidate, target);
        }
    }
    Ok(result)
}

pub(super) fn materialize(
    plan: &Plan,
    staging: &scope::ScopeStaging,
    proposals: &[scope::allocation::Proposal],
    selected: &BTreeSet<u64>,
    zero: OrdinalZero,
    images: &mut Vec<Vec<u8>>,
    remaining: &mut usize,
) -> Result<Vec<matching::Claim>, Error> {
    let mut incoming = inputs(plan)?;
    let skip = deferred(plan, staging, proposals, &incoming)?;
    incoming.retain(|input| !skip.contains(input.seed.key()));
    let mut claims = Vec::new();
    let mut retained = Vec::new();
    let mut new = Vec::new();
    for input in incoming {
        if existing::admitted(plan, &input)?.is_some() {
            retained.push(input);
        } else {
            new.push(input);
        }
    }
    incoming = new;
    // Associate each decided alias with its always-produced converted row.
    let originals = alias_originals(plan, staging, proposals, selected)?;
    if !originals.is_empty() {
        let mut pairs = Vec::new();
        let mut rest = Vec::new();
        for input in incoming {
            match originals.iter().find(|(_, t)| {
                phi_core::pin_identity::allocation::canonical_alias(input.seed.key(), t)
            }) {
                Some((candidate, _)) => pairs.push((
                    generate_local_tab_id(plan.request.store, plan.pending.operation, *candidate),
                    input,
                )),
                None => rest.push(input),
            }
        }
        incoming = rest;
        claims.extend(matching::associate(plan, images, pairs)?);
    }
    // Fixed Apply order: decided alias association (above), then the
    // automatic P4 projection of every unselected component (positive and,
    // for v5, ordinal-zero matches), then existing claims, then independent
    // landing of the remaining input.
    if collision(zero, plan, proposals, &incoming)? {
        let analysis = analysis(zero, plan, staging, proposals, &incoming)?.without(selected)?;
        let originals = incoming
            .iter()
            .map(|input| {
                Ok((
                    wire::updates::decode_entity(&input.incoming.raw).map_err(invalid)?,
                    input.seed.payload().to_vec(),
                ))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        claims.extend(matching::project(plan, images, originals, analysis, false)?);
        let mut unmatched = Vec::new();
        for input in incoming {
            if let Some(claim) = claims
                .iter_mut()
                .find(|claim| claim.key() == input.seed.key())
            {
                claim.superseded = input.superseded;
            } else {
                unmatched.push(input);
            }
        }
        incoming = unmatched;
    }
    let prepared = existing::prepare(plan, images, retained, plan.pending.intent.target)?;
    let has_existing = !prepared.claims.is_empty();
    if incoming.is_empty() && !has_existing {
        return Ok(claims);
    }
    if !has_existing {
        closed(&incoming.iter().collect::<Vec<_>>())?;
    }
    // All local choices and untouched backups must be disjoint from input keys
    // and references. A successful archive is not association authority.
    let effective = incoming
        .iter()
        .map(|input| {
            let Some(wire::EntityKind::PinTab(pin)) = &input.seed.entity().kind else {
                return Err(Error::InvalidData);
            };
            Ok(pin.clone())
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if !effective.is_empty() {
        occupancy::check_pins_with_claimed_references(plan, images, &effective, has_existing)?;
    }
    let old_keys = matching::keys(plan, images)?;
    let mut occupied = images
        .iter()
        .map(|r| Ok(scope_row(r, plan.version)?.row.id))
        .collect::<Result<BTreeSet<_>, Error>>()?;
    let mut reserved = BTreeMap::new();
    let mut steps = prepared.steps;
    for input in &incoming {
        let envelope = &input.incoming;
        let seed = &input.seed;
        let row = pins::remote_row(
            plan.request.store.as_bytes(),
            seed.key(),
            &envelope.id,
            envelope.version,
        )?;
        if !occupied.insert(row.clone()) {
            return Err(blocked());
        }
        reserved.insert(seed.key().clone(), row);
        let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
            return Err(Error::InvalidData);
        };
        steps.push(landing::Step {
            key: seed.key().clone(),
            action: landing::Action::Create {
                payload: seed.payload().to_vec(),
                rank: wire::value(&pin.rank).str().into(),
            },
        });
        steps.push(landing::Step {
            key: seed.key().clone(),
            action: landing::Action::Update {
                payload: seed.payload().to_vec(),
            },
        });
    }
    let mut baselines = prepared.baselines;
    if has_existing {
        for claim in &claims {
            baselines.insert(
                claim.key().clone(),
                claim.merged.reconciled.payload().to_vec(),
            );
        }
    }
    let applied = steps.iter().map(|s| s.key.clone()).collect::<BTreeSet<_>>();
    let projected = materialization::plan(&materialization::Input {
        scope: plan.pending.intent.target,
        scope_blocked: false,
        rows: images
            .iter()
            .map(|raw| {
                let pin = scope_row(raw, plan.version)?.row;
                // These identities only describe disjoint local occupancy. The
                // transaction creates cursors exclusively for original arrivals.
                let identity = if pin.owner.scope() == plan.pending.intent.target && !pin.dormant {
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
        reserved: reserved.clone(),
        steps,
    })
    .map_err(|_| blocked())?;
    if !projected.parked.is_empty()
        || !projected.deleted.is_empty()
        || projected.pending_partners.values().any(|p| !p.is_empty())
        || projected.rows.len() != images.len() + incoming.len()
        || projected.applied != applied
    {
        return Err(blocked());
    }
    let initial = has_existing.then(|| images.clone());
    let mut logical = prepared.effective;
    for input in &incoming {
        logical.insert(input.seed.key().clone(), input.seed.clone());
    }
    claims.extend(prepared.claims);
    let rows = projected
        .rows
        .iter()
        .map(|r| (&r.pin.id, &r.pin))
        .collect::<BTreeMap<_, _>>();
    for raw in images.iter_mut() {
        let old = scope_row(raw, plan.version)?;
        let next = rows.get(&old.row.id).ok_or(Error::InvalidData)?;
        // A unit broken by the inner landing (slice 4) blocks the conversion.
        if next.split_unit != old.row.split_unit {
            return Err(blocked());
        }
        let clear = projected.clear_layout.contains(&old.row.id);
        let claim = claims
            .iter()
            .find(|c| c.row == old.row.id && c.original.is_some());
        if has_existing {
            if next.split_partner != old.row.split_partner || claim.is_some() {
                let key = old_keys.get(&old.row.id).ok_or(Error::InvalidData)?;
                let seed = logical.get(key).ok_or_else(blocked)?;
                let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
                    return Err(Error::InvalidData);
                };
                let row = projected
                    .rows
                    .iter()
                    .find(|r| r.pin.id == old.row.id)
                    .ok_or(Error::InvalidData)?;
                if !pins::coherent_link(
                    &projected,
                    row,
                    wire::value(&pin.split_partner_uuid).str(),
                    None,
                ) {
                    return Err(blocked());
                }
            }
            let before_len = raw.len();
            if next.index != old.row.index || next.split_partner != old.row.split_partner || clear {
                *raw = pin_evidence::rewrite_existing_scope_placement(
                    raw,
                    next,
                    clear,
                    plan.view.next().map_err(invalid)?,
                    plan.wall,
                )
                .map_err(invalid)?;
            }
            if let Some(claim) = claim {
                *raw = pin_evidence::merge_existing_scope_projection(
                    raw,
                    &claim.merged.reconciled,
                    plan.view.next().map_err(invalid)?,
                    plan.wall,
                    applied.contains(claim.key()),
                )
                .map_err(invalid)?;
            }
            budget::spend_for(&plan.size, remaining, raw.len().saturating_sub(before_len))?;
        } else {
            if next.split_partner != old.row.split_partner || (clear && old.layout.is_some()) {
                return Err(blocked());
            }
            if next.index != old.row.index {
                *raw = pin_evidence::rewrite_scope_order(raw, next.index, plan.wall)
                    .map_err(invalid)?;
            }
        }
    }
    for Input {
        incoming: envelope,
        seed,
        superseded,
    } in incoming
    {
        let row = &reserved[seed.key()];
        if has_existing {
            let projected_row = projected
                .rows
                .iter()
                .find(|r| &r.pin.id == row)
                .ok_or(Error::InvalidData)?;
            let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
                return Err(Error::InvalidData);
            };
            if !pins::coherent_link(
                &projected,
                projected_row,
                wire::value(&pin.split_partner_uuid).str(),
                None,
            ) {
                return Err(blocked());
            }
        }
        let raw = pin_evidence::new_remote_pin(
            rows[row],
            &seed,
            plan.view.next().map_err(invalid)?,
            plan.wall,
        )
        .map_err(invalid)?;
        budget::spend_for(&plan.size, remaining, 8 + raw.len())?;
        images.push(raw);
        let merged = projection::merge_arrival(&seed, &seed).map_err(invalid)?;
        claims.push(matching::Claim {
            wait: None,
            row: row.clone(),
            incoming: envelope,
            superseded,
            plaintext: seed.payload().to_vec(),
            merged,
            original: None,
            named: None,
        });
    }
    images.sort_by_cached_key(|raw| {
        pin_evidence::decode_original(raw)
            .expect("validated image")
            .row()
            .to_owned()
    });
    if let Some(initial) = initial {
        existing::seal(plan, &initial, images, &mut claims)?;
    }
    Ok(claims)
}
