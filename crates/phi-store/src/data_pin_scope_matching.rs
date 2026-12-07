//! Whole-scope P4 over finite, still-unmaterialized candidates. All source rows,
//! exact claims, authenticated input and final references participate before any
//! row or cursor can change. A failed component requires an explicit disposition;
//! the legacy automatic owner still blocks unless every component is valid.
use super::*;
use phi_core::{
    ids::{ServerEntityId, ServerVersion},
    pin_identity::{self, Key, Seed, allocation as a, components as c, projection},
    pins::{landing, materialization},
};

pub(super) struct Claim {
    pub row: LocalTabId,
    pub incoming: wire::updates::Entity,
    pub superseded: Vec<wire::updates::Entity>,
    pub plaintext: Vec<u8>,
    pub merged: projection::Merged,
    pub original: Option<existing::Original>,
    /// Named provenance of an automatic P4 association: ordinal zero (owner
    /// policy 2026-10-30) or positive ordinal (G1-F3, kind-31 v21). Existing-
    /// claim merges and direct associations are None.
    pub named: Option<NamedMatch>,
    /// The dead partner lineage a P4 dead-partner match keeps waiting for
    /// (review R-g2-1b): the new cursor's `pending_partner_lineage`.
    pub wait: Option<String>,
}
/// The rule that admitted one named automatic association.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MatchRule {
    /// Ordinal-zero rules (a)-(c); v20/v21 rule bytes 1-3.
    Zero(a::ZeroRule),
    /// Positive-ordinal same-signature P4 match; v21 rule byte 4 only.
    Positive,
}
/// Recomputed, never trusted: the v9 conversion records this list in its
/// v20 (ordinal-zero only) or v21 (with positive ordinals) body wrapper and
/// mount requires exact recomputation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct NamedMatch {
    pub candidate: u64,
    pub row: LocalTabId,
    pub key: Key,
    pub server_id: String,
    pub server_version: i64,
    pub payload_digest: [u8; 32],
    pub rule: MatchRule,
    pub generation: i64,
    /// SHA-256 of the projected local payload the arrival merged into. Written
    /// only by v21; a record decoded from v20 carries all zero bytes here.
    pub baseline: [u8; 32],
}
impl NamedMatch {
    pub(super) fn positive(&self) -> bool {
        self.rule == MatchRule::Positive
    }
    /// A list without a positive-ordinal entry is written as v20, which has no
    /// baseline digest; its canonical in-memory form carries all zero bytes.
    pub(super) fn canonical(list: &mut [Self]) {
        if !list.iter().any(Self::positive) {
            for m in list {
                m.baseline = [0; 32];
            }
        }
    }
}
impl Claim {
    pub(super) fn key(&self) -> &Key {
        self.merged.reconciled.key()
    }
}
fn binding(plan: &Plan, owner: &Owner) -> Result<wire::PinOwner, Error> {
    plan.runtime
        .bindings
        .iter()
        .find(|(o, _)| o.canonical_key() == owner.canonical_key())
        .and_then(|(_, w)| w.clone())
        .ok_or_else(blocked)
}
pub(super) fn keys(plan: &Plan, images: &[Vec<u8>]) -> Result<BTreeMap<LocalTabId, Key>, Error> {
    let claims = plan.runtime.physical_reservations()?;
    images
        .iter()
        .map(|raw| {
            let row = scope_row(raw, plan.version)?.row;
            let owner = binding(plan, &row.owner)?;
            let key = match claims.get(&row.id) {
                Some(key) => key.clone(),
                None => Key::new(runtime_lineage(raw, &row)?, owner).map_err(invalid)?,
            };
            Ok((row.id, key))
        })
        .collect()
}

/// Complete immutable component analysis, before choosing automatic or explicit
/// dispositions. Filtering allocations before this step would change ordinals.
pub(super) struct Analysis {
    candidates: Vec<a::Candidate>,
    /// Candidate count of every base identity in the complete list, fixed
    /// before `without`: an explicitly selected sibling variant still counts,
    /// so rule (b) is never relabelled as rule (a).
    groups: BTreeMap<Key, usize>,
    pub components: Vec<c::Component>,
    arrivals: Vec<a::Arrival>,
    /// P4 dead-partner equality (review R-g2-1b): source rows and the dead
    /// partner lineage each awaits, recomputed from the plan.
    awaiting: BTreeMap<LocalTabId, String>,
}
impl Analysis {
    /// The dead partner lineage a planned pin awaits: no physical partner and
    /// every bound source awaits the same lineage, as in the planner.
    fn awaited(&self, component: &c::Component, pin: &c::PlannedPin) -> Option<String> {
        if pin.partner_candidate.is_some() {
            return None;
        }
        let binding = component
            .bindings
            .iter()
            .find(|b| b.candidate == pin.allocation.candidate)?;
        let mut lineages = binding.sources.iter().map(|s| self.awaiting.get(s));
        let first = lineages.next().flatten()?;
        lineages
            .all(|l| l.is_some_and(|l| pin_identity::local_lineages_equal(l, first)))
            .then(|| first.clone())
    }
}
impl Analysis {
    /// Remove whole explicitly selected components only after full analysis.
    pub fn without(mut self, selected: &BTreeSet<u64>) -> Result<Self, Error> {
        for component in &self.components {
            let ids = component
                .bindings
                .iter()
                .map(|b| b.candidate)
                .collect::<Vec<_>>();
            if ids.iter().any(|id| selected.contains(id))
                && !ids.iter().all(|id| selected.contains(id))
            {
                return Err(blocked());
            }
        }
        self.components.retain(|component| {
            !component
                .bindings
                .iter()
                .any(|b| selected.contains(&b.candidate))
        });
        self.candidates
            .retain(|candidate| !selected.contains(&candidate.id));
        Ok(self)
    }
}
pub(super) fn analyze<'a>(
    policy: a::OrdinalZero,
    plan: &Plan,
    stage: &scope::ScopeStaging,
    allocations: &[scope::allocation::Allocation],
    inputs: impl IntoIterator<Item = (&'a wire::updates::Entity, &'a Seed)>,
) -> Result<Analysis, Error> {
    let account = plan.inputs.account()?.ok_or(Error::InvalidData)?;
    let old_keys = keys(plan, &plan.before)?;
    let sources = plan
        .before
        .iter()
        .map(|raw| {
            let image = pin_evidence::decode_original(raw).map_err(invalid)?;
            let row = scope_row(raw, plan.version)?;
            let partner = row
                .row
                .split_partner
                .as_ref()
                .map(|p| old_keys.get(p).ok_or(Error::InvalidData))
                .transpose()?;
            Ok(c::RowEvidence {
                row: row.row.id.clone(),
                revision: image.revision(),
                identity: old_keys[&row.row.id].clone(),
                signature: a::Signature::new(
                    row.content.title,
                    row.content.url,
                    partner.map(|p| p.lineage().into()),
                ),
                partner: row.row.split_partner,
                original: raw.clone(),
                comparable: image.comparable(),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let source_by_id = sources
        .iter()
        .map(|s| (&s.row, s))
        .collect::<BTreeMap<_, _>>();
    // Under the owner-identity order the P4 owner sorts by the replica-
    // independent ordinal position; the legacy order keeps the display index.
    let positions = match plan.order {
        scope::allocation::OrdinalOrder::Legacy => None,
        scope::allocation::OrdinalOrder::OwnerIdentity => {
            let rows = plan
                .before
                .iter()
                .map(|raw| scope_row(raw, plan.version))
                .collect::<Result<Vec<_>, _>>()?;
            Some(
                scope::allocation::positions(&rows, stage, plan.order, &bound_owners(plan))
                    .map_err(invalid)?,
            )
        }
    };
    let mut candidates = Vec::new();
    let mut finite = Vec::new();
    let mut bindings = Vec::new();
    for allocation in allocations {
        let index = usize::try_from(allocation.candidate).map_err(invalid)?;
        let candidate = stage.candidates.get(index).ok_or(Error::InvalidData)?;
        let source = source_by_id
            .get(&allocation.source)
            .ok_or(Error::InvalidData)?;
        let owner = binding(plan, &allocation.owner)?;
        candidates.push(a::Candidate {
            id: allocation.candidate,
            row: generate_local_tab_id(
                plan.request.store,
                plan.pending.operation,
                allocation.candidate,
            ),
            source_row: source.row.clone(),
            source_revision: source.revision,
            source_identity: source.identity.clone(),
            base: Key::new(
                pin_identity::local_lineage_key(allocation.base.as_str()),
                owner.clone(),
            )
            .map_err(invalid)?,
            index: match &positions {
                None => candidate.index,
                Some(p) => i64::try_from(p[index]).map_err(invalid)?,
            },
            signature: source.signature.clone(),
        });
        finite.push(a::StagedAllocation {
            candidate: allocation.candidate,
            target: Key::new(allocation.target.as_str().into(), owner).map_err(invalid)?,
            ordinal: allocation.ordinal,
            rule_version: allocation.rule_version,
        });
        bindings.push(c::Binding {
            candidate: allocation.candidate,
            sources: candidate.sources.clone(),
        });
    }
    let mut occupants = old_keys
        .iter()
        .map(|(row, key)| a::Occupant {
            key: key.clone(),
            state: a::Occupancy::Local { row: row.clone() },
        })
        .collect::<Vec<_>>();
    for raw in &plan.runtime.cursors {
        let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        if cursor.context != account {
            return Err(Error::InvalidData);
        }
        occupants.push(a::Occupant {
            key: cursor.key,
            state: a::Occupancy::Established {
                row: cursor.claim,
                server_id: Some(cursor.server),
            },
        });
    }
    for raw in &plan.runtime.retained {
        let terminal = pins::retained::inspect(raw, plan.request.store, plan.view)?;
        if terminal.context != account {
            return Err(Error::InvalidData);
        }
        occupants.push(a::Occupant {
            key: terminal.key,
            state: match terminal.physical {
                Some(physical) => a::Occupancy::LocalReservation { row: physical.row },
                None => a::Occupancy::DeletionHistory,
            },
        });
    }
    let arrivals = inputs
        .into_iter()
        .map(|(envelope, seed)| {
            let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
                return Err(Error::InvalidData);
            };
            Ok(a::Arrival {
                key: seed.key().clone(),
                server_id: ServerEntityId::new(envelope.id.clone()).map_err(invalid)?,
                version: ServerVersion::new(envelope.version).map_err(invalid)?,
                payload_digest: Sha256::digest(seed.payload()).into(),
                signature: a::Signature::new(
                    wire::value(&pin.title).str().into(),
                    wire::value(&pin.url).str().into(),
                    pin.split_partner_uuid.as_ref().map(|p| p.str().into()),
                ),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    // The complete immutable source encoding is independently reconstructed on
    // every history read; this digest is context, never an unchecked capability.
    let mut hash = Sha256::new();
    hash.update(b"phi-pending-scope-p4-v1\0");
    hash.update(plan.request.digest());
    hash.update(plan.view.get().to_be_bytes());
    hash.update(plan.sequence.to_be_bytes());
    for raw in plan
        .before
        .iter()
        .chain(&plan.runtime.cursors)
        .chain(&plan.runtime.retained)
        .chain(&plan.inputs.records)
    {
        hash.update((raw.len() as u64).to_be_bytes());
        hash.update(raw);
    }
    let proposals = a::staged_with(
        policy,
        &a::Context {
            operation: plan.pending.operation,
            generation: plan.pending.intent.generation,
            evidence_digest: hash.finalize().into(),
        },
        &candidates,
        &finite,
        &occupants,
        &arrivals,
    )
    .map_err(|_| blocked())?;
    let awaiting = plan.runtime.awaiting(plan)?;
    let components = c::plan_awaiting(policy, &proposals, &bindings, &sources, &[], &awaiting)
        .map_err(invalid)?;
    let mut groups = BTreeMap::new();
    for candidate in &candidates {
        *groups.entry(candidate.base.clone()).or_insert(0) += 1;
    }
    Ok(Analysis {
        candidates,
        groups,
        components,
        arrivals,
        awaiting,
    })
}

pub(super) fn prepare(
    plan: &Plan,
    stage: &scope::ScopeStaging,
    allocations: &[scope::allocation::Allocation],
    images: &mut [Vec<u8>],
) -> Result<Vec<Claim>, Error> {
    let mut targets = BTreeSet::new();
    let mut zero_targets = Vec::new();
    for allocation in allocations {
        let key = Key::new(
            allocation.target.as_str().into(),
            binding(plan, &allocation.owner)?,
        )
        .map_err(invalid)?;
        if allocation.ordinal == 0 {
            zero_targets.push(key.clone());
        }
        targets.insert(key);
    }
    // Rule (c) (owner decision 2026-10-31): a same-owner canonical alias of an
    // ordinal-zero target joins the analysis; the allocation pass decides it.
    let inputs = input_versions::latest(input_versions::read(plan)?, |key| {
        targets.contains(key) || zero_targets.iter().any(|t| a::canonical_alias(key, t))
    })?;
    // Only this whole-scope v9 owner admits automatic ordinal-zero association
    // (owner policy 2026-10-30) and records its named provenance.
    let analysis = analyze(
        a::OrdinalZero::Automatic,
        plan,
        stage,
        allocations,
        inputs.iter().map(|input| (&input.incoming, &input.seed)),
    )?;
    let mut older = BTreeMap::new();
    let sources = inputs
        .into_iter()
        .map(|input| {
            if !input.superseded.is_empty() {
                older.insert(input.seed.key().clone(), input.superseded);
            }
            (input.incoming, input.seed.payload().to_vec())
        })
        .collect();
    let mut claims = project(plan, images, sources, analysis, true)?;
    for claim in &mut claims {
        claim.superseded = older.remove(claim.key()).unwrap_or_default();
    }
    // A selected older version can leave the input ledger only with the actual
    // current claim. Unmatched groups retain their original evidence unchanged.
    if !older.is_empty() {
        return Err(blocked());
    }
    Ok(claims)
}

pub(super) fn project(
    plan: &Plan,
    images: &mut [Vec<u8>],
    inputs: Vec<(wire::updates::Entity, Vec<u8>)>,
    analysis: Analysis,
    require_match: bool,
) -> Result<Vec<Claim>, Error> {
    // Candidate rows of P4 dead-partner matches and the lineage each awaits.
    let mut awaited = BTreeMap::new();
    for component in &analysis.components {
        for pin in &component.pins {
            if let Some(lineage) = analysis.awaited(component, pin) {
                awaited.insert(pin.allocation.row.clone(), lineage);
            }
        }
    }
    let Analysis {
        candidates,
        groups,
        components,
        arrivals,
        awaiting: _,
    } = analysis;
    let after_keys = keys(plan, images)?;
    if components.iter().any(|c| !c.reasons.is_empty()) {
        return Err(blocked());
    }
    let mut matched = BTreeMap::new();
    let mut named = BTreeMap::new();
    for pin in components.iter().flat_map(|c| &c.pins) {
        if let Some(arrival) = &pin.match_arrival
            && matched
                .insert(arrival.key.clone(), pin.allocation.row.clone())
                .is_some()
        {
            return Err(Error::InvalidData);
        }
        let Some(arrival) = &pin.match_arrival else {
            continue;
        };
        let rule = if pin.allocation.ordinal != 0 {
            // Positive-ordinal same-signature P4 (G1-F3). v9 plans and v16/v17
            // plans of a kind-35 v5 case record the name (`Materialization`).
            MatchRule::Positive
        } else {
            // Only the Automatic policy can produce this match. The complete
            // candidate list (all variants, including explicitly selected
            // ones removed by `without`) selects rule (a) or (b).
            let group = groups.get(&pin.allocation.base).copied().unwrap_or(0);
            MatchRule::Zero(if arrival.key != pin.allocation.target {
                (a::zero_rule(a::OrdinalZero::Automatic, group) == Some(a::ZeroRule::SoleCandidate)
                    && a::canonical_alias(&arrival.key, &pin.allocation.target))
                .then_some(a::ZeroRule::CanonicalAlias)
                .ok_or(Error::InvalidData)?
            } else {
                a::zero_rule(a::OrdinalZero::Automatic, group).ok_or(Error::InvalidData)?
            })
        };
        named.insert(
            arrival.key.clone(),
            NamedMatch {
                candidate: pin.allocation.candidate,
                row: pin.allocation.row.clone(),
                key: arrival.key.clone(),
                server_id: arrival.server_id.as_str().into(),
                server_version: arrival.version.get(),
                payload_digest: arrival.payload_digest,
                rule,
                generation: pin.allocation.context.generation.get(),
                // Set below from the exact projected local payload.
                baseline: [0; 32],
            },
        );
    }
    if matched.is_empty() {
        return if require_match {
            Err(blocked())
        } else {
            Ok(vec![])
        };
    }
    let matched_partners = components
        .iter()
        .flat_map(|c| &c.pins)
        .filter_map(|pin| {
            pin.match_arrival.as_ref().map(|arrival| {
                (
                    arrival.key.clone(),
                    pin.partner_candidate.map(|id| {
                        generate_local_tab_id(plan.request.store, plan.pending.operation, id)
                    }),
                )
            })
        })
        .collect::<BTreeMap<_, _>>();
    // Unassociated inputs and their references must remain wholly disjoint from
    // every retained backup and output. P4 cannot incidentally waive their gate.
    for arrival in &arrivals {
        let partner = arrival
            .signature
            .parts()
            .2
            .map(|p| Key::new(p.into(), arrival.key.owner().clone()).map_err(invalid))
            .transpose()?;
        for (row, key) in &after_keys {
            if pin_identity::conflicts(&arrival.key, key) && matched.get(&arrival.key) != Some(row)
            {
                return Err(blocked());
            }
            // R-g2-8b (acceptor's ruling 2026-11-11): the held live copy of a
            // dead partner `L` names the matched row that awaits exactly `L`;
            // it is the partner the arrival pair supplies and lands after
            // Apply, completing that wait.
            let awaited_partner = awaited
                .get(row)
                .is_some_and(|l| pin_identity::local_lineages_equal(l, arrival.key.lineage()));
            if partner
                .as_ref()
                .is_some_and(|p| pin_identity::conflicts(p, key))
                && matched_partners.get(&arrival.key).and_then(Option::as_ref) != Some(row)
                && !awaited_partner
            {
                return Err(blocked());
            }
        }
    }
    let by_row = images
        .iter()
        .map(|raw| Ok((scope_row(raw, plan.version)?.row.id, raw.as_slice())))
        .collect::<Result<BTreeMap<_, _>, Error>>()?;
    let mut claims = Vec::new();
    let physical_keys = candidates
        .iter()
        .map(|candidate| {
            Ok((
                candidate.row.clone(),
                after_keys
                    .get(&candidate.row)
                    .ok_or(Error::InvalidData)?
                    .clone(),
            ))
        })
        .collect::<Result<BTreeMap<_, _>, Error>>()?;
    // A rule-(c) row is claimed by the incoming alias tuple; its physical
    // lineage keeps the local spelling.
    let mut physical_keys = physical_keys;
    for (key, row) in &matched {
        if let Some(own) = physical_keys.get_mut(row)
            && own != key
        {
            if !a::canonical_alias(key, own) {
                return Err(Error::InvalidData);
            }
            *own = key.clone();
        }
    }
    let project_row = |row: &LocalTabId, raw: &[u8], key: &Key| {
        let physical = scope_row(raw, plan.version)?;
        if awaited.contains_key(row) {
            return Ok(crate::pin_matches::project_awaiting_image(raw, key));
        }
        let partner = physical
            .row
            .split_partner
            .as_ref()
            .map(|p| after_keys.get(p).ok_or(Error::InvalidData))
            .transpose()?;
        Ok::<_, Error>(crate::pin_matches::project_image(raw, key, partner, None))
    };
    let mut baselines = BTreeMap::new();
    for (row, key) in &physical_keys {
        let raw = by_row.get(row).ok_or(Error::InvalidData)?;
        if let Ok(local) = project_row(row, raw, key)? {
            baselines.insert(key.clone(), local.payload().to_vec());
        }
    }
    let mut pending_partners = BTreeMap::new();
    let mut steps = Vec::new();
    for (incoming, plaintext) in inputs {
        let seed = Seed::new(plaintext.clone()).map_err(invalid)?;
        let Some(row) = matched.get(seed.key()) else {
            continue;
        };
        let raw = by_row.get(row).ok_or(Error::InvalidData)?;
        let local = project_row(row, raw, seed.key())?.map_err(|_| blocked())?;
        let merged = projection::merge_arrival(&local, &seed).map_err(invalid)?;
        let wait = awaited.get(row).cloned();
        if let Some(lineage) = &wait {
            pending_partners.insert(seed.key().clone(), lineage.clone());
        }
        let Some(wire::EntityKind::PinTab(pin)) = &merged.reconciled.entity().kind else {
            return Err(Error::InvalidData);
        };
        baselines.insert(seed.key().clone(), local.payload().to_vec());
        steps.push(landing::Step {
            key: seed.key().clone(),
            action: landing::Action::Move {
                payload: merged.reconciled.payload().to_vec(),
                rank: wire::value(&pin.rank).str().into(),
            },
        });
        steps.push(landing::Step {
            key: seed.key().clone(),
            action: landing::Action::Update {
                payload: merged.reconciled.payload().to_vec(),
            },
        });
        let baseline: [u8; 32] = Sha256::digest(local.payload()).into();
        claims.push(Claim {
            row: row.clone(),
            wait,
            named: named.remove(seed.key()).map(|mut m| {
                m.baseline = baseline;
                m
            }),
            incoming,
            superseded: vec![],
            plaintext,
            merged,
            original: None,
        });
    }
    if !named.is_empty() {
        return Err(Error::InvalidData);
    }
    let rows = images
        .iter()
        .map(|raw| {
            let row = scope_row(raw, plan.version)?.row;
            // Complete finite allocation admits this physical tuple only. The
            // writer below creates cursors exclusively for actual P4 arrivals.
            let identity = physical_keys.get(&row.id).cloned();
            Ok(materialization::Row { pin: row, identity })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let owners = plan
        .runtime
        .bindings
        .iter()
        .filter_map(|(local, wire)| {
            wire.as_ref().map(|wire| materialization::OwnerBinding {
                local: local.clone(),
                identity: wire.clone(),
                writable: true,
            })
        })
        .collect();
    let projected = materialization::plan(&materialization::Input {
        scope: plan.pending.intent.target,
        scope_blocked: false,
        rows: rows.clone(),
        owners,
        baselines,
        pending_partners: pending_partners.clone(),
        reserved: BTreeMap::new(),
        steps,
    })
    .map_err(|_| blocked())?;
    // Only the dead-partner wait of a P4 dead-partner match may remain.
    if !projected.parked.is_empty()
        || !projected.deleted.is_empty()
        || projected.pending_partners.iter().any(|(key, p)| {
            !p.is_empty()
                && !pending_partners
                    .get(key)
                    .is_some_and(|l| pin_identity::local_lineages_equal(l, p))
        })
        || pending_partners.iter().any(|(key, l)| {
            !projected
                .pending_partners
                .get(key)
                .is_some_and(|p| pin_identity::local_lineages_equal(l, p))
        })
        || projected.rows.len() != rows.len()
        || projected.applied.len() != claims.len()
    {
        return Err(blocked());
    }
    for raw in images {
        let row = scope_row(raw, plan.version)?;
        let projected_row = projected
            .rows
            .iter()
            .find(|p| p.pin.id == row.row.id)
            .ok_or(Error::InvalidData)?;
        // The inner landing normalizes a unit a partner or deletion breaks
        // (slice 4); a conversion never applies that, it is blocked instead.
        if projected_row.pin.split_partner != row.row.split_partner
            || projected_row.pin.split_unit != row.row.split_unit
            || (projected.clear_layout.contains(&row.row.id) && row.layout.is_some())
        {
            return Err(blocked());
        }
        if projected_row.pin.index != row.row.index {
            *raw = pin_evidence::rewrite_scope_order(raw, projected_row.pin.index, plan.wall)
                .map_err(invalid)?;
        }
        if let Some(claim) = claims.iter().find(|c| c.row == row.row.id) {
            *raw = pin_evidence::merge_scope_projection(raw, &claim.merged.reconciled, plan.wall)
                .map_err(invalid)?;
        }
    }
    Ok(claims)
}

/// Explicitly decided alias association (owner decision 2026-10-31): each
/// already materialized converted row is claimed by the exact incoming alias
/// tuple through the ordinary per-identity merge; the row keeps its lineage.
pub(super) fn associate(
    plan: &Plan,
    images: &mut [Vec<u8>],
    pairs: Vec<(LocalTabId, input_versions::Input)>,
) -> Result<Vec<Claim>, Error> {
    if pairs.is_empty() {
        return Ok(vec![]);
    }
    let target = plan.pending.intent.target;
    let mut identities = keys(plan, images)?;
    let by_row = images
        .iter()
        .map(|raw| Ok((scope_row(raw, plan.version)?.row.id, raw.clone())))
        .collect::<Result<BTreeMap<_, _>, Error>>()?;
    for (row, input) in &pairs {
        let own = identities.get_mut(row).ok_or(Error::InvalidData)?;
        if !a::canonical_alias(input.seed.key(), own) {
            return Err(blocked());
        }
        *own = input.seed.key().clone();
    }
    let live = |raw: &[u8]| -> Result<bool, Error> {
        let row = scope_row(raw, plan.version)?.row;
        Ok(row.owner.scope() == target && !row.dormant)
    };
    let mut baselines = BTreeMap::new();
    for (row, raw) in &by_row {
        if !live(raw)? {
            continue;
        }
        let key = &identities[row];
        let physical = scope_row(raw, plan.version)?;
        let partner = physical
            .row
            .split_partner
            .as_ref()
            .map(|p| identities.get(p).ok_or(Error::InvalidData))
            .transpose()?;
        if let Ok(local) = crate::pin_matches::project_image(raw, key, partner, None) {
            baselines.insert(key.clone(), local.payload().to_vec());
        }
    }
    let mut steps = Vec::new();
    let mut claims = Vec::new();
    for (row, input) in pairs {
        let raw = by_row.get(&row).ok_or(Error::InvalidData)?;
        let physical = scope_row(raw, plan.version)?;
        if physical.row.split_partner.is_some() {
            return Err(blocked());
        }
        let key = input.seed.key().clone();
        let local =
            crate::pin_matches::project_image(raw, &key, None, None).map_err(|_| blocked())?;
        let merged = projection::merge_arrival(&local, &input.seed).map_err(invalid)?;
        let Some(wire::EntityKind::PinTab(pin)) = &merged.reconciled.entity().kind else {
            return Err(Error::InvalidData);
        };
        baselines.insert(key.clone(), local.payload().to_vec());
        steps.push(landing::Step {
            key: key.clone(),
            action: landing::Action::Move {
                payload: merged.reconciled.payload().to_vec(),
                rank: wire::value(&pin.rank).str().into(),
            },
        });
        steps.push(landing::Step {
            key: key.clone(),
            action: landing::Action::Update {
                payload: merged.reconciled.payload().to_vec(),
            },
        });
        claims.push(Claim {
            row,
            named: None,
            wait: None,
            plaintext: input.seed.payload().to_vec(),
            incoming: input.incoming,
            superseded: input.superseded,
            merged,
            original: None,
        });
    }
    let rows = images
        .iter()
        .map(|raw| {
            let pin = scope_row(raw, plan.version)?.row;
            let identity = if live(raw)? {
                Some(identities.get(&pin.id).ok_or(Error::InvalidData)?.clone())
            } else {
                None
            };
            Ok(materialization::Row { pin, identity })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let owners = plan
        .runtime
        .bindings
        .iter()
        .filter_map(|(local, wire)| {
            wire.as_ref().map(|wire| materialization::OwnerBinding {
                local: local.clone(),
                identity: wire.clone(),
                writable: true,
            })
        })
        .collect();
    let projected = materialization::plan(&materialization::Input {
        scope: target,
        scope_blocked: false,
        rows: rows.clone(),
        owners,
        baselines,
        pending_partners: BTreeMap::new(),
        reserved: BTreeMap::new(),
        steps,
    })
    .map_err(|_| blocked())?;
    if !projected.parked.is_empty()
        || !projected.deleted.is_empty()
        || projected.pending_partners.values().any(|p| !p.is_empty())
        || projected.rows.len() != rows.len()
        || projected.applied.len() != claims.len()
    {
        return Err(blocked());
    }
    for raw in images {
        let row = scope_row(raw, plan.version)?;
        let projected_row = projected
            .rows
            .iter()
            .find(|p| p.pin.id == row.row.id)
            .ok_or(Error::InvalidData)?;
        // The inner landing normalizes a unit a partner or deletion breaks
        // (slice 4); a conversion never applies that, it is blocked instead.
        if projected_row.pin.split_partner != row.row.split_partner
            || projected_row.pin.split_unit != row.row.split_unit
            || (projected.clear_layout.contains(&row.row.id) && row.layout.is_some())
        {
            return Err(blocked());
        }
        if projected_row.pin.index != row.row.index {
            *raw = pin_evidence::rewrite_scope_order(raw, projected_row.pin.index, plan.wall)
                .map_err(invalid)?;
        }
        if let Some(claim) = claims.iter().find(|c| c.row == row.row.id) {
            *raw = pin_evidence::merge_scope_projection(raw, &claim.merged.reconciled, plan.wall)
                .map_err(invalid)?;
        }
    }
    Ok(claims)
}

pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    claims: &[Claim],
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let (birthday, _) = plan.inputs.account()?.ok_or(Error::InvalidData)?;
    let mut write = 0;
    for claim in claims {
        let key = claim.key();
        let raw = claim.merged.reconciled.payload();
        if let Some(original) = &claim.original {
            if claim.wait.is_some() {
                return Err(Error::InvalidData);
            }
            let previous =
                crate::pin_repairs::cursor::decode(original.cursor()).map_err(invalid)?;
            if previous.key != *key || previous.claim != claim.row {
                return Err(Error::InvalidData);
            }
            let changed=db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=?,reconciled_payload=?,server_provenance=3,reconciled_provenance=3,pending_outbound=? WHERE kind=4 AND identity=? AND local_claim=? AND server_id=? AND server_version=?",params![claim.incoming.id,claim.incoming.version,claim.plaintext,raw,claim.merged.owes_publication.then_some(raw),key.encode(),claim.row.as_str(),previous.server.as_str(),previous.version.get()])?;
            if changed != 1 {
                return Err(Error::RecoveryRequired);
            }
        } else {
            db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,pending_outbound,owner_uuid,local_claim,pending_partner_lineage,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,?,?,?,?,3,3,1,?,?,?,?,0,0,0,0,0,0,0,0,0)",params![key.encode(),claim.incoming.id,claim.incoming.version,claim.plaintext,raw,claim.merged.owes_publication.then_some(raw),key.owner_key().as_bytes(),claim.row.as_str(),claim.wait.as_ref().map(|l|l.as_bytes())])?;
        }
        after(write)?;
        write += 1;
        let changed = db.execute("UPDATE unreadable_arrivals SET disposition=10 WHERE birthday=? AND tag_hash=? AND server_version=? AND server_id=? AND reason=3 AND inferred_kind=4 AND disposition=0",params![birthday,claim.incoming.tag,claim.incoming.version,claim.incoming.id])?;
        if changed != 1 {
            return Err(Error::RecoveryRequired);
        }
        after(write)?;
        write += 1;
        for old in &claim.superseded {
            let changed = db.execute("UPDATE unreadable_arrivals SET disposition=4,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version=? AND server_id=? AND reason=3 AND inferred_kind=4 AND disposition=0 AND resolved_by_version IS NULL",params![claim.incoming.version,birthday,old.tag,old.version,old.id])?;
            if changed != 1 {
                return Err(Error::RecoveryRequired);
            }
            after(write)?;
            write += 1;
        }
    }
    Ok(())
}

pub(super) fn finish(db: &Connection, plan: &Plan, claims: &[Claim]) -> Result<(), Error> {
    let (birthday, _) = plan.inputs.account()?.ok_or(Error::InvalidData)?;
    let mut runtime = runtime::capture(db, &plan.inventory, true)?;
    for claim in claims {
        type Actual = (
            String,
            i64,
            Vec<u8>,
            Vec<u8>,
            Option<Vec<u8>>,
            String,
            Option<Vec<u8>>,
        );
        let actual:Actual=db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload,pending_outbound,local_claim,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",[claim.key().encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?)))?;
        if actual
            != (
                claim.incoming.id.clone(),
                claim.incoming.version,
                claim.plaintext.clone(),
                claim.merged.reconciled.payload().to_vec(),
                claim
                    .merged
                    .owes_publication
                    .then(|| claim.merged.reconciled.payload().to_vec()),
                claim.row.as_str().into(),
                // An existing-claim merge keeps its cursor's wait untouched;
                // a new P4 cursor carries exactly the dead-partner wait.
                if claim.original.is_some() {
                    actual.6.clone()
                } else {
                    claim.wait.as_ref().map(|l| l.as_bytes().to_vec())
                },
            )
        {
            return Err(Error::InvalidData);
        }
        let (raw,disposition):(Vec<u8>,i64)=db.query_row("SELECT envelope,disposition FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=?",params![birthday,claim.incoming.tag,claim.incoming.version],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let envelopes = sync::arrivals::decode(&raw)?;
        if disposition != 10 || envelopes.len() != 1 || envelopes[0].raw != claim.incoming.raw {
            return Err(Error::InvalidData);
        }
        for old in &claim.superseded {
            let (raw, disposition, resolved): (Vec<u8>, i64, Option<i64>) = db.query_row("SELECT envelope,disposition,resolved_by_version FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=? AND server_id=?",params![birthday,old.tag,old.version,old.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
            let envelopes = sync::arrivals::decode(&raw)?;
            if disposition != 4
                || resolved != Some(claim.incoming.version)
                || envelopes.len() != 1
                || envelopes[0].raw != old.raw
            {
                return Err(Error::InvalidData);
            }
        }
        let mut retained = Vec::new();
        let mut found = false;
        let expected = claim
            .original
            .as_ref()
            .map(|original| {
                crate::pin_repairs::cursor::merged_image(
                    original.cursor(),
                    &claim.incoming.id,
                    claim.incoming.version,
                    &claim.plaintext,
                    claim.merged.reconciled.payload(),
                    claim.merged.owes_publication,
                )
                .map_err(invalid)
            })
            .transpose()?;
        for raw in runtime.cursors {
            let cursor = crate::pin_repairs::cursor::decode(&raw).map_err(invalid)?;
            if cursor.claim == claim.row {
                if found || expected.as_ref().is_some_and(|expected| expected != &raw) {
                    return Err(Error::InvalidData);
                }
                found = true;
            } else {
                retained.push(raw);
            }
        }
        runtime.cursors = retained;
        if !found {
            return Err(Error::InvalidData);
        }
        if let Some(original) = &claim.original {
            runtime.cursors.push(original.cursor().to_vec());
        }
    }
    runtime.cursors.sort_by_cached_key(|raw| {
        crate::pin_repairs::cursor::decode(raw)
            .expect("validated cursor")
            .key
            .encode()
    });
    if !runtime.same_state(&plan.runtime)? {
        return Err(Error::InvalidData);
    }
    Ok(())
}
