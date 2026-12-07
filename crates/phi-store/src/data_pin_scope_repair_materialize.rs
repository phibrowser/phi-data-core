//! Pure local-choice projection. Every chosen copy comes from original case
//! evidence; versions 16/17 additionally invoke the separate coupled input owner.
use super::*;
struct Target {
    id: LocalTabId,
    owner: Owner,
    lineage: PinLineage,
    source: LocalTabId,
    index: i64,
    partner: Option<LocalTabId>,
    partner_lineage: Option<String>,
    allocation: Option<scope::allocation::Allocation>,
    /// The candidate whose copy anchors this target's split of three or four
    /// panes (wider splits, slice 4).
    anchor: Option<usize>,
    fresh: bool,
    changed_link: bool,
}
fn owner_cells(owner: &Owner) -> (Value, Value, Value) {
    match owner {
        Owner::App => (Value::Null, Value::Null, Value::Null),
        Owner::Profile(p) => (Value::Text(p.as_str().into()), Value::Null, Value::Null),
        Owner::Space {
            profile,
            space: SpaceRef::Default,
        } => (
            Value::Text(profile.as_str().into()),
            Value::Integer(0),
            Value::Null,
        ),
        Owner::Space {
            profile,
            space: SpaceRef::Space(s),
        } => (
            Value::Text(profile.as_str().into()),
            Value::Integer(1),
            Value::Text(s.as_str().into()),
        ),
    }
}
pub(super) fn materialize(
    plan: &Plan,
    stamp: Option<i64>,
    value: &Completion,
) -> Result<Materialization, Error> {
    if !plan.inputs.records.is_empty() && !matches!(plan.version, 16 | 17) {
        return Err(blocked());
    }
    let Diagnosis {
        rows,
        staging,
        members,
        retained_targets,
    } = diagnose(&value.record.source, value.record.rules, value.record.zero)?;
    let selected = members.into_iter().collect::<BTreeSet<_>>();
    let seeds = plan.runtime.seeds(plan)?;
    let originals = rows
        .iter()
        .zip(&plan.before)
        .map(|(r, raw)| (r.row.id.clone(), raw))
        .collect::<BTreeMap<_, _>>();
    // The case's ordinal order (kind-35 source v6 or legacy) and bindings.
    let proposals = scope::allocation::diagnose_ordered(
        &rows,
        &staging,
        value.record.source.order,
        &bound_owners(&value.record.source),
    )
    .map_err(invalid)?;
    // Owner decision 2026-10-31: a decided ordinal-zero alias always produces
    // its converted row (associated by the coupled owner); choices only add or
    // drop extra copies.
    let aliased = if matches!(plan.version, 16 | 17) {
        coupled::alias_originals(plan, &staging, &proposals, &selected)?
    } else {
        BTreeMap::new()
    };
    let mut allocations = BTreeMap::new();
    for p in &proposals {
        if p.members.iter().any(|i| selected.contains(i)) {
            if !p.members.iter().all(|i| selected.contains(i)) {
                return Err(Error::InvalidData);
            }
            if aliased.contains_key(&p.allocation.candidate) {
                allocations.insert(p.allocation.candidate as usize, p.allocation.clone());
            }
            continue;
        }
        if p.members.len() != 1 || !p.reasons.is_empty() {
            return Err(Error::InvalidData);
        }
        allocations.insert(p.allocation.candidate as usize, p.allocation.clone());
    }
    // A converted unit is placed whole: every member is converted with it
    // (never one archived and one kept), or the plan is blocked.
    let units = scope::unit_targets_each(&staging);
    let converted = |i: usize| !selected.contains(&(i as u64)) || aliased.contains_key(&(i as u64));
    let mut targets = Vec::new();
    for (i, candidate) in staging.candidates.iter().enumerate() {
        if !converted(i) {
            continue;
        }
        let anchor =
            match units[i] {
                Err(_) => return Err(blocked()),
                Ok(None) => None,
                Ok(Some(t)) => {
                    if units.iter().enumerate().any(|(j, u)| {
                        matches!(u, Ok(Some(o)) if o.anchor == t.anchor) && !converted(j)
                    }) {
                        return Err(blocked());
                    }
                    Some(t.anchor)
                }
            };
        let a = allocations.get(&i).ok_or(Error::InvalidData)?;
        let source = candidate.sources.first().ok_or(Error::InvalidData)?;
        let mut partner = None;
        for (n, edge) in candidate.partners.iter().enumerate() {
            let current = match edge.target {
                None => None,
                Some(PartnerTarget::Candidate(p)) if p != i && allocations.contains_key(&p) => {
                    Some(p)
                }
                _ => return Err(Error::InvalidData),
            };
            if n > 0 && current != partner {
                return Err(Error::InvalidData);
            }
            partner = current;
        }
        for other in &candidate.sources {
            if pin_evidence::decode_original(originals[other])
                .map_err(invalid)?
                .comparable()
                != pin_evidence::decode_original(originals[source])
                    .map_err(invalid)?
                    .comparable()
                || seeds.get(other) != seeds.get(source)
            {
                return Err(Error::InvalidData);
            }
        }
        let partner_lineage = partner
            .map(|p| phi_core::pin_identity::local_lineage_key(allocations[&p].target.as_str()));
        let changed_link = partner.is_some_and(|p| {
            !phi_core::pin_identity::local_lineages_equal(
                staging.candidates[p].lineage.as_str(),
                allocations[&p].target.as_str(),
            )
        });
        targets.push(Target {
            id: generate_local_tab_id(plan.request.store, plan.pending.operation, i as u64),
            owner: candidate.owner.clone(),
            lineage: a.target.clone(),
            source: source.clone(),
            index: candidate.index,
            partner: partner.map(|p| {
                generate_local_tab_id(plan.request.store, plan.pending.operation, p as u64)
            }),
            partner_lineage,
            allocation: Some(a.clone()),
            anchor,
            fresh: false,
            changed_link,
        });
    }
    for pin in value.decision.plan.created() {
        // A new copy of a unit member would be a solo (the decision has no
        // member-list choice); the decision planner refuses it, and so does this.
        if staging
            .candidates
            .get(usize::try_from(pin.contribution.candidate).map_err(invalid)?)
            .is_some_and(|c| c.units.iter().any(|u| u.panes.is_some()))
        {
            return Err(blocked());
        }
        targets.push(Target {
            id: pin.row.clone(),
            owner: pin.identity.owner.clone(),
            lineage: pin.identity.lineage.clone(),
            source: pin.contribution.source.clone(),
            index: 0,
            partner: pin.partner.clone(),
            partner_lineage: pin
                .partner_identity
                .as_ref()
                .map(|p| p.lineage.as_str().into()),
            allocation: None,
            anchor: None,
            fresh: true,
            changed_link: false,
        });
    }
    let links = targets
        .iter()
        .map(|t| {
            let sources = if t.fresh {
                vec![t.source.clone()]
            } else {
                staging
                    .candidates
                    .iter()
                    .find(|c| c.sources.first() == Some(&t.source))
                    .map(|c| c.sources.clone())
                    .ok_or(Error::InvalidData)?
            };
            Ok((t.id.clone(), sources))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let edits = targets.iter().any(|t| t.fresh || t.changed_link);
    let floor = link_floor(plan)?;
    let effective_stamp = match stamp {
        Some(s) if edits && s >= floor && (s > floor || s == i64::MAX) => Some(s),
        Some(_) => return Err(Error::InvalidData),
        None if !plan.sealed && edits => Some(floor.saturating_add(1)),
        None if edits => return Err(Error::InvalidData),
        None => None,
    };
    let next = plan.view.next().map_err(invalid)?;
    let mut remaining = budget::source_for(&plan.size, &plan.inventory, &plan.before)?;
    budget::spend_for(&plan.size, &mut remaining, plan.runtime.bytes()?)?;
    if !plan.completed_repairs.is_empty() {
        budget::spend_for(
            &plan.size,
            &mut remaining,
            64 + plan.completed_repairs.bytes()?,
        )?;
    }
    budget::spend_for(&plan.size, &mut remaining, encode_completion(value).len())?;
    if !plan.inputs.records.is_empty() {
        budget::spend_for(&plan.size, &mut remaining, plan.inputs.bytes()?)?;
    }
    let retired = staging
        .retired_backups
        .iter()
        .filter(|id| !retained_targets.contains(*id))
        .collect::<BTreeSet<_>>();
    let dormant = staging.dormant.iter().cloned().collect::<BTreeMap<_, _>>();
    let mut after = BTreeMap::new();
    for row in &rows {
        if retired.contains(&row.row.id) {
            continue;
        }
        budget::spend_for(&plan.size, &mut remaining, 8 + originals[&row.row.id].len())?;
        let mut raw = originals[&row.row.id].clone();
        if let Some(flag) = dormant.get(&row.row.id)
            && *flag != row.row.dormant
        {
            raw = pin_evidence::rewrite_mechanical(
                &raw,
                &BTreeMap::from([
                    (24, Value::Integer(i64::from(*flag))),
                    (34, Value::Integer(next.get())),
                ]),
            )
            .map_err(invalid)?;
        }
        after.insert(row.row.id.clone(), raw);
    }
    let mut indices = BTreeMap::new();
    let mut ranks: BTreeMap<(u8, String), String> = BTreeMap::new();
    for row in rows.iter().filter(|r| {
        !retired.contains(&r.row.id) && r.row.owner.scope() == staging.target && !r.row.dormant
    }) {
        let key = (
            row.row.owner.canonical_key().0,
            row.row.owner.canonical_key().1.to_owned(),
        );
        indices
            .entry(key.clone())
            .and_modify(|i: &mut i64| *i = (*i).max(row.row.index))
            .or_insert(row.row.index);
        if let Some(rank) = &row.row.rank {
            let rank = rank.legal_value().ok_or_else(blocked)?;
            ranks
                .entry(key)
                .and_modify(|old| {
                    if rank > old.as_str() {
                        *old = rank.into()
                    }
                })
                .or_insert_with(|| rank.into());
        }
    }
    for target in targets.iter().filter(|t| !t.fresh) {
        let key = (
            target.owner.canonical_key().0,
            target.owner.canonical_key().1.to_owned(),
        );
        indices
            .entry(key.clone())
            .and_modify(|i| *i = (*i).max(target.index))
            .or_insert(target.index);
        let row = scope_row(originals[&target.source], 10)?;
        if let Some(rank) = row.row.rank {
            let rank = rank.legal_value().ok_or_else(blocked)?;
            ranks
                .entry(key)
                .and_modify(|old| {
                    if rank > old.as_str() {
                        *old = rank.into()
                    }
                })
                .or_insert_with(|| rank.into());
        }
    }
    for target in targets {
        if originals.contains_key(&target.id) || after.contains_key(&target.id) {
            return Err(blocked());
        }
        let (kind, owner) = target.owner.canonical_key();
        let key = (kind, owner.to_owned());
        let index = if target.fresh {
            let index = indices
                .get(&key)
                .copied()
                .unwrap_or(-1)
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            indices.insert(key.clone(), index);
            index
        } else {
            target.index
        };
        let (profile, space_kind, space) = owner_cells(&target.owner);
        let changes = BTreeMap::from([
            (1, Value::Text(target.id.as_str().into())),
            (7, Value::Integer(index)),
            (15, profile),
            (16, space_kind),
            (17, space),
            (
                21,
                target
                    .partner
                    .as_ref()
                    .map_or(Value::Null, |p| Value::Text(p.as_str().into())),
            ),
            (23, Value::Blob(target.lineage.as_str().as_bytes().to_vec())),
            (24, Value::Integer(0)),
            (32, Value::Integer(i64::from(kind))),
            (33, Value::Text(owner.into())),
            (34, Value::Integer(next.get())),
            (
                38,
                target.anchor.map_or(Value::Null, |a| {
                    Value::Text(
                        generate_local_tab_id(plan.request.store, plan.pending.operation, a as u64)
                            .as_str()
                            .into(),
                    )
                }),
            ),
        ]);
        // Native finite clones retain rank. Explicit copies append with a new
        // unstamped initial rank, as in stable-scope repair; source ranks survive.
        let fresh_rank = if target.fresh {
            let rank = phi_core::rank::between(ranks.get(&key).map(String::as_str), None)
                .map_err(|_| blocked())?;
            ranks.insert(key, rank.clone());
            Some(phi_core::rank::StoredRank::new(rank, 0).map_err(invalid)?)
        } else {
            None
        };
        let source = originals.get(&target.source).ok_or(Error::InvalidData)?;
        // Refuse the lower source cost before copying its asset payloads.
        if source.len() > remaining {
            return Err(plan.size.over());
        }
        let mut raw = pin_evidence::rewrite_mechanical(source, &changes).map_err(invalid)?;
        if let Some(seed) = seeds.get(&target.source).and_then(Option::as_ref) {
            let mut seed = seed.clone();
            if !target.fresh
                && !phi_core::pin_identity::local_lineages_equal(
                    seed.key().lineage(),
                    target.lineage.as_str(),
                )
            {
                let allocation = target.allocation.as_ref().ok_or(Error::InvalidData)?;
                seed = seed
                    .for_derived_lineage(&allocation.base, allocation.ordinal)
                    .map_err(invalid)?;
            }
            if target.fresh {
                let mut entity = seed.entity().clone();
                let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
                    return Err(Error::InvalidData);
                };
                pin.pin_uuid = target.lineage.as_str().into();
                seed = phi_core::pin_identity::Seed::new(entity.encode()).map_err(invalid)?;
            }
            raw = pin_evidence::retain_scope_projection(&raw, &seed).map_err(invalid)?;
        }
        if target.fresh {
            raw = pin_evidence::initialize_scope_repair(
                &raw,
                fresh_rank.as_ref().ok_or(Error::InvalidData)?,
                target.partner_lineage.as_deref().unwrap_or_default(),
                effective_stamp.ok_or(Error::InvalidData)?,
                plan.wall,
            )
            .map_err(invalid)?;
        } else if target.changed_link {
            raw = pin_evidence::rewrite_scope_split_reference(
                &raw,
                target
                    .partner_lineage
                    .as_deref()
                    .ok_or(Error::InvalidData)?,
                effective_stamp.ok_or(Error::InvalidData)?,
            )
            .map_err(invalid)?;
        }
        budget::spend_for(&plan.size, &mut remaining, 8 + raw.len())?;
        after.insert(target.id, raw);
    }
    let mut images = after.into_values().collect::<Vec<_>>();
    // A merged view may have consumed every held input (all of it held updates
    // of claimed sources outside the component); nothing is left to couple.
    let matches = if matches!(plan.version, 16 | 17) && !plan.inputs.records.is_empty() {
        coupled::materialize(
            plan,
            &staging,
            &proposals,
            &selected,
            value.record.zero,
            &mut images,
            &mut remaining,
        )?
    } else {
        vec![]
    };
    plan.runtime
        .preserve_claims(&plan.before, &images, &matches)?;
    Ok(Materialization {
        images,
        allocations: allocations.into_values().collect(),
        link_edits: edits,
        matches,
        links,
    })
}
