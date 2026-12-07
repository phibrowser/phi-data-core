//! Versioned retention of established target backups during explicit scope repair.
use super::*;
use phi_core::pin_identity::{self, Key};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Rules {
    Local,
    RetainedTargets,
}
impl Rules {
    pub(super) fn current(plan: &Plan) -> Result<Self, Error> {
        let rows = plan
            .before
            .iter()
            .map(|raw| {
                let row = scope_row(raw, 9)?.row;
                Ok((row.id, row.owner.scope()))
            })
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        for row in plan.runtime.physical_reservations()?.keys() {
            if rows.get(row).ok_or(Error::InvalidData)? == &plan.pending.intent.target {
                return Ok(Self::RetainedTargets);
            }
        }
        let historical: BTreeSet<_> = plan.completed_repairs.rows().collect();
        if rows
            .iter()
            .any(|(row, scope)| *scope == plan.pending.intent.target && historical.contains(row))
        {
            return Ok(Self::RetainedTargets);
        }
        Ok(Self::Local)
    }
    pub(super) fn conversion(self, coupled: bool) -> u8 {
        if coupled {
            return match self {
                Self::Local => 16,
                Self::RetainedTargets => 17,
            };
        }
        match self {
            Self::Local => 10,
            Self::RetainedTargets => 11,
        }
    }
    pub(super) fn pending_format(self) -> i64 {
        match self {
            Self::Local => 1,
            Self::RetainedTargets => 3,
        }
    }
}

pub(super) fn targets(
    plan: &Plan,
    rows: &[ScopeRow],
    staging: &scope::ScopeStaging,
) -> Result<BTreeSet<LocalTabId>, Error> {
    let retired = staging.retired_backups.iter().collect::<BTreeSet<_>>();
    let historical: BTreeSet<_> = plan.completed_repairs.rows().collect();
    let mut retained = BTreeSet::new();
    retained.extend(
        retired
            .iter()
            .filter(|row| historical.contains(*row))
            .map(|row| (*row).clone()),
    );
    for (row, _) in plan.runtime.physical_reservations()? {
        if retired.contains(&row) {
            retained.insert(row);
        }
    }
    // An unchanged established split cannot point into a removed backup. Close
    // incoming and outgoing physical references, including unclaimed partners.
    loop {
        let previous = retained.len();
        for row in rows {
            if let Some(partner) = &row.row.split_partner
                && (retained.contains(&row.row.id) || retained.contains(partner))
            {
                if !retired.contains(&row.row.id) || !retired.contains(partner) {
                    return Err(blocked());
                }
                retained.insert(row.row.id.clone());
                retained.insert(partner.clone());
            }
        }
        if retained.len() == previous {
            break;
        }
    }
    if retained.is_empty() {
        return Err(Error::InvalidData);
    }
    Ok(retained)
}

pub(super) fn affected(
    plan: &Plan,
    rows: &[ScopeRow],
    retained: &BTreeSet<LocalTabId>,
    proposals: &[scope::allocation::Proposal],
    seeds: &BTreeMap<LocalTabId, Option<pin_identity::Seed>>,
) -> Result<BTreeSet<u64>, Error> {
    let claims = plan.runtime.physical_reservations()?;
    let bindings = plan
        .runtime
        .bindings
        .iter()
        .map(|(o, w)| (o, w))
        .collect::<BTreeMap<_, _>>();
    let mut occupied = Vec::new();
    for row in rows.iter().filter(|r| retained.contains(&r.row.id)) {
        let local = scope::repair::LocalIdentity {
            owner: row.row.owner.clone(),
            lineage: row.row.lineage.clone(),
        };
        let wire = if let Some(key) = claims.get(&row.row.id) {
            Some(key.clone())
        } else {
            bindings
                .get(&row.row.owner)
                .ok_or(Error::InvalidData)?
                .as_ref()
                .map(|owner| {
                    let lineage = seeds
                        .get(&row.row.id)
                        .and_then(Option::as_ref)
                        .map(|s| s.key().lineage().to_owned())
                        .unwrap_or_else(|| {
                            pin_identity::local_lineage_key(row.row.lineage.as_str())
                        });
                    Key::new(lineage, owner.clone()).map_err(invalid)
                })
                .transpose()?
        };
        occupied.push((local, wire));
    }
    let mut affected = BTreeSet::new();
    for proposal in proposals {
        let a = &proposal.allocation;
        let local = scope::repair::LocalIdentity {
            owner: a.owner.clone(),
            lineage: a.target.clone(),
        };
        let wire = bindings
            .get(&a.owner)
            .ok_or(Error::InvalidData)?
            .as_ref()
            .map(|owner| {
                let lineage = seeds
                    .get(&a.source)
                    .and_then(Option::as_ref)
                    .filter(|s| {
                        pin_identity::local_lineages_equal(s.key().lineage(), a.target.as_str())
                    })
                    .map(|s| s.key().lineage().to_owned())
                    .unwrap_or_else(|| pin_identity::local_lineage_key(a.target.as_str()));
                Key::new(lineage, owner.clone()).map_err(invalid)
            })
            .transpose()?;
        if occupied.iter().any(|(old, key)| {
            old.conflicts(&local)
                || matches!((key,&wire),(Some(a),Some(b)) if pin_identity::conflicts(a,b))
        }) {
            affected.extend(&proposal.members);
        }
    }
    Ok(affected)
}
