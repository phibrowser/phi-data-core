//! A full visible strip order is accepted before any mapping or transport work.
use super::*;
use phi_core::{rank, wire::SpaceEntity};
use std::collections::{BTreeMap, BTreeSet};

struct Row {
    local: String,
    profile: String,
    order: i64,
    display: i64,
    user: bool,
    global: Option<String>,
}
pub(super) struct Plan {
    positions: Vec<(String, i64)>,
    ranks: Vec<space_content::Plan>,
}
pub(super) fn plan(
    db: &Connection,
    ids: &[LocalSpaceId],
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let mut q=db.prepare("SELECT s.local_id,s.profile_id,s.sort_order,s.display_order,s.name,s.color_hex,s.icon_name,m.global_uuid FROM spaces s LEFT JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE s.visibility=0 ORDER BY s.display_order,s.local_id")?;
    let mut rows = BTreeMap::new();
    for r in q.query_map([], |r| {
        let local: String = r.get(0)?;
        let global: Option<Vec<u8>> = r.get(7)?;
        let entity = SpaceEntity {
            name: Some(wire::SettingValue::string(r.get::<_, String>(4)?, 0)),
            color_hex: Some(wire::SettingValue::string(r.get::<_, String>(5)?, 0)),
            icon_name: Some(wire::SettingValue::string(r.get::<_, String>(6)?, 0)),
            ..Default::default()
        };
        Ok((
            Row {
                local,
                profile: r.get(1)?,
                order: r.get(2)?,
                display: r.get(3)?,
                user: !phi_core::merge::space_refuses(&entity),
                global: None,
            },
            global,
        ))
    })? {
        let (mut row, global) = r?;
        if row.local == "incognito-space" || row.local.starts_with("space.incognito") {
            continue;
        }
        row.global = if row.local == "default-space" {
            Some(row.local.clone())
        } else {
            global
                .map(|b| String::from_utf8(b).map_err(|_| Error::InvalidData))
                .transpose()?
        };
        rows.insert(row.local.clone(), row);
    }
    let unique: BTreeSet<_> = ids.iter().map(|id| id.as_str()).collect();
    if unique.len() != ids.len()
        || unique.len() != rows.len()
        || !unique.iter().all(|id| rows.contains_key(*id))
    {
        return Ok(Err(Rejection::InvalidState));
    }
    for row in rows.values() {
        let profile = LocalProfileId::new(row.profile.clone()).map_err(|_| Error::InvalidData)?;
        if !writable_owner(
            db,
            &profile,
            &SpaceRef::Space(LocalSpaceId::new(row.local.clone()).map_err(|_| Error::InvalidData)?),
        )? {
            return Ok(Err(Rejection::UnavailableOwner));
        }
    }
    let indices: BTreeMap<_, _> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| Ok((id.as_str(), i64::try_from(i).map_err(|_| Error::Exhausted)?)))
        .collect::<Result<_, Error>>()?;
    let mut positions = BTreeMap::new();
    for (index, id) in ids.iter().enumerate() {
        let index = i64::try_from(index).map_err(|_| Error::Exhausted)?;
        let row = &rows[id.as_str()];
        if row.order != index || row.display != index {
            positions.insert(row.local.clone(), index);
        }
    }
    if positions.is_empty() {
        return Ok(Ok(None));
    }
    let mut rank_rows = Vec::new();
    let mut used: BTreeSet<String> = rows.values().filter_map(|r| r.global.clone()).collect();
    let mut local_by_key = BTreeMap::new();
    let mut uncertain_ranks = BTreeSet::new();
    for id in ids {
        let row = &rows[id.as_str()];
        if !row.user {
            continue;
        }
        let prior = space_content::rank(db, &row.local)?;
        let rank = prior.as_ref().and_then(|v| match &v.value {
            Some(wire::Scalar::String(s)) if rank::is_legal(s) => Some(s.clone()),
            _ => None,
        });
        if row.global.is_none()
            && let Some(rank) = &rank
        {
            uncertain_ranks.insert(rank.clone());
        }
        let key = match &row.global {
            Some(global) => global.clone(),
            None => {
                let mut candidate = format!("local:{}", row.local);
                while !used.insert(candidate.clone()) {
                    candidate.insert(0, ':');
                }
                candidate
            }
        };
        local_by_key.insert(key.clone(), row.local.clone());
        rank_rows.push(rank::RankedItem { uuid: key, rank });
    }
    // Equal ranks are ordered by account UUID. Until every tied participant has
    // its current mapping, retaining that tie cannot preserve a user reorder.
    let mut counts = BTreeMap::new();
    for r in &rank_rows {
        if let Some(rank) = &r.rank {
            *counts.entry(rank.clone()).or_insert(0usize) += 1;
        }
    }
    for r in &mut rank_rows {
        if r.rank
            .as_ref()
            .is_some_and(|v| uncertain_ranks.contains(v) && counts[v] > 1)
        {
            r.rank = None;
        }
    }
    let assigned = rank::assign(&rank_rows).map_err(|_| Error::InvalidData)?;
    let mut ranks = Vec::new();
    let mut floor = None;
    for (key, value) in assigned {
        let local = &local_by_key[&key];
        let (plan, high) = match space_content::plan_rank(db, local, value)? {
            Ok(plan) => plan,
            Err(rejection) => return Ok(Err(rejection)),
        };
        positions
            .entry(local.clone())
            .or_insert(indices[local.as_str()]);
        ranks.push(plan);
        floor = Some(floor.unwrap_or(0).max(high));
    }
    Ok(Ok(Some(Planned {
        mutation: Mutation::ReorderSpaces(Box::new(Plan {
            positions: positions.into_iter().collect(),
            ranks,
        })),
        overwritten: floor,
    })))
}

pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    stamp: Option<i64>,
    revision: i64,
    after_rows: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    for (id, index) in &plan.positions {
        db.execute(
            "UPDATE spaces SET sort_order=?,display_order=?,revision=? WHERE local_id=?",
            params![index, index, revision, id],
        )?;
    }
    after_rows()?;
    for rank in &plan.ranks {
        space_content::apply_intent(db, rank, stamp.ok_or(Error::InvalidData)?, revision)?;
    }
    // Reordering is not an incoming account register. In particular, it must
    // not overwrite a newer local selection whose Space is still unmapped.
    Ok(())
}
