//! Bounded initial Space identity/projection ownership after account replay.
use super::*;
use phi_core::{
    ids::{SpaceUuid, generate_runtime_space_uuid},
    rank::{self, RankedItem},
    wire::{SettingValue, SpaceEntity},
};
use std::collections::{BTreeMap, BTreeSet};

fn context(db: &Connection) -> Result<(StoreId, u64), Error> {
    let bytes: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let state = super::super::read_state(db)?.ok_or(Error::InvalidData)?;
    let epoch = state.enrollment_epoch;
    if epoch <= 0 || state.enrollment_token.is_none() {
        return Err(Error::InvalidData);
    }
    Ok((
        StoreId::from_bytes(bytes.try_into().map_err(|_| Error::InvalidData)?),
        epoch as u64,
    ))
}
pub(in crate::data) fn valid_mapping(
    db: &Connection,
    local: &LocalSpaceId,
    remote: &SpaceUuid,
) -> Result<bool, Error> {
    let (store, epoch) = context(db)?;
    Ok(generate_runtime_space_uuid(store, epoch, local) == *remote)
}
struct Row {
    local: String,
    global: String,
    mapped: bool,
}
fn rows(db: &Connection) -> Result<Vec<Row>, Error> {
    let (store, epoch) = context(db)?;
    let mut q=db.prepare("SELECT s.local_id,s.name,s.color_hex,s.icon_name,m.global_uuid FROM spaces s JOIN profiles p ON p.local_id=s.profile_id LEFT JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE s.visibility=0 AND p.availability=0 AND p.scope=0 ORDER BY s.display_order,s.local_id LIMIT 200001")?;
    let mut found = vec![];
    let mut keys = BTreeSet::new();
    for (index, r) in q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
            ))
        })?
        .enumerate()
    {
        let (local, name, color, icon, mapping) = r?;
        if index == 200_000 {
            return Err(Error::InvalidData);
        }
        if local == "incognito-space"
            || local.starts_with("space.incognito")
            || phi_core::merge::space_refuses(&SpaceEntity {
                name: Some(SettingValue::string(name, 0)),
                color_hex: Some(SettingValue::string(color, 0)),
                icon_name: Some(SettingValue::string(icon, 0)),
                ..Default::default()
            })
        {
            continue;
        }
        let mapped = mapping.is_some() || local == "default-space";
        let global = if local == "default-space" {
            local.clone()
        } else if let Some(bytes) = mapping {
            String::from_utf8(bytes).map_err(|_| Error::InvalidData)?
        } else {
            generate_runtime_space_uuid(
                store,
                epoch,
                &LocalSpaceId::new(local.clone()).map_err(|_| Error::InvalidData)?,
            )
            .as_str()
            .into()
        };
        if !keys.insert(global.clone()) {
            return Err(Error::RecoveryRequired);
        }
        found.push(Row {
            local,
            global,
            mapped,
        });
    }
    Ok(found)
}
/// The publication rank decision for one strip. `Illegal` and `Rewrites`
/// both publish no rank at all (every unpublished Space waits).
enum RankPlan {
    Illegal,
    Rewrites,
    Ranks(BTreeMap<String, SettingValue>),
}
fn ranks(db: &Connection, rows: &[Row]) -> Result<BTreeMap<String, SettingValue>, Error> {
    Ok(match rank_plan(db, rows)? {
        RankPlan::Ranks(result) => result,
        RankPlan::Illegal | RankPlan::Rewrites => BTreeMap::new(),
    })
}
fn rank_plan(db: &Connection, rows: &[Row]) -> Result<RankPlan, Error> {
    let mut prior = BTreeMap::new();
    let mut order = vec![];
    for row in rows {
        let value = crate::data::space_content::rank(db, &row.local)?;
        if value.as_ref().is_some_and(|v| !rank::is_legal(v.str())) {
            return Ok(RankPlan::Illegal);
        }
        order.push(RankedItem {
            uuid: row.global.clone(),
            rank: value.as_ref().map(|v| v.str().into()),
        });
        if let Some(value) = value {
            prior.insert(row.global.clone(), value);
        }
    }
    let changes = rank::assign(&order).map_err(|_| Error::InvalidData)?;
    let mut result = BTreeMap::new();
    if changes.keys().any(|key| prior.contains_key(key)) {
        return Ok(RankPlan::Rewrites);
    }
    for row in rows {
        match (prior.get(&row.global), changes.get(&row.global)) {
            (Some(old), None) => {
                result.insert(row.local.clone(), old.clone());
            }
            (None, Some(new)) => {
                result.insert(row.local.clone(), SettingValue::string(new, 0));
            }
            // Publication cannot silently change a previously attributable rank.
            _ => {}
        }
    }
    Ok(RankPlan::Ranks(result))
}
/// Whether publishing the strip in `planned` order (visible local ids, the
/// not-yet-written `new` Space included) would have to rewrite a previously
/// attributable rank. The selection and decision are exactly the initial
/// publication's (`rows` and `rank_plan`), so a `CreateSpace` placement that
/// passes this check is one the publication can rank. Before enrollment no
/// publication context exists and the answer is `false`.
pub(in crate::data) fn placement_rewrites_ranks(
    db: &Connection,
    planned: &[String],
    new: &CreateSpaceRow<'_>,
) -> Result<bool, Error> {
    let enrolled = super::super::read_state(db)?
        .is_some_and(|s| s.enrollment_epoch > 0 && s.enrollment_token.is_some());
    if !enrolled {
        return Ok(false);
    }
    let (store, epoch) = context(db)?;
    let mut current: BTreeMap<String, Row> = rows(db)?
        .into_iter()
        .map(|r| (r.local.clone(), r))
        .collect();
    let mut ordered = Vec::with_capacity(current.len() + 1);
    for local in planned {
        if let Some(row) = current.remove(local) {
            ordered.push(row);
        } else if local == new.id.as_str()
            && !phi_core::merge::space_refuses(&SpaceEntity {
                name: Some(SettingValue::string(new.name, 0)),
                color_hex: Some(SettingValue::string(new.color_hex, 0)),
                icon_name: Some(SettingValue::string(new.icon_name, 0)),
                ..Default::default()
            })
        {
            ordered.push(Row {
                local: local.clone(),
                global: generate_runtime_space_uuid(store, epoch, new.id)
                    .as_str()
                    .into(),
                mapped: false,
            });
        }
    }
    if !current.is_empty() {
        // Every publishable row is visible, so the planned strip must hold it.
        return Err(Error::InvalidData);
    }
    Ok(matches!(rank_plan(db, &ordered)?, RankPlan::Rewrites))
}
/// The fields of a Space that `CreateSpace` is about to write.
pub(in crate::data) struct CreateSpaceRow<'a> {
    pub id: &'a LocalSpaceId,
    pub name: &'a str,
    pub color_hex: &'a str,
    pub icon_name: &'a str,
}
#[cfg(test)]
pub(in crate::data) fn reference_publication_rewrites_ranks(
    db: &Connection,
) -> Result<bool, Error> {
    Ok(matches!(rank_plan(db, &rows(db)?)?, RankPlan::Rewrites))
}
pub(super) fn validate_initial(
    db: &Connection,
    key: &EntityKey,
    c: &Cursor,
) -> Result<bool, Error> {
    if key.kind != projection::Kind::Space
        || c.server_id.is_some()
        || c.version != 0
        || c.server.is_some()
        || c.reconciled.is_some()
        || c.pending.is_some()
        || c.refused
        || c.held_global.is_some()
        || c.held_local.is_some()
        || c.local_name.is_some()
    {
        return Ok(false);
    }
    let (Some(local), Some(bytes)) = (&c.local, &c.outbound) else {
        return Ok(false);
    };
    if spaces::local_id(db, &key.identity)?.as_ref() != Some(local) {
        return Ok(false);
    }
    crate::data::space_content::matches_initial_seed(db, local, bytes)
}
pub(in crate::data::sync) struct Plan {
    pub progress: Progress,
    writes: Vec<(String, EntityKey, PhiEntity, bool)>,
}
impl Plan {
    pub fn changes(&self) -> bool {
        !self.writes.is_empty()
    }
}
pub(in crate::data::sync) struct Progress {
    pub after: Option<String>,
    pub more: bool,
    pub blocked: Option<super::super::publish::Block>,
}
/// No caller may select rows or skip gates. The publication owner retains the
/// continuation and invokes this inside its ordinary lifecycle transaction.
pub(in crate::data::sync) fn prepare(db: &Connection, after: Option<&str>) -> Result<Plan, Error> {
    use super::super::publish::Block;
    let all = rows(db)?;
    let mut selected: Vec<_> = all
        .iter()
        .filter(|r| after.is_none_or(|a| r.local.as_str() > a))
        .collect();
    selected.sort_by(|a, b| a.local.cmp(&b.local));
    let more = selected.len() > 25;
    selected.truncate(25);
    let mut progress = Progress {
        after: selected.last().map(|r| r.local.clone()),
        more,
        blocked: None,
    };
    let mut needed = false;
    for row in &selected {
        let existing = read(
            db,
            &EntityKey {
                kind: projection::Kind::Space,
                identity: row.global.as_bytes().to_vec(),
            },
        )?;
        if !row.mapped && existing.is_some() {
            return Err(Error::RecoveryRequired);
        }
        needed |= existing.is_none();
    }
    if !needed {
        return Ok(Plan {
            progress,
            writes: vec![],
        });
    }
    progress.after = after.map(str::to_owned);
    let ranks = ranks(db, &all)?;
    let repair =
        crate::pin_repairs::has_pending_in_view(db).map_err(crate::data::repairs::error)?;
    let mut size = 0usize;
    let mut writes = vec![];
    for row in selected {
        let previous = progress.after.clone();
        progress.after = Some(row.local.clone());
        let key = EntityKey {
            kind: projection::Kind::Space,
            identity: row.global.as_bytes().to_vec(),
        };
        if read(db, &key)?.is_some() {
            continue;
        }
        if publication::held(db, &key)? {
            progress.blocked = Some(Block::HeldArrival);
            continue;
        }
        if crate::data::space_content::review_pending(db, &row.local)? {
            progress.blocked = Some(Block::BaselineUnavailable);
            continue;
        }
        if repair {
            progress.blocked = Some(Block::RepairRequired);
            continue;
        }
        let Some(rank) = ranks.get(&row.local) else {
            progress.blocked = Some(Block::BaselineUnavailable);
            continue;
        };
        let Some(entity) = crate::data::space_content::initial_projection(
            db,
            &row.local,
            &row.global,
            rank.clone(),
        )?
        else {
            // A Space without local state was not made by the Store's own
            // create (M6-4a); any other `None` waits for its review.
            let stateless = !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM space_local_state WHERE local_id=?)",
                [&row.local],
                |r| r.get::<_, bool>(0),
            )?;
            progress.blocked = Some(if stateless {
                Block::LocalStateMissing
            } else {
                Block::BaselineUnavailable
            });
            continue;
        };
        let bytes = entity.encode();
        if bytes.len() > wire::MAX_MESSAGE_BYTES {
            progress.blocked = Some(Block::Oversized);
            continue;
        }
        if size + bytes.len() > wire::MAX_MESSAGE_BYTES {
            progress.after = previous;
            // Revisit this key on the next bounded invocation.
            progress.more = true;
            break;
        }
        size += bytes.len();
        if !row.mapped && db.query_row("SELECT EXISTS(SELECT 1 FROM space_mappings WHERE global_uuid=?) OR EXISTS(SELECT 1 FROM prepared_commits WHERE kind=2 AND identity=?)",params![key.identity,key.identity],|r|r.get::<_,bool>(0))? {return Err(Error::RecoveryRequired)}
        writes.push((row.local.clone(), key, entity, !row.mapped));
    }
    Ok(Plan { progress, writes })
}
pub(in crate::data::sync) fn apply(
    db: &Connection,
    plan: &Plan,
    #[cfg(test)] failure: Option<tests::Failure>,
) -> Result<(), Error> {
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    for (ordinal, (local, key, entity, new_mapping)) in plan.writes.iter().enumerate() {
        if *new_mapping {
            db.execute(
                "INSERT INTO space_mappings VALUES(1,?,?,?,3)",
                params![local, key.identity, revision],
            )?;
        }
        crate::data::space_content::save_initial_seed(db, local, entity)?;
        let cursor = Cursor {
            server_id: None,
            version: 0,
            server: None,
            reconciled: None,
            pending: None,
            outbound: Some(entity.encode()),
            local: Some(local.clone()),
            local_name: None,
            held_global: None,
            held_local: None,
            refused: false,
        };
        put(db, key, &cursor)?;
        #[cfg(test)]
        tests::fail(failure, tests::Failure::SyncSpaceSeed(ordinal))?;
        #[cfg(not(test))]
        let _ = ordinal;
    }
    Ok(())
}
