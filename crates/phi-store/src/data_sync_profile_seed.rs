//! Initial Profile projections use retained account provenance when available;
//! absent history uses a fresh native name at zero stamp. Inventory remains
//! required in either case and a seed grants no current server association.
use super::*;
use phi_core::timestamp::MillisecondRounding;
use std::{collections::BTreeMap, sync::Arc};

type Rows = [(i64, i64); 2];
#[derive(Debug)]
pub struct Attempt {
    handle: super::super::Handle,
    nonce: Arc<()>,
    rows: Rows,
}
pub(in crate::data::sync) struct Cache {
    rows: Rows,
    names: BTreeMap<LocalProfileId, String>,
}
pub(in crate::data::sync) fn rows(db: &Connection) -> Result<Rows, Error> {
    super::super::profiles::claims::local_rows(db)
}
pub(in crate::data::sync) fn capture(
    active: &mut super::super::Active,
    db: &Connection,
) -> Result<Attempt, Error> {
    let nonce = Arc::new(());
    active.profile_inventory_nonce = Some(nonce.clone());
    active.profile_inventory_cache = None;
    Ok(Attempt {
        handle: active.handle.clone(),
        nonce,
        rows: rows(db)?,
    })
}
pub(in crate::data::sync) fn current(
    active: &super::super::Active,
    db: &Connection,
) -> Result<bool, Error> {
    let current = rows(db)?;
    Ok(active
        .profile_inventory_cache
        .as_ref()
        .is_some_and(|c| c.rows == current))
}
pub(in crate::data::sync) fn observed_name<'a>(
    active: &'a super::super::Active,
    db: &Connection,
    local: &LocalProfileId,
) -> Result<Option<&'a str>, Error> {
    if !current(active, db)? {
        return Ok(None);
    }
    Ok(active
        .profile_inventory_cache
        .as_ref()
        .and_then(|c| c.names.get(local))
        .map(String::as_str))
}
pub(in crate::data::sync) fn observed_profiles(
    active: &super::super::Active,
    db: &Connection,
) -> Result<Option<Vec<pairing_review::NativeProfile>>, Error> {
    if !current(active, db)? {
        return Ok(None);
    }
    Ok(active.profile_inventory_cache.as_ref().map(|c| {
        c.names
            .iter()
            .map(|(id, name)| pairing_review::NativeProfile {
                id: id.clone(),
                name: name.clone(),
                device_only: false,
            })
            .collect()
    }))
}
impl Store<'_, '_> {
    pub fn finish_sync_profile_inventory(
        &mut self,
        attempt: Attempt,
        result: pairing_review::InventoryResult,
    ) -> Result<(), Error> {
        self.round_step(|store| store.finish_sync_profile_inventory_step(attempt, result))
    }
    fn finish_sync_profile_inventory_step(
        &mut self,
        attempt: Attempt,
        result: pairing_review::InventoryResult,
    ) -> Result<(), Error> {
        let active = self
            .sync_session
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if attempt.handle.mount != self.token
            || !Arc::ptr_eq(&attempt.handle.id, &active.handle.id)
            || !active
                .profile_inventory_nonce
                .as_ref()
                .is_some_and(|n| Arc::ptr_eq(n, &attempt.nonce))
        {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(&attempt.handle)?;
        super::super::publish::gate(&self.db, &active)?;
        if rows(&self.db)? != attempt.rows {
            return Err(Error::StaleSession);
        }
        let pairing_review::InventoryResult::Observed(native) = result else {
            return Err(Error::SyncGate(round::Gate::AwaitingProfiles));
        };
        let native = self.account_natives(&native)?;
        let locals = super::super::profiles::locals(&self.db, &native, BTreeMap::new())?;
        locals.validate().map_err(Error::SyncProfiles)?;
        let names = locals
            .assignable
            .into_iter()
            .map(|l| (l.id, l.name))
            .collect();
        active.profile_inventory_cache = Some(Cache {
            rows: attempt.rows,
            names,
        });
        active.profile_inventory_nonce = None;
        self.sync_session.active = Some(active);
        Ok(())
    }
}
fn created_ms(value: Option<TimestampValue>) -> Result<i64, Error> {
    value
        .map(|v| {
            v.0.to_wire_milliseconds(MillisecondRounding::TowardZero)
                .map_err(|_| Error::InvalidData)
        })
        .transpose()
        .map(|v| v.unwrap_or(0))
}
/// This state has no accepted baseline. Its name is attributable to one fresh
/// native inventory or retained account seed, with the current available
/// local/mapping and exact date.
pub(super) fn validate_initial(
    db: &Connection,
    key: &EntityKey,
    c: &Cursor,
) -> Result<bool, Error> {
    if key.kind != projection::Kind::Profile
        || c.server_id.is_some()
        || c.version != 0
        || c.server.is_some()
        || c.reconciled.is_some()
        || c.pending.is_some()
        || c.refused
    {
        return Ok(false);
    }
    let (Some(local), Some(name), Some(bytes)) = (&c.local, &c.local_name, &c.outbound) else {
        return Ok(false);
    };
    // An absent Profile (availability 2, open point 21) keeps its unsent
    // seed: it is frozen, and the publication of a Profile needs it available.
    let row=db.query_row("SELECT p.display_name,p.created_at FROM profiles p JOIN profile_mappings m ON m.local_id=p.local_id WHERE p.local_id=? AND m.global_uuid=? AND p.availability IN (0,2)",params![local,key.identity],|r|Ok((r.get::<_,Option<String>>(0)?,r.get::<_,Option<TimestampValue>>(1)?))).optional()?;
    let Some((native, created)) = row else {
        return Ok(false);
    };
    if native
        .as_ref()
        .is_some_and(|n| !phi_core::text::content_equal(n, name))
    {
        return Ok(false);
    }
    if crate::data::profile_content::has_intent(db, local)?
        && crate::data::profile_content::matches_initial_seed(db, local, bytes)?
    {
        let Some(EntityKind::Profile(origin)) = entity(bytes, key)?.kind else {
            return Err(Error::InvalidData);
        };
        return Ok(origin.created_at_ms == created_ms(created)?);
    }
    let expected = crate::data::profile_content::initial_projection(
        db,
        local,
        std::str::from_utf8(&key.identity).map_err(|_| Error::InvalidData)?,
        name,
        created_ms(created)?,
    )?
    .encode();
    Ok(*bytes == expected)
}
/// A protected first-arrival tombstone may have an association but no previous
/// live payload. Seed its local projection from a fresh native inventory while
/// preserving the tombstone's server ID/version for undelete.
pub(in crate::data::sync) fn needs_projection(
    db: &Connection,
    key: &EntityKey,
) -> Result<bool, Error> {
    match read(db, key)? {
        None => Ok(true),
        Some(c) => Ok(c.reconciled.is_none()
            && c.outbound.is_none()
            && c.pending.is_none()
            && profile_deletion::remote::protected(db, key)?),
    }
}
pub(in crate::data::sync) struct Plan {
    writes: Vec<(EntityKey, Cursor)>,
    pub oversized: bool,
    pub deferred: Option<Vec<u8>>,
}
impl Plan {
    pub fn changes(&self) -> bool {
        !self.writes.is_empty()
    }
}
pub(in crate::data::sync) fn prepare(
    db: &Connection,
    active: &super::super::Active,
    keys: &[EntityKey],
) -> Result<Plan, Error> {
    let cache = active
        .profile_inventory_cache
        .as_ref()
        .ok_or(Error::StaleSession)?;
    if cache.rows != rows(db)? {
        return Err(Error::StaleSession);
    }
    let mut plan = Plan {
        writes: vec![],
        oversized: false,
        deferred: None,
    };
    let mut size = 0usize;
    for key in keys {
        if key.kind != projection::Kind::Profile {
            return Err(Error::InvalidData);
        }
        if !needs_projection(db, key)? || publication::held(db, key)? {
            continue;
        }
        let value=db.query_row("SELECT p.local_id,p.display_name,p.created_at FROM profiles p JOIN profile_mappings m ON m.local_id=p.local_id WHERE m.global_uuid=? AND p.availability=0",[&key.identity],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<TimestampValue>>(2)?))).optional()?;
        let Some((local, override_name, created)) = value else {
            continue;
        };
        let id = LocalProfileId::new(local.clone()).map_err(|_| Error::InvalidData)?;
        let name = cache.names.get(&id).ok_or(Error::StaleSession)?;
        if override_name
            .as_ref()
            .is_some_and(|n| !phi_core::text::content_equal(n, name))
            || names::unknown_for_local(db, &id)?
        {
            return Err(Error::StaleSession);
        }
        let bytes = crate::data::profile_content::initial_projection(
            db,
            &local,
            std::str::from_utf8(&key.identity).map_err(|_| Error::InvalidData)?,
            name,
            created_ms(created)?,
        )?
        .encode();
        // Rebinding a retained maximum-size payload can grow its identity or
        // creation-date encoding. Preserve the seed and report a typed block
        // before attempting to store an un-decodable cursor.
        if bytes.len() > wire::MAX_MESSAGE_BYTES {
            plan.oversized = true;
            continue;
        }
        if size + bytes.len() > wire::MAX_MESSAGE_BYTES {
            plan.deferred = Some(key.identity.clone());
            break;
        }
        size += bytes.len();
        let previous = read(db, key)?;
        let mut c = Cursor {
            server_id: None,
            version: 0,
            server: None,
            reconciled: None,
            pending: None,
            outbound: Some(bytes),
            local: Some(local),
            local_name: Some(name.clone()),
            held_global: None,
            held_local: None,
            refused: false,
        };
        if !validate_initial(db, key, &c)? {
            return Err(Error::InvalidData);
        }
        if let Some(previous) = previous {
            c.server_id = previous.server_id;
            c.version = previous.version;
        }
        plan.writes.push((key.clone(), c));
    }
    Ok(plan)
}
pub(in crate::data::sync) fn apply(db: &Connection, plan: &Plan) -> Result<(), Error> {
    for (key, cursor) in &plan.writes {
        put(db, key, cursor)?;
    }
    Ok(())
}
