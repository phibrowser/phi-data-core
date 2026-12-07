//! Bounded retention of confirmed Profile deletions. Physical disappearance is
//! proved elsewhere; elapsed time never grants native deletion authority.
use super::*;
use phi_core::{ids::ProfileUuid, sync::profile_deletion as policy};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub examined: usize,
    pub purged: usize,
    pub more: bool,
    after: Option<ProfileUuid>,
}
fn apply(db: &Connection, after: Option<&ProfileUuid>, now: i64) -> Result<Progress, Error> {
    if now < 0 {
        return Err(Error::InvalidData);
    }
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=6 AND deleted_at_ms IS NOT NULL AND purged_at_ms IS NULL AND identity>? ORDER BY identity LIMIT 26")?;
    let ids = q
        .query_map([after.map_or(&[][..], |v| v.as_bytes())], |r| {
            r.get::<_, Vec<u8>>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut result = Progress {
        more: ids.len() > 25,
        ..Default::default()
    };
    for id in ids.into_iter().take(25) {
        let key = EntityKey {
            kind: projection::Kind::Profile,
            identity: id,
        };
        result.examined += 1;
        result.after = Some(ProfileUuid::from_utf8(&key.identity).map_err(|_| Error::InvalidData)?);
        if publication::unknown(db, &key)?
            || publication::held(db, &key)?
            || db.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?)",
                [&key.identity],
                |r| r.get::<_, bool>(0),
            )?
        {
            continue;
        }
        let current = deletion::policy_cursor(db, &key)?;
        let Some(next) = policy::purge_deleted(current, now).map_err(|_| Error::InvalidData)?
        else {
            continue;
        };
        deletion::put_policy(db, &key, &next)?;
        // Purge the legacy cursor payloads, not raw arrivals, request bytes or
        // physical/mapping receipts. They still prove old effects and identity.
        db.execute("UPDATE entity_cursors SET server_payload=NULL,reconciled_payload=NULL,server_provenance=NULL,reconciled_provenance=NULL,pending_inbound=NULL,pending_outbound=NULL,baseline_local_name=NULL,local_claim=NULL WHERE kind=6 AND identity=?",[&key.identity])?;
        result.purged += 1;
    }
    Ok(result)
}
pub(super) fn validate(c: &Cursor, p: &policy::Cursor) -> Result<(), Error> {
    let Some(purged) = p.purged else {
        return Ok(());
    };
    let deleted = p.deleted.ok_or(Error::InvalidData)?;
    if purged < 0
        || deleted < 0
        || purged.saturating_sub(deleted) <= policy::RETENTION_MS
        || p.pending_delete
        || p.pending_tombstone
        || p.first_deferred.is_some()
        || p.delete_rejections != 0
        || p.defer_rounds != 0
        || c.server.is_some()
        || c.reconciled.is_some()
        || c.pending.is_some()
        || c.outbound.is_some()
        || c.local.is_some()
        || c.local_name.is_some()
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
impl Store<'_, '_> {
    /// Continue the core-owned strict 30-day sweep after a fully drained pull.
    /// Unknown requests, native outcomes and held arrivals never expire here.
    pub fn sweep_sync_profile_retention(
        &mut self,
        token: MountToken,
        handle: &super::super::Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        self.round_step(|store| store.sweep_sync_profile_retention_step(token, handle, wall_ms))
    }
    fn sweep_sync_profile_retention_step(
        &mut self,
        token: MountToken,
        handle: &super::super::Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(handle)?;
        super::super::publish::gate(&self.db, &active)?;
        if wall_ms < 0 {
            return Err(Error::InvalidData);
        }
        if active.profile_retention_done {
            self.sync_session.active = Some(active);
            return Ok(Progress::default());
        }
        let mut progress = None;
        self.commit_lifecycle(|db| {
            progress = Some(apply(db, active.profile_retention_after.as_ref(), wall_ms)?);
            super::validate(db)?;
            Ok(())
        })?;
        let progress = progress.ok_or(Error::InvalidData)?;
        active.profile_retention_after = progress.after.clone();
        active.profile_retention_done = !progress.more;
        self.sync_session.active = Some(active);
        Ok(progress)
    }
}
