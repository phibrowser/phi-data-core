//! Strict Space retention. The window receipt, local cascade, mapping removal
//! and trimmed permanent cursor commit together; raw/transport history survives.
use super::*;
use phi_core::{
    ids::{LocalTabId, SpaceUuid},
    sync::space_deletion as policy,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub examined: usize,
    pub purged: usize,
    pub deferred: usize,
    pub more: bool,
    after: Option<SpaceUuid>,
}
fn domain(local: &str) -> (i64, &str) {
    if local == "default-space" {
        (0, "")
    } else {
        (1, local)
    }
}
pub(in crate::data) fn absent(db: &Connection, local: &str) -> Result<bool, Error> {
    let (kind, id) = domain(local);
    Ok(!db.query_row("SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=?1) OR EXISTS(SELECT 1 FROM tab_rows WHERE space_ref_kind=?2 AND coalesce(space_id,'')=?3) OR EXISTS(SELECT 1 FROM bookmark_roots WHERE space_ref_kind=?2 AND space_ref_id=?3) OR EXISTS(SELECT 1 FROM url_rules WHERE target_kind=?2 AND coalesce(space_id,'')=?3) OR EXISTS(SELECT 1 FROM space_preferences WHERE space_id=?1)",params![local,kind,id],|r|r.get::<_,bool>(0))?)
}
pub(in crate::data) fn footprint(
    db: &Connection,
    local: &str,
) -> Result<(Vec<LocalTabId>, Vec<Vec<u8>>), Error> {
    let (kind, id) = domain(local);
    let rows=db.prepare("SELECT local_id FROM tab_rows WHERE space_ref_kind=? AND coalesce(space_id,'')=? ORDER BY local_id")?.query_map(params![kind,id],|r|r.get::<_,String>(0))?.map(|r|LocalTabId::new(r?).map_err(|_|Error::InvalidData)).collect::<Result<Vec<_>,_>>()?;
    let rules=db.prepare("SELECT sync_uuid FROM url_rules WHERE target_kind=? AND coalesce(space_id,'')=? AND sync_uuid IS NOT NULL ORDER BY sync_uuid")?.query_map(params![kind,id],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
    Ok((rows, rules))
}
// Pin owner bytes are not a namespace: App, Profile and Space may share them.
fn space_owned(kind: i64, identity: &[u8], owner: &[u8]) -> Result<bool, Error> {
    if kind != 4 {
        return Ok(true);
    }
    let key = phi_core::pin_identity::Key::decode(identity).map_err(|_| Error::InvalidData)?;
    if key.owner_key().as_bytes() != owner {
        return Err(Error::InvalidData);
    }
    Ok(matches!(key.owner(), phi_core::wire::PinOwner::Space(_)))
}
pub(in crate::data) fn guarded(
    db: &Connection,
    key: &EntityKey,
    local: Option<&str>,
) -> Result<bool, Error> {
    if publication::unknown(db, key)? || publication::held(db, key)? {
        return Ok(true);
    }
    let Some(local) = local else { return Ok(false) };
    if db.query_row("SELECT EXISTS(SELECT 1 FROM spaces s JOIN profiles p ON p.local_id=s.profile_id WHERE s.local_id=? AND p.availability<>0)",[local],|r|r.get::<_,bool>(0))? {return Ok(true)}
    let (rows, _) = footprint(db, local)?;
    if repairs::load(db, header(db)?.0)?
        .footprint(&rows, &[])
        .is_some()
    {
        return Ok(true);
    }
    let (kind, id) = domain(local);
    // Retain exact unknown child requests even after their physical claim moves.
    let mut q=db.prepare("SELECT DISTINCT c.kind,c.identity,c.owner_uuid,((c.kind IN (3,4) AND c.local_claim IN (SELECT local_id FROM tab_rows WHERE space_ref_kind=?2 AND coalesce(space_id,'')=?3)) OR (c.kind=5 AND c.identity IN (SELECT sync_uuid FROM url_rules WHERE target_kind=?2 AND coalesce(space_id,'')=?3))) FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid JOIN entity_cursors c ON c.kind=p.kind AND c.identity=p.identity WHERE b.status=1 AND c.kind IN(3,4,5) AND (c.owner_uuid=?1 OR (c.kind IN(3,4) AND c.local_claim IN (SELECT local_id FROM tab_rows WHERE space_ref_kind=?2 AND coalesce(space_id,'')=?3)) OR (c.kind=5 AND c.identity IN (SELECT sync_uuid FROM url_rules WHERE target_kind=?2 AND coalesce(space_id,'')=?3)))")?;
    let mut rows = q.query(params![key.identity, kind, id])?;
    while let Some(row) = rows.next()? {
        // Unknown transport still protects an actual contained row, including
        // App/Profile pins whose logical owner is not this containing Space.
        if row.get::<_, Option<bool>>(3)?.unwrap_or(false) {
            return Ok(true);
        }
        let owner: Option<Vec<u8>> = row.get(2)?;
        if let Some(owner) = owner
            && owner == key.identity
            && space_owned(row.get(0)?, &row.get::<_, Vec<u8>>(1)?, &owner)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(in crate::data) fn cascade(db: &Connection, local: &str, revision: i64) -> Result<(), Error> {
    let (kind, id) = domain(local);
    super::super::owned_rules::retention::record_parent(db, local, kind, id)?;
    // A removed row no longer supplies outbound content. Inbound retargets and
    // accepted identity history stay until the independent owned-cursor sweep.
    // A missing-partner wait belongs to the removed physical claim, not history.
    db.execute("UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL,pending_partner_lineage=NULL WHERE kind IN (3,4) AND local_claim IN (SELECT local_id FROM tab_rows WHERE space_ref_kind=? AND coalesce(space_id,'')=?)",params![kind,id])?;
    db.execute("UPDATE entity_cursors SET local_claim=NULL,pending_outbound=NULL WHERE kind=5 AND identity IN (SELECT sync_uuid FROM url_rules WHERE target_kind=? AND coalesce(space_id,'')=?)",params![kind,id])?;
    db.execute(
        "DELETE FROM bookmark_roots WHERE space_ref_kind=? AND space_ref_id=?",
        params![kind, id],
    )?;
    db.execute("DELETE FROM tab_assets WHERE tab_id IN (SELECT local_id FROM tab_rows WHERE space_ref_kind=? AND coalesce(space_id,'')=?)",params![kind,id])?;
    // In a valid common tree all parent edges and pin split units are within
    // this ownership domain. A local non-pin presentation link may cross it.
    db.execute("UPDATE tab_rows SET split_partner=NULL,revision=? WHERE row_kind<>3 AND split_partner IN (SELECT local_id FROM tab_rows WHERE space_ref_kind=? AND coalesce(space_id,'')=?)",params![revision,kind,id])?;
    db.execute(
        "DELETE FROM tab_rows WHERE space_ref_kind=? AND coalesce(space_id,'')=?",
        params![kind, id],
    )?;
    db.execute(
        "DELETE FROM url_rules WHERE target_kind=? AND coalesce(space_id,'')=?",
        params![kind, id],
    )?;
    db.execute("DELETE FROM space_preferences WHERE space_id=?", [local])?;
    db.execute("DELETE FROM space_local_state WHERE local_id=?", [local])?;
    db.execute("DELETE FROM spaces WHERE local_id=?", [local])?;
    Ok(())
}
fn apply(db: &Connection, after: Option<&SpaceUuid>, now: i64) -> Result<Progress, Error> {
    let ids=db.prepare("SELECT identity FROM entity_cursors WHERE kind=2 AND deleted_at_ms IS NOT NULL AND purged_at_ms IS NULL AND identity>? ORDER BY identity LIMIT 26")?.query_map([after.map_or(&[][..],|id|id.as_bytes())],|r|r.get::<_,Vec<u8>>(0))?.collect::<Result<Vec<_>,_>>()?;
    let mut result = Progress {
        more: ids.len() > 25,
        ..Default::default()
    };
    for id in ids.into_iter().take(25) {
        let key = EntityKey {
            kind: projection::Kind::Space,
            identity: id,
        };
        result.examined += 1;
        result.after = Some(SpaceUuid::from_utf8(&key.identity).map_err(|_| Error::InvalidData)?);
        let current = space_tombstones::current(db, &key)?;
        let Some(next) = policy::purge(current, now).map_err(|_| Error::InvalidData)? else {
            continue;
        };
        let local = space_tombstones::attachment(db, &key.identity)?;
        if guarded(db, &key, local.as_deref())? {
            result.deferred += 1;
            continue;
        }
        if let Some(local) = &local {
            let (_, rules) = footprint(db, local)?;
            space_deletion::record_purge(db, &key, now, rules)?;
            cascade(
                db,
                local,
                header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?,
            )?;
        } else if local_space_deletion::evidence(db, &key)?.is_some_and(|d| d.parent_removed)
            || space_deletion::profile_link::current_removed(db, &key)?
        {
            // Parent removal is not retention. Only this later strict boundary
            // may trim the cursor and append the original child's purge proof.
            space_deletion::record_purge(db, &key, now, vec![])?;
        }
        db.execute(
            "DELETE FROM space_mappings WHERE global_uuid=?",
            [&key.identity],
        )?;
        space_tombstones::put_current(db, &key, next)?;
        db.execute(
            "UPDATE entity_cursors SET local_claim=NULL WHERE kind=2 AND identity=?",
            [&key.identity],
        )?;
        result.purged += 1;
    }
    sweep_owned(
        db,
        |db, id| {
            super::super::bookmarks::expiry::owner_purge::record(
                db,
                &phi_core::ids::BookmarkUuid::from_utf8(id).map_err(|_| Error::InvalidData)?,
            )
        },
        |db, id| {
            crate::data::pins::expiry::owner_purge::record(
                db,
                &phi_core::pin_identity::Key::decode(id).map_err(|_| Error::InvalidData)?,
            )
        },
    )?;
    Ok(result)
}
/// Recomputed every pass. Pending inbound always wins over absence; a live
/// claim protects a moved row even while its current owner remains unresolved.
fn sweep_owned(
    db: &Connection,
    mut before_bookmark_drop: impl FnMut(&Connection, &[u8]) -> Result<bool, Error>,
    mut before_pin_drop: impl FnMut(&Connection, &[u8]) -> Result<bool, Error>,
) -> Result<(), Error> {
    let gates = repairs::load(db, header(db)?.0)?;
    let mut q=db.prepare("SELECT c.kind,c.identity,c.local_claim,c.pending_inbound IS NOT NULL,c.owner_uuid FROM entity_cursors c JOIN entity_cursors s ON s.kind=2 AND s.identity=c.owner_uuid WHERE c.kind IN (3,4,5) AND s.purged_at_ms IS NOT NULL")?;
    let candidates = q
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, bool>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (kind, id, claim, pending, owner) in candidates {
        if !space_owned(kind, &id, &owner)? {
            continue;
        }
        if kind == 4
            && gates
                .footprint(
                    &[],
                    &[phi_core::pin_identity::Key::decode(&id).map_err(|_| Error::InvalidData)?],
                )
                .is_some()
        {
            continue;
        }
        let owner = String::from_utf8(owner).map_err(|_| Error::InvalidData)?;
        let resolved = if pending {
            None
        } else {
            claim
                .as_deref()
                .map(|local| live_owner(db, kind, local))
                .transpose()?
                .flatten()
        };
        let resolved = resolved
            .map(String::from_utf8)
            .transpose()
            .map_err(|_| Error::InvalidData)?;
        match phi_core::sync::owned_retention::cascade(
            Some(&owner),
            true,
            pending,
            claim.is_some(),
            resolved.as_deref(),
        ) {
            phi_core::sync::owned_retention::Action::Keep => {}
            phi_core::sync::owned_retention::Action::Drop => {
                if db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits p ON p.batch_uuid=b.batch_uuid WHERE b.status=1 AND p.kind=? AND p.identity=?)",params![kind,id],|r|r.get::<_,bool>(0))? {continue}
                if kind == 4 && !before_pin_drop(db, &id)? {
                    continue;
                }
                if kind == 3 && !before_bookmark_drop(db, &id)? {
                    continue;
                }
                db.execute(
                    "DELETE FROM live_rejections WHERE kind=? AND identity=?",
                    params![kind, id],
                )?;
                db.execute(
                    "DELETE FROM entity_cursors WHERE kind=? AND identity=?",
                    params![kind, id],
                )?;
            }
            phi_core::sync::owned_retention::Action::Rehome(owner) => {
                db.execute(
                    "UPDATE entity_cursors SET owner_uuid=? WHERE kind=? AND identity=?",
                    params![owner.as_bytes(), kind, id],
                )?;
            }
        }
    }
    Ok(())
}
fn live_owner(db: &Connection, kind: i64, local: &str) -> Result<Option<Vec<u8>>, Error> {
    if kind == 4 {
        let (kind, id): (i64, String) = db.query_row(
            "SELECT pin_owner_kind,pin_owner_id FROM tab_rows WHERE local_id=?",
            [local],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if kind == 0 {
            return Ok(Some(b"app".to_vec()));
        }
        if kind == 1 {
            return db
                .query_row(
                    "SELECT global_uuid FROM profile_mappings WHERE local_id=?",
                    [id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(Into::into);
        }
    }
    let (space_kind, space): (Option<i64>, Option<String>) = if kind == 5 {
        db.query_row(
            "SELECT target_kind,space_id FROM url_rules WHERE local_id=?",
            [local],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?
    } else {
        db.query_row(
            "SELECT space_ref_kind,space_id FROM tab_rows WHERE local_id=?",
            [local],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?
    };
    match (space_kind, space) {
        (Some(0), None) => Ok(Some(b"default-space".to_vec())),
        (Some(1), Some(space)) => db
            .query_row(
                "SELECT global_uuid FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?",
                [space],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into),
        _ => Ok(None),
    }
}
impl Store<'_, '_> {
    pub fn sweep_sync_space_retention(
        &mut self,
        token: MountToken,
        handle: &super::super::Handle,
        wall_ms: i64,
    ) -> Result<Progress, Error> {
        self.round_step(|store| store.sweep_sync_space_retention_step(token, handle, wall_ms))
    }
    fn sweep_sync_space_retention_step(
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
        if active.recovery_only {
            return Err(Error::RecoveryRequired);
        }
        if active.space_retention_done {
            self.sync_session.active = Some(active);
            return Ok(Progress::default());
        }
        let mut result = None;
        let security = self.token.security;
        self.commit_lifecycle_checked(
            |db| {
                result = Some(apply(db, active.space_retention_after.as_ref(), wall_ms)?);
                Ok(())
            },
            |db| {
                validate_local_subset(db)?;
                space_deletion::validate(db, security)?;
                crate::data::sync::validate(db)?;
                Ok(())
            },
        )?;
        let result = result.ok_or(Error::InvalidData)?;
        active.space_retention_after = result.after.clone();
        active.space_retention_done = !result.more;
        self.sync_session.active = Some(active);
        Ok(result)
    }
}

#[cfg(test)]
pub(in crate::data) fn reference_cascade(db: &Connection, local: &str) -> Result<(), Error> {
    cascade(db, local, header(db)?.0 + 1)
}

#[cfg(test)]
pub(in crate::data) fn reference_owned_sweep(db: &Connection) -> Result<(), Error> {
    // Isolated SQL routing fixture; mounted history/transport admission is
    // exercised by the mounted Bookmark and Pin owner-purge tests.
    sweep_owned(db, |_, _| Ok(true), |_, _| Ok(true))
}
