//! Space landing is one database transaction with its mapping, preferences,
//! denormalized ownership, ordering and cursor. No sync edit is authored here.
use super::*;
use phi_core::{
    ids::{ProfileUuid, SpaceUuid},
    numeric::RawNumber,
    timestamp::LocalTimestamp,
    wire::SpaceEntity,
};

const DEFAULT: &str = "default-space";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    pub examined: usize,
    pub landed: usize,
    pub parked: usize,
    pub refused: usize,
    /// Last examined account identity, including parked work. The Store owns
    /// continuation; callers cannot select a range or reset its round budget.
    pub after: Option<SpaceUuid>,
    pub more: bool,
}
pub(in crate::data::sync) struct Work<'a> {
    pub after: Option<&'a SpaceUuid>,
    pub now: i64,
    #[cfg(test)]
    pub failure: Option<tests::Failure>,
}

pub(super) fn local_id(db: &Connection, identity: &[u8]) -> Result<Option<String>, Error> {
    if identity == DEFAULT.as_bytes() {
        return db
            .query_row(
                "SELECT local_id FROM spaces WHERE local_id='default-space'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into);
    }
    db.query_row("SELECT s.local_id FROM spaces s JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE m.global_uuid=?",[identity],|r|r.get(0)).optional().map_err(Into::into)
}
fn profile(db: &Connection, identity: &[u8]) -> Result<Option<String>, Error> {
    db.query_row("SELECT p.local_id FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.global_uuid=? AND p.availability=0",[identity],|r|r.get(0)).optional().map_err(Into::into)
}
fn decoded(bytes: &[u8], key: &EntityKey) -> Result<SpaceEntity, Error> {
    match entity(bytes, key)?.kind {
        Some(EntityKind::Space(s)) => Ok(s),
        _ => Err(Error::InvalidData),
    }
}
fn refused(space: &SpaceEntity) -> bool {
    space.space_uuid == "incognito-space" || merge::space_refuses(space)
}

fn ambiguous_new_claims(db: &Connection) -> Result<BTreeSet<Vec<u8>>, Error> {
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=2 UNION SELECT global_uuid FROM space_mappings")?;
    let mut names = q
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .map(|r| String::from_utf8(r?).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort_by(|a, b| phi_core::text::source_order(a, b));
    let mut held = BTreeSet::new();
    for pair in names.windows(2) {
        if pair[0] != pair[1] && phi_core::text::content_equal(&pair[0], &pair[1]) {
            held.insert(pair[0].as_bytes().to_vec());
            held.insert(pair[1].as_bytes().to_vec());
        }
    }
    Ok(held)
}

pub(super) fn validate_cursor(db: &Connection, key: &EntityKey, c: &Cursor) -> Result<(), Error> {
    if c.held_global.is_some() != c.held_local.is_some()
        || (c.refused
            && (c.pending.is_some()
                || c.held_global.is_some()
                || !refused(&decoded(
                    c.server.as_deref().ok_or(Error::InvalidData)?,
                    key,
                )?)))
    {
        return Err(Error::InvalidData);
    }
    if let (Some(remote), Some(local)) = (&c.held_global, &c.held_local) {
        let baseline = decoded(c.reconciled.as_deref().ok_or(Error::InvalidData)?, key)?;
        if key.identity == DEFAULT.as_bytes()
            || remote.is_empty()
            || wire::value(&baseline.profile_uuid).str().as_bytes() != remote
            || !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=? AND profile_id=?)",
                params![c.local, local],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::InvalidData);
        }
    }
    if c.pending.is_none() && !c.refused && c.local.is_none() {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn hold_profile_binding(
    db: &Connection,
    remote: &ProfileUuid,
    local: &LocalProfileId,
) -> Result<(), Error> {
    let mut q=db.prepare("SELECT c.identity FROM entity_cursors c JOIN spaces s ON s.local_id=c.local_claim WHERE c.kind=2 AND c.reconciled_payload IS NOT NULL AND s.profile_id=? ORDER BY c.identity")?;
    let ids = q
        .query_map([local.as_str()], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for identity in ids {
        if identity == DEFAULT.as_bytes() {
            continue;
        }
        let key = EntityKey {
            kind: projection::Kind::Space,
            identity,
        };
        let mut c = super::read(db, &key)?.ok_or(Error::InvalidData)?;
        let baseline = decoded(c.reconciled.as_deref().ok_or(Error::InvalidData)?, &key)?;
        if wire::value(&baseline.profile_uuid).str().as_bytes() == remote.as_bytes() {
            c.held_global = Some(remote.as_bytes().to_vec());
            c.held_local = Some(local.as_str().to_owned());
            super::put(db, &key, &c)?;
        }
    }
    Ok(())
}

fn allocate(db: &Connection, key: &EntityKey) -> Result<String, Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut hash = Sha256::new();
    hash.update(b"phi-local-sync-space-v1\0");
    hash.update(store);
    hash.update((key.identity.len() as u64).to_be_bytes());
    hash.update(&key.identity);
    let id = format!("phi-space-{:x}", hash.finalize());
    // A hash is an allocation candidate, not authority to adopt a local row.
    if db.query_row("SELECT EXISTS(SELECT 1 FROM spaces WHERE local_id=?) OR EXISTS(SELECT 1 FROM space_mappings WHERE local_ref_kind=1 AND local_ref_id=?)",params![id,id],|r|r.get::<_,bool>(0))? {return Err(Error::InvalidData);}
    Ok(id)
}

fn preferences(db: &Connection, local: &str, s: &SpaceEntity) -> Result<(), Error> {
    if s.space_uuid != DEFAULT
        && !crate::data::space_content::retains_raw(
            db,
            local,
            phi_core::metadata_intent::Field::Theme,
            wire::value(&s.theme_id),
        )?
    {
        let theme = wire::value(&s.theme_id).str();
        db.execute(
            "DELETE FROM space_preferences WHERE space_id=? AND key='theme'",
            [local],
        )?;
        if !theme.is_empty() {
            db.execute(
                "INSERT INTO space_preferences(space_id,key,text_value) VALUES(?,'theme',?)",
                params![local, theme],
            )?;
        }
    }
    for (name, f, field) in [
        (
            "opacity.light",
            phi_core::metadata_intent::Field::OpacityLight,
            &s.overlay_opacity_light,
        ),
        (
            "opacity.dark",
            phi_core::metadata_intent::Field::OpacityDark,
            &s.overlay_opacity_dark,
        ),
    ] {
        if crate::data::space_content::retains_raw(db, local, f, wire::value(field))? {
            continue;
        }
        db.execute(
            "DELETE FROM space_preferences WHERE space_id=? AND key=?",
            params![local, name],
        )?;
        let n = wire::value(field).integer();
        if n >= 0 {
            let raw = RawNumber::Binary64((n as f64 / 1000.0).to_bits()).encode();
            db.execute(
                "INSERT INTO space_preferences(space_id,key,raw_number) VALUES(?,?,?)",
                params![local, name, raw],
            )?;
        }
    }
    Ok(())
}

fn land_one(
    db: &Connection,
    key: &EntityKey,
    c: &mut Cursor,
    work: &Work<'_>,
    revision: i64,
) -> Result<bool, Error> {
    let mut bytes = c
        .pending
        .as_ref()
        .or(c.reconciled.as_ref())
        .ok_or(Error::InvalidData)?
        .clone();
    if let Some(local) = local_id(db, &key.identity)? {
        if crate::data::space_content::binding_parked(db, &local)? {
            return Ok(false);
        }
        bytes =
            crate::data::space_content::project(db, &local, &entity(&bytes, key)?, true)?.encode();
    }
    let s = decoded(&bytes, key)?;
    // Refusal classifies the incoming account metadata before field LWW, as in
    // the pinned handler. An older Agent field losing a merge is not permission
    // to materialize a payload that was explicitly refused.
    if c.server
        .as_deref()
        .map(|b| decoded(b, key))
        .transpose()?
        .as_ref()
        .is_some_and(refused)
    {
        c.refused = true;
        c.pending = None;
        c.held_global = None;
        c.held_local = None;
        c.local = local_id(db, &key.identity)?;
        put(db, key, c)?;
        return Ok(false);
    }
    let existing = local_id(db, &key.identity)?;
    if let Some(local) = &existing
        && !space_deletion::writable(db, local)?
    {
        return Ok(false);
    }
    let old: Option<(String, i64)> = existing
        .as_ref()
        .map(|id| {
            db.query_row(
                "SELECT profile_id,visibility FROM spaces WHERE local_id=?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .transpose()?;
    let default = key.identity == DEFAULT.as_bytes();
    // Hidden rows and rows outside the active mapping view are not recreated.
    if let Some((owner, visibility)) = &old
        && (*visibility!=0 || !db.query_row("SELECT EXISTS(SELECT 1 FROM profiles p WHERE p.local_id=? AND p.availability=0 AND p.scope=0 AND (? OR EXISTS(SELECT 1 FROM profile_mappings m WHERE m.local_id=p.local_id)))",params![owner,default],|r|r.get::<_,bool>(0))?) {return Ok(false);}
    let target = if default {
        old.as_ref().map(|v| v.0.clone()).or(db
            .query_row(
                "SELECT local_id FROM profiles WHERE local_id='Default' AND availability=0",
                [],
                |r| r.get(0),
            )
            .optional()?)
    } else {
        profile(db, wire::value(&s.profile_uuid).str().as_bytes())?
    };
    let owner = if let Some(target) = target {
        c.held_global = None;
        c.held_local = None;
        target
    } else if c.reconciled.is_some() {
        let Some((old, _)) = &old else {
            return Ok(false);
        };
        let remote = wire::value(&s.profile_uuid).str();
        if remote.is_empty() {
            return Ok(false);
        }
        c.held_global = Some(remote.as_bytes().to_vec());
        c.held_local = Some(old.clone());
        old.clone()
    } else {
        return Ok(false);
    };
    if !default
        && old.as_ref().is_some_and(|(old, _)| *old != owner)
        && let Some(local) = existing.as_deref()
        && crate::data::space_binding::repair_case(db, local, &repairs::load(db, header(db)?.0)?)?
            .is_some()
    {
        return Ok(false);
    }
    let local = match existing {
        Some(id) => id,
        None if default => DEFAULT.into(),
        None => allocate(db, key)?,
    };
    if old.is_none() && !default {
        let used:i64=db.query_row("SELECT coalesce(sum(length(CAST(local_ref_id AS BLOB))+length(global_uuid)+16),0) FROM space_mappings WHERE local_ref_kind=1",[],|r|r.get(0))?;
        let next = (used as u64)
            .checked_add(local.len() as u64)
            .and_then(|n| n.checked_add(key.identity.len() as u64))
            .and_then(|n| n.checked_add(16))
            .ok_or(Error::Exhausted)?;
        // The complete persisted mapping view must remain admissible on mount,
        // including the local-id overhead beyond the incoming wire payload.
        if next > wire::MAX_MESSAGE_BYTES as u64 {
            return Ok(false);
        }
    }
    let created = TimestampValue(LocalTimestamp::from_unix_milliseconds(
        if s.created_at_ms > 0 {
            s.created_at_ms
        } else {
            work.now
        },
    ));
    if old.is_none() {
        db.execute("INSERT INTO spaces(local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at,visibility,revision) VALUES(?,?,?,?,?,?,?, ?,?,0,?)",params![local,owner,wire::value(&s.name).str(),wire::value(&s.color_hex).str(),wire::value(&s.icon_name).str(),i64::MAX,i64::MAX,created,created,revision])?;
        if !default {
            db.execute(
                "INSERT INTO space_mappings VALUES(1,?,?,?,1)",
                params![local, key.identity, revision],
            )?;
        }
    }
    #[cfg(test)]
    tests::fail(work.failure, tests::Failure::SyncSpace(0))?;
    preferences(db, &local, &s)?;
    #[cfg(test)]
    tests::fail(work.failure, tests::Failure::SyncSpace(1))?;
    if !default && old.as_ref().is_some_and(|(old, _)| *old != owner) {
        crate::data::space_binding::retag(db, &local, &owner, revision)?;
    }
    db.execute("UPDATE spaces SET profile_id=?,name=?,color_hex=?,icon_name=?,created_at=?,updated_at=?,revision=? WHERE local_id=?",params![owner,wire::value(&s.name).str(),wire::value(&s.color_hex).str(),wire::value(&s.icon_name).str(),created,TimestampValue(LocalTimestamp::from_unix_milliseconds(work.now)),revision,local])?;
    #[cfg(test)]
    tests::fail(work.failure, tests::Failure::SyncSpace(2))?;
    crate::data::space_content::landed(db, &local, &entity(&bytes, key)?, revision)?;
    // A landed Space has its bookmark root in the same transaction, as a
    // Space that this device created has (finding 2 of the replica
    // witnesses, fixed 2026-11-23). The default Space has the root of the
    // store's first rows.
    if !default {
        super::super::bookmarks::space_root(
            db,
            &LocalProfileId::new(owner.clone()).map_err(|_| Error::InvalidData)?,
            &LocalSpaceId::new(local.clone()).map_err(|_| Error::InvalidData)?,
            revision,
        )?;
    }
    c.local = Some(local);
    c.reconciled = Some(bytes);
    c.pending = None;
    c.outbound = None;
    c.refused = false;
    put(db, key, c)?;
    #[cfg(test)]
    tests::fail(work.failure, tests::Failure::SyncSpace(3))?;
    Ok(true)
}

fn reorder(db: &Connection, revision: i64) -> Result<(), Error> {
    let mut q = db.prepare(
        "SELECT local_id,sort_order,display_order FROM spaces ORDER BY display_order,local_id",
    )?;
    let order = q
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    // display_order is the importer/command owner's preserved native strip.
    // Raw sort_order can have ties/gaps with a different native tie breaker.
    let mut ranks = std::collections::BTreeMap::new();
    let mut q=db.prepare("SELECT c.identity,c.local_claim,c.reconciled_payload FROM entity_cursors c JOIN spaces s ON s.local_id=c.local_claim WHERE c.kind=2 AND c.reconciled_payload IS NOT NULL AND c.pending_inbound IS NULL AND c.refused=0 AND c.hidden=0 AND c.pending_delete=0 AND c.deleted_at_ms IS NULL AND s.visibility=0")?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let key = EntityKey {
            kind: projection::Kind::Space,
            identity: r.get(0)?,
        };
        let local: String = r.get(1)?;
        let base = entity(&r.get::<_, Vec<u8>>(2)?, &key)?;
        let projected = crate::data::space_content::project(db, &local, &base, false)?;
        let s = decoded(&projected.encode(), &key)?;
        ranks.insert(
            r.get::<_, String>(1)?,
            (wire::value(&s.rank).str().to_owned(), s.space_uuid),
        );
    }
    let slots: Vec<_> = order
        .iter()
        .enumerate()
        .filter_map(|(i, (id, _, _))| ranks.contains_key(id).then_some(i))
        .collect();
    let mut sorted: Vec<_> = slots.iter().map(|i| order[*i].0.clone()).collect();
    sorted.sort_by(|a, b| {
        let a = &ranks[a];
        let b = &ranks[b];
        if phi_core::text::content_equal(&a.0, &b.0) {
            phi_core::text::source_order(&a.1, &b.1)
        } else {
            phi_core::text::source_order(&a.0, &b.0)
        }
    });
    let mut result: Vec<_> = order.iter().map(|(id, _, _)| id.clone()).collect();
    for (slot, id) in slots.into_iter().zip(sorted) {
        result[slot] = id;
    }
    for (i, id) in result.iter().enumerate() {
        let index = i64::try_from(i).map_err(|_| Error::Exhausted)?;
        db.execute("UPDATE spaces SET sort_order=?,display_order=?,revision=? WHERE local_id=? AND (sort_order<>? OR display_order<>?) AND EXISTS(SELECT 1 FROM profiles p WHERE p.local_id=spaces.profile_id AND p.availability=0)",params![index,index,revision,id,index,index])?;
    }
    Ok(())
}

#[cfg(test)]
pub(in crate::data) fn reference_reorder(db: &Connection) -> Result<(), Error> {
    reorder(db, header(db)?.0 + 1)
}

pub(in crate::data::sync) fn apply(db: &Connection, work: &Work<'_>) -> Result<Progress, Error> {
    if work.now < 0 {
        return Err(Error::InvalidData);
    }
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let mut q=db.prepare("SELECT identity FROM entity_cursors WHERE kind=2 AND (pending_inbound IS NOT NULL OR held_global_profile IS NOT NULL) AND identity>? ORDER BY identity LIMIT 26")?;
    let ids = q
        .query_map([work.after.map_or(&[][..], |id| id.as_bytes())], |r| {
            r.get::<_, Vec<u8>>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut progress = Progress {
        more: ids.len() > 25,
        ..Default::default()
    };
    let ambiguous = ambiguous_new_claims(db)?;
    let mut size = 0usize;
    for id in ids.iter().take(25) {
        let key = EntityKey {
            kind: projection::Kind::Space,
            identity: id.clone(),
        };
        let mut c = read(db, &key)?.ok_or(Error::InvalidData)?;
        let n = c
            .pending
            .as_ref()
            .or(c.reconciled.as_ref())
            .ok_or(Error::InvalidData)?
            .len();
        size = size.checked_add(n).ok_or(Error::InvalidData)?;
        if size > wire::MAX_MESSAGE_BYTES {
            if progress.examined == 0 {
                return Err(Error::InvalidData);
            }
            progress.more = true;
            break;
        }
        progress.examined += 1;
        progress.after = Some(SpaceUuid::from_utf8(id).map_err(|_| Error::InvalidData)?);
        // Preserve both exact account names. The M3/native mapping boundary
        // cannot represent a new canonical alias component, so do not choose
        // whichever one happened to arrive first in this page.
        if ambiguous.contains(id) && local_id(db, id)?.is_none() {
            progress.parked += 1;
            continue;
        }
        // A newer unreadable envelope or deletion never grants permission to
        // land an older pending live projection merely because it is readable.
        let tag = key.tag().map_err(|_| Error::InvalidData)?;
        if db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND disposition=0) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?)",params![tag,tag],|r|r.get::<_,bool>(0))? {progress.parked+=1;continue;}
        if land_one(db, &key, &mut c, work, revision)? {
            progress.landed += 1;
        } else if c.refused {
            progress.refused += 1;
        } else {
            progress.parked += 1;
        }
    }
    if progress.landed > 0 {
        reorder(db, revision)?;
        crate::data::settings::default_space::refresh(db, revision)?;
    }
    #[cfg(test)]
    tests::fail(work.failure, tests::Failure::SyncSpace(4))?;
    Ok(progress)
}

impl Store<'_, '_> {
    /// Continue the Store-owned bounded metadata sweep after a drained pull.
    /// Parked keys consume a slot so an unrelated missing owner cannot starve
    /// later Spaces. This does not grant publication permission to parked rows.
    pub fn materialize_sync_spaces(
        &mut self,
        token: MountToken,
        handle: &super::super::Handle,
        observed_at_ms: i64,
    ) -> Result<Progress, Error> {
        self.round_step(|store| store.materialize_sync_spaces_step(token, handle, observed_at_ms))
    }
    fn materialize_sync_spaces_step(
        &mut self,
        token: MountToken,
        handle: &super::super::Handle,
        observed_at_ms: i64,
    ) -> Result<Progress, Error> {
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(handle)?;
        super::super::publish::gate(&self.db, &active)?;
        if active.space_done {
            self.sync_session.active = Some(active);
            return Ok(Progress::default());
        }
        let rule_maintenance = super::super::owned_rules::maintenance(
            &self.db,
            self.control,
            !active.recovery_only,
            observed_at_ms,
        )?;
        let work = Work {
            after: active.space_after.as_ref(),
            now: observed_at_ms,
            #[cfg(test)]
            failure: self.failure,
        };
        let mut result = None;
        let declared = std::cell::Cell::new(read::Families::NONE);
        self.commit_lifecycle_declared(
            |db| {
                let progress = apply(db, &work)?;
                // A Space that stays held or refused rewrites only its cursor.
                if progress.landed > 0 {
                    read::declare(&declared, read::SPACE_MATERIALIZATION);
                }
                result = Some(progress);
                read::touched(db, &declared, read::RULE_LANDING, || {
                    super::super::owned_rules::apply(
                        db,
                        &[],
                        active.state.enrollment_epoch,
                        observed_at_ms,
                        rule_maintenance,
                        |_i| {
                            #[cfg(test)]
                            tests::fail(work.failure, tests::Failure::SyncRule(_i))?;
                            Ok(())
                        },
                    )
                })?;
                Ok(None)
            },
            |db| {
                super::super::validate(db)?;
                crate::data::rules::validate(db, header(db)?.0)?;
                Ok(())
            },
            &declared,
        )?;
        let result = result.ok_or(Error::InvalidData)?;
        active.space_after = result.after.clone();
        active.space_done = !result.more;
        self.sync_session.active = Some(active);
        Ok(result)
    }
}
