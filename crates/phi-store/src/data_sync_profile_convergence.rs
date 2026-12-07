//! Account-name maintenance shares the durable native receipt owner. Its authored
//! name is not visible to publication until the native effect has completed.
use super::*;
use phi_core::{sync::profile_names, wire::ProfileEntity};

fn profile_from_payload(bytes: &[u8], key: &EntityKey) -> Result<ProfileEntity, Error> {
    match super::super::entity(bytes, key)?.kind {
        Some(EntityKind::Profile(p)) => Ok(p),
        _ => Err(Error::InvalidData),
    }
}
#[derive(Debug)]
pub enum Preparation {
    ObserveProfiles(super::super::initial_profiles::Attempt),
    Effect(Effect),
    NoChange,
    Oversized,
    ClockExhausted,
}
pub(super) fn observed(
    active: &super::super::super::Active,
    db: &Connection,
    local: &LocalProfileId,
) -> Result<bool, Error> {
    let baseline: Option<String> = db
        .query_row(
            "SELECT baseline_local_name FROM entity_cursors WHERE kind=6 AND local_claim=?",
            [local.as_str()],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(
        super::super::initial_profiles::observed_name(active, db, local)?
            .zip(baseline.as_deref())
            .is_some_and(|(a, b)| phi_core::text::content_equal(a, b)),
    )
}
pub(super) fn proposals(db: &Connection) -> Result<Option<BTreeMap<ProfileUuid, String>>, Error> {
    let mut q = db.prepare("SELECT identity,reconciled_payload FROM entity_cursors WHERE kind=6 AND server_id IS NOT NULL AND pending_delete=0 AND deleted_at_ms IS NULL AND purged_at_ms IS NULL AND reconciled_payload IS NOT NULL ORDER BY identity")?;
    let mut rows = q.query([])?;
    let mut live = vec![];
    let mut size = 0usize;
    while let Some(row) = rows.next()? {
        let key = EntityKey {
            kind: projection::Kind::Profile,
            identity: row.get(0)?,
        };
        let p = profile_from_payload(&row.get::<_, Vec<u8>>(1)?, &key)?;
        size = size
            .saturating_add(p.profile_uuid.len())
            .saturating_add(wire::value(&p.name).str().len());
        if size > wire::MAX_MESSAGE_BYTES || live.len() == profile_names::MAX_PROFILES {
            return Ok(None);
        }
        // Keep only the fields the pure name policy reads, with a total bound.
        live.push(ProfileEntity {
            profile_uuid: p.profile_uuid,
            name: Some(wire::SettingValue::string(
                wire::value(&p.name).str(),
                wire::value(&p.name).updated_at_ms,
            )),
            ..Default::default()
        });
    }
    match profile_names::converge(&live) {
        Ok(p) => Ok(Some(p)),
        Err(profile_names::Error::Limit) => Ok(None),
        Err(_) => Err(Error::InvalidData),
    }
}
pub(super) fn eligible(
    db: &Connection,
    key: &EntityKey,
    c: &super::super::Cursor,
) -> Result<bool, Error> {
    let Some(local) = &c.local else {
        return Ok(false);
    };
    if let (Some(server), Some(reconciled)) = (&c.server, &c.reconciled)
        && profile_from_payload(server, key)?.name != profile_from_payload(reconciled, key)?.name
    {
        return Ok(false);
    }
    Ok(c.pending.is_none() && c.outbound.is_none() && c.reconciled.is_some()
        && !crate::data::profile_content::has_intent(db,local)?
        && c.local_name.is_some() && c.server.is_some() && c.version > 0
        && !super::super::tombstones::blocked(db, key)?
        && super::super::publication::confirmed(db, key)?
        && !unknown_for_local(db, &LocalProfileId::new(local.clone()).map_err(|_|Error::InvalidData)?)?
        && db.query_row("SELECT EXISTS(SELECT 1 FROM profiles p JOIN profile_mappings m ON m.local_id=p.local_id WHERE p.local_id=? AND m.global_uuid=? AND p.availability=0 AND (p.display_name IS NULL OR p.display_name=?))",params![local,key.identity,c.local_name],|r|r.get::<_,bool>(0))?)
}
pub(super) fn validate_record(r: &Record) -> Result<(), Error> {
    let Some(before) = &r.before else {
        return Ok(());
    };
    let key = key(&r.effect.request);
    let mut expected = super::super::entity(before, &key)?;
    let Some(EntityKind::Profile(p)) = &mut expected.kind else {
        return Err(Error::InvalidData);
    };
    let desired = profile_from_payload(&r.projection, &key)?;
    let next = desired.name.as_ref().ok_or(Error::InvalidData)?;
    let old = wire::value(&p.name);
    if next.updated_at_ms <= 0
        || next.updated_at_ms < old.updated_at_ms
        || (next.updated_at_ms == old.updated_at_ms && next.updated_at_ms != i64::MAX)
        || phi_core::text::content_equal(next.str(), old.str())
        || next.str().len() > profile_names::MAX_NAME_BYTES
        || phi_core::merge::lww(next, old) != next
    {
        return Err(Error::InvalidData);
    }
    let mut name = old.clone();
    name.value = next.value.clone();
    name.updated_at_ms = next.updated_at_ms;
    p.name = Some(name);
    if expected.encode() != r.projection {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn current(
    db: &Connection,
    r: &Record,
    c: &super::super::Cursor,
) -> Result<bool, Error> {
    let key = key(&r.effect.request);
    Ok(eligible(db, &key, c)?
        && c.reconciled == r.before
        && proposals(db)?
            .is_some_and(|p| p.get(&r.effect.request.profile) == Some(&r.effect.request.name)))
}
/// Merge a completed authored rename with every later account/local projection.
/// If a newer name wins, retain corrective work for that winner; the completed
/// native receipt is evidence only of its own physical name.
pub(super) fn land(r: &Record, c: &mut super::super::Cursor, actual: &str) -> Result<(), Error> {
    let key = key(&r.effect.request);
    let mut desired = super::super::entity(&r.projection, &key)?;
    for bytes in [&c.reconciled, &c.pending, &c.outbound]
        .into_iter()
        .flatten()
    {
        desired = phi_core::merge::envelope(&desired, &super::super::entity(bytes, &key)?)
            .map_err(|_| Error::InvalidData)?;
    }
    let server = c
        .server
        .as_deref()
        .map(|b| super::super::entity(b, &key))
        .transpose()?;
    desired = projection::carry_unknown(&desired, server.as_ref(), None)
        .map_err(|_| Error::InvalidData)?;
    let Some(EntityKind::Profile(p)) = &desired.kind else {
        return Err(Error::InvalidData);
    };
    c.local_name = Some(actual.into());
    let name = wire::value(&p.name).str();
    if name.is_empty()
        || phi_core::text::content_equal(name, &r.effect.request.name)
        || phi_core::text::content_equal(name, actual)
    {
        let owed = server.as_ref() != Some(&desired);
        c.reconciled = Some(desired.encode());
        c.outbound = if owed { c.reconciled.clone() } else { None };
        c.pending = None;
    } else {
        c.pending = Some(desired.encode());
    }
    Ok(())
}
/// The first convergence effect of this mount's security and enrollment that
/// was prepared, never dispatched, and still names the current proposal for
/// a Profile that this round has not renamed.
fn undispatched(
    db: &Connection,
    token: MountToken,
    active: &super::super::super::Active,
) -> Result<Option<Record>, Error> {
    let mut q = db.prepare(
        "SELECT effect_uuid FROM host_effects WHERE kind=2 AND format_version=2 AND stage=1 ORDER BY effect_uuid",
    )?;
    let ids = q
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for id in ids {
        let operation = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
        let r = read_record(db, operation)?.ok_or(Error::InvalidData)?;
        if r.security == token.security
            && r.epoch == active.state.enrollment_epoch
            && !active
                .profile_names_attempted
                .contains(r.effect.request.profile.as_bytes())
            && super::current(db, &r)?
        {
            return Ok(Some(r));
        }
    }
    Ok(None)
}
impl Store<'_, '_> {
    /// Select the first eligible duplicate-name loser. Only a drained, writable
    /// round can author maintenance. The host does not select a name or stamp.
    pub fn prepare_sync_profile_convergence(
        &mut self,
        token: MountToken,
        handle: &super::super::super::Handle,
        operation: OperationId,
    ) -> Result<Preparation, Error> {
        self.a23_dispatch_guard()?;
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let wall = i64::try_from(wall.as_millis()).map_err(|_| Error::Clock)?;
        self.prepare_sync_profile_convergence_at(token, handle, operation, wall)
    }
    pub(in crate::data) fn prepare_sync_profile_convergence_at(
        &mut self,
        token: MountToken,
        handle: &super::super::super::Handle,
        operation: OperationId,
        wall: i64,
    ) -> Result<Preparation, Error> {
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(handle)?;
        super::super::super::publish::gate(&self.db, &active)?;
        if active.recovery_only {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        }
        let own = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=? AND kind=2)",
            [operation.as_bytes().as_slice()],
            |r| r.get::<_, bool>(0),
        )?;
        if own
            && let Some(old) = read_record(&self.db, operation)?
            && old.effect.purpose == Purpose::Convergence
        {
            if old.effect.stage == Stage::Prepared
                && !super::super::initial_profiles::current(&active, &self.db)?
            {
                let a = super::super::initial_profiles::capture(&mut active, &self.db)?;
                self.sync_session.active = Some(active);
                return Ok(Preparation::ObserveProfiles(a));
            }
            self.sync_session.active = Some(active);
            return Ok(Preparation::Effect(old.effect));
        }
        // An effect that was prepared and never dispatched is handed out
        // again under its own operation, whatever operation the caller
        // names: a new preparation for the same loser would write another
        // journal and reserve another stamp at every attempt.
        if let Some(old) = undispatched(&self.db, token, &active)? {
            if !super::super::initial_profiles::current(&active, &self.db)? {
                let a = super::super::initial_profiles::capture(&mut active, &self.db)?;
                self.sync_session.active = Some(active);
                return Ok(Preparation::ObserveProfiles(a));
            }
            self.sync_session.active = Some(active);
            return Ok(Preparation::Effect(old.effect));
        }
        let Some(proposals) = proposals(&self.db)? else {
            self.sync_session.active = Some(active);
            return Ok(Preparation::Oversized);
        };
        if proposals.is_empty() {
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        }
        if !super::super::initial_profiles::current(&active, &self.db)? {
            let a = super::super::initial_profiles::capture(&mut active, &self.db)?;
            self.sync_session.active = Some(active);
            return Ok(Preparation::ObserveProfiles(a));
        }
        let mut selected = None;
        let mut oversized = false;
        let mut clock_exhausted = false;
        let mut candidates: Vec<_> = proposals.into_iter().collect();
        candidates.sort_by(|(a, _), (b, _)| phi_core::text::source_order(a.as_str(), b.as_str()));
        for (id, name) in candidates {
            if active.profile_names_attempted.contains(id.as_bytes()) {
                continue;
            }
            let key = EntityKey {
                kind: projection::Kind::Profile,
                identity: id.as_bytes().to_vec(),
            };
            let c = super::super::read(&self.db, &key)?.ok_or(Error::InvalidData)?;
            if eligible(&self.db, &key, &c)?
                && observed(
                    &active,
                    &self.db,
                    &LocalProfileId::new(c.local.clone().ok_or(Error::InvalidData)?)
                        .map_err(|_| Error::InvalidData)?,
                )?
            {
                let before = c.reconciled.as_ref().ok_or(Error::InvalidData)?;
                let mut projection = super::super::entity(before, &key)?;
                let Some(EntityKind::Profile(p)) = &mut projection.kind else {
                    return Err(Error::InvalidData);
                };
                let old = wire::value(&p.name);
                let mut renamed = old.clone();
                renamed.value = Some(wire::Scalar::String(name.clone()));
                renamed.updated_at_ms = i64::MAX;
                if phi_core::merge::lww(&renamed, old) != &renamed {
                    clock_exhausted = true;
                    continue;
                }
                p.name = Some(renamed);
                if before
                    .len()
                    .saturating_add(projection.encode().len())
                    .saturating_add(c.local.as_ref().ok_or(Error::InvalidData)?.len())
                    .saturating_add(128)
                    > wire::MAX_MESSAGE_BYTES
                {
                    oversized = true;
                    continue;
                }
                selected = Some((id, name, c, projection));
                break;
            }
        }
        let Some((profile, name, c, mut projection)) = selected else {
            self.sync_session.active = Some(active);
            return Ok(if oversized {
                Preparation::Oversized
            } else if clock_exhausted {
                Preparation::ClockExhausted
            } else {
                Preparation::NoChange
            });
        };
        // A no-work scan claims no operation ID. Only a new durable effect
        // competes with other command/lifecycle/transport operation namespaces.
        if enrollment::contains(&self.db,operation)? || read_receipt(&self.db,operation)?.is_some()
            || self.db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE request_uuid=?) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?)",params![operation.as_bytes().as_slice(),operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {
            return Err(Error::OperationIdConflict);
        }
        let local = LocalProfileId::new(c.local.ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        let before = c.reconciled.ok_or(Error::InvalidData)?;
        let key = EntityKey {
            kind: projection::Kind::Profile,
            identity: profile.as_bytes().to_vec(),
        };
        let floor = wire::value(&profile_from_payload(&before, &key)?.name).updated_at_ms;
        let stamp = self.control.reserve(wall, floor)?;
        let Some(EntityKind::Profile(p)) = &mut projection.kind else {
            return Err(Error::InvalidData);
        };
        p.name.as_mut().ok_or(Error::InvalidData)?.updated_at_ms = stamp;
        let (mapping,revision):(i64,i64)=self.db.query_row("SELECT m.mapping_revision,p.revision FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.local_id=? AND m.global_uuid=? AND p.availability=0",params![local.as_str(),profile.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let r = Record {
            effect: Effect {
                request: Request {
                    store: token.store,
                    operation,
                    profile,
                    local,
                    name,
                },
                purpose: Purpose::Convergence,
                stage: Stage::Prepared,
                actual_name: None,
            },
            mount: token.generation,
            security: token.security,
            epoch: active.state.enrollment_epoch,
            mapping,
            revision,
            version: c.version,
            projection: projection.encode(),
            before: Some(before),
        };
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle(|db| {
            validate_record(&r)?;
            r.write(db)?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::SyncNative(0))?;
            validate(db)?;
            Ok(())
        })?;
        self.sync_session.active = Some(active);
        Ok(Preparation::Effect(r.effect))
    }
}
