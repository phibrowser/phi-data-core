//! Recover a native suffix without authoring an account name or logical stamp.
//! Availability is a frozen host comparison query, not permission to pick names.
use super::super::super::{Active, Handle};
use super::*;
use crate::data::{pairing::native_profiles::Names, pairing_review::NativeProfile};

#[derive(Default)]
pub(super) struct Session {
    check: Option<(OperationId, Arc<()>)>,
    ready: Option<(OperationId, Permission)>,
}
struct Permission {
    handle: Handle,
    generation: (i64, i64),
    native: Vec<NativeProfile>,
}
impl Session {
    pub(super) fn retire(&mut self) {
        self.check = None;
        self.ready = None;
    }
}
#[derive(Debug)]
pub struct Check {
    handle: Handle,
    nonce: Arc<()>,
    record: Box<Record>,
    native: Vec<NativeProfile>,
    generation: (i64, i64),
}
#[cfg(test)]
impl Check {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            handle: Handle::a23_probe(mount),
            nonce: Arc::new(()),
            record: Box::new(Record {
                effect: Effect {
                    request: Request {
                        store: StoreId::from_bytes([0xA2; 16]),
                        operation: OperationId::from_bytes([0xA2; 16]),
                        profile: ProfileUuid::new("a23".into()).unwrap(),
                        local: LocalProfileId::new("Default".into()).unwrap(),
                        name: String::new(),
                    },
                    purpose: Purpose::Reclaim,
                    stage: Stage::Prepared,
                    actual_name: None,
                },
                mount: 0,
                security: 0,
                epoch: 0,
                mapping: 0,
                revision: 0,
                version: 0,
                projection: Vec::new(),
                before: None,
            }),
            native: Vec::new(),
            generation: (0, 0),
        }
    }
}
impl Check {
    pub fn mount_token(&self) -> MountToken {
        self.handle.mount
    }
    pub fn operation(&self) -> OperationId {
        self.record.effect.request.operation
    }
    pub fn name(&self) -> &str {
        &self.record.effect.request.name
    }
    pub fn excluding(&self) -> &LocalProfileId {
        &self.record.effect.request.local
    }
    pub fn native_profiles(&self) -> &[NativeProfile] {
        &self.native
    }
}
#[derive(Debug)]
pub enum Preparation {
    ObserveProfiles(super::super::initial_profiles::Attempt),
    Check(Check),
    Effect(Effect),
    NoChange,
    Oversized,
}
pub(in crate::data::sync) fn owns_operation(
    db: &Connection,
    operation: OperationId,
) -> Result<bool, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=? AND kind=2)",
        [operation.as_bytes().as_slice()],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(false);
    }
    Ok(read_record(db, operation)?.is_some_and(|r| r.effect.purpose == Purpose::Reclaim))
}
fn account_name(bytes: &[u8], key: &EntityKey) -> Result<String, Error> {
    match super::super::entity(bytes, key)?.kind {
        Some(EntityKind::Profile(p)) => Ok(wire::value(&p.name).str().into()),
        _ => Err(Error::InvalidData),
    }
}
fn eligible(db: &Connection, key: &EntityKey, c: &super::super::Cursor) -> Result<bool, Error> {
    if !convergence::eligible(db, key, c)? {
        return Ok(false);
    }
    let name = account_name(c.reconciled.as_deref().ok_or(Error::InvalidData)?, key)?;
    Ok(!name.is_empty()
        && crate::data::pairing::native_profiles::trimmed_name(&name) == name
        && name.len() <= wire::MAX_MESSAGE_BYTES / 4
        && c.local_name
            .as_ref()
            .is_some_and(|n| !phi_core::text::content_equal(n, &name)))
}
pub(super) fn current(
    db: &Connection,
    r: &Record,
    c: &super::super::Cursor,
) -> Result<bool, Error> {
    Ok(eligible(db, &key(&r.effect.request), c)?
        && c.reconciled.as_deref() == Some(&r.projection)
        && convergence::proposals(db)?.is_some_and(|p| !p.contains_key(&r.effect.request.profile)))
}
pub(super) fn consume_permission(
    session: &mut Session,
    active: &Active,
    db: &Connection,
    operation: OperationId,
) -> Result<(), Error> {
    if session
        .ready
        .as_ref()
        .is_none_or(|(op, _)| *op != operation)
    {
        return Err(Error::StaleSession);
    }
    let (_, permission) = session.ready.take().ok_or(Error::StaleSession)?;
    if permission.handle.mount != active.handle.mount
        || !Arc::ptr_eq(&permission.handle.id, &active.handle.id)
        || permission.generation != header(db)?
        || super::super::initial_profiles::observed_profiles(active, db)?.as_ref()
            != Some(&permission.native)
    {
        return Err(Error::StaleSession);
    }
    Ok(())
}
pub(super) fn land(r: &Record, c: &mut super::super::Cursor, actual: &str) -> Result<(), Error> {
    let key = key(&r.effect.request);
    c.local_name = Some(actual.into());
    if let Some(pending) = &c.pending {
        let name = account_name(pending, &key)?;
        if name.is_empty()
            || phi_core::text::content_equal(&name, &r.effect.request.name)
            || phi_core::text::content_equal(&name, actual)
        {
            c.reconciled = c.pending.take();
        }
    } else if let Some(reconciled) = &c.reconciled {
        let name = account_name(reconciled, &key)?;
        if !name.is_empty()
            && !phi_core::text::content_equal(&name, &r.effect.request.name)
            && !phi_core::text::content_equal(&name, actual)
        {
            c.pending = c.reconciled.clone();
        }
    }
    Ok(())
}
fn build(
    db: &Connection,
    active: &Active,
    token: MountToken,
    operation: OperationId,
    profile: ProfileUuid,
    c: super::super::Cursor,
) -> Result<Record, Error> {
    let local =
        LocalProfileId::new(c.local.ok_or(Error::InvalidData)?).map_err(|_| Error::InvalidData)?;
    let projection = c.reconciled.ok_or(Error::InvalidData)?;
    let key = EntityKey {
        kind: projection::Kind::Profile,
        identity: profile.as_bytes().to_vec(),
    };
    let name = account_name(&projection, &key)?;
    let (mapping,revision):(i64,i64)=db.query_row("SELECT m.mapping_revision,p.revision FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.local_id=? AND m.global_uuid=? AND p.availability=0",params![local.as_str(),profile.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?)))?;
    Ok(Record {
        effect: Effect {
            request: Request {
                store: token.store,
                operation,
                profile,
                local,
                name,
            },
            purpose: Purpose::Reclaim,
            stage: Stage::Prepared,
            actual_name: None,
        },
        mount: token.generation,
        security: token.security,
        epoch: active.state.enrollment_epoch,
        mapping,
        revision,
        version: c.version,
        projection,
        before: None,
    })
}
impl Store<'_, '_> {
    pub fn prepare_sync_profile_reclaim(
        &mut self,
        token: MountToken,
        handle: &Handle,
        operation: OperationId,
    ) -> Result<Preparation, Error> {
        self.a23_dispatch_guard()?;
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
        let mut record = None;
        if own
            && let Some(old) = read_record(&self.db, operation)?
            && old.effect.purpose == Purpose::Reclaim
        {
            if old.effect.stage != Stage::Prepared {
                self.sync_session.active = Some(active);
                return Ok(Preparation::Effect(old.effect));
            }
            if old.security != token.security
                || old.epoch != active.state.enrollment_epoch
                || !super::current(&self.db, &old)?
            {
                return Err(Error::StaleSession);
            }
            record = Some(old);
        }
        if record.is_none() {
            let Some(losers) = convergence::proposals(&self.db)? else {
                self.sync_session.active = Some(active);
                return Ok(Preparation::Oversized);
            };
            let mut q=self.db.prepare("SELECT identity FROM entity_cursors WHERE kind=6 AND local_claim IS NOT NULL AND pending_inbound IS NULL AND pending_outbound IS NULL AND reconciled_payload IS NOT NULL AND baseline_local_name IS NOT NULL AND server_id IS NOT NULL AND pending_delete=0 AND deleted_at_ms IS NULL AND purged_at_ms IS NULL ORDER BY identity")?;
            let mut rows = q.query([])?;
            let mut ids = vec![];
            let mut size = 0usize;
            while let Some(row) = rows.next()? {
                let raw: Vec<u8> = row.get(0)?;
                size = size.saturating_add(raw.len());
                if ids.len() == phi_core::sync::profile_names::MAX_PROFILES
                    || size > wire::MAX_MESSAGE_BYTES
                {
                    self.sync_session.active = Some(active);
                    return Ok(Preparation::Oversized);
                }
                ids.push(ProfileUuid::from_utf8(&raw).map_err(|_| Error::InvalidData)?);
            }
            drop(rows);
            drop(q);
            ids.sort_by(|a, b| phi_core::text::source_order(a.as_str(), b.as_str()));
            let mut oversized = false;
            for profile in ids {
                let identity = profile.as_bytes().to_vec();
                if losers.contains_key(&profile)
                    || active.profile_names_attempted.contains(&identity)
                    || active.profile_reclaims_checked.contains(&identity)
                {
                    continue;
                }
                let key = EntityKey {
                    kind: projection::Kind::Profile,
                    identity,
                };
                let c = super::super::read(&self.db, &key)?.ok_or(Error::InvalidData)?;
                if !eligible(&self.db, &key, &c)? {
                    continue;
                }
                if !super::super::initial_profiles::current(&active, &self.db)? {
                    let a = super::super::initial_profiles::capture(&mut active, &self.db)?;
                    self.sync_session.active = Some(active);
                    return Ok(Preparation::ObserveProfiles(a));
                }
                let local = LocalProfileId::new(c.local.clone().ok_or(Error::InvalidData)?)
                    .map_err(|_| Error::InvalidData)?;
                if !convergence::observed(&active, &self.db, &local)? {
                    continue;
                }
                let r = build(&self.db, &active, token, operation, profile, c)?;
                if r.body().len().saturating_add(32) > wire::MAX_MESSAGE_BYTES {
                    oversized = true;
                    continue;
                }
                record = Some(r);
                break;
            }
            if record.is_none() {
                self.sync_session.active = Some(active);
                return Ok(if oversized {
                    Preparation::Oversized
                } else {
                    Preparation::NoChange
                });
            }
            if enrollment::contains(&self.db,operation)? || read_receipt(&self.db,operation)?.is_some()
                || self.db.query_row("SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?) OR EXISTS(SELECT 1 FROM prepared_batches WHERE request_uuid=?)",params![operation.as_bytes().as_slice(),operation.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
        }
        let r = record.ok_or(Error::InvalidData)?;
        let Some(native) = super::super::initial_profiles::observed_profiles(&active, &self.db)?
        else {
            let a = super::super::initial_profiles::capture(&mut active, &self.db)?;
            self.sync_session.active = Some(active);
            return Ok(Preparation::ObserveProfiles(a));
        };
        if !convergence::observed(&active, &self.db, &r.effect.request.local)? {
            return Err(Error::StaleSession);
        }
        active
            .profile_reclaims_checked
            .insert(r.effect.request.profile.as_bytes().to_vec());
        let nonce = Arc::new(());
        self.sync_session.profile_names.reclaim.check = Some((operation, nonce.clone()));
        self.sync_session.profile_names.reclaim.ready = None;
        self.sync_session.active = Some(active);
        Ok(Preparation::Check(Check {
            handle: handle.clone(),
            nonce,
            record: Box::new(r),
            native,
            generation: header(&self.db)?,
        }))
    }
    /// Query the native case-insensitive name guard excluding `Check::excluding`.
    /// Supply one unavailable flag and a fresh complete assignable inventory.
    /// None is a failed query, never a free name. No account stamp is reserved.
    pub fn finish_sync_profile_reclaim_check(
        &mut self,
        check: Check,
        result: Option<Names>,
    ) -> Result<Preparation, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| store.finish_sync_profile_reclaim_check_step(check, result))
    }
    fn finish_sync_profile_reclaim_check_step(
        &mut self,
        check: Check,
        result: Option<Names>,
    ) -> Result<Preparation, Error> {
        self.a23_dispatch_guard()?;
        let operation = check.record.effect.request.operation;
        if check.handle.mount != self.token
            || self
                .sync_session
                .profile_names
                .reclaim
                .check
                .as_ref()
                .is_none_or(|(op, n)| *op != operation || !Arc::ptr_eq(n, &check.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.sync_session.profile_names.reclaim.check = None;
        let active = self.take_sync(&check.handle)?;
        super::super::super::publish::gate(&self.db, &active)?;
        if active.recovery_only
            || header(&self.db)? != check.generation
            || !super::current(&self.db, &check.record)?
        {
            return Err(Error::StaleSession);
        }
        let Some(result) = result else {
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        };
        if result.unavailable.len() != 1 {
            return Err(Error::InvalidData);
        }
        // The check's list is the account's view; the host's answer is read
        // the same way, so a device-only Profile does not make it stale. Its
        // name still counts in the host's own answer of what is taken.
        let listed = self.account_natives(&result.native)?;
        let locals = super::super::super::profiles::locals(&self.db, &listed, BTreeMap::new())?;
        let native: BTreeMap<_, _> = locals
            .assignable
            .into_iter()
            .map(|p| (p.id, p.name))
            .collect();
        let expected: BTreeMap<_, _> = check.native.into_iter().map(|p| (p.id, p.name)).collect();
        if native != expected {
            return Err(Error::StaleSession);
        }
        if result.unavailable[0] {
            self.sync_session.active = Some(active);
            return Ok(Preparation::NoChange);
        }
        if read_record(&self.db, operation)?.is_none() {
            #[cfg(test)]
            let failure = self.failure;
            // The record of the check.
            self.commit_lifecycle_as(
                read::Families::NONE,
                |db| {
                    check.record.write(db)?;
                    #[cfg(test)]
                    tests::fail(failure, tests::Failure::SyncNative(0))?;
                    validate(db)?;
                    Ok(())
                },
                |_| Ok(()),
            )?;
        }
        self.sync_session.profile_names.reclaim.ready = Some((
            operation,
            Permission {
                handle: check.handle,
                generation: header(&self.db)?,
                native: expected
                    .into_iter()
                    .map(|(id, name)| NativeProfile {
                        id,
                        name,
                        device_only: false,
                    })
                    .collect(),
            },
        ));
        self.sync_session.active = Some(active);
        Ok(Preparation::Effect(check.record.effect))
    }
}
