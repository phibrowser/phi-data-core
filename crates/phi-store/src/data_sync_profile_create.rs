//! Native runtime creation has one durable dispatch and exact receipt recovery.
use super::*;
use crate::data::pairing::native_profiles;

#[path = "data_sync_profile_gone.rs"]
mod gone;

const NATIVE_MAGIC: &[u8] = b"phi-runtime-profile-native-v1\0";
const IDENTITY_MAGIC: &[u8] = b"phi-runtime-profile-native-v2\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Stage {
    Reserved = 0,
    Prepared = 1,
    Unknown = 2,
    Created = 3,
    NotCreated = 4,
    Gone = 5,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Effect {
    pub store: StoreId,
    pub operation: OperationId,
    pub effect: EffectId,
    pub profile: ProfileUuid,
    pub name: Option<String>,
    pub stage: Stage,
    pub local: Option<LocalProfileId>,
    /// Fresh native incarnation bound to this exact creation effect, when the
    /// host has supplied the stronger durable receipt.
    pub incarnation: Option<[u8; 32]>,
}
struct NativeRecord {
    effect: Effect,
    mount: i64,
    active: bool,
    reservation_revision: i64,
}
#[derive(Debug)]
pub struct NamesAttempt {
    handle: Handle,
    operation: OperationId,
    effect: EffectId,
    nonce: Arc<()>,
    candidates: Vec<String>,
    reserved: Vec<String>,
}
impl NamesAttempt {
    pub fn candidates(&self) -> &[String] {
        &self.candidates
    }
    pub fn reserved_names(&self) -> &[String] {
        &self.reserved
    }
}
#[derive(Debug)]
pub struct Attempt {
    mount: MountToken,
    nonce: Arc<()>,
    request: Effect,
    authorization: Option<registration::DeviceAuthorization>,
}
impl Attempt {
    pub fn request(&self) -> &Effect {
        &self.request
    }
    pub fn is_lookup(&self) -> bool {
        self.authorization.is_none()
    }
}
pub enum Outcome {
    /// Current assignable native identity with durable exact (store, effect)
    /// provenance. Missing objects require an exact Gone receipt; missing or
    /// ambiguous evidence remains Unresolved.
    Created(LocalProfileId),
    /// The host persists this identity with the original (store, effect)
    /// receipt. A basename, generated display name or new lookup nonce is
    /// not an incarnation, and later observations must return the same one.
    CreatedIncarnation {
        local: LocalProfileId,
        incarnation: [u8; 32],
    },
    /// Terminal durable refusal including a barrier against queued/late work.
    NotCreated,
    /// The host durably proves this exact creation effect's native incarnation
    /// is gone, with a barrier against all queued/late creation. This is not an
    /// empty enumeration or a basename comparison. No mapped model is retired.
    Gone(LocalProfileId),
    /// An absent receipt or empty inventory does not prove non-execution.
    Unresolved,
}
impl NativeRecord {
    fn response(&self) -> Option<Vec<u8>> {
        match self.effect.stage {
            Stage::Created | Stage::Gone => {
                let mut tag = if self.effect.stage == Stage::Gone {
                    2
                } else {
                    1
                };
                if self.effect.incarnation.is_some() {
                    tag += 2;
                }
                let mut b = vec![tag];
                put(&mut b, self.effect.local.as_ref()?.as_str().as_bytes());
                if let Some(identity) = self.effect.incarnation {
                    b.extend(identity);
                }
                Some(b)
            }
            Stage::NotCreated => Some(vec![0]),
            _ => None,
        }
    }
    fn request(&self, parent: &Record) -> Result<Vec<u8>, Error> {
        if self.effect.stage == Stage::Reserved {
            return Ok(parent.body());
        }
        let name = self.effect.name.as_ref().ok_or(Error::InvalidData)?;
        if name.is_empty() || name.len() > wire::MAX_MESSAGE_BYTES / 64 {
            return Err(Error::InvalidData);
        }
        let magic = if self.effect.incarnation.is_some() {
            IDENTITY_MAGIC
        } else {
            NATIVE_MAGIC
        };
        let mut b = magic.to_vec();
        put(&mut b, name.as_bytes());
        let mut h = Sha256::new();
        h.update(magic);
        h.update(parent.plan_digest(&parent.body()));
        h.update(self.effect.effect.as_bytes());
        h.update(self.mount.to_be_bytes());
        h.update((self.effect.stage as i64).to_be_bytes());
        h.update(&b);
        let response = self.response();
        h.update([u8::from(response.is_some())]);
        if let Some(response) = response {
            h.update(response)
        }
        b.extend_from_slice(&h.finalize());
        Ok(b)
    }
    fn write(&self, db: &Connection, parent: &Record) -> Result<(), Error> {
        let changed=db.execute("UPDATE host_effects SET mount_generation=?,stage=?,request=?,attempt_count=?,response=? WHERE effect_uuid=? AND operation_uuid=? AND kind=3",params![self.mount,self.effect.stage as i64,self.request(parent)?,i64::from(matches!(self.effect.stage,Stage::Unknown|Stage::Created|Stage::NotCreated|Stage::Gone)),self.response(),self.effect.effect.as_bytes().as_slice(),parent.public.operation.as_bytes().as_slice()])?;
        if changed != 1 {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
}
fn read_native(db: &Connection, parent: &Record) -> Result<NativeRecord, Error> {
    let effect = parent.public.native_effect.ok_or(Error::InvalidData)?;
    let mut q=db.prepare("SELECT operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,scope_generation,stage,request,reconciliation_policy,attempt_count,response FROM host_effects WHERE effect_uuid=?")?;
    let mut rows = q.query([effect.as_bytes().as_slice()])?;
    let row = rows.next()?.ok_or(Error::InvalidData)?;
    let mount: i64 = row.get(4)?;
    let stage = match row.get::<_, i64>(9)? {
        0 => Stage::Reserved,
        1 => Stage::Prepared,
        2 => Stage::Unknown,
        3 => Stage::Created,
        4 => Stage::NotCreated,
        5 => Stage::Gone,
        _ => return Err(Error::UnsupportedState),
    };
    if (parent.public.phase == Phase::NativeGone) != (stage == Stage::Gone) {
        return Err(Error::InvalidData);
    }
    if parent.public.phase == Phase::Stopped && matches!(stage, Stage::Unknown | Stage::Created) {
        return Err(Error::InvalidData);
    }
    let request: Vec<u8> = row.get(10)?;
    let response: Option<Vec<u8>> = row.get(13)?;
    if row.get::<_, Vec<u8>>(0)? != parent.public.operation.as_bytes()
        || row.get::<_, i64>(1)? != 3
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, Vec<u8>>(3)? != parent.public.profile.as_bytes()
        || mount < 0
        || row.get::<_, i64>(5)? != parent.security
        || row.get::<_, i64>(6)? != parent.epoch
        || row.get::<_, Option<i64>>(7)?.is_some()
        || row.get::<_, Option<i64>>(8)?.is_some()
        || row.get::<_, i64>(11)? != 1
        || row.get::<_, i64>(12)?
            != i64::from(matches!(
                stage,
                Stage::Unknown | Stage::Created | Stage::NotCreated | Stage::Gone
            ))
        || request.len() > wire::MAX_MESSAGE_BYTES
        || response
            .as_ref()
            .is_some_and(|b| b.len() > wire::MAX_MESSAGE_BYTES)
    {
        return Err(Error::InvalidData);
    }
    let identity_format = request.starts_with(IDENTITY_MAGIC);
    let name = if stage == Stage::Reserved {
        None
    } else {
        let mut input = request
            .strip_prefix(if identity_format {
                IDENTITY_MAGIC
            } else {
                NATIVE_MAGIC
            })
            .ok_or(Error::InvalidData)?;
        let name = string(&mut input)?;
        if input.len() != 32 {
            return Err(Error::InvalidData);
        }
        Some(name)
    };
    let mut incarnation = None;
    let local = match (stage, response.as_deref()) {
        (Stage::Created | Stage::Gone, Some(b)) => {
            let mut tag = if stage == Stage::Gone { 2 } else { 1 };
            if identity_format {
                tag += 2;
            }
            let mut input = b.strip_prefix(&[tag]).ok_or(Error::InvalidData)?;
            let local = LocalProfileId::new(string(&mut input)?).map_err(|_| Error::InvalidData)?;
            if identity_format {
                incarnation = Some(take(&mut input)?);
            }
            if !input.is_empty()
                || local.as_str() == "Default"
                || parent
                    .native
                    .iter()
                    .any(|n| phi_core::text::content_equal(n.id.as_str(), local.as_str()))
            {
                return Err(Error::InvalidData);
            }
            Some(local)
        }
        (Stage::NotCreated, Some([0])) => None,
        (Stage::Reserved | Stage::Prepared | Stage::Unknown, None) => None,
        _ => return Err(Error::InvalidData),
    };
    let r = NativeRecord {
        effect: Effect {
            store: parent.store,
            operation: parent.public.operation,
            effect,
            profile: parent.public.profile.clone(),
            name,
            stage,
            local,
            incarnation,
        },
        mount,
        active: parent.public.phase == Phase::Reserved,
        reservation_revision: parent.revision,
    };
    if r.request(parent)? != request
        || r.response() != response
        || (stage == Stage::Gone
            && parent
                .completed
                .as_ref()
                .is_none_or(|e| Some(&e.native_name) != r.effect.name.as_ref()))
    {
        return Err(Error::InvalidData);
    }
    Ok(r)
}
pub(super) fn validate_record(
    db: &Connection,
    parent: &Record,
) -> Result<Option<LocalProfileId>, Error> {
    Ok(read_native(db, parent)?.effect.local)
}
pub(super) fn require_stoppable(db: &Connection, parent: &Record) -> Result<(), Error> {
    if parent.public.native_effect.is_some()
        && matches!(
            read_native(db, parent)?.effect.stage,
            Stage::Unknown | Stage::Created
        )
    {
        return Err(Error::CleanupPendingNativeEffects);
    }
    Ok(())
}
pub(super) fn validate_created(db: &Connection, created: &[LocalProfileId]) -> Result<(), Error> {
    validate_created_with_candidate(db, created, None)
}
fn validate_created_with_candidate(
    db: &Connection,
    created: &[LocalProfileId],
    candidate: Option<&NativeRecord>,
) -> Result<(), Error> {
    if candidate.is_some() {
        check_incarnations(db, candidate)?;
    }
    if created.is_empty() {
        return Ok(());
    }
    let mut query = db.prepare("SELECT local_id FROM profiles ORDER BY local_id")?;
    let mut ids = query
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let records = active_records(db)?;
    let mut replacements = BTreeSet::new();
    for r in records.iter().chain(candidate) {
        if r.effect.stage == Stage::Created
            && let (Some(local), Some(identity)) = (&r.effect.local, r.effect.incarnation)
            && crate::data::profile_deletion::allows_native_creation(
                db,
                local,
                &r.effect.profile,
                r.reservation_revision,
                identity,
            )?
        {
            replacements.insert(local.as_str().to_owned());
        }
    }
    ids.extend(
        crate::data::profile_deletion::reserved_local_ids(db)?
            .into_iter()
            .filter(|id| !replacements.contains(id)),
    );
    ids.extend(
        native_profiles::unmaterialized(db)?
            .into_iter()
            .filter_map(|e| e.local)
            .map(|id| id.as_str().to_owned()),
    );
    ids.extend(
        crate::data::profile_creation::unmaterialized(db)?
            .into_iter()
            .map(|id| id.as_str().to_owned()),
    );
    ids.extend(created.iter().map(|id| id.as_str().to_owned()));
    ids.sort_by(|a, b| phi_core::text::source_order(a, b));
    if ids
        .windows(2)
        .any(|v| phi_core::text::content_equal(&v[0], &v[1]))
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(in crate::data) fn validate_incarnations(db: &Connection) -> Result<(), Error> {
    check_incarnations(db, None)
}
fn check_incarnations(db: &Connection, candidate: Option<&NativeRecord>) -> Result<(), Error> {
    let mut identities: Vec<_> = native_profiles::known_incarnations(db)?
        .into_iter()
        .map(|(effect, local, identity)| (identity, local.as_str().to_owned(), effect))
        .collect();
    identities.extend(
        crate::data::profile_creation::known_incarnations(db)?
            .into_iter()
            .map(|(effect, local, identity)| (identity, local.as_str().to_owned(), effect)),
    );
    let mut add = |r: &NativeRecord| {
        if let (Some(local), Some(identity)) = (&r.effect.local, r.effect.incarnation) {
            identities.push((identity, local.as_str().to_owned(), r.effect.effect));
        }
    };
    let mut q = db.prepare("SELECT operation_uuid FROM host_effects WHERE kind=3")?;
    for id in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let parent = read(
            db,
            OperationId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        let r = read_native(db, &parent)?;
        if candidate.is_none_or(|c| c.effect.effect != r.effect.effect) {
            add(&r);
        }
    }
    if let Some(r) = candidate {
        add(r);
    }
    identities.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| phi_core::text::source_order(&a.1, &b.1))
    });
    if identities.windows(2).any(|pair| {
        pair[0].0 == pair[1].0
            && phi_core::text::content_equal(&pair[0].1, &pair[1].1)
            && pair[0].2 != pair[1].2
    }) {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(in crate::data) struct IncarnationProof {
    pub profile: ProfileUuid,
    pub reservation_revision: i64,
    pub incarnation: [u8; 32],
}
pub(in crate::data) fn materialized_incarnation(
    db: &Connection,
    local: &str,
    guid: &str,
) -> Result<Option<IncarnationProof>, Error> {
    let mut found = None;
    let mut q=db.prepare("SELECT h.operation_uuid FROM host_effects h JOIN lifecycle_journals p ON p.operation_uuid=h.operation_uuid WHERE h.kind=3 AND p.kind=11 AND p.stage IN(3,4)")?;
    for id in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let parent = read(
            db,
            OperationId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        let Some(e) = parent
            .completed
            .as_ref()
            .filter(|e| e.local.as_str() == local && e.guid == guid)
        else {
            continue;
        };
        let r = read_native(db, &parent)?;
        if r.effect.stage != Stage::Created || r.effect.local.as_ref() != Some(&e.local) {
            return Err(Error::InvalidData);
        }
        let Some(incarnation) = r.effect.incarnation else {
            continue;
        };
        if found
            .replace(IncarnationProof {
                profile: r.effect.profile,
                reservation_revision: parent.revision,
                incarnation,
            })
            .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(found)
}
pub(super) fn matches_created(
    db: &Connection,
    parent: &Record,
    local: &LocalProfileId,
) -> Result<bool, Error> {
    let r = read_native(db, parent)?;
    Ok(r.effect.stage == Stage::Created && r.effect.local.as_ref() == Some(local))
}
pub(super) fn created_for_completion(
    db: &Connection,
    parent: &Record,
    receipts: &BTreeSet<EffectId>,
) -> Result<Effect, Error> {
    let r = read_native(db, parent)?;
    if r.effect.stage != Stage::Created || !receipts.contains(&r.effect.effect) {
        return Err(Error::RecoveryRequired);
    }
    Ok(r.effect)
}
pub(in crate::data::sync::profiles) fn pending(
    db: &Connection,
    receipts: &BTreeSet<EffectId>,
) -> Result<BTreeMap<ProfileUuid, LocalProfileId>, Error> {
    let mut pending = BTreeMap::new();
    for r in active_records(db)? {
        if r.active
            && r.effect.stage == Stage::Created
            && receipts.contains(&r.effect.effect)
            && pending
                .insert(r.effect.profile, r.effect.local.ok_or(Error::InvalidData)?)
                .is_some()
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(pending)
}
fn active_records(db: &Connection) -> Result<Vec<NativeRecord>, Error> {
    let mut q=db.prepare("SELECT h.operation_uuid FROM host_effects h JOIN lifecycle_journals p ON p.operation_uuid=h.operation_uuid WHERE h.kind=3 AND p.kind=11 AND p.stage=1 ORDER BY h.effect_uuid")?;
    let mut rows = q.query([])?;
    let mut records = Vec::new();
    let mut size = 0usize;
    while let Some(row) = rows.next()? {
        if records.len() == registry::MAX_PROFILES {
            return Err(Error::InvalidData);
        }
        let id = OperationId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        let record = read_native(db, &read(db, id)?.ok_or(Error::InvalidData)?)?;
        size = size
            .saturating_add(128)
            .saturating_add(record.effect.profile.as_bytes().len())
            .saturating_add(record.effect.name.as_ref().map_or(0, String::len))
            .saturating_add(
                record
                    .effect
                    .local
                    .as_ref()
                    .map_or(0, |id| id.as_str().len()),
            );
        if size > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        records.push(record);
    }
    Ok(records)
}
fn reserved_names(db: &Connection, exclude: EffectId) -> Result<Vec<String>, Error> {
    Ok(active_records(db)?
        .into_iter()
        .filter(|r| r.active && r.effect.effect != exclude && r.effect.stage != Stage::NotCreated)
        .filter_map(|r| r.effect.name)
        .collect())
}
impl Store<'_, '_> {
    /// Read-only recovery inventory. Execute only a separately issued Attempt;
    /// these records alone authorize neither creation nor key/mapping writes.
    pub fn profile_claim_creations(&self, token: MountToken) -> Result<Vec<Effect>, Error> {
        self.ready(token)?;
        Ok(active_records(&self.db)?
            .into_iter()
            .filter(|r| r.active)
            .map(|r| r.effect)
            .collect())
    }
    fn take_profile_claim_owner(
        &mut self,
        handle: &Handle,
        operation: OperationId,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<(Active, Record), Error> {
        // Key-child transactions advance the store revision. Revalidate the
        // exact claim facts instead of granting a blanket revision exemption.
        let active = self.take_profile_discovery_inner(handle, now, false)?;
        let parent = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if parent.public.phase != Phase::Reserved
            || active.reserved != Some(operation)
            || parent.registration != active.permit.registration()
            || parent.domain != active.permit.operation()
            || parent.security != self.token.security
            || parent.epoch != active.state.enrollment_epoch
            || active.inventory.as_ref() != Some(&parent.native)
        {
            return Err(Error::StaleSession);
        }
        let key = phi_core::sync::prepared::EntityKey {
            kind: projection::Kind::Profile,
            identity: parent.public.profile.as_bytes().to_vec(),
        };
        if !metadata::publication::confirmed(&self.db, &key)? {
            return Err(Error::StaleSession);
        }
        let current:bool=self.db.query_row("SELECT server_id=? AND server_version=? AND server_payload=? FROM entity_cursors WHERE kind=6 AND identity=?",params![parent.server_id,parent.server_version,parent.projection,parent.public.profile.as_bytes()],|r|r.get(0))?;
        if !current
            || self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?)",
                [parent.public.profile.as_bytes()],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::StaleSession);
        }
        if active.claim_locals.as_ref() != Some(&self.profile_locals(&parent.native)?)
            || active.claim_rows != Some(local_rows(&self.db)?)
        {
            return Err(Error::StaleSession);
        }
        if let policy::Target::Adopt { local, .. } = &parent.public.target
            && parent.binding.as_ref() != Some(&Binding::read(&self.db, local)?)
        {
            return Err(Error::StaleSession);
        }
        let payload = self.open_key_payload(
            self.token,
            parent.public.key_operation,
            active.permit.authorization(),
            private,
        )?;
        let selected = active
            .candidate
            .as_ref()
            .ok_or(Error::StaleSession)?
            .remote();
        if selected.id != parent.public.profile
            || selected.name.as_deref() != Some(payload.name())
            || selected.is_default != payload.is_default()
        {
            return Err(Error::StaleSession);
        }
        Ok((active, parent))
    }
    fn take_profile_native_nonce(
        &mut self,
        token: MountToken,
        effect: EffectId,
        nonce: &Arc<()>,
    ) -> Result<(), Error> {
        if token != self.token
            || self
                .sync_session
                .profiles
                .native_handles
                .get(&effect)
                .is_none_or(|n| !Arc::ptr_eq(n, nonce))
        {
            return Err(Error::StaleSession);
        }
        self.sync_session.profiles.native_handles.remove(&effect);
        self.ready(token)
    }
    pub fn inspect_profile_claim_native(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Effect, Error> {
        self.ready(token)?;
        Ok(read_native(
            &self.db,
            &read(&self.db, operation)?.ok_or(Error::InvalidData)?,
        )?
        .effect)
    }
    pub fn issue_profile_claim_names(
        &mut self,
        handle: &Handle,
        operation: OperationId,
        fallback: &str,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<NamesAttempt, Error> {
        self.a23_dispatch_guard()?;
        let (active, parent) = self.take_profile_claim_owner(handle, operation, private, now)?;
        let r = read_native(&self.db, &parent)?;
        if !matches!(r.effect.stage, Stage::Reserved | Stage::Prepared) {
            return Err(Error::OperationIdConflict);
        }
        let candidates =
            native_profiles::name_candidates(&parent.public.name, fallback, r.effect.effect)?;
        let reserved = reserved_names(&self.db, r.effect.effect)?;
        let nonce = Arc::new(());
        self.sync_session
            .profiles
            .native_handles
            .insert(r.effect.effect, nonce.clone());
        self.sync_session
            .profiles
            .native_names
            .remove(&r.effect.effect);
        self.sync_session.profiles.active = Some(active);
        Ok(NamesAttempt {
            handle: handle.clone(),
            operation,
            effect: r.effect.effect,
            nonce,
            candidates,
            reserved,
        })
    }
    pub fn finish_profile_claim_names(
        &mut self,
        attempt: NamesAttempt,
        names: native_profiles::Names,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Effect, Error> {
        self.take_profile_native_nonce(attempt.handle.mount, attempt.effect, &attempt.nonce)?;
        let (mut active, parent) =
            self.take_profile_claim_owner(&attempt.handle, attempt.operation, private, now)?;
        if self.account_natives(&names.native)? != parent.native
            || attempt.reserved != reserved_names(&self.db, attempt.effect)?
        {
            return Err(Error::StaleSession);
        }
        let mut r = read_native(&self.db, &parent)?;
        let name = native_profiles::select_name(&attempt.candidates, &names.unavailable)?;
        if r.effect.stage == Stage::Prepared {
            if r.effect.name.as_ref() != Some(&name) {
                return Err(Error::Busy);
            }
        } else if r.effect.stage == Stage::Reserved {
            r.effect.name = Some(name);
            r.effect.stage = Stage::Prepared;
            r.mount = self.token.generation;
            self.commit_lifecycle(|db| r.write(db, &parent))?;
        } else {
            return Err(Error::OperationIdConflict);
        }
        self.sync_session
            .profiles
            .native_names
            .insert(r.effect.effect);
        active.revision = header(&self.db)?.0;
        self.sync_session.profiles.active = Some(active);
        Ok(r.effect)
    }
    pub fn issue_profile_claim_create(
        &mut self,
        handle: &Handle,
        operation: OperationId,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        let (mut active, parent) =
            self.take_profile_claim_owner(handle, operation, private, now)?;
        let mut r = read_native(&self.db, &parent)?;
        if r.effect.stage != Stage::Prepared
            || !self
                .sync_session
                .profiles
                .native_names
                .remove(&r.effect.effect)
        {
            return Err(Error::RecoveryRequired);
        }
        r.effect.stage = Stage::Unknown;
        r.mount = self.token.generation;
        self.commit_lifecycle(|db| r.write(db, &parent))?;
        let nonce = Arc::new(());
        self.sync_session
            .profiles
            .native_handles
            .insert(r.effect.effect, nonce.clone());
        active.revision = header(&self.db)?.0;
        let authorization = Some(active.permit.authorization().clone());
        self.sync_session.profiles.active = Some(active);
        Ok(Attempt {
            mount: self.token,
            nonce,
            request: r.effect,
            authorization,
        })
    }
    pub fn lookup_profile_claim_create(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let parent = read(&self.db, operation)?.ok_or(Error::InvalidData)?;
        let r = read_native(&self.db, &parent)?;
        if !matches!(
            r.effect.stage,
            Stage::Unknown | Stage::Created | Stage::Gone
        ) {
            return Err(Error::InvalidData);
        }
        let nonce = Arc::new(());
        self.sync_session
            .profiles
            .native_handles
            .insert(r.effect.effect, nonce.clone());
        self.sync_session
            .profiles
            .native_receipts
            .remove(&r.effect.effect);
        Ok(Attempt {
            mount: token,
            nonce,
            request: r.effect,
            authorization: None,
        })
    }
    pub fn finish_profile_claim_create(
        &mut self,
        attempt: Attempt,
        outcome: Outcome,
    ) -> Result<Effect, Error> {
        self.take_profile_native_nonce(attempt.mount, attempt.request.effect, &attempt.nonce)?;
        if let Some(auth) = &attempt.authorization {
            self.key_authorization_context(attempt.mount, auth)?;
        }
        let parent = read(&self.db, attempt.request.operation)?.ok_or(Error::InvalidData)?;
        let mut r = read_native(&self.db, &parent)?;
        if r.effect != attempt.request {
            return Err(Error::StaleSession);
        }
        let (stage, local, incarnation) = match outcome {
            Outcome::CreatedIncarnation { local, incarnation } => {
                (Stage::Created, Some(local), Some(incarnation))
            }
            Outcome::Gone(local) => return self.complete_runtime_native_gone(parent, r, local),
            Outcome::Unresolved => return Ok(r.effect),
            Outcome::NotCreated => (Stage::NotCreated, None, None),
            Outcome::Created(local) => (Stage::Created, Some(local), None),
        };
        if r.effect.stage == Stage::Created {
            if stage != Stage::Created
                || local != r.effect.local
                || incarnation != r.effect.incarnation
            {
                return Err(Error::InvalidData);
            }
            self.sync_session
                .profiles
                .native_receipts
                .insert(r.effect.effect);
            return Ok(r.effect);
        }
        if r.effect.stage != Stage::Unknown {
            return Err(Error::InvalidData);
        }
        r.effect.stage = stage;
        r.effect.local = local;
        r.effect.incarnation = incarnation;
        if let Some(local) = &r.effect.local {
            if local.as_str() == "Default"
                || parent
                    .native
                    .iter()
                    .any(|n| phi_core::text::content_equal(n.id.as_str(), local.as_str()))
            {
                return Err(Error::InvalidData);
            }
            let mut created = active_records(&self.db)?
                .into_iter()
                .filter_map(|r| r.effect.local)
                .collect::<Vec<_>>();
            created.push(local.clone());
            validate_created_with_candidate(&self.db, &created, Some(&r))?;
        }
        self.commit_lifecycle(|db| r.write(db, &parent))?;
        if stage == Stage::Created {
            self.sync_session
                .profiles
                .native_receipts
                .insert(r.effect.effect);
        }
        Ok(r.effect)
    }
}

/// Whether a creation of a claim was dispatched and has no answer: the native
/// Profile that it made, if any, is not known yet (`data_profile_reconcile.rs`).
pub(in crate::data) fn dispatch_unresolved(db: &Connection) -> Result<bool, Error> {
    Ok(active_records(db)?
        .iter()
        .any(|r| r.effect.stage == Stage::Unknown))
}
pub(in crate::data) fn unmaterialized_locals(
    db: &Connection,
) -> Result<Vec<LocalProfileId>, Error> {
    Ok(active_records(db)?
        .into_iter()
        .filter(|r| r.effect.stage == Stage::Created)
        .filter_map(|r| r.effect.local)
        .collect())
}
