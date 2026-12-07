//! Durable native Profile rename effects. A dispatched effect is never renamed
//! again by retry; an exact host receipt or terminal no-effect fence resolves it.
use super::*;
use phi_core::ids::ProfileUuid;
use std::{collections::BTreeMap, sync::Arc};

const MAGIC: &[u8] = b"phi-sync-profile-name-v1\0";
const CONVERGENCE_MAGIC: &[u8] = b"phi-sync-profile-name-v2\0";
const RECLAIM_MAGIC: &[u8] = b"phi-sync-profile-name-v3\0";
#[path = "data_sync_profile_convergence.rs"]
mod convergence;
#[path = "data_sync_profile_reclaim.rs"]
pub mod reclaim;
pub use convergence::Preparation as ConvergencePreparation;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Remote,
    Convergence,
    Reclaim,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub store: StoreId,
    pub operation: OperationId,
    pub profile: ProfileUuid,
    pub local: LocalProfileId,
    pub name: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Stage {
    Prepared = 1,
    Unknown = 2,
    Applied = 3,
    Refused = 4,
}
#[derive(Clone, Debug)]
pub struct Effect {
    pub request: Request,
    pub purpose: Purpose,
    pub stage: Stage,
    pub actual_name: Option<String>,
}
pub enum Outcome {
    /// Exact persisted (store, operation, local) native receipt, with a current
    /// observation of that same native Profile. A historic name is not proof.
    Applied {
        local: LocalProfileId,
        name: String,
    },
    /// A durable terminal fence proving this effect did not and cannot run.
    Refused,
    Unresolved,
}
/// The renames of native Profiles that wait for the host. Durable state, not
/// permission to rename: `lookup_sync_profile_name` and
/// `prepare_sync_profile_name` admit each item.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PendingNames {
    /// Renames of this enrollment whose dispatch has no answer, in the order
    /// of their operations. The host is asked what each of them did.
    pub unanswered: Vec<OperationId>,
    /// Profiles of this device whose account name a pull left for the host,
    /// in the order of their identities, without those whose rename has no
    /// answer and without those that the account deleted.
    pub profiles: Vec<ProfileUuid>,
}
#[derive(Debug)]
pub struct Attempt {
    mount: MountToken,
    nonce: Arc<()>,
    handle: Option<super::super::Handle>,
    request: Request,
}
impl Attempt {
    pub fn mount_token(&self) -> MountToken {
        self.mount
    }
    pub fn request(&self) -> &Request {
        &self.request
    }
    pub fn is_lookup(&self) -> bool {
        self.handle.is_none()
    }
}
#[derive(Default)]
pub(in crate::data::sync) struct Session {
    nonces: BTreeMap<OperationId, Arc<()>>,
    reclaim: reclaim::Session,
}
impl Session {
    pub(in crate::data::sync) fn retire(&mut self) {
        self.nonces.clear();
        self.reclaim.retire();
    }
}

#[derive(Debug)]
struct Record {
    effect: Effect,
    mount: i64,
    security: i64,
    epoch: i64,
    mapping: i64,
    revision: i64,
    version: i64,
    projection: Vec<u8>,
    before: Option<Vec<u8>>,
}
fn key(request: &Request) -> EntityKey {
    EntityKey {
        kind: projection::Kind::Profile,
        identity: request.profile.as_bytes().to_vec(),
    }
}
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let out = bytes
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *bytes = &bytes[N..];
    Ok(out)
}
fn bytes(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
    let result = input.get(..len).ok_or(Error::InvalidData)?.to_vec();
    *input = &input[len..];
    Ok(result)
}
fn string(input: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes(input)?).map_err(|_| Error::InvalidData)
}
impl Record {
    fn magic(&self) -> &'static [u8] {
        match self.effect.purpose {
            Purpose::Remote => MAGIC,
            Purpose::Convergence => CONVERGENCE_MAGIC,
            Purpose::Reclaim => RECLAIM_MAGIC,
        }
    }
    fn body(&self) -> Vec<u8> {
        let mut out = self.magic().to_vec();
        out.extend_from_slice(self.effect.request.store.as_bytes());
        put_bytes(&mut out, self.effect.request.local.as_str().as_bytes());
        put_bytes(&mut out, &self.projection);
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.version.to_be_bytes());
        if let Some(before) = &self.before {
            put_bytes(&mut out, before);
        }
        out
    }
    fn response(&self) -> Option<Vec<u8>> {
        match self.effect.stage {
            Stage::Applied => {
                let mut b = vec![1];
                put_bytes(&mut b, self.effect.actual_name.as_ref()?.as_bytes());
                Some(b)
            }
            Stage::Refused => Some(vec![0]),
            _ => None,
        }
    }
    fn digest(&self, body: &[u8], response: Option<&[u8]>) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.magic());
        h.update(self.effect.request.operation.as_bytes());
        for n in [
            self.mount,
            self.security,
            self.epoch,
            self.mapping,
            self.effect.stage as i64,
        ] {
            h.update(n.to_be_bytes());
        }
        for b in [
            self.effect.request.profile.as_bytes(),
            body,
            response.unwrap_or_default(),
        ] {
            h.update((b.len() as u64).to_be_bytes());
            h.update(b);
        }
        h.finalize().into()
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        let mut body = self.body();
        let response = self.response();
        let digest = self.digest(&body, response.as_deref());
        body.extend_from_slice(&digest);
        if body.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let operation = self.effect.request.operation.as_bytes().as_slice();
        db.execute("INSERT INTO host_effects(effect_uuid,operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,stage,request,reconciliation_policy,attempt_count,response) VALUES(?,?,2,?,?,?,?,?,?,?,?,1,?,?) ON CONFLICT(effect_uuid) DO UPDATE SET stage=excluded.stage,request=excluded.request,attempt_count=excluded.attempt_count,response=excluded.response",params![operation,operation,match self.effect.purpose {Purpose::Remote=>1,Purpose::Convergence=>2,Purpose::Reclaim=>3},self.effect.request.profile.as_bytes(),self.mount,self.security,self.epoch,self.mapping,self.effect.stage as i64,body,i64::from(self.effect.stage!=Stage::Prepared),response])?;
        Ok(())
    }
}
fn read_record(db: &Connection, operation: OperationId) -> Result<Option<Record>, Error> {
    let mut q=db.prepare("SELECT operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,mapping_revision,scope_generation,stage,request,reconciliation_policy,attempt_count,response FROM host_effects WHERE effect_uuid=?")?;
    let mut rows = q.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, Vec<u8>>(0)? != operation.as_bytes()
        || row.get::<_, i64>(1)? != 2
        || !matches!(row.get::<_, i64>(2)?, 1..=3)
        || row.get::<_, Option<i64>>(8)?.is_some()
        || row.get::<_, i64>(11)? != 1
    {
        return Err(Error::InvalidData);
    }
    let stage = match row.get::<_, i64>(9)? {
        1 => Stage::Prepared,
        2 => Stage::Unknown,
        3 => Stage::Applied,
        4 => Stage::Refused,
        _ => return Err(Error::InvalidData),
    };
    let raw: Vec<u8> = row.get(10)?;
    if raw.len() < 32 || raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let (body, digest) = raw.split_at(raw.len() - 32);
    let format: i64 = row.get(2)?;
    let mut input = body
        .strip_prefix(match format {
            1 => MAGIC,
            2 => CONVERGENCE_MAGIC,
            _ => RECLAIM_MAGIC,
        })
        .ok_or(Error::UnsupportedState)?;
    let store = StoreId::from_bytes(take(&mut input)?);
    if db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get::<_, Vec<u8>>(0),
    )? != store.as_bytes()
    {
        return Err(Error::InvalidData);
    }
    let local = LocalProfileId::new(string(&mut input)?).map_err(|_| Error::InvalidData)?;
    let projection = bytes(&mut input)?;
    let revision = i64::from_be_bytes(take(&mut input)?);
    let version = i64::from_be_bytes(take(&mut input)?);
    let before = if format == 2 {
        Some(bytes(&mut input)?)
    } else {
        None
    };
    let profile =
        ProfileUuid::from_utf8(&row.get::<_, Vec<u8>>(3)?).map_err(|_| Error::InvalidData)?;
    let entity = super::entity(
        &projection,
        &EntityKey {
            kind: projection::Kind::Profile,
            identity: profile.as_bytes().to_vec(),
        },
    )?;
    let Some(EntityKind::Profile(p)) = entity.kind else {
        return Err(Error::InvalidData);
    };
    let name = wire::value(&p.name).str().to_owned();
    let response: Option<Vec<u8>> = row.get(13)?;
    if response
        .as_ref()
        .is_some_and(|b| b.len() > wire::MAX_MESSAGE_BYTES / 4 + 9)
    {
        return Err(Error::InvalidData);
    }
    let actual_name = match (stage, response.as_deref()) {
        (Stage::Prepared | Stage::Unknown, None) | (Stage::Refused, Some([0])) => None,
        (Stage::Applied, Some(b)) => {
            let mut b = b.strip_prefix(&[1]).ok_or(Error::InvalidData)?;
            let name = string(&mut b)?;
            if !b.is_empty() || name.is_empty() {
                return Err(Error::InvalidData);
            }
            Some(name)
        }
        _ => return Err(Error::InvalidData),
    };
    let record = Record {
        effect: Effect {
            purpose: match format {
                1 => Purpose::Remote,
                2 => Purpose::Convergence,
                _ => Purpose::Reclaim,
            },
            request: Request {
                store,
                operation,
                profile,
                local,
                name,
            },
            stage,
            actual_name,
        },
        mount: row.get(4)?,
        security: row.get(5)?,
        epoch: row.get(6)?,
        mapping: row.get(7)?,
        revision,
        version,
        projection,
        before,
    };
    if !input.is_empty()
        || record.effect.request.name.is_empty()
        || record.mount < 0
        || record.security < 0
        || record.epoch < 1
        || record.mapping < 0
        || record.mapping > header(db)?.0
        || revision < 0
        || revision > header(db)?.0
        || version <= 0
        || row.get::<_, i64>(12)? != i64::from(stage != Stage::Prepared)
        || digest != record.digest(body, response.as_deref())
    {
        return Err(Error::InvalidData);
    }
    convergence::validate_record(&record)?;
    Ok(Some(record))
}
pub(in crate::data::sync) fn validate(db: &Connection) -> Result<i64, Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE kind NOT IN (1,2,3,4,5,6,7,8))",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::UnsupportedState);
    }
    let mut high = 0;
    let mut pending = std::collections::BTreeSet::new();
    let mut q = db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=2")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let operation = OperationId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        let r = read_record(db, operation)?.ok_or(Error::InvalidData)?;
        let state = read_state(db)?.ok_or(Error::InvalidData)?;
        if state.enrollment_token.is_none()
            || state.enrollment_epoch != r.epoch
            || (r.effect.stage == Stage::Unknown && !pending.insert(r.effect.request.local.clone()))
            || (r.effect.stage == Stage::Unknown
                && crate::data::profile_rename::unknown(db, r.effect.request.local.as_str())?)
        {
            return Err(Error::InvalidData);
        }
        high = high.max(
            projection::logical_max(&super::entity(&r.projection, &key(&r.effect.request))?)
                .unwrap_or(0),
        );
    }
    Ok(high)
}
pub(in crate::data) fn validate_security(db: &Connection, security: i64) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE kind=2 AND security_generation>?)",
        [security],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(in crate::data) fn unknown_for_local(
    db: &Connection,
    local: &LocalProfileId,
) -> Result<bool, Error> {
    if crate::data::profile_rename::unknown(db, local.as_str())? {
        return Ok(true);
    }
    unknown_account_for_local(db, local)
}
pub(in crate::data) fn unknown_account_for_local(
    db: &Connection,
    local: &LocalProfileId,
) -> Result<bool, Error> {
    let mut query = db.prepare("SELECT effect_uuid FROM host_effects WHERE kind=2 AND stage=2")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let operation = OperationId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        let r = read_record(db, operation)?.ok_or(Error::InvalidData)?;
        if r.effect.request.local == *local {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(in crate::data::sync) fn retire(db: &Connection) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM host_effects WHERE kind IN (2,7) AND stage=2)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::CleanupPendingNativeEffects);
    }
    db.execute("DELETE FROM host_effects WHERE kind=2", [])?;
    Ok(())
}
fn current(db: &Connection, r: &Record) -> Result<bool, Error> {
    let k = key(&r.effect.request);
    let Some(c) = super::read(db, &k)? else {
        return Ok(false);
    };
    let mapping: Option<i64> = db
        .query_row(
            "SELECT mapping_revision FROM profile_mappings WHERE local_id=? AND global_uuid=?",
            params![
                r.effect.request.local.as_str(),
                r.effect.request.profile.as_bytes()
            ],
            |r| r.get(0),
        )
        .optional()?;
    Ok(c.local.as_deref() == Some(r.effect.request.local.as_str())
        && match r.effect.purpose {
            Purpose::Remote=>c.pending.as_deref() == Some(r.projection.as_slice()),
            Purpose::Convergence=>convergence::current(db,r,&c)?,
            Purpose::Reclaim=>reclaim::current(db,r,&c)?,
        }
        && c.version == r.version
        && mapping == Some(r.mapping)
        && db.query_row("SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0 AND revision=?)",params![r.effect.request.local.as_str(),r.revision],|r|r.get::<_,bool>(0))?
        && !db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND disposition IN (0,8)) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?)",params![k.tag().map_err(|_|Error::InvalidData)?,k.tag().map_err(|_|Error::InvalidData)?],|r|r.get::<_,bool>(0))?)
}
impl Store<'_, '_> {
    pub fn sync_profile_name_effect(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Effect>, Error> {
        self.ready(token)?;
        Ok(read_record(&self.db, operation)?.map(|r| r.effect))
    }
    /// The renames that wait for the host. It reads durable state only and
    /// grants nothing.
    pub fn pending_sync_profile_names(&self, token: MountToken) -> Result<PendingNames, Error> {
        self.ready(token)?;
        let mut pending = PendingNames::default();
        let mut waiting = std::collections::BTreeSet::new();
        let mut q = self.db.prepare(
            "SELECT effect_uuid FROM host_effects WHERE kind=2 AND stage=2 ORDER BY effect_uuid",
        )?;
        let ids = q
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for id in ids {
            let operation = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
            let r = read_record(&self.db, operation)?.ok_or(Error::InvalidData)?;
            waiting.insert(r.effect.request.profile.as_bytes().to_vec());
            pending.unanswered.push(operation);
        }
        let mut q = self.db.prepare(
            "SELECT c.identity FROM entity_cursors c JOIN profiles p ON p.local_id=c.local_claim WHERE c.kind=6 AND c.pending_inbound IS NOT NULL AND c.local_claim IS NOT NULL AND c.pending_tombstone=0 AND p.availability=0 ORDER BY c.identity",
        )?;
        for identity in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            let identity = identity?;
            if !waiting.contains(&identity) {
                pending
                    .profiles
                    .push(ProfileUuid::from_utf8(&identity).map_err(|_| Error::InvalidData)?);
            }
        }
        Ok(pending)
    }
    pub fn prepare_sync_profile_name(
        &mut self,
        token: MountToken,
        handle: &super::super::Handle,
        operation: OperationId,
        profile: ProfileUuid,
    ) -> Result<Effect, Error> {
        self.round_step(|store| {
            store.prepare_sync_profile_name_step(token, handle, operation, profile)
        })
    }
    fn prepare_sync_profile_name_step(
        &mut self,
        token: MountToken,
        handle: &super::super::Handle,
        operation: OperationId,
        profile: ProfileUuid,
    ) -> Result<Effect, Error> {
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let active = self.take_sync(handle)?;
        super::super::publish::gate(&self.db, &active)?;
        if active.recovery_only {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        }
        if let Some(old) = read_record(&self.db, operation)? {
            if old.effect.request.profile != profile || old.effect.purpose != Purpose::Remote {
                return Err(Error::OperationIdConflict);
            }
            self.sync_session.active = Some(active);
            return Ok(old.effect);
        }
        if enrollment::contains(&self.db, operation)?
            || read_receipt(&self.db, operation)?.is_some()
            || self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE request_uuid=?)",
                [operation.as_bytes().as_slice()],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::OperationIdConflict);
        }
        let k = EntityKey {
            kind: projection::Kind::Profile,
            identity: profile.as_bytes().to_vec(),
        };
        let c = super::read(&self.db, &k)?.ok_or(Error::InvalidData)?;
        let projection = c.pending.ok_or(Error::InvalidData)?;
        let local = LocalProfileId::new(c.local.ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        if self.db.query_row("SELECT EXISTS(SELECT 1 FROM host_effects WHERE kind=2 AND target_identity=? AND stage=2)",[profile.as_bytes()],|r|r.get::<_,bool>(0))? {return Err(Error::Busy);}
        let Some(EntityKind::Profile(p)) = super::entity(&projection, &k)?.kind else {
            return Err(Error::InvalidData);
        };
        let name = wire::value(&p.name).str().to_owned();
        if name.is_empty() {
            return Err(Error::InvalidData);
        }
        let (mapping,revision):(i64,i64)=self.db.query_row("SELECT m.mapping_revision,p.revision FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.local_id=? AND m.global_uuid=? AND p.availability=0",params![local.as_str(),profile.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let r = Record {
            effect: Effect {
                purpose: Purpose::Remote,
                request: Request {
                    store: token.store,
                    operation,
                    profile,
                    local,
                    name,
                },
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
        };
        #[cfg(test)]
        let failure = self.failure;
        // The record of the rename.
        self.commit_lifecycle_as(
            read::Families::NONE,
            |db| {
                r.write(db)?;
                #[cfg(test)]
                tests::fail(failure, tests::Failure::SyncNative(0))?;
                validate(db)?;
                Ok(())
            },
            |_| Ok(()),
        )?;
        self.sync_session.active = Some(active);
        Ok(r.effect)
    }
    pub fn issue_sync_profile_name(
        &mut self,
        token: MountToken,
        handle: &super::super::Handle,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| store.issue_sync_profile_name_step(token, handle, operation))
    }
    fn issue_sync_profile_name_step(
        &mut self,
        token: MountToken,
        handle: &super::super::Handle,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(handle)?;
        super::super::publish::gate(&self.db, &active)?;
        if active.recovery_only {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        }
        let mut r = read_record(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if active
            .profile_names_attempted
            .contains(r.effect.request.profile.as_bytes())
        {
            return Err(Error::Busy);
        }
        if unknown_for_local(&self.db, &r.effect.request.local)? {
            return Err(Error::Busy);
        }
        if r.effect.stage != Stage::Prepared
            || r.security != token.security
            || r.epoch != active.state.enrollment_epoch
            || !current(&self.db, &r)?
            || (r.before.is_some()
                && !convergence::observed(&active, &self.db, &r.effect.request.local)?)
        {
            return Err(Error::StaleSession);
        }
        if r.effect.purpose == Purpose::Reclaim {
            reclaim::consume_permission(
                &mut self.sync_session.profile_names.reclaim,
                &active,
                &self.db,
                operation,
            )?;
        }
        r.effect.stage = Stage::Unknown;
        #[cfg(test)]
        let failure = self.failure;
        // The record of the rename.
        self.commit_lifecycle_as(
            read::Families::NONE,
            |db| {
                r.write(db)?;
                #[cfg(test)]
                tests::fail(failure, tests::Failure::SyncNative(0))?;
                validate(db)?;
                Ok(())
            },
            |_| Ok(()),
        )?;
        let nonce = Arc::new(());
        self.sync_session
            .profile_names
            .nonces
            .insert(operation, nonce.clone());
        active
            .profile_names_attempted
            .insert(r.effect.request.profile.as_bytes().to_vec());
        self.sync_session.active = Some(active);
        Ok(Attempt {
            mount: token,
            nonce,
            handle: Some(handle.clone()),
            request: r.effect.request,
        })
    }
    pub fn lookup_sync_profile_name(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| store.lookup_sync_profile_name_step(token, operation))
    }
    fn lookup_sync_profile_name_step(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Attempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let r = read_record(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if r.effect.stage != Stage::Unknown {
            return Err(Error::InvalidData);
        }
        let nonce = Arc::new(());
        self.sync_session
            .profile_names
            .nonces
            .insert(operation, nonce.clone());
        Ok(Attempt {
            mount: token,
            nonce,
            handle: None,
            request: r.effect.request,
        })
    }
    pub fn finish_sync_profile_name(
        &mut self,
        attempt: Attempt,
        outcome: Outcome,
    ) -> Result<Effect, Error> {
        self.round_step(|store| store.finish_sync_profile_name_step(attempt, outcome))
    }
    fn finish_sync_profile_name_step(
        &mut self,
        attempt: Attempt,
        outcome: Outcome,
    ) -> Result<Effect, Error> {
        let operation = attempt.request.operation;
        if attempt.mount != self.token
            || self
                .sync_session
                .profile_names
                .nonces
                .get(&operation)
                .is_none_or(|n| !Arc::ptr_eq(n, &attempt.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.sync_session.profile_names.nonces.remove(&operation);
        self.ready(attempt.mount)?;
        let active = attempt
            .handle
            .as_ref()
            .map(|h| self.take_sync(h))
            .transpose()?;
        let mut r = read_record(&self.db, operation)?.ok_or(Error::InvalidData)?;
        if r.effect.stage != Stage::Unknown || r.effect.request != attempt.request {
            return Err(Error::StaleSession);
        }
        match outcome {
            Outcome::Unresolved => {}
            Outcome::Refused => r.effect.stage = Stage::Refused,
            Outcome::Applied { local, name } => {
                if local != r.effect.request.local
                    || name.is_empty()
                    || name.len() > wire::MAX_MESSAGE_BYTES / 4
                {
                    return Err(Error::InvalidData);
                }
                r.effect.stage = Stage::Applied;
                r.effect.actual_name = Some(name);
            }
        }
        if r.effect.stage != Stage::Unknown {
            let revision = header(&self.db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
            #[cfg(test)]
            let failure = self.failure;
            // A rename that ran changes the Profile's name.
            self.commit_lifecycle_as(
                read::Families::of(&[read::Family::Profiles]),
                |db|{
                if let Some(actual)=&r.effect.actual_name {
                    let k=key(&r.effect.request);
                    let mapped=super::local(db,&k)?.is_some_and(|(id,_)|id==r.effect.request.local.as_str());
                    if mapped && db.execute("UPDATE profiles SET display_name=?,revision=? WHERE local_id=? AND revision=?",params![actual,revision,r.effect.request.local.as_str(),r.revision])?==1 {
                        #[cfg(test)] tests::fail(failure,tests::Failure::SyncNative(1))?;
                        let mut c=super::read(db,&k)?.ok_or(Error::InvalidData)?;
                        if super::tombstones::blocked(db,&k)? {
                            // Persist the exact physical rename receipt while
                            // the tombstone owner keeps application suspended.
                            c.pending=None;c.local_name=Some(actual.clone());
                        } else if r.effect.purpose==Purpose::Reclaim {
                            reclaim::land(&r, &mut c, actual)?;
                        } else if r.before.is_some() {
                            convergence::land(&r, &mut c, actual)?;
                        } else if let Some(pending)=&c.pending {
                            let Some(EntityKind::Profile(p))=super::entity(pending,&k)?.kind else {return Err(Error::InvalidData);};
                            if phi_core::text::content_equal(wire::value(&p.name).str(),&r.effect.request.name) {
                                c.reconciled=c.pending.take();c.local_name=Some(actual.clone());
                            }
                        } else if let Some(reconciled)=&c.reconciled {
                            let Some(EntityKind::Profile(p))=super::entity(reconciled,&k)?.kind else {return Err(Error::InvalidData);};
                            let desired=wire::value(&p.name).str();
                            if desired.is_empty() || phi_core::text::content_equal(desired,&r.effect.request.name) {
                                c.local_name=Some(actual.clone());
                            } else {
                                // A later page may have appeared already satisfied
                                // before this old native effect actually ran. Keep
                                // that newer target as corrective work after recording
                                // the exact observed native result.
                                c.pending=c.reconciled.clone();
                            }
                        }
                        if c.pending.is_none() && let Some(bytes)=&c.reconciled {
                            crate::data::profile_content::landed(db,r.effect.request.local.as_str(),&super::entity(bytes,&k)?,actual,revision)?;
                        } else {
                            crate::data::profile_content::observe_native(db,r.effect.request.local.as_str(),actual,revision)?;
                        }
                        super::put(db,&k,&c)?;
                        #[cfg(test)] tests::fail(failure,tests::Failure::SyncNative(2))?;
                    }
                }
                r.write(db)?;
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncNative(3))?;
                super::validate(db)?;validate(db)?;Ok(())
            },
                |_| Ok(()),
            )?;
        }
        if let Some(active) = active {
            self.sync_session.active = Some(active);
        }
        Ok(r.effect)
    }
}
