//! Durable runtime claim reservations. Inspection cannot dispatch a native
//! effect, open keys, replace an existing mapping or complete enrollment.
use super::*;
use phi_core::ids::{
    EffectId, generate_runtime_profile_effect, generate_runtime_profile_key_operation,
};

const MAGIC: &[u8] = b"phi-runtime-profile-claim-v1\0";
const KIND: i64 = 11;
#[path = "data_sync_profile_completion.rs"]
pub mod completion;
#[path = "data_sync_profile_create.rs"]
pub mod native;
#[path = "data_sync_profile_retention.rs"]
pub mod retention;
#[path = "data_sync_profile_claim_stop.rs"]
mod stop;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    Reserved = 1,
    Stopped = 2,
    Completed = 3,
    RetainedLocal = 4,
    NativeGone = 5,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub operation: OperationId,
    pub profile: ProfileUuid,
    pub name: String,
    pub target: policy::Target,
    pub key_operation: OperationId,
    pub native_effect: Option<EffectId>,
    pub phase: Phase,
}
struct Record {
    public: Operation,
    store: StoreId,
    registration: OperationId,
    domain: OperationId,
    security: i64,
    epoch: i64,
    revision: i64,
    birthday: String,
    server_id: String,
    server_version: i64,
    projection: Vec<u8>,
    native: Vec<pairing_review::NativeProfile>,
    binding: Option<Binding>,
    completed: Option<completion::Evidence>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Binding {
    pub(super) guid: String,
    pub(super) name: Option<String>,
    pub(super) sync: Option<Vec<u8>>,
    pub(super) revision: i64,
    pub(super) mapping: Option<(ProfileUuid, i64, i64)>,
}
impl Binding {
    pub(super) fn read(db: &Connection, local: &LocalProfileId) -> Result<Self, Error> {
        let mut query = db.prepare(
            "SELECT p.guid,p.display_name,p.sync_uuid,p.revision,m.global_uuid,m.mapping_revision,m.provenance FROM profiles p LEFT JOIN profile_mappings m ON m.local_id=p.local_id WHERE p.local_id=? AND p.availability=0",
        )?;
        let mut rows = query.query([local.as_str()])?;
        let row = rows.next()?.ok_or(Error::InvalidData)?;
        let mapping = match (
            row.get::<_, Option<Vec<u8>>>(4)?,
            row.get::<_, Option<i64>>(5)?,
            row.get::<_, Option<i64>>(6)?,
        ) {
            (None, None, None) => None,
            (Some(remote), Some(revision), Some(provenance)) => Some((
                ProfileUuid::from_utf8(&remote).map_err(|_| Error::InvalidData)?,
                revision,
                provenance,
            )),
            _ => return Err(Error::InvalidData),
        };
        Ok(Self {
            guid: row.get(0)?,
            name: row.get(1)?,
            sync: row.get(2)?,
            revision: row.get(3)?,
            mapping,
        })
    }
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        put(out, self.guid.as_bytes());
        for value in [
            self.name.as_ref().map(|s| s.as_bytes()),
            self.sync.as_deref(),
        ] {
            out.push(u8::from(value.is_some()));
            if let Some(value) = value {
                put(out, value)
            }
        }
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.push(u8::from(self.mapping.is_some()));
        if let Some((remote, revision, provenance)) = &self.mapping {
            put(out, remote.as_bytes());
            out.extend_from_slice(&revision.to_be_bytes());
            out.extend_from_slice(&provenance.to_be_bytes());
        }
    }
    pub(super) fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        let guid = string(input)?;
        let name = optional(input)?
            .map(String::from_utf8)
            .transpose()
            .map_err(|_| Error::InvalidData)?;
        let sync = optional(input)?;
        let revision = i64::from_be_bytes(take(input)?);
        let mapping = match take::<1>(input)?[0] {
            0 => None,
            1 => Some((
                ProfileUuid::from_utf8(&bytes(input)?).map_err(|_| Error::InvalidData)?,
                i64::from_be_bytes(take(input)?),
                i64::from_be_bytes(take(input)?),
            )),
            _ => return Err(Error::InvalidData),
        };
        Ok(Self {
            guid,
            name,
            sync,
            revision,
            mapping,
        })
    }
}
fn optional(input: &mut &[u8]) -> Result<Option<Vec<u8>>, Error> {
    match take::<1>(input)?[0] {
        0 => Ok(None),
        1 => Ok(Some(bytes(input)?)),
        _ => Err(Error::InvalidData),
    }
}
// Every sanctioned Profile/mapping mutation receives the next store revision.
// Counts also detect removal of a row that did not carry the maximum revision.
pub(in crate::data::sync) fn local_rows(db: &Connection) -> Result<[(i64, i64); 2], Error> {
    Ok([
        db.query_row(
            "SELECT COALESCE(MAX(revision),0),count(*) FROM profiles",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?,
        db.query_row(
            "SELECT COALESCE(MAX(mapping_revision),0),count(*) FROM profile_mappings",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?,
    ])
}
fn current_cursor(db: &Connection, remote: &ProfileUuid) -> Result<CursorProof, Error> {
    db.query_row("SELECT server_id,server_version,server_payload FROM entity_cursors WHERE kind=6 AND identity=?",[remote.as_bytes()],|r|Ok(CursorProof{server_id:r.get(0)?,server_version:r.get(1)?,projection:r.get(2)?})).map_err(Into::into)
}
fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let value = input
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *input = &input[N..];
    Ok(value)
}
fn bytes(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(u64::from_be_bytes(take(input)?)).map_err(|_| Error::InvalidData)?;
    let value = input.get(..len).ok_or(Error::InvalidData)?.to_vec();
    *input = &input[len..];
    Ok(value)
}
fn string(input: &mut &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes(input)?).map_err(|_| Error::InvalidData)
}
impl Record {
    fn body(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(self.store.as_bytes());
        out.extend_from_slice(self.registration.as_bytes());
        out.extend_from_slice(self.domain.as_bytes());
        put(&mut out, self.public.name.as_bytes());
        put(&mut out, self.birthday.as_bytes());
        put(&mut out, self.server_id.as_bytes());
        out.extend_from_slice(&self.server_version.to_be_bytes());
        put(&mut out, &self.projection);
        match &self.public.target {
            policy::Target::Create => out.push(0),
            policy::Target::Adopt { local, is_default } => {
                out.push(1);
                put(&mut out, local.as_str().as_bytes());
                out.push(u8::from(*is_default));
            }
            // No runtime created receipt is admitted by the preceding component.
            policy::Target::ReuseCreated(_) => unreachable!("validated reservation target"),
        }
        out.push(u8::from(self.binding.is_some()));
        if let Some(binding) = &self.binding {
            binding.encode(&mut out)
        }
        out.extend_from_slice(&(self.native.len() as u64).to_be_bytes());
        for row in &self.native {
            put(&mut out, row.id.as_str().as_bytes());
            put(&mut out, row.name.as_bytes());
        }
        out
    }
    fn digest(&self, body: &[u8]) -> [u8; 32] {
        self.digest_at(body, self.public.phase)
    }
    fn evidence(&self) -> Vec<u8> {
        let mut body = self.body();
        if let Some(completed) = &self.completed {
            completed.encode(&mut body)
        }
        body
    }
    fn plan_digest(&self, body: &[u8]) -> [u8; 32] {
        self.digest_at(body, Phase::Reserved)
    }
    fn digest_at(&self, body: &[u8], phase: Phase) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(MAGIC);
        h.update(self.public.operation.as_bytes());
        for n in [KIND, phase as i64, self.epoch, self.security, self.revision] {
            h.update(n.to_be_bytes());
        }
        h.update((self.public.profile.as_bytes().len() as u64).to_be_bytes());
        h.update(self.public.profile.as_bytes());
        h.update(body);
        h.finalize().into()
    }
    fn validate_shape(&self) -> Result<(), Error> {
        if matches!(
            self.public.phase,
            Phase::Completed | Phase::RetainedLocal | Phase::NativeGone
        ) != self.completed.is_some()
        {
            return Err(Error::InvalidData);
        }
        if let Some(completed) = &self.completed {
            completed.validate(self)?;
        }
        if self.epoch < 1
            || self.security < 0
            || self.revision < 0
            || self.birthday.is_empty()
            || self.server_id.is_empty()
            || self.server_version <= 0
            || self.native.len() > registry::MAX_PROFILES
            || matches!(self.public.target, policy::Target::ReuseCreated(_))
        {
            return Err(Error::InvalidData);
        }
        let key = phi_core::sync::prepared::EntityKey::from_payload(&self.projection)
            .map_err(|_| Error::InvalidData)?;
        if key.kind != projection::Kind::Profile || key.identity != self.public.profile.as_bytes() {
            return Err(Error::InvalidData);
        }
        let value = wire::PhiEntity::decode(&self.projection).map_err(|_| Error::InvalidData)?;
        projection::validate_known_scalars(&value).map_err(|_| Error::InvalidData)?;
        let locals = policy::Locals {
            assignable: self
                .native
                .iter()
                .map(|n| Local {
                    id: n.id.clone(),
                    name: n.name.clone(),
                    is_default: n.id.as_str() == "Default",
                })
                .collect(),
            mappings: BTreeMap::new(),
            pending: BTreeMap::new(),
        };
        policy::Discovery::new(
            vec![self.public.profile.clone()],
            BTreeMap::new(),
            &locals,
            0,
        )
        .map_err(Error::SyncProfiles)?;
        if let policy::Target::Adopt { local, is_default } = &self.public.target
            && (!self.native.iter().any(|n| &n.id == local)
                || *is_default != (local.as_str() == "Default"))
        {
            return Err(Error::InvalidData);
        }
        if matches!(self.public.target, policy::Target::Adopt { .. }) != self.binding.is_some() {
            return Err(Error::InvalidData);
        }
        if let Some(binding) = &self.binding {
            if binding.guid.is_empty()
                || !(0..=self.revision).contains(&binding.revision)
                || binding.mapping.as_ref().is_some_and(|(_, rev, p)| {
                    !(0..=self.revision).contains(rev) || !(0..=2).contains(p)
                })
            {
                return Err(Error::InvalidData);
            }
            if let Some(sync) = &binding.sync {
                ProfileUuid::from_utf8(sync).map_err(|_| Error::InvalidData)?;
            }
        }
        let children = children(self.store, self.public.operation, &self.public.target);
        if self.public.key_operation != children.0 || self.public.native_effect != children.1 {
            return Err(Error::InvalidData);
        }
        let mut ids = BTreeSet::from([
            self.public.operation,
            self.registration,
            self.domain,
            self.public.key_operation,
        ]);
        if ids.len() != 4
            || self
                .public
                .native_effect
                .is_some_and(|id| !ids.insert(OperationId::from_bytes(*id.as_bytes())))
        {
            return Err(Error::OperationIdConflict);
        }
        if self.evidence().len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
    fn write(&self, db: &Connection) -> Result<(), Error> {
        if self.public.phase != Phase::Reserved {
            return Err(Error::InvalidData);
        }
        self.validate_shape()?;
        let body = self.body();
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count) VALUES(?,11,1,1,?,?,?,?,?,?,0)",params![self.public.operation.as_bytes().as_slice(),self.epoch,self.security,self.public.profile.as_bytes(),self.revision,body,self.digest(&self.body()).as_slice()])?;
        Ok(())
    }
    fn reserve_native(&self, db: &Connection, mount: i64) -> Result<(), Error> {
        if let Some(effect) = self.public.native_effect {
            // Stage 0 reserves identity only. It is never a native-create request.
            db.execute("INSERT INTO host_effects(effect_uuid,operation_uuid,kind,format_version,target_identity,mount_generation,security_generation,enrollment_epoch,stage,request,reconciliation_policy,attempt_count) VALUES(?,?,3,1,?,?,?,?,0,?,1,0)",params![effect.as_bytes().as_slice(),self.public.operation.as_bytes().as_slice(),self.public.profile.as_bytes(),mount,self.security,self.epoch,self.body()])?;
        }
        Ok(())
    }
}
fn children(
    store: StoreId,
    operation: OperationId,
    target: &policy::Target,
) -> (OperationId, Option<EffectId>) {
    (
        generate_runtime_profile_key_operation(store, operation),
        matches!(target, policy::Target::Create)
            .then(|| generate_runtime_profile_effect(store, operation)),
    )
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Record>, Error> {
    let mut q=db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = q.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, i64>(0)? != KIND {
        return Err(Error::OperationIdConflict);
    }
    if row.get::<_, i64>(2)? == 100 {
        return Ok(None);
    }
    if row.get::<_, i64>(1)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let phase = match row.get::<_, i64>(2)? {
        1 => Phase::Reserved,
        2 => Phase::Stopped,
        3 => Phase::Completed,
        4 => Phase::RetainedLocal,
        5 => Phase::NativeGone,
        _ => return Err(Error::UnsupportedState),
    };
    if row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)?
            != if phase == Phase::Stopped {
                Some(1)
            } else if matches!(
                phase,
                Phase::Completed | Phase::RetainedLocal | Phase::NativeGone
            ) {
                Some(2)
            } else {
                None
            }
    {
        return Err(Error::InvalidData);
    }
    let evidence: Vec<u8> = row.get(10)?;
    if evidence.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut input = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let store = StoreId::from_bytes(take(&mut input)?);
    let registration = OperationId::from_bytes(take(&mut input)?);
    let domain = OperationId::from_bytes(take(&mut input)?);
    let name = string(&mut input)?;
    let birthday = string(&mut input)?;
    let server_id = string(&mut input)?;
    let server_version = i64::from_be_bytes(take(&mut input)?);
    let projection = bytes(&mut input)?;
    let target = match take::<1>(&mut input)?[0] {
        0 => policy::Target::Create,
        1 => {
            let local = LocalProfileId::new(string(&mut input)?).map_err(|_| Error::InvalidData)?;
            let is_default = match take::<1>(&mut input)?[0] {
                0 => false,
                1 => true,
                _ => return Err(Error::InvalidData),
            };
            policy::Target::Adopt { local, is_default }
        }
        _ => return Err(Error::InvalidData),
    };
    let binding = match take::<1>(&mut input)?[0] {
        0 => None,
        1 => Some(Binding::decode(&mut input)?),
        _ => return Err(Error::InvalidData),
    };
    let count =
        usize::try_from(u64::from_be_bytes(take(&mut input)?)).map_err(|_| Error::InvalidData)?;
    if count > registry::MAX_PROFILES {
        return Err(Error::InvalidData);
    }
    let mut native = Vec::new();
    for _ in 0..count {
        native.push(pairing_review::NativeProfile {
            id: LocalProfileId::new(string(&mut input)?).map_err(|_| Error::InvalidData)?,
            name: string(&mut input)?,
            device_only: false,
        });
    }
    let (key_operation, native_effect) = children(store, operation, &target);
    let completed = if matches!(
        phase,
        Phase::Completed | Phase::RetainedLocal | Phase::NativeGone
    ) {
        Some(completion::Evidence::decode(&mut input)?)
    } else {
        None
    };
    let record = Record {
        public: Operation {
            operation,
            profile: ProfileUuid::from_utf8(&row.get::<_, Vec<u8>>(5)?)
                .map_err(|_| Error::InvalidData)?,
            name,
            target,
            key_operation,
            native_effect,
            phase,
        },
        store,
        registration,
        domain,
        security: row.get(4)?,
        epoch: row.get(3)?,
        revision: row.get(6)?,
        birthday,
        server_id,
        server_version,
        projection,
        binding,
        native,
        completed,
    };
    if !input.is_empty()
        || record.digest(&evidence).as_slice() != row.get::<_, Vec<u8>>(11)?
        || record.revision > header(db)?.0
    {
        return Err(Error::InvalidData);
    }
    record.validate_shape()?;
    match (record.completed.as_ref(), read_receipt(db, operation)?) {
        (Some(completed), Some((digest, Outcome::Changed(revision))))
            if digest == record.digest(&evidence) && revision.get() == completed.revision =>
        {
            let sequence: i64 = db.query_row(
                "SELECT committed_sequence FROM command_receipts WHERE operation_uuid=?",
                [operation.as_bytes().as_slice()],
                |r| r.get(0),
            )?;
            let header = header(db)?;
            if sequence != completed.sequence
                || completed.revision > header.0
                || sequence > header.1
            {
                return Err(Error::InvalidData);
            }
        }
        (None, None) => {}
        _ => return Err(Error::InvalidData),
    }
    Ok(Some(record))
}
pub(in crate::data) fn history_registration(
    db: &Connection,
    operation: OperationId,
) -> Result<OperationId, Error> {
    Ok(read(db, operation)?.ok_or(Error::InvalidData)?.registration)
}
pub(in crate::data) fn key_owner(
    db: &Connection,
    child: OperationId,
) -> Result<Option<Operation>, Error> {
    let store = StoreId::from_bytes(
        db.query_row(
            "SELECT store_uuid FROM store_meta WHERE singleton=1",
            [],
            |r| r.get::<_, Vec<u8>>(0),
        )?
        .try_into()
        .map_err(|_| Error::InvalidData)?,
    );
    let mut query =
        db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=11 AND stage<>100")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let parent = OperationId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        if generate_runtime_profile_key_operation(store, parent) == child {
            return Ok(Some(read(db, parent)?.ok_or(Error::InvalidData)?.public));
        }
    }
    Ok(None)
}
pub(in crate::data) fn validate(db: &Connection) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    let mut effects = BTreeSet::new();
    let mut created = Vec::new();
    let mut q=db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=11 AND stage<>100 ORDER BY operation_uuid")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let id = OperationId::from_bytes(
            row.get::<_, Vec<u8>>(0)?
                .try_into()
                .map_err(|_| Error::InvalidData)?,
        );
        let r = read(db, id)?.ok_or(Error::InvalidData)?;
        let covered = retirement::covered(db, r.epoch)?;
        let state = read_state(db)?;
        let store: Vec<u8> = db.query_row(
            "SELECT store_uuid FROM store_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        if store != r.store.as_bytes()
            || (!covered
                && state
                    .as_ref()
                    .is_none_or(|s| s.enrollment_epoch != r.epoch || s.enrollment_token.is_none()))
            || (covered
                && !matches!(
                    r.public.phase,
                    Phase::Completed | Phase::RetainedLocal | Phase::NativeGone
                ))
            || (r.public.phase == Phase::Reserved && !seen.insert(r.public.profile.clone()))
        {
            return Err(Error::InvalidData);
        }
        if key_effects::domain_context(db, r.domain)? != (r.registration, r.epoch, r.security) {
            return Err(Error::InvalidData);
        }
        if covered {
            let old = retirement::read(db, r.public.key_operation)?.ok_or(Error::InvalidData)?;
            if old.kind != 5
                || (r.public.phase == Phase::Completed && old.original_stage != 4)
                || old.original_format != 1
                || old.pairing.is_some()
                || old.epoch != r.epoch
                || old.security != r.security
                || old.source != Some(r.registration)
                || old.target != r.public.profile.as_bytes()
            {
                return Err(Error::InvalidData);
            }
        } else {
            let key = key_effects::read(db, r.public.key_operation)?.ok_or(Error::InvalidData)?;
            if key.public.registration != r.registration
                || key.public.enrollment_epoch != r.epoch
                || key.security != r.security
                || key.public.target != key_effects::Target::Profile(r.public.profile.clone())
                || key.public.intent
                    != (key_effects::Intent::Adopt {
                        profile: r.public.profile.clone(),
                        local_is_default: matches!(
                            r.public.target,
                            policy::Target::Adopt {
                                is_default: true,
                                ..
                            }
                        ),
                    })
                || key.pairing.is_some()
                || (r.public.phase == Phase::Stopped && !key.public.cancelled)
                || (matches!(r.public.phase, Phase::RetainedLocal | Phase::NativeGone)
                    && !key.public.cancelled)
                || (r.public.phase == Phase::Completed
                    && (key.public.phase != key_effects::Phase::Ready || key.public.cancelled))
            {
                return Err(Error::InvalidData);
            }
        }
        if let Some(effect) = r.public.native_effect {
            let local = native::validate_record(db, &r)?;
            if let Some(completed) = &r.completed {
                if local.as_ref() != Some(&completed.local) {
                    return Err(Error::InvalidData);
                }
            } else if let Some(local) = local {
                created.push(local);
            }
            if !effects.insert(effect) {
                return Err(Error::InvalidData);
            }
        }
        if r.public.phase == Phase::NativeGone {
            let e = r.completed.as_ref().ok_or(Error::InvalidData)?;
            if e.server_id != r.server_id
                || e.server_version != r.server_version
                || e.projection != r.projection
                || db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND guid=?)",
                    params![e.local.as_str(), e.guid],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(Error::InvalidData);
            }
        }
        if r.public.phase == Phase::RetainedLocal && !covered {
            let completed = r.completed.as_ref().ok_or(Error::InvalidData)?;
            if r.public.target!=policy::Target::Create || (!db.query_row("SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND guid=? AND availability=0)",params![completed.local.as_str(),completed.guid],|row|row.get::<_,bool>(0))? && !profile_deletion::historical_local(db,completed.local.as_str(),&completed.guid)?) {return Err(Error::InvalidData)}
        }
    }
    native::validate_incarnations(db)?;
    native::validate_created(db, &created)?;
    let count: i64 = db.query_row("SELECT count(*) FROM host_effects WHERE kind=3", [], |r| {
        r.get(0)
    })?;
    if count != effects.len() as i64 {
        return Err(Error::InvalidData);
    }
    completion::Dispositions::load(db)?.validate(db)?;
    Ok(())
}
pub(in crate::data::sync) fn retire(db: &Connection) -> Result<(), Error> {
    require_cleanup(db)?;
    db.execute("DELETE FROM host_effects WHERE kind=3 AND operation_uuid NOT IN (SELECT operation_uuid FROM lifecycle_journals WHERE kind=11 AND stage IN(3,4,5))", [])?;
    Ok(())
}
pub(in crate::data) fn require_cleanup(db: &Connection) -> Result<(), Error> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM host_effects e JOIN lifecycle_journals p ON p.operation_uuid=e.operation_uuid WHERE e.kind=3 AND (e.stage=2 OR (p.kind=11 AND p.stage=1 AND e.stage=3)))",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::CleanupPendingNativeEffects);
    }
    Ok(())
}
impl Store<'_, '_> {
    pub fn profile_claim_for_remote(
        &self,
        token: MountToken,
        remote: &ProfileUuid,
    ) -> Result<Option<Operation>, Error> {
        self.ready(token)?;
        let id:Option<Vec<u8>>=self.db.query_row("SELECT operation_uuid FROM lifecycle_journals WHERE kind=11 AND stage=1 AND target_identity=?",[remote.as_bytes()],|r|r.get(0)).optional()?;
        id.map(|id| {
            let id = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
            Ok(read(&self.db, id)?.ok_or(Error::InvalidData)?.public)
        })
        .transpose()
    }
    pub fn inspect_profile_claim(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Operation>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|r| r.public))
    }
    pub fn reserve_profile_claim(
        &mut self,
        claim: Claim,
        operation: OperationId,
        now: u64,
    ) -> Result<Operation, Error> {
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=12 AND stage=1)",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Busy);
        }
        let mut active = self.take_profile_discovery(&claim.handle, now)?;
        if !active
            .claim
            .take()
            .is_some_and(|n| Arc::ptr_eq(&n, &claim.nonce))
        {
            return Err(Error::StaleSession);
        }
        if let policy::Target::ReuseCreated(local) = &claim.target {
            let parent = read(&self.db, operation)?.ok_or(Error::OperationIdConflict)?;
            let current =
                self.profile_locals(active.inventory.as_ref().ok_or(Error::StaleSession)?)?;
            if parent.public.phase != Phase::Reserved
                || parent.public.target != policy::Target::Create
                || parent.public.profile != claim.profile
                || parent.registration != active.permit.registration()
                || parent.domain != active.permit.operation()
                || parent.security != self.token.security
                || parent.epoch != active.state.enrollment_epoch
                || current.pending.get(&claim.profile) != Some(local)
                || !native::matches_created(&self.db, &parent, local)?
            {
                return Err(Error::StaleSession);
            }
            let key = phi_core::sync::prepared::EntityKey {
                kind: projection::Kind::Profile,
                identity: claim.profile.as_bytes().to_vec(),
            };
            if !metadata::publication::confirmed(&self.db, &key)? {
                return Err(Error::StaleSession);
            }
            active.claim_locals = Some(current);
            active.claim_rows = Some(local_rows(&self.db)?);
            active.claim_cursor = Some(current_cursor(&self.db, &claim.profile)?);
            active.reserved = Some(operation);
            self.sync_session.profiles.active = Some(active);
            return Ok(parent.public);
        }
        let key = phi_core::sync::prepared::EntityKey {
            kind: projection::Kind::Profile,
            identity: claim.profile.as_bytes().to_vec(),
        };
        if !metadata::publication::confirmed(&self.db, &key)? {
            return Err(Error::StaleSession);
        }
        let (server_id,server_version,projection)=self.db.query_row("SELECT server_id,server_version,server_payload FROM entity_cursors WHERE kind=6 AND identity=?",[claim.profile.as_bytes()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        let (key_operation, native_effect) = children(self.token.store, operation, &claim.target);
        let binding = match &claim.target {
            policy::Target::Adopt { local, .. } => Some(Binding::read(&self.db, local)?),
            _ => None,
        };
        let record = Record {
            public: Operation {
                operation,
                profile: claim.profile,
                name: claim.name,
                target: claim.target,
                key_operation,
                native_effect,
                phase: Phase::Reserved,
            },
            store: self.token.store,
            registration: active.permit.registration(),
            domain: active.permit.operation(),
            security: self.token.security,
            epoch: active.state.enrollment_epoch,
            revision: header(&self.db)?.0,
            birthday: active.state.birthday.clone().ok_or(Error::InvalidData)?,
            server_id,
            server_version,
            projection,
            native: active.inventory.clone().ok_or(Error::StaleSession)?,
            binding,
            completed: None,
        };
        record.validate_shape()?;
        active.claim_locals = Some(self.profile_locals(&record.native)?);
        active.claim_rows = Some(local_rows(&self.db)?);
        active.claim_cursor = Some(current_cursor(&self.db, &record.public.profile)?);
        if let Some(old) = read(&self.db, operation)? {
            if old.body() != record.body()
                || old.public != record.public
                || old.security != record.security
                || old.epoch != record.epoch
            {
                return Err(Error::OperationIdConflict);
            }
            active.reserved = Some(operation);
            self.sync_session.profiles.active = Some(active);
            return Ok(old.public);
        }
        if self.db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=11 AND stage=1 AND target_identity=?)",[record.public.profile.as_bytes()],|r|r.get::<_,bool>(0))? {return Err(Error::Busy)}
        let mut reserved = vec![operation, key_operation];
        if let Some(effect) = native_effect {
            reserved.push(OperationId::from_bytes(*effect.as_bytes()));
        }
        for id in reserved {
            if self.db.query_row("SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE operation_uuid=?) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=? OR operation_uuid=?) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=? OR request_uuid=?)",params![id.as_bytes().as_slice(),id.as_bytes().as_slice(),id.as_bytes().as_slice(),id.as_bytes().as_slice(),id.as_bytes().as_slice(),id.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
        }
        let child = key_effects::Journal::runtime_adoption_draft(
            self.token,
            key_operation,
            record.registration,
            record.epoch,
            record.public.profile.clone(),
            matches!(
                record.public.target,
                policy::Target::Adopt {
                    is_default: true,
                    ..
                }
            ),
        )?;
        let mount = self.token.generation;
        #[cfg(test)]
        let failure = self.failure;
        self.commit_lifecycle(|db| {
            record.write(db)?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::SyncClaim(0))?;
            child.write(db)?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::SyncClaim(1))?;
            record.reserve_native(db, mount)?;
            #[cfg(test)]
            tests::fail(failure, tests::Failure::SyncClaim(2))?;
            Ok(())
        })?;
        active.revision = header(&self.db)?.0;
        active.reserved = Some(operation);
        self.sync_session.profiles.active = Some(active);
        Ok(record.public)
    }
}
