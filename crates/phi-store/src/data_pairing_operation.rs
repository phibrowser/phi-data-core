//! Durable pairing intent and linked key children. Inspection alone restores
//! no effect permission and grants no enrollment or native installation authority.
use super::*;
use phi_core::{
    ids::{
        EffectId, ProfileUuid, SpaceUuid, generate_pairing_key_operation,
        generate_pairing_profile_effect, generate_profile_uuid, generate_space_uuid,
    },
    pairing::{profiles, spaces},
};
use std::collections::BTreeSet;

#[path = "data_pairing_completion.rs"]
mod completion;
pub(super) use completion::{ReviewedSpaces, require_unpaired, space_state, validate_sync_state};
#[path = "data_pairing_keys.rs"]
mod keys;
#[path = "data_pairing_profiles.rs"]
pub mod native_profiles;
pub(super) use keys::Session;

const MAGIC: &[u8] = b"phi-pairing-operation-v1\0";
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_ROWS: usize = 200_000;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    Prepared = 1,
    Cancelled = 2,
    KeysPrepared = 3,
    KeysCancelled = 4,
    Completed = 5,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub operation: OperationId,
    pub registration: OperationId,
    pub domain: OperationId,
    pub enrollment_epoch: i64,
    pub phase: Phase,
    pub profiles: Vec<profiles::Decision>,
    pub spaces: Vec<spaces::Decision>,
    pub review_digest: [u8; 32],
    store: StoreId,
}
/// Deterministic child identities, never dispatch tokens. KeysPrepared has
/// reserved key journals. Native effects have separately journaled dispatch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileStep {
    pub key_operation: OperationId,
    pub remote: ProfileUuid,
    pub native_effect: Option<EffectId>,
}
impl Operation {
    pub fn profile_step(&self, ordinal: usize) -> Option<ProfileStep> {
        let decision = self.profiles.get(ordinal)?;
        let key_operation =
            generate_pairing_key_operation(self.store, self.operation, ordinal as u64);
        let remote = match decision {
            profiles::Decision::Adopt { remote, .. }
            | profiles::Decision::CreateLocal { remote, .. } => remote.clone(),
            profiles::Decision::RegisterNew { .. } => {
                generate_profile_uuid(self.store, key_operation)
            }
        };
        Some(ProfileStep {
            key_operation,
            remote,
            native_effect: matches!(decision, profiles::Decision::CreateLocal { .. }).then(|| {
                generate_pairing_profile_effect(self.store, self.operation, ordinal as u64)
            }),
        })
    }
    pub fn space_target(&self, ordinal: usize) -> Option<SpaceUuid> {
        Some(match &self.spaces.get(ordinal)?.assignment {
            spaces::Assignment::Existing(id) => id.clone(),
            spaces::Assignment::AddAsNew => {
                generate_space_uuid(self.store, self.operation, ordinal as u64)
            }
        })
    }
}
struct Journal {
    public: Operation,
    security: i64,
}
impl Journal {
    fn evidence(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(self.public.registration.as_bytes());
        out.extend_from_slice(self.public.domain.as_bytes());
        out.extend_from_slice(&self.public.review_digest);
        out.extend_from_slice(&(self.public.profiles.len() as u64).to_be_bytes());
        for decision in &self.public.profiles {
            match decision {
                profiles::Decision::Adopt { local, remote } => {
                    out.push(1);
                    put(&mut out, local.as_str());
                    put(&mut out, remote.as_str());
                }
                profiles::Decision::RegisterNew { local, name } => {
                    out.push(2);
                    put(&mut out, local.as_str());
                    put(&mut out, name);
                }
                profiles::Decision::CreateLocal { remote, name } => {
                    out.push(3);
                    put(&mut out, remote.as_str());
                    put(&mut out, name);
                }
            }
        }
        out.extend_from_slice(&(self.public.spaces.len() as u64).to_be_bytes());
        for decision in &self.public.spaces {
            match &decision.local {
                SpaceRef::Default => {
                    out.push(0);
                    put(&mut out, "");
                }
                SpaceRef::Space(id) => {
                    out.push(1);
                    put(&mut out, id.as_str());
                }
            }
            match &decision.assignment {
                spaces::Assignment::Existing(id) => {
                    out.push(1);
                    put(&mut out, id.as_str());
                }
                spaces::Assignment::AddAsNew => {
                    out.push(2);
                    put(&mut out, "");
                }
            }
        }
        out
    }
    fn digest(&self, evidence: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"phi-pairing-journal-v1\0");
        h.update(self.public.store.as_bytes());
        h.update(self.public.operation.as_bytes());
        for n in [
            self.public.enrollment_epoch,
            self.security,
            self.public.phase as i64,
        ] {
            h.update(n.to_be_bytes());
        }
        h.update(evidence);
        h.finalize().into()
    }
    fn validate_shape(&self) -> Result<(), Error> {
        let op = &self.public;
        if op.enrollment_epoch < 1
            || self.security < 0
            || op.operation == op.registration
            || op.operation == op.domain
            || op.registration == op.domain
            || op.profiles.len().saturating_add(op.spaces.len()) > MAX_ROWS
        {
            return Err(Error::InvalidData);
        }
        let mut locals = BTreeSet::new();
        let mut remotes = BTreeSet::new();
        let mut operations = BTreeSet::from([op.operation, op.registration, op.domain]);
        let mut effects = BTreeSet::new();
        for (i, decision) in op.profiles.iter().enumerate() {
            let local = match decision {
                profiles::Decision::Adopt { local, .. }
                | profiles::Decision::RegisterNew { local, .. } => Some(local),
                profiles::Decision::CreateLocal { .. } => None,
            };
            let step = op.profile_step(i).ok_or(Error::InvalidData)?;
            if local.is_some_and(|id| !locals.insert(id))
                || !remotes.insert(step.remote)
                || !operations.insert(step.key_operation)
                || step.native_effect.is_some_and(|id| !effects.insert(id))
            {
                return Err(Error::InvalidData);
            }
        }
        let mut locals = BTreeSet::new();
        let mut remotes = BTreeSet::new();
        for (i, decision) in op.spaces.iter().enumerate() {
            let SpaceRef::Space(local) = &decision.local else {
                return Err(Error::InvalidData);
            };
            let remote = op.space_target(i).ok_or(Error::InvalidData)?;
            if local.as_str() == spaces::DEFAULT_UUID
                || local.as_str().starts_with("space.incognito")
                || matches!(
                    remote.as_str(),
                    spaces::DEFAULT_UUID | spaces::INCOGNITO_UUID
                )
                || !locals.insert(local)
                || !remotes.insert(remote)
            {
                return Err(Error::InvalidData);
            }
        }
        Ok(())
    }
}
impl Store<'_, '_> {
    /// Persist exact confirmed choices before any effect. Re-entry requires a
    /// new confirmation of identical inputs; inspection alone grants no permit.
    pub fn stage_pairing(
        &mut self,
        token: MountToken,
        operation: OperationId,
        confirmation: &pairing_review::Confirmation,
        now_ms: u64,
    ) -> Result<Operation, Error> {
        let confirmed = self.consume_pairing_confirmation(token, confirmation, now_ms)?;
        self.validate_pairing_native_receipts(token, &confirmed.guard)?;
        completion::require_unpaired(&self.db)?;
        let next = Journal {
            public: Operation {
                operation,
                registration: confirmed.registration,
                domain: confirmed.domain,
                enrollment_epoch: confirmed.epoch,
                phase: Phase::Prepared,
                profiles: confirmed.profiles,
                spaces: confirmed.spaces,
                review_digest: confirmed.review_digest,
                store: token.store,
            },
            security: token.security,
        };
        next.validate_shape()?;
        if read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        if let Some(old) = read(&self.db, operation)? {
            return if old.public == next.public && old.security == next.security {
                Ok(old.public)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=7 AND outcome IS NULL AND NOT EXISTS(SELECT 1 FROM lifecycle_journals c WHERE c.kind=10 AND c.stage IN(7,8,9,10,11) AND c.enrollment_epoch>=lifecycle_journals.enrollment_epoch))",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Busy);
        }
        let evidence = next.evidence();
        if evidence.len() > MAX_BYTES {
            return Err(Error::PairingReview(pairing_review::Refusal::TooLarge));
        }
        // Child IDs are stable intent, not reservations. Every future child
        // creator must reject an occupied ID, never allocate a replacement.
        for i in 0..next.public.profiles.len() {
            let step = next.public.profile_step(i).ok_or(Error::InvalidData)?;
            if enrollment::contains(&self.db, step.key_operation)?
                || read_receipt(&self.db, step.key_operation)?.is_some()
            {
                return Err(Error::OperationIdConflict);
            }
            if let Some(effect) = step.native_effect
                && self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?)",
                    [effect.as_bytes().as_slice()],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(Error::OperationIdConflict);
            }
        }
        self.commit_lifecycle(|db| {
            db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,evidence,decision_digest,attempt_count) VALUES(?,7,1,1,?,?,?,?,0)",
                params![operation.as_bytes().as_slice(), next.public.enrollment_epoch, next.security, evidence, next.digest(&evidence).as_slice()])?;
            Ok(())
        })?;
        Ok(next.public)
    }
    pub fn inspect_pairing(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Operation>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|j| j.public))
    }
    /// The pairing intent of the live enrollment that is neither completed
    /// nor cancelled, if the store has one. A mount admits one at most, so a
    /// setup finds here the operation that it continues instead of staging
    /// another. It reads durable state only and restores no consent: the
    /// next step still needs a new confirmation of the same decisions.
    pub fn current_pairing(&self, token: MountToken) -> Result<Option<Operation>, Error> {
        self.ready(token)?;
        let ids = self
            .db
            .prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=7")?
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for id in ids {
            let operation = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
            let next = read(&self.db, operation)?.ok_or(Error::InvalidData)?.public;
            if matches!(next.phase, Phase::Prepared | Phase::KeysPrepared)
                && !retirement::covered(&self.db, next.enrollment_epoch)?
            {
                return Ok(Some(next));
            }
        }
        Ok(None)
    }
    /// Cancel retained intent and linked key children atomically. Remote keys
    /// remain intact; cancellation never deletes potentially used account data.
    pub fn cancel_pairing(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Operation, Error> {
        self.cancel_pairing_keys_or_intent(token, operation)
    }
}
fn put(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}
fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let (head, tail) = bytes.split_at_checked(N).ok_or(Error::InvalidData)?;
    *bytes = tail;
    head.try_into().map_err(|_| Error::InvalidData)
}
fn count(bytes: &mut &[u8], minimum: usize) -> Result<usize, Error> {
    let count =
        usize::try_from(u64::from_be_bytes(take(bytes)?)).map_err(|_| Error::InvalidData)?;
    if count > MAX_ROWS || count > bytes.len() / minimum {
        return Err(Error::InvalidData);
    }
    Ok(count)
}
fn string(bytes: &mut &[u8]) -> Result<String, Error> {
    let length =
        usize::try_from(u64::from_be_bytes(take(bytes)?)).map_err(|_| Error::InvalidData)?;
    let (head, tail) = bytes.split_at_checked(length).ok_or(Error::InvalidData)?;
    let text = std::str::from_utf8(head)
        .map_err(|_| Error::InvalidData)?
        .to_owned();
    *bytes = tail;
    Ok(text)
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Journal>, Error> {
    let mut stmt = db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = stmt.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if row.get::<_, i64>(0)? != 7 {
        return Err(Error::OperationIdConflict);
    }
    if row.get::<_, i64>(1)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let phase = match row.get::<_, i64>(2)? {
        1 => Phase::Prepared,
        2 => Phase::Cancelled,
        3 => Phase::KeysPrepared,
        4 => Phase::KeysCancelled,
        5 => Phase::Completed,
        _ => return Err(Error::UnsupportedState),
    };
    let evidence = row.get_ref(10)?.as_blob().map_err(|_| Error::InvalidData)?;
    if evidence.len() > MAX_BYTES {
        return Err(Error::InvalidData);
    }
    let mut bytes = evidence.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
    let registration = OperationId::from_bytes(take(&mut bytes)?);
    let domain = OperationId::from_bytes(take(&mut bytes)?);
    let review_digest = take(&mut bytes)?;
    let mut profiles = Vec::new();
    for _ in 0..count(&mut bytes, 17)? {
        let tag = take::<1>(&mut bytes)?[0];
        let first = string(&mut bytes)?;
        let second = string(&mut bytes)?;
        profiles.push(match tag {
            1 => profiles::Decision::Adopt {
                local: LocalProfileId::new(first).map_err(|_| Error::InvalidData)?,
                remote: ProfileUuid::new(second).map_err(|_| Error::InvalidData)?,
            },
            2 => profiles::Decision::RegisterNew {
                local: LocalProfileId::new(first).map_err(|_| Error::InvalidData)?,
                name: second,
            },
            3 => profiles::Decision::CreateLocal {
                remote: ProfileUuid::new(first).map_err(|_| Error::InvalidData)?,
                name: second,
            },
            _ => return Err(Error::InvalidData),
        });
    }
    let mut spaces = Vec::new();
    for _ in 0..count(&mut bytes, 18)? {
        if take::<1>(&mut bytes)?[0] != 1 {
            return Err(Error::InvalidData);
        }
        let local = SpaceRef::Space(
            LocalSpaceId::new(string(&mut bytes)?).map_err(|_| Error::InvalidData)?,
        );
        let tag = take::<1>(&mut bytes)?[0];
        let target = string(&mut bytes)?;
        let assignment = match tag {
            1 => spaces::Assignment::Existing(
                SpaceUuid::new(target).map_err(|_| Error::InvalidData)?,
            ),
            2 if target.is_empty() => spaces::Assignment::AddAsNew,
            _ => return Err(Error::InvalidData),
        };
        spaces.push(spaces::Decision { local, assignment });
    }
    let raw_store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let next = Journal {
        public: Operation {
            operation,
            registration,
            domain,
            enrollment_epoch: row.get(3)?,
            phase,
            profiles,
            spaces,
            review_digest,
            store: StoreId::from_bytes(raw_store.try_into().map_err(|_| Error::InvalidData)?),
        },
        security: row.get(4)?,
    };
    next.validate_shape()?;
    if !bytes.is_empty()
        || row.get::<_, Option<Vec<u8>>>(5)?.is_some()
        || row.get::<_, Option<i64>>(6)?.is_some()
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(next.digest(evidence).as_slice())
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)?
            != if matches!(phase, Phase::Cancelled | Phase::KeysCancelled) {
                Some(1)
            } else if phase == Phase::Completed {
                Some(2)
            } else {
                None
            }
    {
        return Err(Error::InvalidData);
    }
    match (phase, read_receipt(db, operation)?) {
        (Phase::Completed, Some((digest, Outcome::Changed(_))))
            if digest == next.digest(evidence) => {}
        (Phase::Completed, _) | (_, Some(_)) => return Err(Error::InvalidData),
        (_, None) => {}
    }
    if registration::journal_context(db, registration)?
        != (next.public.enrollment_epoch, next.security)
        || key_effects::domain_context(db, domain)?
            != (registration, next.public.enrollment_epoch, next.security)
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(next))
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let mut stmt = db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=7")?;
    let mut rows = stmt.query([])?;
    let mut prepared = false;
    while let Some(row) = rows.next()? {
        let id: Vec<u8> = row.get(0)?;
        let next = read(
            db,
            OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?),
        )?
        .ok_or(Error::InvalidData)?;
        if next.security != security {
            return Err(Error::RecoveryRequired);
        }
        if matches!(next.public.phase, Phase::Prepared | Phase::KeysPrepared)
            && !retirement::covered(db, next.public.enrollment_epoch)?
        {
            if prepared {
                return Err(Error::InvalidData);
            }
            prepared = true;
        }
    }
    keys::validate_links(db)?;
    native_profiles::validate(db, security)?;
    completion::validate_completed(db)?;
    Ok(())
}
pub(super) fn history_child(
    db: &Connection,
    operation: OperationId,
    ordinal: usize,
) -> Result<(OperationId, i64, ProfileStep), Error> {
    let p = read(db, operation)?.ok_or(Error::InvalidData)?.public;
    Ok((
        p.registration,
        p.enrollment_epoch,
        p.profile_step(ordinal).ok_or(Error::InvalidData)?,
    ))
}
