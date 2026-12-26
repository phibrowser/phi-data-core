//! Durable Profile/domain key acquisition and metadata CAS. No mapping/enrollment writer.
use super::*;
use phi_core::{
    ids::{ProfileUuid, generate_profile_uuid},
    keys::{
        DevicePrivateKey, SymmetricKey,
        profiles::{self, Payload},
    },
};
use registration::DeviceAuthorization;
use std::collections::{BTreeMap, BTreeSet};

const MAGIC: &[u8] = b"phi-profile-key-operation-v1\0";
const DOMAIN_MAGIC: &[u8] = b"phi-domain-key-operation-v1\0";
const MAX_ENVELOPE: usize = 4096; // Pinned key-service envelopeOK boundary.

/// Selects the authenticated service endpoint without conflating its namespaces.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Target {
    Profile(ProfileUuid),
    PhiDomain,
}
impl Target {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Profile(id) => id.as_bytes(),
            Self::PhiDomain => b"phi",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Intent {
    /// Obtain the account-wide Phi domain key, creating only after confirmed absence.
    PhiDomain,
    Register {
        name: String,
        is_default: bool,
    },
    Adopt {
        profile: ProfileUuid,
        local_is_default: bool,
    },
    BackfillDefault {
        profile: ProfileUuid,
        local: LocalProfileId,
    },
}
impl Intent {
    fn desired(&self) -> bool {
        match self {
            Self::PhiDomain => false,
            Self::Register { is_default, .. } => *is_default,
            Self::Adopt {
                local_is_default, ..
            } => *local_is_default,
            Self::BackfillDefault { local, .. } => local.as_str() == "Default",
        }
    }
    fn tag(&self) -> u8 {
        match self {
            Self::PhiDomain => 4,
            Self::Register { .. } => 1,
            Self::Adopt { .. } => 2,
            Self::BackfillDefault { .. } => 3,
        }
    }
    fn kind(&self) -> i64 {
        if matches!(self, Self::PhiDomain) {
            6
        } else {
            5
        }
    }
    fn magic(&self) -> &'static [u8] {
        if matches!(self, Self::PhiDomain) {
            DOMAIN_MAGIC
        } else {
            MAGIC
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Phase {
    NeedsRead = 1,
    NeedsWrite = 2,
    WriteUncertain = 3,
    Ready = 4,
    Missing = 5,
    Contended = 6,
}
impl Phase {
    fn decode(value: i64) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::NeedsRead),
            2 => Ok(Self::NeedsWrite),
            3 => Ok(Self::WriteUncertain),
            4 => Ok(Self::Ready),
            5 => Ok(Self::Missing),
            6 => Ok(Self::Contended),
            _ => Err(Error::UnsupportedState),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub operation: OperationId,
    pub registration: OperationId,
    pub enrollment_epoch: i64,
    pub target: Target,
    pub intent: Intent,
    pub phase: Phase,
    pub cancelled: bool,
    pub writes: u64,
}
pub(super) struct Journal {
    pub(super) public: Operation,
    pub(super) pairing: Option<PairingLink>,
    pub(super) security: i64,
    attempt: i64,
    effect: u8,
    candidate: Option<Vec<u8>>,
    expected: Option<Vec<u8>>,
    observed: Option<Vec<u8>>,
    binding: Option<Binding>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PairingLink {
    pub parent: OperationId,
    pub ordinal: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Binding {
    profile_revision: i64,
    mapping_revision: i64,
    provenance: i64,
    guid: String,
}
pub(super) fn binding(db: &Connection, intent: &Intent) -> Result<Option<Binding>, Error> {
    let Intent::BackfillDefault { profile, local } = intent else {
        return Ok(None);
    };
    db.query_row("SELECT p.revision,m.mapping_revision,m.provenance,p.guid FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.local_id=? AND m.global_uuid=? AND p.availability=0",params![local.as_str(),profile.as_bytes()],|r|Ok(Binding{profile_revision:r.get(0)?,mapping_revision:r.get(1)?,provenance:r.get(2)?,guid:r.get(3)?})).optional()?.map(Some).ok_or(Error::StaleSession)
}
/// Reuse only the same local incarnation/mapping and current enrollment. A
/// contended operation keeps its three-write history; a later pass uses a new ID.
pub(super) fn reusable_backfill(
    db: &Connection,
    proof: &DeviceAuthorization,
    intent: &Intent,
) -> Result<Option<OperationId>, Error> {
    let Intent::BackfillDefault { profile, .. } = intent else {
        return Err(Error::InvalidData);
    };
    let current = binding(db, intent)?;
    let (epoch, security) = registration::journal_context(db, proof.operation())?;
    let mut q = db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=5 AND format_version=1 AND target_identity=? AND enrollment_epoch=? AND security_generation=? AND outcome IS NULL AND stage!=100 ORDER BY operation_uuid")?;
    let mut rows = q.query(params![profile.as_bytes(), epoch, security])?;
    while let Some(row) = rows.next()? {
        let bytes: Vec<u8> = row.get(0)?;
        let id = OperationId::from_bytes(bytes.try_into().map_err(|_| Error::InvalidData)?);
        let j = required(db, id)?;
        if j.public.registration == proof.operation()
            && &j.public.intent == intent
            && j.binding == current
            && !j.public.cancelled
            && j.public.phase != Phase::Contended
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}
fn check_binding(db: &Connection, j: &Journal) -> Result<(), Error> {
    if binding(db, &j.public.intent)? != j.binding {
        Err(Error::StaleSession)
    } else {
        Ok(())
    }
}
impl Journal {
    pub(super) fn runtime_registration_draft(
        token: MountToken,
        operation: OperationId,
        registration: OperationId,
        epoch: i64,
        name: String,
        is_default: bool,
        ark: &SymmetricKey,
    ) -> Result<Self, Error> {
        let next = Self {
            public: Operation {
                operation,
                registration,
                enrollment_epoch: epoch,
                target: Target::Profile(generate_profile_uuid(token.store, operation)),
                intent: Intent::Register {
                    name: name.clone(),
                    is_default,
                },
                phase: Phase::NeedsRead,
                cancelled: false,
                writes: 0,
            },
            pairing: None,
            security: token.security,
            attempt: 0,
            effect: 0,
            candidate: Some(
                profiles::seal(
                    &SymmetricKey::generate().map_err(Error::Key)?,
                    &name,
                    Some(is_default),
                    ark,
                )
                .map_err(Error::Key)?,
            ),
            expected: None,
            observed: None,
            binding: None,
        };
        next.validate_shape()?;
        Ok(next)
    }
    /// A runtime claim may reserve only a read-only adoption child. Native
    /// creation, mapping and enrollment remain the parent owner's responsibility.
    pub(super) fn runtime_adoption_draft(
        token: MountToken,
        operation: OperationId,
        registration: OperationId,
        epoch: i64,
        profile: ProfileUuid,
        local_is_default: bool,
    ) -> Result<Self, Error> {
        let next = Self {
            public: Operation {
                operation,
                registration,
                enrollment_epoch: epoch,
                target: Target::Profile(profile.clone()),
                intent: Intent::Adopt {
                    profile,
                    local_is_default,
                },
                phase: Phase::NeedsRead,
                cancelled: false,
                writes: 0,
            },
            pairing: None,
            security: token.security,
            attempt: 0,
            effect: 0,
            candidate: None,
            expected: None,
            observed: None,
            binding: None,
        };
        next.validate_shape()?;
        Ok(next)
    }
    pub(super) fn pairing_draft(
        token: MountToken,
        parent: &pairing::Operation,
        ordinal: usize,
        intent: Intent,
        ark: &SymmetricKey,
    ) -> Result<Self, Error> {
        let step = parent.profile_step(ordinal).ok_or(Error::InvalidData)?;
        let candidate = if let Intent::Register { name, is_default } = &intent {
            Some(
                profiles::seal(
                    &SymmetricKey::generate().map_err(Error::Key)?,
                    name,
                    Some(*is_default),
                    ark,
                )
                .map_err(Error::Key)?,
            )
        } else {
            None
        };
        let next = Self {
            public: Operation {
                operation: step.key_operation,
                registration: parent.registration,
                enrollment_epoch: parent.enrollment_epoch,
                target: Target::Profile(step.remote),
                intent,
                phase: Phase::NeedsRead,
                cancelled: false,
                writes: 0,
            },
            pairing: Some(PairingLink {
                parent: parent.operation,
                ordinal: ordinal as u64,
            }),
            security: token.security,
            attempt: 0,
            effect: 0,
            candidate,
            expected: None,
            observed: None,
            binding: None,
        };
        next.validate_shape()?;
        Ok(next)
    }
    fn evidence(&self) -> Vec<u8> {
        let mut out = self.public.intent.magic().to_vec();
        if let Some(link) = self.pairing {
            out.extend_from_slice(link.parent.as_bytes());
            out.extend_from_slice(&link.ordinal.to_be_bytes());
        }
        out.extend_from_slice(self.public.registration.as_bytes());
        out.extend_from_slice(&[
            self.public.intent.tag(),
            u8::from(self.public.intent.desired()),
            u8::from(self.public.cancelled),
            self.effect,
        ]);
        out.extend_from_slice(&self.public.writes.to_be_bytes());
        let name = match &self.public.intent {
            Intent::Register { name, .. } => name.as_bytes(),
            _ => b"",
        };
        put(&mut out, Some(name));
        let local = match &self.public.intent {
            Intent::BackfillDefault { local, .. } => Some(local.as_str().as_bytes()),
            _ => None,
        };
        put(&mut out, local);
        if let Some(b) = &self.binding {
            for n in [b.profile_revision, b.mapping_revision, b.provenance] {
                out.extend_from_slice(&n.to_be_bytes());
            }
            put(&mut out, Some(b.guid.as_bytes()));
        }
        for field in [&self.candidate, &self.expected, &self.observed] {
            put(&mut out, field.as_deref());
        }
        out
    }
    fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(if matches!(self.public.intent, Intent::PhiDomain) {
            b"phi-domain-key-journal-v1\0".as_slice()
        } else {
            b"phi-profile-key-journal-v1\0".as_slice()
        });
        h.update(self.public.operation.as_bytes());
        for number in [
            self.public.enrollment_epoch,
            self.security,
            self.attempt,
            self.public.phase as i64,
        ] {
            h.update(number.to_be_bytes());
        }
        h.update((self.public.target.as_bytes().len() as u64).to_be_bytes());
        h.update(self.public.target.as_bytes());
        h.update(self.evidence());
        h.finalize().into()
    }
    fn validate_shape(&self) -> Result<(), Error> {
        if self.pairing.is_some_and(|p| {
            p.parent == self.public.operation
                || p.parent == self.public.registration
                || p.ordinal >= 200_000
        }) || (self.pairing.is_some()
            && !matches!(
                self.public.intent,
                Intent::Register { .. } | Intent::Adopt { .. }
            ))
        {
            return Err(Error::InvalidData);
        }
        if self.public.operation == self.public.registration
            || self.public.enrollment_epoch < 1
            || self.security < 0
            || self.attempt < 0
            || self.public.writes > self.attempt as u64
            || self.public.target.as_bytes().len() > wire::MAX_MESSAGE_BYTES
            || self.effect > 2
            || (self.effect == 1 && self.public.phase != Phase::NeedsRead)
            || (self.effect == 2 && self.public.phase != Phase::WriteUncertain)
            || (self.public.phase == Phase::Ready && self.observed.is_none())
            || (self.public.writes == 0 && self.public.phase == Phase::WriteUncertain)
            || (self.public.cancelled
                && self.effect == 2
                && (self.public.writes < 2
                    || !matches!(
                        self.public.intent,
                        Intent::Register { .. } | Intent::PhiDomain
                    )))
            || (self.attempt == 0
                && (self.effect != 0
                    || self.public.writes != 0
                    || self.public.phase != Phase::NeedsRead
                    || self.expected.is_some()
                    || self.observed.is_some()))
        {
            return Err(Error::InvalidData);
        }
        if matches!(self.public.intent, Intent::BackfillDefault { .. }) != self.binding.is_some()
            || self
                .binding
                .as_ref()
                .is_some_and(|b| b.profile_revision < 0 || b.mapping_revision < 0)
        {
            return Err(Error::InvalidData);
        }
        for bytes in [&self.candidate, &self.expected, &self.observed]
            .into_iter()
            .flatten()
        {
            cipher(bytes)?;
        }
        match &self.public.intent {
            Intent::PhiDomain => {
                if self.public.target != Target::PhiDomain
                    || self.expected.is_some()
                    || self.public.phase == Phase::Contended
                    || (self.public.phase == Phase::Missing && !self.public.cancelled)
                    || ((self.public.writes > 0
                        || matches!(self.public.phase, Phase::NeedsWrite | Phase::WriteUncertain))
                        && self.candidate.is_none())
                {
                    return Err(Error::InvalidData);
                }
            }
            Intent::Register { name, .. } => {
                if !matches!(self.public.target, Target::Profile(_))
                    || name.len() > MAX_ENVELOPE
                    || self.candidate.is_none()
                    || self.expected.is_some()
                    || self.public.phase == Phase::Contended
                    || self.public.phase == Phase::Missing
                {
                    return Err(Error::InvalidData);
                }
            }
            Intent::Adopt { profile, .. } => {
                if self.public.target != Target::Profile(profile.clone())
                    || self.candidate.is_some()
                    || self.expected.is_some()
                    || self.public.writes != 0
                    || matches!(
                        self.public.phase,
                        Phase::NeedsWrite | Phase::WriteUncertain | Phase::Contended
                    )
                {
                    return Err(Error::InvalidData);
                }
            }
            Intent::BackfillDefault { profile, local } => {
                if self.public.target != Target::Profile(profile.clone())
                    || self.public.target.as_bytes().len() > 64
                    || local.as_str().len() > wire::MAX_MESSAGE_BYTES
                    || self
                        .binding
                        .as_ref()
                        .is_some_and(|b| b.guid.len() > wire::MAX_MESSAGE_BYTES)
                    || self.public.writes > 3
                    || self.candidate.is_some() != self.expected.is_some()
                    || (matches!(self.public.phase, Phase::NeedsWrite | Phase::WriteUncertain)
                        && self.candidate.is_none())
                    || (self.public.phase == Phase::Contended && self.public.writes != 3)
                {
                    return Err(Error::InvalidData);
                }
            }
        }
        if self.evidence().len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        Ok(())
    }
}
#[derive(Default)]
pub(super) struct Session {
    serials: BTreeMap<OperationId, u64>,
    permits: BTreeMap<OperationId, (bool, DeviceAuthorization)>, // true = write, false = open.
    cancelled: BTreeSet<OperationId>,
    pairing_children: BTreeSet<OperationId>,
}
impl Session {
    pub(super) fn generation(&self, operation: OperationId) -> Option<u64> {
        self.serials.get(&operation).copied()
    }
    fn retire(&mut self, operation: OperationId) -> Result<u64, Error> {
        self.permits.remove(&operation);
        let serial = self.serials.entry(operation).or_default();
        *serial = serial.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(*serial)
    }
}
#[derive(Debug)]
struct Handle {
    mount: MountToken,
    operation: OperationId,
    attempt: i64,
    serial: u64,
    auth: DeviceAuthorization,
    effect: u8,
}
/// In-memory evidence of this exact successful domain read. It is never restored
/// from a Ready journal and becomes stale even if a later read/cancel rolls back.
#[derive(Clone, Eq, PartialEq)]
pub(super) struct DomainReadPermit {
    mount: MountToken,
    operation: OperationId,
    auth: DeviceAuthorization,
    serial: u64,
    epoch: i64,
}
impl DomainReadPermit {
    pub(super) fn epoch(&self) -> i64 {
        self.epoch
    }
    pub(super) fn operation(&self) -> OperationId {
        self.operation
    }
    pub(super) fn authorization(&self) -> &DeviceAuthorization {
        &self.auth
    }
    pub(super) fn registration(&self) -> OperationId {
        self.auth.operation()
    }
}
#[derive(Debug)]
pub struct ReadAttempt {
    handle: Handle,
    target: Target,
}
impl ReadAttempt {
    pub fn target(&self) -> &Target {
        &self.target
    }
}
#[derive(Debug)]
pub struct WriteAttempt {
    handle: Handle,
    target: Target,
    expected: Option<Vec<u8>>,
    envelope: Vec<u8>,
}
impl WriteAttempt {
    pub fn target(&self) -> &Target {
        &self.target
    }
    /// None means create-only; Some means exact-envelope compare-and-swap.
    pub fn expected(&self) -> Option<&[u8]> {
        self.expected.as_deref()
    }
    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }
}
pub enum ReadResult<'a> {
    Envelope(&'a [u8]),
    Missing,
    Unavailable,
    Unauthorized,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteResult {
    Applied,
    Conflict,
    Unavailable,
    Unauthorized,
}

impl Store<'_, '_> {
    pub(super) fn withdraw_profile_key_attempts(
        &mut self,
        profile: &ProfileUuid,
    ) -> Result<(), Error> {
        let ids = {
            let mut q=self.db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind=5 AND target_identity=? AND stage<>100")?;
            q.query_map([profile.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        for id in ids {
            self.key_effects_session.retire(OperationId::from_bytes(
                id.try_into().map_err(|_| Error::InvalidData)?,
            ))?;
        }
        Ok(())
    }
    pub fn inspect_key_operation(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Operation>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|j| j.public))
    }
    /// The operation of the Phi domain key that belongs to this device
    /// registration and is not cancelled, if one is staged. A registration
    /// has one at most. It reads durable state only and grants nothing: the
    /// key is at hand only after a fresh read in this mount.
    pub fn domain_key_operation(
        &self,
        token: MountToken,
        registration: OperationId,
    ) -> Result<Option<OperationId>, Error> {
        self.ready(token)?;
        let ids = self
            .db
            .prepare(
                "SELECT operation_uuid FROM lifecycle_journals WHERE kind=6 AND stage<>100 ORDER BY enrollment_epoch DESC, operation_uuid",
            )?
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for id in ids {
            let operation = OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
            let key = required(&self.db, operation)?.public;
            if key.registration == registration && key.intent == Intent::PhiDomain && !key.cancelled
            {
                return Ok(Some(operation));
            }
        }
        Ok(None)
    }
    pub fn stage_key_operation(
        &mut self,
        token: MountToken,
        operation: OperationId,
        proof: &DeviceAuthorization,
        intent: &Intent,
        private: &DevicePrivateKey,
    ) -> Result<Operation, Error> {
        self.key_authorization_context(token, proof)?;
        if read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        if let Some(old) = read(&self.db, operation)? {
            return if old.public.registration == proof.operation() && &old.public.intent == intent {
                Ok(old.public)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        let (epoch, security) = registration::journal_context(&self.db, proof.operation())?;
        let binding = binding(&self.db, intent)?;
        let mut candidate = None;
        let target = match intent {
            Intent::PhiDomain => {
                let active: bool = self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=6 AND enrollment_epoch=? AND security_generation=? AND outcome IS NULL)",
                    params![epoch, security], |r| r.get(0))?;
                if active {
                    return Err(Error::Busy);
                }
                Target::PhiDomain
            }
            Intent::Register { name, is_default } => {
                if name.len() > MAX_ENVELOPE {
                    return Err(Error::InvalidData);
                }
                let target = generate_profile_uuid(token.store, operation);
                let claimed:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE global_uuid=?) OR EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=5 AND target_identity=?)",params![target.as_bytes(),target.as_bytes()],|r|r.get(0))?;
                if claimed {
                    return Err(Error::OperationIdConflict);
                }
                let ark = self.open_authorized_ark(token, proof, private)?;
                let key = SymmetricKey::generate().map_err(Error::Key)?;
                candidate =
                    Some(profiles::seal(&key, name, Some(*is_default), &ark).map_err(Error::Key)?);
                Target::Profile(target)
            }
            Intent::Adopt { profile, .. } | Intent::BackfillDefault { profile, .. } => {
                Target::Profile(profile.clone())
            }
        };
        let next = Journal {
            pairing: None,
            public: Operation {
                operation,
                registration: proof.operation(),
                enrollment_epoch: epoch,
                target,
                intent: intent.clone(),
                phase: Phase::NeedsRead,
                cancelled: false,
                writes: 0,
            },
            security,
            attempt: 0,
            effect: 0,
            candidate,
            expected: None,
            observed: None,
            binding,
        };
        self.save_key_operation(&next)?;
        Ok(next.public)
    }
    pub fn issue_key_read(
        &mut self,
        token: MountToken,
        operation: OperationId,
        proof: &DeviceAuthorization,
    ) -> Result<ReadAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.key_authorization_context(token, proof)?;
        let mut next = required(&self.db, operation)?;
        self.registration_key_gate(operation, false)?;
        if sync::profiles::claims::key_owner(&self.db, operation)?
            .is_some_and(|p| p.phase != sync::profiles::claims::Phase::Reserved)
        {
            return Err(Error::RecoveryRequired);
        }
        if let Some(link) = next.pairing {
            self.pairing_key_readable(token, link.parent)?;
            self.key_effects_session.pairing_children.insert(operation);
        }
        if next.public.registration != proof.operation() {
            return Err(Error::StaleSession);
        }
        self.sync_session.retire_domain(operation);
        let serial = self.key_effects_session.retire(operation)?;
        check_binding(&self.db, &next)?;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        next.public.phase = Phase::NeedsRead;
        next.effect = 1;
        self.save_key_operation(&next)?;
        Ok(ReadAttempt {
            target: next.public.target,
            handle: Handle {
                mount: token,
                operation,
                attempt: next.attempt,
                serial,
                auth: proof.clone(),
                effect: 1,
            },
        })
    }
    pub fn finish_key_read(
        &mut self,
        attempt: ReadAttempt,
        result: ReadResult<'_>,
        private: &DevicePrivateKey,
    ) -> Result<Operation, Error> {
        let auth = attempt.handle.auth.clone();
        let mount = attempt.handle.mount;
        let mut next = self.consume_key_effect(attempt.handle)?;
        next.public.cancelled |= self
            .key_effects_session
            .cancelled
            .contains(&next.public.operation);
        next.effect = 0;
        match result {
            ReadResult::Unauthorized => {
                self.retire_device_authorization()?;
                next.public.phase = Phase::NeedsRead;
            }
            ReadResult::Unavailable => next.public.phase = Phase::NeedsRead,
            ReadResult::Missing => {
                next.observed = None;
                if matches!(next.public.intent, Intent::PhiDomain)
                    && next.candidate.is_none()
                    && !next.public.cancelled
                {
                    let ark = self.open_authorized_ark(mount, &auth, private)?;
                    let key = SymmetricKey::generate().map_err(Error::Key)?;
                    next.candidate =
                        Some(profiles::seal(&key, "phi", None, &ark).map_err(Error::Key)?);
                }
                next.public.phase = if matches!(next.public.intent, Intent::PhiDomain)
                    && next.public.cancelled
                    && next.public.writes == 0
                {
                    Phase::Missing
                } else if matches!(
                    next.public.intent,
                    Intent::Register { .. } | Intent::PhiDomain
                ) {
                    Phase::NeedsWrite
                } else {
                    Phase::Missing
                };
            }
            ReadResult::Envelope(bytes) => {
                cipher(bytes).inspect_err(|_| {
                    self.profile_repair_key_failure(
                        next.public.operation,
                        phi_core::sync::profile_evidence::Failure::Malformed,
                    );
                })?;
                if next.pairing.is_some()
                    && matches!(next.public.intent, Intent::Register { .. })
                    && next.candidate.as_deref() != Some(bytes)
                {
                    return Err(Error::RecoveryRequired);
                }
                let ark = self.open_authorized_ark(mount, &auth, private)?;
                let payload = Payload::open(bytes, &ark).map_err(|error| {
                    self.profile_repair_key_failure(
                        next.public.operation,
                        phi_core::sync::profile_evidence::Failure::Malformed,
                    );
                    Error::Key(error)
                })?;
                if !matches!(next.public.intent, Intent::BackfillDefault { .. })
                    && next.public.intent.desired()
                    && payload.is_default() == Some(false)
                {
                    self.profile_repair_key_failure(
                        next.public.operation,
                        phi_core::sync::profile_evidence::Failure::DefaultMismatch,
                    );
                    return Err(Error::ProfileDefaultMismatch);
                }
                next.observed = Some(bytes.to_vec());
                next.public.phase = Phase::Ready;
                if matches!(next.public.intent, Intent::BackfillDefault { .. })
                    && payload.is_default() != Some(true)
                    && payload.is_default() != Some(next.public.intent.desired())
                {
                    if next.public.writes >= 3 {
                        next.public.phase = Phase::Contended;
                    } else {
                        if next.expected.as_deref() != Some(bytes) {
                            let new = profiles::backfill_default(
                                bytes,
                                next.public.intent.desired(),
                                &ark,
                            )
                            .map_err(Error::Key)?
                            .ok_or(Error::InvalidData)?;
                            cipher(&new)?;
                            next.expected = Some(bytes.to_vec());
                            next.candidate = Some(new);
                        }
                        next.public.phase = Phase::NeedsWrite;
                    }
                }
            }
        }
        self.save_key_operation(&next)?;
        if !next.public.cancelled {
            match next.public.phase {
                Phase::NeedsWrite => {
                    self.key_effects_session
                        .permits
                        .insert(next.public.operation, (true, auth));
                }
                Phase::Ready => {
                    self.key_effects_session
                        .permits
                        .insert(next.public.operation, (false, auth));
                }
                _ => {}
            }
        } else if next.public.writes > 0
            && next.public.phase == Phase::NeedsWrite
            && matches!(
                next.public.intent,
                Intent::Register { .. } | Intent::PhiDomain
            )
        {
            // A fresh Missing observation permits only an exact retained retry.
            // Ordinary write and key-use APIs continue to reject cancellation.
            self.key_effects_session
                .permits
                .insert(next.public.operation, (true, auth));
        }
        Ok(next.public)
    }
    pub fn issue_key_write(
        &mut self,
        token: MountToken,
        operation: OperationId,
        proof: &DeviceAuthorization,
    ) -> Result<WriteAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_key_write_inner(token, operation, proof, false)
    }
    /// Settle a cancelled, previously dispatched create after a fresh Missing
    /// read. Reuses the exact target and ciphertext; never resumes key use or
    /// pairing, creates a new candidate, or permits a first write after cancel.
    pub fn retry_cancelled_key_create(
        &mut self,
        token: MountToken,
        operation: OperationId,
        proof: &DeviceAuthorization,
    ) -> Result<WriteAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_key_write_inner(token, operation, proof, true)
    }
    fn issue_key_write_inner(
        &mut self,
        token: MountToken,
        operation: OperationId,
        proof: &DeviceAuthorization,
        reconciliation: bool,
    ) -> Result<WriteAttempt, Error> {
        self.key_authorization_context(token, proof)?;
        if self.key_effects_session.permits.get(&operation) != Some(&(true, proof.clone())) {
            return Err(Error::RecoveryRequired);
        }
        let mut next = required(&self.db, operation)?;
        if reconciliation {
            if !next.public.cancelled
                || next.public.writes == 0
                || !matches!(
                    next.public.intent,
                    Intent::Register { .. } | Intent::PhiDomain
                )
                || next.expected.is_some()
                || next.candidate.is_none()
            {
                return Err(Error::RecoveryRequired);
            }
        } else if next.public.cancelled || self.key_effects_session.cancelled.contains(&operation) {
            return Err(Error::RecoveryRequired);
        }
        self.registration_key_gate(operation, !reconciliation)?;
        if let Some(link) = next.pairing {
            if reconciliation {
                self.pairing_key_readable(token, link.parent)?;
            } else {
                self.pairing_key_writable(token, link.parent)?;
            }
        }
        if next.public.registration != proof.operation() || next.public.phase != Phase::NeedsWrite {
            return Err(Error::RecoveryRequired);
        }
        let serial = self.key_effects_session.retire(operation)?;
        check_binding(&self.db, &next)?;
        next.public.writes = next.public.writes.checked_add(1).ok_or(Error::Exhausted)?;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        next.public.phase = Phase::WriteUncertain;
        next.effect = 2;
        self.save_key_operation(&next)?;
        Ok(WriteAttempt {
            target: next.public.target,
            expected: next.expected,
            envelope: next.candidate.ok_or(Error::InvalidData)?,
            handle: Handle {
                mount: token,
                operation,
                attempt: next.attempt,
                serial,
                auth: proof.clone(),
                effect: 2,
            },
        })
    }
    pub fn finish_key_write(
        &mut self,
        attempt: WriteAttempt,
        result: WriteResult,
    ) -> Result<Operation, Error> {
        let mut next = self.consume_key_effect(attempt.handle)?;
        next.effect = 0;
        if result == WriteResult::Unauthorized {
            self.retire_device_authorization()?;
        }
        // Even an acknowledgement is not a fresh key/mapping proof. Re-read the
        // exact target; a lost reply or 409 never generates a replacement key.
        next.public.phase = if result == WriteResult::Conflict
            && matches!(next.public.intent, Intent::BackfillDefault { .. })
            && next.public.writes >= 3
        {
            Phase::Contended
        } else {
            Phase::NeedsRead
        };
        self.save_key_operation(&next)?;
        Ok(next.public)
    }
    pub fn cancel_key_operation(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Operation, Error> {
        self.review_owner(token)?;
        let candidate = self
            .ready(token)
            .and_then(|_| required(&self.db, operation));
        // Pairing and runtime claim children belong to their parent. Direct
        // cancellation would invalidate durable links, including completed history.
        if candidate.as_ref().is_ok_and(|next| next.pairing.is_some())
            || sync::profiles::claims::key_owner(&self.db, operation)?.is_some()
            || sync::profiles::register::key_owner(&self.db, operation)?.is_some()
        {
            return Err(Error::RecoveryRequired);
        }
        self.key_effects_session.cancelled.insert(operation);
        self.sync_session.retire_domain(operation);
        self.key_effects_session.retire(operation)?;
        let mut next = candidate?;
        if !next.public.cancelled {
            next.public.cancelled = true;
            next.effect = 0;
            self.save_key_operation(&next)?;
        }
        Ok(next.public)
    }
    pub fn open_key_payload(
        &self,
        token: MountToken,
        operation: OperationId,
        proof: &DeviceAuthorization,
        private: &DevicePrivateKey,
    ) -> Result<Payload, Error> {
        let next = self.key_open_journal(token, operation, proof)?;
        let ark = self.open_authorized_ark(token, proof, private)?;
        Payload::open(next.observed.as_deref().ok_or(Error::InvalidData)?, &ark).map_err(Error::Key)
    }
    pub(super) fn retire_runtime_claim_key(&mut self, operation: OperationId) -> Result<(), Error> {
        self.key_effects_session.cancelled.insert(operation);
        self.key_effects_session.retire(operation)?;
        Ok(())
    }
    pub(super) fn retire_runtime_claim_reads(
        &mut self,
        operation: OperationId,
    ) -> Result<(), Error> {
        self.key_effects_session.retire(operation)?;
        Ok(())
    }
    pub(super) fn key_open_journal(
        &self,
        token: MountToken,
        operation: OperationId,
        proof: &DeviceAuthorization,
    ) -> Result<Journal, Error> {
        self.key_authorization_context(token, proof)?;
        self.registration_key_gate(operation, true)?;
        if self.key_effects_session.permits.get(&operation) != Some(&(false, proof.clone())) {
            return Err(Error::RecoveryRequired);
        }
        let next = required(&self.db, operation)?;
        if let Some(link) = next.pairing {
            self.pairing_key_writable(token, link.parent)?;
        }
        check_binding(&self.db, &next)?;
        if next.public.cancelled
            || self.key_effects_session.cancelled.contains(&operation)
            || next.public.phase != Phase::Ready
            || next.public.registration != proof.operation()
        {
            return Err(Error::RecoveryRequired);
        }
        Ok(next)
    }
    pub(super) fn capture_domain_read(
        &self,
        token: MountToken,
        operation: OperationId,
        proof: &DeviceAuthorization,
    ) -> Result<DomainReadPermit, Error> {
        let next = self.key_open_journal(token, operation, proof)?;
        if next.public.target != Target::PhiDomain {
            return Err(Error::InvalidData);
        }
        Ok(DomainReadPermit {
            mount: token,
            operation,
            auth: proof.clone(),
            serial: *self
                .key_effects_session
                .serials
                .get(&operation)
                .ok_or(Error::RecoveryRequired)?,
            epoch: next.public.enrollment_epoch,
        })
    }
    pub(super) fn validate_domain_read(&self, permit: &DomainReadPermit) -> Result<(), Error> {
        self.key_open_journal(permit.mount, permit.operation, &permit.auth)?;
        if self.key_effects_session.serials.get(&permit.operation) != Some(&permit.serial) {
            return Err(Error::StaleSession);
        }
        Ok(())
    }
    pub(super) fn preview_domain_payload(
        &self,
        permit: &DomainReadPermit,
        private: &DevicePrivateKey,
    ) -> Result<Payload, Error> {
        self.validate_domain_read(permit)?;
        self.open_key_payload(permit.mount, permit.operation, &permit.auth, private)
    }
    pub(super) fn preview_ark(
        &self,
        permit: &DomainReadPermit,
        private: &DevicePrivateKey,
    ) -> Result<SymmetricKey, Error> {
        self.validate_domain_read(permit)?;
        self.open_authorized_ark(permit.mount, &permit.auth, private)
    }
    fn consume_key_effect(&mut self, handle: Handle) -> Result<Journal, Error> {
        self.key_authorization_context(handle.mount, &handle.auth)?;
        if self.key_effects_session.serials.get(&handle.operation) != Some(&handle.serial) {
            return Err(Error::StaleSession);
        }
        let next = required(&self.db, handle.operation)?;
        self.registration_key_gate(handle.operation, false)?;
        if let Some(link) = next.pairing {
            self.pairing_key_readable(handle.mount, link.parent)?;
        }
        if next.attempt != handle.attempt
            || next.effect != handle.effect
            || next.public.registration != handle.auth.operation()
        {
            return Err(Error::StaleSession);
        }
        self.key_effects_session.retire(handle.operation)?;
        check_binding(&self.db, &next)?;
        Ok(next)
    }
    fn save_key_operation(&mut self, next: &Journal) -> Result<(), Error> {
        next.validate_shape()?;
        self.commit_lifecycle(|db| next.write(db))
    }
    pub(super) fn retire_pairing_key_handles(&mut self) -> Result<(), Error> {
        self.pairing_session.native_handles.clear();
        self.pairing_session.native_receipts.clear();
        let children: Vec<_> = self
            .key_effects_session
            .pairing_children
            .iter()
            .copied()
            .collect();
        for child in children {
            self.key_effects_session.retire(child)?;
        }
        Ok(())
    }
    pub(super) fn pairing_created_key_matches(
        &self,
        token: MountToken,
        operation: OperationId,
        proof: &DeviceAuthorization,
    ) -> Result<bool, Error> {
        self.key_authorization_context(token, proof)?;
        let next = required(&self.db, operation)?;
        Ok(next.pairing.is_some()
            && !next.public.cancelled
            && next.public.phase == Phase::Ready
            && self.key_effects_session.permits.get(&operation) == Some(&(false, proof.clone()))
            && matches!(next.public.intent, Intent::Register { .. })
            && next.candidate.is_some()
            && next.candidate == next.observed)
    }
}
impl Journal {
    pub(super) fn observed_envelope(&self) -> Option<&[u8]> {
        self.observed.as_deref()
    }
    pub(super) fn cancel(&mut self) {
        self.public.cancelled = true;
        self.effect = 0;
    }
    pub(super) fn write(&self, db: &Connection) -> Result<(), Error> {
        self.validate_shape()?;
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,evidence,decision_digest,attempt_count,outcome) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(operation_uuid) DO UPDATE SET stage=excluded.stage,evidence=excluded.evidence,decision_digest=excluded.decision_digest,attempt_count=excluded.attempt_count,outcome=excluded.outcome",params![self.public.operation.as_bytes().as_slice(),self.public.intent.kind(),if self.pairing.is_some(){2}else{1},self.public.phase as i64,self.public.enrollment_epoch,self.security,self.public.target.as_bytes(),self.evidence(),self.digest().as_slice(),self.attempt,if self.public.cancelled {Some(1_i64)}else{None}])?;
        Ok(())
    }
}

fn cipher(bytes: &[u8]) -> Result<(), Error> {
    if !(29..=MAX_ENVELOPE).contains(&bytes.len()) || bytes[0] != 1 {
        Err(Error::InvalidData)
    } else {
        Ok(())
    }
}
fn put(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes {
        None => out.extend_from_slice(&u32::MAX.to_be_bytes()),
        Some(bytes) => {
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
    }
}
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let out = input
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *input = &input[N..];
    Ok(out)
}
fn blob(input: &mut &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let n = u32::from_be_bytes(take(input)?);
    if n == u32::MAX {
        return Ok(None);
    }
    let n = n as usize;
    let out = input.get(..n).ok_or(Error::InvalidData)?.to_vec();
    *input = &input[n..];
    Ok(Some(out))
}
fn required(db: &Connection, op: OperationId) -> Result<Journal, Error> {
    read(db, op)?.ok_or(Error::InvalidData)
}
pub(super) fn read(db: &Connection, operation: OperationId) -> Result<Option<Journal>, Error> {
    let mut stmt=db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = stmt.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let kind = row.get::<_, i64>(0)?;
    if !matches!(kind, 5 | 6) {
        return Err(Error::OperationIdConflict);
    }
    let format = row.get::<_, i64>(1)?;
    if format != 1 && !(format == 2 && kind == 5) {
        return Err(Error::UnsupportedState);
    }
    let evidence: Vec<u8> = row.get(10)?;
    if evidence.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut bytes = evidence
        .strip_prefix(if kind == 6 { DOMAIN_MAGIC } else { MAGIC })
        .ok_or(Error::InvalidData)?;
    let pairing = if format == 2 {
        Some(PairingLink {
            parent: OperationId::from_bytes(take(&mut bytes)?),
            ordinal: u64::from_be_bytes(take(&mut bytes)?),
        })
    } else {
        None
    };
    let registration = OperationId::from_bytes(take(&mut bytes)?);
    let flags = take::<4>(&mut bytes)?;
    let writes = u64::from_be_bytes(take(&mut bytes)?);
    if flags[1] > 1 || flags[2] > 1 {
        return Err(Error::InvalidData);
    }
    let raw_target: Vec<u8> = row.get(5)?;
    let target = if kind == 6 {
        if raw_target != b"phi" {
            return Err(Error::InvalidData);
        }
        Target::PhiDomain
    } else {
        Target::Profile(ProfileUuid::from_utf8(&raw_target).map_err(|_| Error::InvalidData)?)
    };
    let name = String::from_utf8(blob(&mut bytes)?.ok_or(Error::InvalidData)?)
        .map_err(|_| Error::InvalidData)?;
    let local = blob(&mut bytes)?
        .map(|v| {
            String::from_utf8(v)
                .map_err(|_| Error::InvalidData)
                .and_then(|s| LocalProfileId::new(s).map_err(|_| Error::InvalidData))
        })
        .transpose()?;
    let binding = if local.is_some() {
        Some(Binding {
            profile_revision: i64::from_be_bytes(take(&mut bytes)?),
            mapping_revision: i64::from_be_bytes(take(&mut bytes)?),
            provenance: i64::from_be_bytes(take(&mut bytes)?),
            guid: String::from_utf8(blob(&mut bytes)?.ok_or(Error::InvalidData)?)
                .map_err(|_| Error::InvalidData)?,
        })
    } else {
        None
    };
    let intent = match flags[0] {
        1 => Intent::Register {
            name,
            is_default: flags[1] == 1,
        },
        2 | 3 if name.is_empty() => {
            let Target::Profile(profile) = &target else {
                return Err(Error::InvalidData);
            };
            if flags[0] == 2 {
                Intent::Adopt {
                    profile: profile.clone(),
                    local_is_default: flags[1] == 1,
                }
            } else {
                Intent::BackfillDefault {
                    profile: profile.clone(),
                    local: local.ok_or(Error::InvalidData)?,
                }
            }
        }
        4 if name.is_empty() => Intent::PhiDomain,
        _ => return Err(Error::InvalidData),
    };
    let next = Journal {
        pairing,
        public: Operation {
            operation,
            registration,
            enrollment_epoch: row.get(3)?,
            target,
            intent,
            phase: Phase::decode(row.get(2)?)?,
            cancelled: flags[2] == 1,
            writes,
        },
        security: row.get(4)?,
        attempt: row.get(12)?,
        effect: flags[3],
        candidate: blob(&mut bytes)?,
        expected: blob(&mut bytes)?,
        observed: blob(&mut bytes)?,
        binding,
    };
    if next.public.intent.kind() != kind || next.public.intent.desired() != (flags[1] == 1) {
        return Err(Error::InvalidData);
    }
    next.validate_shape()?;
    if !bytes.is_empty()
        || row.get::<_, Option<i64>>(6)?.is_some()
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(next.digest().as_slice())
        || row.get::<_, Option<i64>>(13)? != if next.public.cancelled { Some(1) } else { None }
        || read_receipt(db, operation)?.is_some()
    {
        return Err(Error::InvalidData);
    }
    if registration::journal_context(db, registration)?
        != (next.public.enrollment_epoch, next.security)
    {
        return Err(Error::InvalidData);
    }
    if matches!(next.public.intent, Intent::Register { .. }) || next.pairing.is_some() {
        let id: Vec<u8> = db.query_row(
            "SELECT store_uuid FROM store_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        let store = StoreId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?);
        if (matches!(next.public.intent, Intent::Register { .. })
            && next.public.target != Target::Profile(generate_profile_uuid(store, operation)))
            || next.pairing.is_some_and(|p| {
                phi_core::ids::generate_pairing_key_operation(store, p.parent, p.ordinal)
                    != operation
            })
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(Some(next))
}
pub(super) fn domain_context(
    db: &Connection,
    operation: OperationId,
) -> Result<(OperationId, i64, i64), Error> {
    if let Some(old) = retirement::read(db, operation)? {
        if old.kind != 6 {
            return Err(Error::InvalidData);
        }
        return Ok((
            old.source.ok_or(Error::InvalidData)?,
            old.epoch,
            old.security,
        ));
    }
    let next = required(db, operation)?;
    if next.public.target != Target::PhiDomain {
        return Err(Error::InvalidData);
    }
    Ok((
        next.public.registration,
        next.public.enrollment_epoch,
        next.security,
    ))
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    let mut stmt = db.prepare(
        "SELECT operation_uuid FROM lifecycle_journals WHERE kind IN (5,6) AND stage<>100",
    )?;
    let ids = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut domain_epochs = BTreeSet::new();
    for id in ids {
        let j = required(
            db,
            OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?),
        )?;
        if j.security != security {
            return Err(Error::RecoveryRequired);
        }
        if matches!(j.public.intent, Intent::PhiDomain)
            && !j.public.cancelled
            && !domain_epochs.insert(j.public.enrollment_epoch)
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

pub(super) fn require_reconciled_cleanup(db: &Connection) -> Result<(), Error> {
    let mut stmt = db.prepare(
        "SELECT operation_uuid FROM lifecycle_journals WHERE kind IN(5,6) AND stage<>100",
    )?;
    for id in stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))? {
        let id = OperationId::from_bytes(id?.try_into().map_err(|_| Error::InvalidData)?);
        let next = required(db, id)?;
        // Creation establishes key identity and must settle. Metadata-only
        // BackfillDefault CAS may arrive late after local retirement: it retains
        // the same key and cannot restore local authority (see I-36 policy).
        if next.public.writes > 0
            && !matches!(next.public.intent, Intent::BackfillDefault { .. })
            && next.public.phase != Phase::Ready
        {
            return Err(Error::CleanupPendingKeyOperation(id));
        }
    }
    Ok(())
}

/// A closed rollback copy can retain a duplicate adoption/default-flag GET.
/// Zero writes excludes any uncertain external mutation. A Ready journal of
/// the identical intent plus its current mapping proves that work was resolved. Never infer this
/// from a stage integer alone, and never apply this exception to key creation
/// or a dispatched CAS. The source journal remains intact in the core backup.
pub(super) fn require_rollback_settled(db: &Connection) -> Result<i64, Error> {
    let mut q = db.prepare("SELECT operation_uuid FROM lifecycle_journals WHERE kind IN(5,6)")?;
    let ids = q.query_map([], |r| r.get::<_, Vec<u8>>(0))?.collect::<Result<Vec<_>, _>>()?;
    let records = ids.into_iter().map(|id| {
        required(db, OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?))
    }).collect::<Result<Vec<_>, Error>>()?;
    let mut retained_reads = 0;
    for journal in &records {
        let op = &journal.public;
        if op.phase == Phase::Ready { continue; }
        let Target::Profile(target) = &op.target else { return Err(Error::RecoveryRequired) };
        if op.phase != Phase::NeedsRead || op.writes != 0 ||
            !matches!(&op.intent, Intent::Adopt { profile, .. } | Intent::BackfillDefault { profile, .. } if profile == target) ||
            matches!(&op.intent, Intent::BackfillDefault { local, .. } if !db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE local_id=? AND global_uuid=?)",params![local.as_str(),target.as_bytes()],|r|r.get::<_,bool>(0))?) ||
            journal.candidate.is_some() || journal.expected.is_some() || journal.observed.is_some() ||
            !db.query_row("SELECT EXISTS(SELECT 1 FROM profile_mappings m JOIN profiles p ON p.local_id=m.local_id WHERE m.global_uuid=? AND p.availability=0 AND p.scope=0)", [target.as_bytes()], |r| r.get::<_, bool>(0))? ||
            !records.iter().any(|peer| peer.public.phase == Phase::Ready && !peer.public.cancelled &&
                peer.public.target == op.target && peer.public.intent == op.intent && peer.public.enrollment_epoch == op.enrollment_epoch &&
                peer.security == journal.security && peer.observed.is_some()) {
            return Err(Error::RecoveryRequired);
        }
        retained_reads += 1;
    }
    Ok(retained_reads)
}
