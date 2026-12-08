//! Shared bootstrap, approved-key and recovery registration. Durable evidence is not fresh authority.
use super::*;
use phi_core::keys::{
    DevicePrivateKey, DevicePublicKey, SymmetricKey,
    bootstrap::Draft,
    devices::{self, Device, Observation},
    registration::{
        DeviceEnvelope, RecoveredDevice, open_device_envelope, open_matching_device_key,
    },
};

#[path = "data_imported_enrollment.rs"]
pub mod imported;
#[path = "data_registration_recovery.rs"]
pub mod recovery;

const RECOVERY_MAGIC: &[u8] = b"phi-recovery-registration-v1\0";
const MAGIC: &[u8] = b"phi-bootstrap-registration-v1\0";
const APPROVAL_MAGIC: &[u8] = b"phi-approval-registration-v1\0";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Stage {
    NeedsStatus = 1,
    ReadyToRegister = 2,
    RegistrationUncertain = 3,
    NeedsEnvelope = 4,
    Registered = 5,
    Revoked = 6,
    JoinRequired = 7,
    Cancelled = 8,
    /// An imported enrollment (kind 41) that is never unlocked: only the
    /// target of a removal or a reset of the device (M6-4).
    Inactive = 9,
}
impl Stage {
    fn terminal(self) -> bool {
        matches!(
            self,
            Self::Revoked | Self::JoinRequired | Self::Cancelled | Self::Inactive
        )
    }
    fn decode(value: i64) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::NeedsStatus),
            2 => Ok(Self::ReadyToRegister),
            3 => Ok(Self::RegistrationUncertain),
            4 => Ok(Self::NeedsEnvelope),
            5 => Ok(Self::Registered),
            6 => Ok(Self::Revoked),
            7 => Ok(Self::JoinRequired),
            8 => Ok(Self::Cancelled),
            9 => Ok(Self::Inactive),
            _ => Err(Error::UnsupportedState),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registration {
    pub operation: OperationId,
    pub origin: Origin,
    pub enrollment_epoch: i64,
    pub stage: Stage,
    pub was_registered: bool,
    pub name: String,
    pub platform: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Origin {
    Bootstrap(OperationId),
    Approval(OperationId),
    Recovery,
    /// The enrollment that a legacy client's store carried into the import
    /// (lifecycle kind 41, M6-4).
    Imported,
}
impl Origin {
    fn operation(self) -> Option<OperationId> {
        match self {
            Self::Bootstrap(op) | Self::Approval(op) => Some(op),
            Self::Recovery | Self::Imported => None,
        }
    }
}
#[derive(Clone, Debug)]
enum Material {
    Bootstrap(Draft),
    Recovery(RecoveredDevice),
    Approval {
        grant: approval::GrantSnapshot,
        payload: DeviceEnvelope,
    },
    Imported(Box<imported::Record>),
}
impl Material {
    /// The device's public key. Only an imported enrollment can lack it.
    fn device(&self) -> Option<&DevicePublicKey> {
        match self {
            Self::Bootstrap(d) => Some(d.device()),
            Self::Recovery(d) => Some(d.payload().device()),
            Self::Approval { payload, .. } => Some(payload.device()),
            Self::Imported(r) => r.key.as_ref(),
        }
    }
    /// The service's identity of the device.
    fn device_id(&self) -> String {
        match self {
            Self::Imported(r) => r.enrollment.device_key_id.clone(),
            other => other.device().map(DevicePublicKey::id).unwrap_or_default(),
        }
    }
    fn envelope(&self) -> &[u8] {
        match self {
            Self::Bootstrap(d) => d.device_envelope(),
            Self::Recovery(d) => d.payload().envelope(),
            Self::Approval { payload, .. } => payload.envelope(),
            Self::Imported(r) => r.envelope.as_ref().map_or(&[], |e| e.as_slice()),
        }
    }
    fn digest(&self) -> [u8; 32] {
        match self {
            Self::Bootstrap(d) => d.digest(),
            Self::Recovery(d) => Sha256::digest(d.encode()).into(),
            Self::Approval { grant, .. } => grant.digest(),
            Self::Imported(r) => Sha256::digest(imported::evidence(&r.enrollment)).into(),
        }
    }
    fn kind(&self) -> i64 {
        match self {
            Self::Bootstrap(_) => 2,
            Self::Recovery(_) => 8,
            Self::Approval { .. } => 4,
            Self::Imported(_) => imported::KIND,
        }
    }
    fn parent_cancelled(&self) -> bool {
        matches!(self,Self::Approval{grant,..} if grant.cancelled)
    }
    fn open(&self, bytes: &[u8], private: &DevicePrivateKey) -> Result<SymmetricKey, Error> {
        match self {
            Self::Bootstrap(d) => d
                .open_registered_envelope(bytes, private)
                .map_err(Error::Key),
            Self::Recovery(d) => open_matching_device_key(
                bytes,
                d.payload().envelope(),
                d.payload().device(),
                private,
            )
            .map_err(Error::Key),
            Self::Approval { grant, .. } => {
                open_matching_device_key(bytes, &grant.envelope, &grant.device, private)
                    .map_err(Error::Key)
            }
            // A bound record compares with the envelope it kept, as a
            // recovery registration does. Before binding, the private key
            // must have the record's device ID (and the learned key, if
            // any); the service's envelope then opens with it.
            Self::Imported(r) => match (&r.key, &r.envelope) {
                (Some(key), Some(kept)) => {
                    open_matching_device_key(bytes, kept, key, private).map_err(Error::Key)
                }
                (learned, _) => {
                    let public = private.public_key().map_err(Error::Key)?;
                    if public.id() != r.enrollment.device_key_id
                        || learned.as_ref().is_some_and(|k| k != &public)
                    {
                        return Err(Error::Key(phi_core::keys::Error::DecryptFailed));
                    }
                    open_device_envelope(bytes, &public, private).map_err(Error::Key)
                }
            },
        }
    }
}
struct Journal {
    public: Registration,
    material: Material,
    security: i64,
    attempt: i64,
    effect: u8,
    missing_envelope: bool,
}
impl Journal {
    fn evidence(&self) -> Vec<u8> {
        let mut out = match &self.material {
            Material::Imported(r) => {
                return imported::state_evidence(
                    r,
                    [
                        u8::from(self.public.was_registered),
                        u8::from(self.missing_envelope),
                        self.effect,
                    ],
                );
            }
            Material::Recovery(d) => {
                let mut out = RECOVERY_MAGIC.to_vec();
                let bytes = d.encode();
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(&bytes);
                out
            }
            material => {
                let mut out = if material.kind() == 2 {
                    MAGIC
                } else {
                    APPROVAL_MAGIC
                }
                .to_vec();
                if let Some(source) = self.public.origin.operation() {
                    out.extend_from_slice(source.as_bytes());
                }
                out.extend_from_slice(&material.digest());
                if let Material::Approval { payload, .. } = material {
                    out.extend_from_slice(payload.envelope());
                }
                out
            }
        };
        out.extend_from_slice(&[
            u8::from(self.public.was_registered),
            u8::from(self.missing_envelope),
            self.effect,
        ]);
        for value in [&self.public.name, &self.public.platform] {
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        out
    }
    fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(match self.material.kind() {
            2 => b"phi-device-registration-journal-v1\0".as_slice(),
            4 => b"phi-approved-device-registration-journal-v1\0".as_slice(),
            imported::KIND => b"phi-imported-enrollment-journal-v1\0".as_slice(),
            _ => b"phi-recovery-device-registration-journal-v1\0".as_slice(),
        });
        h.update(self.public.operation.as_bytes());
        for value in [
            self.public.stage as i64,
            self.public.enrollment_epoch,
            self.security,
            self.attempt,
        ] {
            h.update(value.to_be_bytes());
        }
        h.update(self.evidence());
        h.finalize().into()
    }
    fn outcome(&self) -> Option<i64> {
        match self.public.stage {
            Stage::Registered => Some(1),
            Stage::Revoked => Some(2),
            Stage::JoinRequired => Some(3),
            Stage::Cancelled => Some(4),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Permit {
    Register(OperationId),
    Envelope(OperationId),
}
#[derive(Default)]
pub(super) struct Session {
    serial: u64,
    permit: Option<Permit>,
    authorized: Option<OperationId>,
    parent_serial: Option<u64>,
    recovery: Option<recovery::Pending>,
    cancelled_recoveries: std::collections::BTreeSet<OperationId>,
}
impl Session {
    pub(super) fn generation(&self) -> u64 {
        self.serial
    }
    fn invalidate(&mut self) -> Result<(), Error> {
        self.recovery = None;
        self.permit = None;
        self.authorized = None;
        self.parent_serial = None;
        self.serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(())
    }
}
#[derive(Debug)]
struct Handle {
    mount: MountToken,
    operation: OperationId,
    attempt: i64,
    serial: u64,
    effect: u8,
    parent_serial: Option<u64>,
}
/// `candidate` is the public key of the host's private key for an imported
/// enrollment that is not bound yet: the device's status is observed for it.
#[derive(Debug)]
pub struct StatusAttempt(Handle, Option<DevicePublicKey>);
#[derive(Debug)]
pub struct EnvelopeAttempt {
    handle: Handle,
    device_id: String,
}
impl EnvelopeAttempt {
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
}
#[derive(Debug)]
pub struct RegisterAttempt {
    handle: Handle,
    material: Material,
    device: DevicePublicKey,
    name: String,
    platform: String,
}
impl RegisterAttempt {
    pub fn bootstrap_draft(&self) -> Option<&Draft> {
        match &self.material {
            Material::Bootstrap(draft) => Some(draft),
            _ => None,
        }
    }
    pub fn device(&self) -> &DevicePublicKey {
        &self.device
    }
    pub fn envelope(&self) -> &[u8] {
        self.material.envelope()
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn platform(&self) -> &str {
        &self.platform
    }
}
/// Valid only while the same account owner still recognizes this fresh proof.
/// Enrollment/mappings and publication gates remain independent requirements.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceAuthorization {
    mount: MountToken,
    operation: OperationId,
    serial: u64,
    parent_serial: Option<u64>,
}
impl DeviceAuthorization {
    pub(super) fn operation(&self) -> OperationId {
        self.operation
    }
}
pub(super) fn journal_context(
    db: &Connection,
    operation: OperationId,
) -> Result<(i64, i64), Error> {
    if let Some(old) = retirement::read(db, operation)? {
        if !matches!(old.kind, 2 | 4 | 8 | imported::KIND) {
            return Err(Error::InvalidData);
        }
        return Ok((old.epoch, old.security));
    }
    let next = required(db, operation)?;
    Ok((next.public.enrollment_epoch, next.security))
}
pub enum StatusResult<'a> {
    Devices(&'a [Device]),
    Unauthorized,
    Unavailable,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterResult {
    /// A definitive invalid-input refusal, never a transport or generic 5xx error.
    InvalidRequest,
    Acknowledged,
    Unknown,
    Unauthorized,
    Revoked,
    PublicKeyMismatch,
}
pub enum EnvelopeResult<'a> {
    Envelope(&'a [u8]),
    Missing,
    Unauthorized,
    Unavailable,
}

impl Store<'_, '_> {
    pub(super) fn authorized_device_id(
        &self,
        token: MountToken,
        proof: &DeviceAuthorization,
    ) -> Result<String, Error> {
        self.key_authorization_context(token, proof)?;
        Ok(required(&self.db, proof.operation)?
            .material
            .device()
            .ok_or(Error::InvalidData)?
            .id())
    }
    pub(super) fn key_authorization_context(
        &self,
        token: MountToken,
        proof: &DeviceAuthorization,
    ) -> Result<(i64, i64), Error> {
        self.validate_device_authorization(token, proof)?;
        let next = required(&self.db, proof.operation)?;
        if let Origin::Bootstrap(parent) = next.public.origin
            && enrollment::bootstrap(&self.db, parent)?.phase
                != enrollment::Phase::RecoveryConfirmed
        {
            return Err(Error::RecoveryRequired);
        }
        Ok((next.public.enrollment_epoch, next.security))
    }
    pub(super) fn open_authorized_ark(
        &self,
        token: MountToken,
        proof: &DeviceAuthorization,
        private: &DevicePrivateKey,
    ) -> Result<SymmetricKey, Error> {
        self.key_authorization_context(token, proof)?;
        let next = required(&self.db, proof.operation)?;
        next.material.open(next.material.envelope(), private)
    }
    /// Seals the account key for the device key `recipient`, for the
    /// approval of that device's join (ABI 1.60), and names this device by
    /// the ID that the service holds for it. The account key is opened with
    /// `private` under `proof`, the authorization of the pass that reached
    /// `Ready`, sealed and wiped: only the envelope leaves. This device's own
    /// key is refused. Nothing is written.
    pub fn seal_account_key_for(
        &self,
        token: MountToken,
        proof: &DeviceAuthorization,
        private: &DevicePrivateKey,
        recipient: &DevicePublicKey,
    ) -> Result<(Vec<u8>, String), Error> {
        if private.public_key().map_err(Error::Key)? == *recipient {
            return Err(Error::InvalidData);
        }
        let device = self.authorized_device_id(token, proof)?;
        let key = self.open_authorized_ark(token, proof, private)?;
        let envelope = phi_core::keys::seal_device(key.expose(), recipient).map_err(Error::Key)?;
        Ok((envelope, device))
    }
    /// Seals the account key again for this device's own key, for the
    /// naming of this device's envelope with its key state, and names this
    /// device by the ID that the service holds for it. `current` is this
    /// device's envelope as the service answered it; it is opened with
    /// `private` under `proof` by the same rule as at the unlock, so the key
    /// is the one that this registration holds. Only the new envelope
    /// leaves; the account key is wiped, and nothing is written.
    pub fn reseal_own_account_key(
        &self,
        token: MountToken,
        proof: &DeviceAuthorization,
        private: &DevicePrivateKey,
        current: &[u8],
    ) -> Result<(Vec<u8>, String), Error> {
        let device = self.authorized_device_id(token, proof)?;
        self.key_authorization_context(token, proof)?;
        let key = required(&self.db, proof.operation)?
            .material
            .open(current, private)?;
        let public = private.public_key().map_err(Error::Key)?;
        let envelope = phi_core::keys::seal_device(key.expose(), &public).map_err(Error::Key)?;
        Ok((envelope, device))
    }
    pub(super) fn retire_device_authorization(&mut self) -> Result<(), Error> {
        self.sync_session.retire();
        self.registration_session.invalidate()
    }
    pub fn inspect_registration(
        &self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<Option<Registration>, Error> {
        self.ready(token)?;
        Ok(read(&self.db, operation)?.map(|v| v.public))
    }
    /// The registration of this store's enrollment when the store is paired
    /// (a completed pairing, or an imported enrollment that is not inactive,
    /// that no local retirement superseded) and that registration ended: the
    /// device must join again (JoinRequired) or the service revoked it
    /// (Revoked). Such a store refuses a join until a cleanup of its sync
    /// setup retires the enrollment; the runtime's join runs that cleanup
    /// first (the coordinator's ruling of 2026-12-03). Read-only; it grants
    /// nothing.
    pub fn ended_enrollment(&self, token: MountToken) -> Result<Option<Registration>, Error> {
        self.ready(token)?;
        match pairing::require_unpaired(&self.db) {
            Ok(()) => return Ok(None),
            Err(Error::RecoveryRequired) => {}
            Err(error) => return Err(error),
        }
        let Some(state) = crate::data::sync::read_state(&self.db)? else {
            return Ok(None);
        };
        Ok(records(&self.db)?
            .into_iter()
            .find(|next| {
                next.public.enrollment_epoch == state.enrollment_epoch
                    && matches!(next.public.stage, Stage::JoinRequired | Stage::Revoked)
            })
            .map(|next| next.public))
    }
    /// The registration that belongs to this bootstrap, if one is staged. A
    /// bootstrap has one at most, so a setup finds here the operation that
    /// it continues instead of staging another. It reads durable state only
    /// and grants nothing.
    pub fn bootstrap_registration(
        &self,
        token: MountToken,
        bootstrap: OperationId,
    ) -> Result<Option<Registration>, Error> {
        self.ready(token)?;
        Ok(records(&self.db)?
            .into_iter()
            .map(|journal| journal.public)
            .find(|registration| registration.origin == Origin::Bootstrap(bootstrap)))
    }
    pub fn stage_bootstrap_registration(
        &mut self,
        token: MountToken,
        operation: OperationId,
        bootstrap: OperationId,
        name: &str,
        platform: &str,
    ) -> Result<Registration, Error> {
        self.ready(token)?;
        self.require_sync_available()?;
        if operation == bootstrap || read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        if let Some(old) = read(&self.db, operation)? {
            return if old.public.origin == Origin::Bootstrap(bootstrap)
                && old.public.name == name
                && old.public.platform == platform
            {
                Ok(old.public)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        validate_labels(name, platform)?;
        if name
            .len()
            .checked_add(platform.len())
            .is_none_or(|len| len > wire::MAX_MESSAGE_BYTES - 128)
        {
            return Err(Error::InvalidData);
        }
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=2 AND stage<>100)",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::RecoveryRequired);
        }
        let parent = parent(&self.db, bootstrap)?;
        let next = Journal {
            public: Registration {
                operation,
                origin: Origin::Bootstrap(bootstrap),
                enrollment_epoch: parent.enrollment_epoch,
                stage: Stage::NeedsStatus,
                was_registered: false,
                name: name.into(),
                platform: platform.into(),
            },
            material: Material::Bootstrap(parent.draft),
            security: token.security,
            attempt: 0,
            effect: 0,
            missing_envelope: false,
        };
        self.save_registration(&next)?;
        Ok(next.public)
    }
    pub fn stage_approval_registration(
        &mut self,
        token: MountToken,
        operation: OperationId,
        approval: OperationId,
        private: &DevicePrivateKey,
        name: &str,
        platform: &str,
    ) -> Result<Registration, Error> {
        self.ready(token)?;
        self.require_sync_available()?;
        if operation == approval || read_receipt(&self.db, operation)?.is_some() {
            return Err(Error::OperationIdConflict);
        }
        if let Some(old) = read(&self.db, operation)? {
            return if old.public.origin == Origin::Approval(approval)
                && old.public.name == name
                && old.public.platform == platform
                && old.material.device() == Some(&private.public_key().map_err(Error::Key)?)
            {
                Ok(old.public)
            } else {
                Err(Error::OperationIdConflict)
            };
        }
        validate_labels(name, platform)?;
        if name
            .len()
            .checked_add(platform.len())
            .is_none_or(|len| len > wire::MAX_MESSAGE_BYTES - 256)
        {
            return Err(Error::InvalidData);
        }
        for old in records(&self.db)? {
            if old.public.origin == Origin::Approval(approval)
                || (!old.public.stage.terminal() && !old.material.parent_cancelled())
            {
                return Err(Error::RecoveryRequired);
            }
        }
        let key = self.open_approval_grant(token, approval, private)?;
        let grant = approval::grant_snapshot(&self.db, approval)?;
        let payload = DeviceEnvelope::seal(&key, &grant.device).map_err(Error::Key)?;
        let next = Journal {
            public: Registration {
                operation,
                origin: Origin::Approval(approval),
                enrollment_epoch: grant.epoch,
                stage: Stage::NeedsStatus,
                was_registered: false,
                name: name.into(),
                platform: platform.into(),
            },
            material: Material::Approval { grant, payload },
            security: token.security,
            attempt: 0,
            effect: 0,
            missing_envelope: false,
        };
        self.retire_device_authorization()?;
        self.save_registration(&next)?;
        Ok(next.public)
    }
    pub fn issue_device_status(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<StatusAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        let next = required(&self.db, operation)?;
        if next.public.stage.terminal() {
            return Err(Error::RecoveryRequired);
        }
        if next.material.device().is_none() {
            // An imported enrollment that is not bound is checked only by
            // the unlock, with the host's key (`issue_startup_status`).
            return Err(Error::RecoveryRequired);
        }
        Ok(StatusAttempt(
            self.issue_registration_effect(token, next, 1)?,
            None,
        ))
    }
    /// The unlock's status check. For an imported enrollment (kind 41) the
    /// host's key must have the record's device ID first (the coordinator's
    /// ruling R1): otherwise the record ends JoinRequired, the existing
    /// status of a device that must join again (ruling R2). Nothing is
    /// minted, no key of the host is touched and no data is removed; `None`
    /// says so. Every other registration is checked as before.
    pub(super) fn issue_startup_status(
        &mut self,
        token: MountToken,
        operation: OperationId,
        private: &DevicePrivateKey,
    ) -> Result<Option<StatusAttempt>, Error> {
        let next = required(&self.db, operation)?;
        let Material::Imported(record) = &next.material else {
            return self.issue_device_status(token, operation).map(Some);
        };
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        if next.public.stage.terminal() {
            return Err(Error::RecoveryRequired);
        }
        let public = private.public_key().map_err(Error::Key)?;
        if public.id() != record.enrollment.device_key_id
            || record.key.as_ref().is_some_and(|k| k != &public)
        {
            let mut next = next;
            next.public.stage = Stage::JoinRequired;
            next.effect = 0;
            self.retire_device_authorization()?;
            self.save_registration(&next)?;
            return Ok(None);
        }
        let candidate = record.key.is_none().then_some(public);
        Ok(Some(StatusAttempt(
            self.issue_registration_effect(token, next, 1)?,
            candidate,
        )))
    }
    pub fn finish_device_status(
        &mut self,
        attempt: StatusAttempt,
        result: StatusResult<'_>,
    ) -> Result<Registration, Error> {
        let candidate = attempt.1;
        let mut next = self.consume_registration_effect(attempt.0)?;
        let device = next
            .material
            .device()
            .cloned()
            .or(candidate)
            .ok_or(Error::StaleSession)?;
        next.public.stage = match result {
            StatusResult::Unauthorized | StatusResult::Unavailable => Stage::NeedsStatus,
            StatusResult::Devices(devices) => match devices::observe(&device, devices) {
                Observation::Missing if !next.public.was_registered => Stage::ReadyToRegister,
                Observation::Missing | Observation::PublicKeyMismatch => Stage::JoinRequired,
                Observation::Revoked => Stage::Revoked,
                Observation::Active if next.missing_envelope && !next.public.was_registered => {
                    Stage::ReadyToRegister
                }
                Observation::Active => Stage::NeedsEnvelope,
                Observation::Invalid => return Err(Error::InvalidData),
            },
        };
        next.effect = 0;
        self.save_registration(&next)?;
        self.registration_session.permit = match next.public.stage {
            Stage::ReadyToRegister => Some(Permit::Register(next.public.operation)),
            Stage::NeedsEnvelope => Some(Permit::Envelope(next.public.operation)),
            _ => None,
        };
        self.registration_session.parent_serial = self.registration_parent_serial(&next)?;
        Ok(next.public)
    }
    pub fn issue_device_registration(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<RegisterAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        if self.registration_session.permit != Some(Permit::Register(operation)) {
            return Err(Error::RecoveryRequired);
        }
        let mut next = required(&self.db, operation)?;
        if self.registration_session.parent_serial != self.registration_parent_serial(&next)? {
            return Err(Error::StaleSession);
        }
        if next.public.stage != Stage::ReadyToRegister || next.public.was_registered {
            return Err(Error::RecoveryRequired);
        }
        validate_labels(&next.public.name, &next.public.platform)?;
        let device = next
            .material
            .device()
            .cloned()
            .ok_or(Error::RecoveryRequired)?;
        next.public.stage = Stage::RegistrationUncertain;
        let material = next.material.clone();
        let name = next.public.name.clone();
        let platform = next.public.platform.clone();
        let handle = self.issue_registration_effect(token, next, 2)?;
        Ok(RegisterAttempt {
            handle,
            material,
            device,
            name,
            platform,
        })
    }
    pub fn finish_device_registration(
        &mut self,
        attempt: RegisterAttempt,
        result: RegisterResult,
    ) -> Result<Registration, Error> {
        let mut next = self.consume_registration_effect(attempt.handle)?;
        next.public.stage = match result {
            RegisterResult::Revoked => Stage::Revoked,
            RegisterResult::PublicKeyMismatch | RegisterResult::InvalidRequest => {
                Stage::JoinRequired
            }
            _ => Stage::NeedsStatus,
        };
        next.effect = 0;
        next.missing_envelope = false;
        self.save_registration(&next)?;
        Ok(next.public)
    }
    pub fn issue_device_envelope(
        &mut self,
        token: MountToken,
        operation: OperationId,
    ) -> Result<EnvelopeAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        if self.registration_session.permit != Some(Permit::Envelope(operation)) {
            return Err(Error::RecoveryRequired);
        }
        let next = required(&self.db, operation)?;
        if self.registration_session.parent_serial != self.registration_parent_serial(&next)? {
            return Err(Error::StaleSession);
        }
        if next.public.stage != Stage::NeedsEnvelope {
            return Err(Error::RecoveryRequired);
        }
        let device_id = next.material.device_id();
        Ok(EnvelopeAttempt {
            handle: self.issue_registration_effect(token, next, 3)?,
            device_id,
        })
    }
    pub fn finish_device_envelope(
        &mut self,
        attempt: EnvelopeAttempt,
        result: EnvelopeResult<'_>,
        private: &DevicePrivateKey,
    ) -> Result<Option<(DeviceAuthorization, SymmetricKey)>, Error> {
        let mut next = self.consume_registration_effect(attempt.handle)?;
        let key = match result {
            EnvelopeResult::Envelope(bytes) => Some(next.material.open(bytes, private)?),
            _ => None,
        };
        next.public.stage = match result {
            EnvelopeResult::Envelope(bytes) => {
                // An imported enrollment is bound here, in the same lifecycle
                // commit that records the device registered: the key that
                // opened the service's envelope, and that envelope.
                if let Material::Imported(record) = &mut next.material
                    && record.envelope.is_none()
                {
                    record.key = Some(private.public_key().map_err(Error::Key)?);
                    record.envelope = Some(bytes.try_into().map_err(|_| Error::InvalidData)?);
                }
                next.public.was_registered = true;
                next.missing_envelope = false;
                Stage::Registered
            }
            EnvelopeResult::Missing if next.public.was_registered => Stage::JoinRequired,
            EnvelopeResult::Missing => {
                next.missing_envelope = true;
                Stage::NeedsStatus
            }
            _ => Stage::NeedsStatus,
        };
        next.effect = 0;
        self.save_registration(&next)?;
        let parent_serial = self.registration_parent_serial(&next)?;
        Ok(key.map(|key| {
            self.registration_session.authorized = Some(next.public.operation);
            self.registration_session.parent_serial = parent_serial;
            (
                DeviceAuthorization {
                    mount: self.token,
                    operation: next.public.operation,
                    serial: self.registration_session.serial,
                    parent_serial,
                },
                key,
            )
        }))
    }
    pub fn validate_device_authorization(
        &self,
        token: MountToken,
        proof: &DeviceAuthorization,
    ) -> Result<(), Error> {
        self.ready(token)?;
        if proof.mount != token
            || proof.serial != self.registration_session.serial
            || self.registration_session.authorized != Some(proof.operation)
        {
            return Err(Error::StaleSession);
        }
        let next = required(&self.db, proof.operation)?;
        if proof.parent_serial != self.registration_parent_serial(&next)? {
            return Err(Error::StaleSession);
        }
        Ok(())
    }
    fn issue_registration_effect(
        &mut self,
        token: MountToken,
        mut next: Journal,
        effect: u8,
    ) -> Result<Handle, Error> {
        let parent_serial = self.registration_parent_serial(&next)?;
        self.retire_device_authorization()?;
        next.attempt = next.attempt.checked_add(1).ok_or(Error::Exhausted)?;
        next.effect = effect;
        self.save_registration(&next)?;
        Ok(Handle {
            mount: token,
            operation: next.public.operation,
            attempt: next.attempt,
            serial: self.registration_session.serial,
            effect,
            parent_serial,
        })
    }
    fn consume_registration_effect(&mut self, handle: Handle) -> Result<Journal, Error> {
        self.ready(handle.mount)?;
        if handle.serial != self.registration_session.serial {
            return Err(Error::StaleSession);
        }
        let next = required(&self.db, handle.operation)?;
        if next.attempt != handle.attempt
            || next.effect != handle.effect
            || handle.parent_serial != self.registration_parent_serial(&next)?
        {
            return Err(Error::StaleSession);
        }
        // Clear before any decoding, crypto or persistence can fail. Even a
        // failed new journal write cannot let an old callback reopen admission.
        self.retire_device_authorization()?;
        Ok(next)
    }
    fn registration_parent_serial(&self, next: &Journal) -> Result<Option<u64>, Error> {
        self.require_sync_available()?;
        rotation::require_live_epoch(&self.db, next.public.enrollment_epoch)?;
        if next.public.origin == Origin::Recovery
            && self
                .registration_session
                .cancelled_recoveries
                .contains(&next.public.operation)
        {
            return Err(Error::RecoveryRequired);
        }
        match next.public.origin {
            Origin::Bootstrap(_) | Origin::Recovery | Origin::Imported => Ok(None),
            // Once the service holds the device, the registration no longer
            // depends on the grant permit of the mount that read the grant
            // (the coordinator's ruling of 2026-12-07); before that the
            // permit is required, as M3 accepted. Issue and consume of one
            // effect read `was_registered` from the same journal row, and an
            // envelope that sets it computes the proof's serial afterwards.
            Origin::Approval(op) if next.public.was_registered => self
                .approval_registered_serial(op, next.public.enrollment_epoch)
                .map(Some),
            Origin::Approval(op) => self.approval_grant_serial(op).map(Some),
        }
    }
    fn save_registration(&mut self, next: &Journal) -> Result<(), Error> {
        self.commit_lifecycle(|db| next.write(db))
    }
}
impl Journal {
    fn write(&self, db: &Connection) -> Result<(), Error> {
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,public_key_identity,evidence,decision_digest,attempt_count,outcome) VALUES(?,?,1,?,?,?,?,?,?,?,?,?) ON CONFLICT(operation_uuid) DO UPDATE SET stage=excluded.stage,public_key_identity=excluded.public_key_identity,evidence=excluded.evidence,decision_digest=excluded.decision_digest,attempt_count=excluded.attempt_count,outcome=excluded.outcome",
            params![self.public.operation.as_bytes().as_slice(),self.material.kind(),self.public.stage as i64,self.public.enrollment_epoch,self.security,self.material.device_id().as_bytes(),self.material.device().map(|d|d.as_bytes().as_slice()),self.evidence(),self.digest().as_slice(),self.attempt,self.outcome()])?;
        Ok(())
    }
}

fn parent(db: &Connection, operation: OperationId) -> Result<enrollment::Bootstrap, Error> {
    let value = enrollment::bootstrap(db, operation)?;
    if !matches!(
        value.phase,
        enrollment::Phase::RecoveryRequired | enrollment::Phase::RecoveryConfirmed
    ) {
        return Err(Error::RecoveryRequired);
    }
    Ok(value)
}
fn required(db: &Connection, operation: OperationId) -> Result<Journal, Error> {
    read(db, operation)?.ok_or(Error::RecoveryRequired)
}
fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let value = bytes
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *bytes = &bytes[N..];
    Ok(value)
}
fn string(bytes: &mut &[u8]) -> Result<String, Error> {
    let len = u32::from_be_bytes(take(bytes)?) as usize;
    let value = std::str::from_utf8(bytes.get(..len).ok_or(Error::InvalidData)?)
        .map_err(|_| Error::InvalidData)?
        .to_owned();
    *bytes = &bytes[len..];
    Ok(value)
}
fn read(db: &Connection, operation: OperationId) -> Result<Option<Journal>, Error> {
    let mut statement=db.prepare("SELECT kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome FROM lifecycle_journals WHERE operation_uuid=?")?;
    let mut rows = statement.query([operation.as_bytes().as_slice()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let kind = row.get::<_, i64>(0)?;
    if kind == imported::KIND {
        return imported::read_row(db, operation, row).map(Some);
    }
    if !matches!(kind, 2 | 4 | 8) {
        return Err(Error::OperationIdConflict);
    }
    if row.get::<_, i64>(1)? != 1 {
        return Err(Error::UnsupportedState);
    }
    let evidence: Vec<u8> = row.get(10)?;
    if evidence.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut bytes = evidence
        .strip_prefix(match kind {
            2 => MAGIC,
            4 => APPROVAL_MAGIC,
            _ => RECOVERY_MAGIC,
        })
        .ok_or(Error::InvalidData)?;
    let (origin, epoch, material) = if kind == 8 {
        let len = u32::from_be_bytes(take(&mut bytes)?) as usize;
        let payload = RecoveredDevice::decode(bytes.get(..len).ok_or(Error::InvalidData)?)
            .map_err(Error::Key)?;
        bytes = &bytes[len..];
        (Origin::Recovery, row.get(3)?, Material::Recovery(payload))
    } else {
        let source = OperationId::from_bytes(take(&mut bytes)?);
        if source == operation {
            return Err(Error::InvalidData);
        }
        let source_digest = take::<32>(&mut bytes)?;
        let values = if kind == 2 {
            // Bound to its bootstrap's epoch: 1, or a post-reset bootstrap's.
            let parent = parent(db, source)?;
            (
                Origin::Bootstrap(source),
                parent.enrollment_epoch,
                Material::Bootstrap(parent.draft),
            )
        } else {
            let grant = approval::grant_snapshot(db, source)?;
            let payload = DeviceEnvelope::decode(grant.device.clone(), &take::<81>(&mut bytes)?)
                .map_err(Error::Key)?;
            (
                Origin::Approval(source),
                grant.epoch,
                Material::Approval { grant, payload },
            )
        };
        if values.2.digest() != source_digest {
            return Err(Error::InvalidData);
        }
        values
    };
    let flags = take::<3>(&mut bytes)?;
    if flags[0] > 1 || flags[1] > 1 || flags[2] > 3 {
        return Err(Error::InvalidData);
    }
    let name = string(&mut bytes)?;
    let platform = string(&mut bytes)?;
    if !bytes.is_empty() {
        return Err(Error::InvalidData);
    }
    let next = Journal {
        public: Registration {
            operation,
            origin,
            enrollment_epoch: epoch,
            stage: Stage::decode(row.get(2)?)?,
            was_registered: flags[0] == 1,
            name,
            platform,
        },
        material,
        security: row.get(4)?,
        attempt: row.get(12)?,
        effect: flags[2],
        missing_envelope: flags[1] == 1,
    };
    if row.get::<_, i64>(3)? != epoch
        || epoch < 1
        || (next.public.stage == Stage::Cancelled && kind != 8)
        || next.security < 0
        || next.attempt < 0
        || row.get::<_, Option<Vec<u8>>>(5)?.as_deref()
            != Some(next.material.device_id().as_bytes())
        || row.get::<_, Option<i64>>(6)?.is_some()
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.as_deref()
            != next.material.device().map(|d| d.as_bytes().as_slice())
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(next.digest().as_slice())
        || row.get::<_, Option<i64>>(13)? != next.outcome()
        || next.public.stage == Stage::Inactive
        || (next.attempt == 0
            && (!matches!(next.public.stage, Stage::NeedsStatus | Stage::Cancelled)
                || next.effect != 0
                || next.public.was_registered
                || next.missing_envelope))
        || (next.public.was_registered
            && (next.missing_envelope
                || matches!(
                    next.public.stage,
                    Stage::ReadyToRegister | Stage::RegistrationUncertain
                )))
        || (next.public.stage == Stage::Registered && !next.public.was_registered)
        || (next.effect == 2 && next.public.stage != Stage::RegistrationUncertain)
        || (next.effect == 3 && next.public.stage != Stage::NeedsEnvelope)
        || (next.public.stage.terminal() && next.effect != 0)
        || read_receipt(db, operation)?.is_some()
    {
        return Err(Error::InvalidData);
    }
    Ok(Some(next))
}
fn records(db: &Connection) -> Result<Vec<Journal>, Error> {
    let mut statement = db.prepare(
        "SELECT operation_uuid FROM lifecycle_journals WHERE kind IN (2,4,8,41) AND stage<>100",
    )?;
    let ids = statement
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    ids.into_iter()
        .map(|id| {
            required(
                db,
                OperationId::from_bytes(id.try_into().map_err(|_| Error::InvalidData)?),
            )
        })
        .collect()
}
/// The device that a cleanup of this registration names, and its epoch. Only
/// an imported enrollment whose key is unknown names its device by ID alone.
pub(super) fn cleanup_target(
    db: &Connection,
    operation: OperationId,
) -> Result<(cleanup::Device, i64), Error> {
    if let Some(old) = retirement::read(db, operation)? {
        if !matches!(old.kind, 2 | 4 | 8 | imported::KIND) {
            return Err(Error::InvalidData);
        }
        let device = match old.device.as_deref() {
            Some(bytes) => {
                cleanup::Device::Key(DevicePublicKey::from_bytes(bytes).map_err(Error::Key)?)
            }
            None if old.kind == imported::KIND => cleanup::Device::Id(
                String::from_utf8(old.target.clone()).map_err(|_| Error::InvalidData)?,
            ),
            None => return Err(Error::InvalidData),
        };
        return Ok((device, old.epoch));
    }
    let next = required(db, operation)?;
    let device = match next.material.device() {
        Some(key) => cleanup::Device::Key(key.clone()),
        None => cleanup::Device::Id(next.material.device_id()),
    };
    Ok((device, next.public.enrollment_epoch))
}
pub(super) fn history_source(
    db: &Connection,
    operation: OperationId,
) -> Result<OperationId, Error> {
    required(db, operation)?
        .public
        .origin
        .operation()
        .ok_or(Error::InvalidData)
}
pub(super) fn require_no_live_registration(db: &Connection) -> Result<(), Error> {
    require_no_live_registration_before(db, i64::MAX)
}
pub(super) fn require_no_live_registration_before(
    db: &Connection,
    epoch: i64,
) -> Result<(), Error> {
    for next in records(db)? {
        if next.public.enrollment_epoch < epoch
            && !next.public.stage.terminal()
            && !next.material.parent_cancelled()
        {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}
pub(super) fn validate(db: &Connection, security: i64) -> Result<(), Error> {
    recovery::validate(db)?;
    imported::validate(db)?;
    let mut sources = std::collections::BTreeSet::new();
    let mut bootstraps = 0;
    let mut active = 0;
    for next in records(db)? {
        // Pre-validation development journals must fail admission explicitly,
        // rather than mount successfully and refuse every dispatch forever.
        validate_labels(&next.public.name, &next.public.platform)?;
        if next.security != security {
            return Err(Error::RecoveryRequired);
        }
        if next.public.origin != Origin::Recovery && !sources.insert(next.public.origin) {
            return Err(Error::InvalidData);
        }
        if next.material.kind() == 2 {
            bootstraps += 1;
        }
        if !next.public.stage.terminal() && !next.material.parent_cancelled() {
            active += 1;
        }
    }
    if bootstraps > 1 || active > 1 {
        return Err(Error::UnsupportedState);
    }
    Ok(())
}

// Cleanup must not discard the only recoverable bootstrap material before the
// owner confirms the recovery code. This check precedes the durable cleanup gate.
pub(super) fn require_recoverable_cleanup(
    db: &Connection,
    operation: OperationId,
    removing: bool,
) -> Result<(), Error> {
    let next = required(db, operation)?;
    if removing && !next.public.was_registered {
        return Err(Error::RecoveryRequired);
    }
    // An imported enrollment: a removal or a reset needs the device's public
    // key (bound, or learned from the service's device list), for the linked
    // rotation names the old key to the host; the inactive record is the
    // target of a removal or a reset only (the coordinator's rulings of
    // 2026-12-02 and the implementer's design of the key).
    if next.public.origin == Origin::Imported
        && ((removing && next.material.device().is_none())
            || (!removing && next.public.stage == Stage::Inactive))
    {
        return Err(Error::RecoveryRequired);
    }
    if let Origin::Bootstrap(id) = next.public.origin
        && enrollment::bootstrap(db, id)?.phase != enrollment::Phase::RecoveryConfirmed
    {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}

pub(super) fn validate_labels(name: &str, platform: &str) -> Result<(), Error> {
    if name.len() > 4096 || platform.len() > 4096 || name.contains('\0') || platform.contains('\0')
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
