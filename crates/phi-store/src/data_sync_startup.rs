//! Cold unlock composes the M3 device/domain protocols with actual Profile
//! resolution. Persisted Ready rows never restore volatile permissions.
use super::*;
use phi_core::sync::unlock_retry as policy;

const EFFECT_TIMEOUT_MS: u64 = 120_000;

#[derive(Clone, Debug)]
pub struct Handle {
    mount: MountToken,
    nonce: Arc<()>,
}
#[cfg(test)]
impl Handle {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            mount,
            nonce: Arc::new(()),
        }
    }
}
#[derive(Clone, Debug)]
pub struct Timer {
    handle: Handle,
    inner: policy::Timer,
}
impl Timer {
    pub fn deadline_ms(&self) -> u64 {
        self.inner.deadline_ms()
    }
}
/// What a startup can unlock: the registration of this device and the Phi
/// domain key operation that belongs to it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Enrollment {
    pub registration: OperationId,
    /// `None`: the registration has no domain key operation yet. A startup
    /// then takes a new operation ID.
    pub domain: Option<OperationId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Unlocking,
    Resolving,
    Ready,
    Waiting,
    NeedsJoin,
    NotSignedIn,
}
#[derive(Debug)]
pub struct Update {
    pub status: Status,
    pub retry: Option<Timer>,
    pub effect_deadline_ms: Option<u64>,
    pub pending: bool,
}
#[derive(Debug)]
pub struct Attempt<T> {
    handle: Handle,
    nonce: Arc<()>,
    inner: Box<T>,
}
impl Attempt<registration::EnvelopeAttempt> {
    pub fn device_id(&self) -> &str {
        self.inner.device_id()
    }
}
impl Attempt<key_effects::ReadAttempt> {
    pub fn target(&self) -> &key_effects::Target {
        self.inner.target()
    }
}
impl Attempt<key_effects::WriteAttempt> {
    pub fn target(&self) -> &key_effects::Target {
        self.inner.target()
    }
    pub fn expected(&self) -> Option<&[u8]> {
        self.inner.expected()
    }
    pub fn envelope(&self) -> &[u8] {
        self.inner.envelope()
    }
}
#[derive(Debug)]
pub struct Ready {
    pub authorization: registration::DeviceAuthorization,
    pub maintenance: profile_maintenance::Handle,
}
#[derive(Debug)]
pub enum Work {
    Status(Attempt<registration::StatusAttempt>),
    Envelope(Attempt<registration::EnvelopeAttempt>),
    DomainRead(Attempt<key_effects::ReadAttempt>),
    DomainWrite(Attempt<key_effects::WriteAttempt>),
    ObserveProfiles(profile_maintenance::InventoryAttempt),
    Repair {
        work: Box<profile_maintenance::repair::Work>,
        update: Box<profile_maintenance::Update>,
    },
    /// The unlock/resolve pass ended. Data-round and per-Profile gates still
    /// apply, including a held or failed mapping repair.
    Ready(Ready),
    Wait(Update),
}
#[derive(Clone, Copy)]
enum Step {
    Idle,
    Status,
    Envelope,
    DomainRead,
    DomainWrite,
    Resolve,
    Repair,
    Ready,
}
struct Flight {
    nonce: Arc<()>,
    deadline: u64,
}
struct Context {
    handle: Handle,
    registration: OperationId,
    domain_operation: OperationId,
    epoch: i64,
    registration_generation: u64,
    key_generation: Option<u64>,
    model: policy::Model,
    attempt: Option<policy::Attempt>,
    resolution: Option<policy::Resolution>,
    proof: Option<registration::DeviceAuthorization>,
    domain: Option<key_effects::DomainReadPermit>,
    maintenance: Option<profile_maintenance::Handle>,
    step: Step,
    flight: Option<Flight>,
    writes_in_pass: u8,
    status: Status,
    /// A kick (`kick_sync_startup_if_locked`) came while a pass ran: it is
    /// applied when that pass ends, and only if the startup holds no key then
    /// (2026-12-01, the coordinator's ruling). The unlock model's own
    /// follow-up for a request (`policy::Model::request`) is unchanged.
    kick_after_pass: bool,
}
#[derive(Default)]
pub(in crate::data) struct Session {
    active: Option<Context>,
}

impl Store<'_, '_> {
    fn startup_context(&self) -> Result<&Context, Error> {
        self.startup_session
            .active
            .as_ref()
            .ok_or(Error::StaleSession)
    }
    fn startup_context_mut(&mut self) -> Result<&mut Context, Error> {
        self.startup_session
            .active
            .as_mut()
            .ok_or(Error::StaleSession)
    }
    fn check_sync_startup(&self, handle: &Handle) -> Result<(), Error> {
        let a = self.startup_context()?;
        if a.handle.mount != handle.mount
            || !Arc::ptr_eq(&a.handle.nonce, &handle.nonce)
            || self.registration_session.generation() != a.registration_generation
            || self.key_effects_session.generation(a.domain_operation) != a.key_generation
        {
            return Err(Error::StaleSession);
        }
        self.ready(handle.mount)?;
        self.startup_epoch(a.epoch)?;
        if let Some(proof) = &a.proof {
            self.validate_device_authorization(handle.mount, proof)?;
        }
        if let Some(domain) = &a.domain {
            self.validate_domain_read(domain)?;
        }
        Ok(())
    }
    fn startup_epoch(&self, epoch: i64) -> Result<(), Error> {
        self.require_sync_available()?;
        let state = read_state(&self.db)?.ok_or(Error::RecoveryRequired)?;
        if self.sync_session.pending_reset
            || state.reconfiguration_required
            || state.enrollment_token.is_none()
            || state.enrollment_epoch != epoch
        {
            return Err(Error::RecoveryRequired);
        }
        Ok(())
    }
    // Only called immediately after our own synchronous common operation.
    // A foreign callback cannot refresh this owner's generations.
    fn startup_refresh_generations(&mut self) -> Result<(), Error> {
        let operation = self.startup_context()?.domain_operation;
        let registration = self.registration_session.generation();
        let key = self.key_effects_session.generation(operation);
        let a = self.startup_context_mut()?;
        a.registration_generation = registration;
        a.key_generation = key;
        Ok(())
    }
    fn startup_time(&mut self, now: u64) -> Result<(), Error> {
        self.startup_context()?
            .model
            .check_time(now)
            .map_err(Error::SyncUnlock)?;
        now.checked_add(EFFECT_TIMEOUT_MS).ok_or(Error::Exhausted)?;
        if self
            .sync_session
            .scheduler
            .last_observed_ms()
            .is_some_and(|t| now < t)
        {
            return Err(Error::SyncUnlock(policy::Error::TimeRegressed));
        }
        self.sync_session
            .scheduler
            .wake(now)
            .map_err(Error::SyncSchedule)?;
        Ok(())
    }
    fn startup_effects(&mut self, effects: Vec<policy::Effect>) -> Result<(), Error> {
        for effect in effects {
            match effect {
                policy::Effect::Unlock(attempt) => {
                    // Reauthentication immediately withdraws old data/key access.
                    self.retire_device_authorization()?;
                    self.startup_refresh_generations()?;
                    let a = self.startup_context_mut()?;
                    a.attempt = Some(attempt);
                    a.resolution = None;
                    a.proof = None;
                    a.domain = None;
                    a.maintenance = None;
                    a.flight = None;
                    a.writes_in_pass = 0;
                    a.step = Step::Status;
                    a.status = Status::Unlocking;
                }
                policy::Effect::Resolve(resolution) => {
                    let a = self.startup_context_mut()?;
                    a.resolution = Some(resolution);
                    a.step = Step::Resolve;
                    a.status = Status::Resolving;
                }
                policy::Effect::Clear { .. } => {
                    self.retire_device_authorization()?;
                    self.startup_refresh_generations()?;
                    let a = self.startup_context_mut()?;
                    a.proof = None;
                    a.domain = None;
                    a.maintenance = None;
                    a.flight = None;
                    a.step = Step::Idle;
                }
            }
        }
        Ok(())
    }
    fn startup_outcome(&mut self, outcome: policy::Outcome, now: u64) -> Result<(), Error> {
        let a = self.startup_context_mut()?;
        let attempt = a.attempt.take().ok_or(Error::StaleSession)?;
        a.status = match outcome {
            policy::Outcome::Unlocked => Status::Resolving,
            policy::Outcome::NeedsJoin => Status::NeedsJoin,
            policy::Outcome::NotSignedIn => Status::NotSignedIn,
            policy::Outcome::Failure => Status::Waiting,
        };
        a.flight = None;
        let effects = if outcome == policy::Outcome::NeedsJoin {
            // M3 records definitive revocation/missing registration as terminal.
            // Native pacing cannot turn queued demand into reenrollment.
            a.model.retire()
        } else {
            a.model
                .finish(attempt, outcome, a.domain.is_some(), now)
                .map_err(Error::SyncUnlock)?
        };
        self.startup_effects(effects)?;
        self.startup_after_pass(now)
    }
    fn startup_failure(&mut self, now: u64) -> Result<(), Error> {
        if self.fenced {
            self.startup_session.active = None;
            return Ok(());
        }
        self.startup_outcome(policy::Outcome::Failure, now)
    }
    fn wrap_startup_effect<T>(&mut self, inner: T, now: u64) -> Result<Attempt<T>, Error> {
        self.startup_refresh_generations()?;
        let a = self.startup_context_mut()?;
        let nonce = Arc::new(());
        a.flight = Some(Flight {
            nonce: nonce.clone(),
            deadline: now + EFFECT_TIMEOUT_MS,
        });
        a.step = Step::Idle;
        Ok(Attempt {
            handle: a.handle.clone(),
            nonce,
            inner: Box::new(inner),
        })
    }
    fn check_startup_effect<T>(&mut self, attempt: &Attempt<T>, now: u64) -> Result<(), Error> {
        self.check_sync_startup(&attempt.handle)?;
        let flight = self
            .startup_context()?
            .flight
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if !Arc::ptr_eq(&flight.nonce, &attempt.nonce) {
            return Err(Error::StaleSession);
        }
        let expired = now >= flight.deadline;
        self.startup_time(now)?;
        if expired {
            self.startup_failure(now)?;
            return Err(Error::StaleSession);
        }
        Ok(())
    }
    /// The enrollment that `begin_sync_startup` accepts, if the store has
    /// one: pairing is complete, no reconfiguration is required, and the
    /// registration of that enrollment epoch reached the service and is not
    /// revoked, cancelled or waiting for a new join. Its live Phi domain key
    /// operation is named when one exists. It reads durable state only and
    /// grants nothing: the startup still checks the device and its keys
    /// afresh.
    pub fn unlockable_enrollment(&self, token: MountToken) -> Result<Option<Enrollment>, Error> {
        self.ready(token)?;
        let Some(state) = read_state(&self.db)? else {
            return Ok(None);
        };
        if state.reconfiguration_required || state.enrollment_token.is_none() {
            return Ok(None);
        }
        let live = |kinds: &str| -> Result<Vec<OperationId>, Error> {
            self.db
                .prepare(&format!(
                    "SELECT operation_uuid FROM lifecycle_journals WHERE kind IN ({kinds}) AND stage<>100 ORDER BY enrollment_epoch DESC, operation_uuid"
                ))?
                .query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .map(|id| {
                    Ok(OperationId::from_bytes(
                        id?.try_into().map_err(|_| Error::InvalidData)?,
                    ))
                })
                .collect()
        };
        // Device registrations: bootstrap, approval and recovery journals,
        // and an imported enrollment (kind 41, M6-4), which the startup
        // checks with the host's key before anything else (ruling R1). An
        // inactive one is never unlockable (its stage is terminal here).
        let mut registration = None;
        for operation in live("2,4,8,41")? {
            let registered = self
                .inspect_registration(token, operation)?
                .ok_or(Error::InvalidData)?;
            if registered.enrollment_epoch == state.enrollment_epoch
                && registered.was_registered
                && !matches!(
                    registered.stage,
                    registration::Stage::Revoked
                        | registration::Stage::JoinRequired
                        | registration::Stage::Cancelled
                        | registration::Stage::Inactive
                )
            {
                registration = Some(operation);
                break;
            }
        }
        let Some(registration) = registration else {
            return Ok(None);
        };
        let domain = self.domain_key_operation(token, registration)?;
        Ok(Some(Enrollment {
            registration,
            domain,
        }))
    }
    pub fn begin_sync_startup(
        &mut self,
        token: MountToken,
        registration: OperationId,
        domain: OperationId,
        now: u64,
    ) -> Result<Handle, Error> {
        self.ready(token)?;
        let registration_state = self
            .inspect_registration(token, registration)?
            .ok_or(Error::RecoveryRequired)?;
        self.startup_epoch(registration_state.enrollment_epoch)?;
        if !registration_state.was_registered
            || matches!(
                registration_state.stage,
                registration::Stage::Revoked
                    | registration::Stage::JoinRequired
                    | registration::Stage::Cancelled
                    | registration::Stage::Inactive
            )
        {
            return Err(Error::RecoveryRequired);
        }
        if let Some(a) = self.startup_session.active.as_ref()
            && self.check_sync_startup(&a.handle).is_ok()
        {
            return Err(Error::Busy);
        }
        if let Some(old) = self.inspect_key_operation(token, domain)?
            && (old.registration != registration
                || old.intent != key_effects::Intent::PhiDomain
                || old.cancelled)
        {
            return Err(Error::OperationIdConflict);
        }
        let handle = Handle {
            mount: token,
            nonce: Arc::new(()),
        };
        self.startup_session.active = Some(Context {
            handle: handle.clone(),
            registration,
            domain_operation: domain,
            epoch: registration_state.enrollment_epoch,
            registration_generation: self.registration_session.generation(),
            key_generation: self.key_effects_session.generation(domain),
            model: policy::Model::default(),
            attempt: None,
            resolution: None,
            proof: None,
            domain: None,
            maintenance: None,
            step: Step::Idle,
            flight: None,
            writes_in_pass: 0,
            status: Status::Unlocking,
            kick_after_pass: false,
        });
        let result = self.request_sync_startup(token, &handle, now);
        if result.is_err() {
            self.startup_session.active = None;
        }
        result.map(|_| handle)
    }
    pub fn sync_startup_update(&self, token: MountToken, handle: &Handle) -> Result<Update, Error> {
        self.ready(token)?;
        self.check_sync_startup(handle)?;
        let a = self.startup_context()?;
        Ok(Update {
            status: a.status,
            retry: a.model.timer().map(|inner| Timer {
                handle: handle.clone(),
                inner,
            }),
            effect_deadline_ms: a.flight.as_ref().map(|f| f.deadline),
            pending: a.model.pending() || a.kick_after_pass,
        })
    }
    pub fn request_sync_startup(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now: u64,
    ) -> Result<Update, Error> {
        self.ready(token)?;
        self.check_sync_startup(handle)?;
        self.startup_time(now)?;
        let effects = self
            .startup_context_mut()?
            .model
            .request(now)
            .map_err(Error::SyncUnlock)?;
        self.startup_effects(effects)?;
        self.sync_startup_update(token, handle)
    }
    pub fn kick_sync_startup_if_locked(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now: u64,
    ) -> Result<Update, Error> {
        self.ready(token)?;
        self.check_sync_startup(handle)?;
        self.startup_time(now)?;
        let held = self.startup_context()?.domain.is_some();
        // A pass runs: what it ends with decides whether the kick still
        // applies. A kick asks a startup that holds no key to try again, so
        // a pass that ends with the key held leaves nothing to try again, and
        // one that ends without it is followed at once, as before
        // (`startup_after_pass`).
        if !held && self.startup_context()?.model.running() {
            self.startup_context_mut()?.kick_after_pass = true;
            return self.sync_startup_update(token, handle);
        }
        let effects = self
            .startup_context_mut()?
            .model
            .kick(held, now)
            .map_err(Error::SyncUnlock)?;
        self.startup_effects(effects)?;
        self.sync_startup_update(token, handle)
    }
    /// A pass ended (its outcome, or its resolution): a kick that came while
    /// it ran is applied now if the startup holds no key and no follow-up of
    /// the model's own already started; otherwise it is dropped.
    fn startup_after_pass(&mut self, now: u64) -> Result<(), Error> {
        let a = self.startup_context_mut()?;
        // A pass that unlocked resolves next: it ends with its resolution.
        if !a.kick_after_pass || a.resolution.is_some() {
            return Ok(());
        }
        a.kick_after_pass = false;
        if a.domain.is_some() || a.model.running() || a.model.retired() {
            return Ok(());
        }
        let effects = a.model.kick(false, now).map_err(Error::SyncUnlock)?;
        self.startup_effects(effects)
    }
    pub fn fire_sync_startup_timer(&mut self, timer: Timer, now: u64) -> Result<Update, Error> {
        self.check_sync_startup(&timer.handle)?;
        self.startup_context()?
            .model
            .check_timer(&timer.inner, now)
            .map_err(Error::SyncUnlock)?;
        self.startup_time(now)?;
        let effects = self
            .startup_context_mut()?
            .model
            .fire(timer.inner, now)
            .map_err(Error::SyncUnlock)?;
        self.startup_effects(effects)?;
        self.sync_startup_update(timer.handle.mount, &timer.handle)
    }
    pub fn cancel_sync_startup(&mut self, token: MountToken, handle: &Handle) -> Result<(), Error> {
        self.ready(token)?;
        self.check_sync_startup(handle)?;
        self.startup_session.active = None;
        self.retire_device_authorization()
    }
    pub fn advance_sync_startup(
        &mut self,
        token: MountToken,
        handle: &Handle,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        self.check_sync_startup(handle)?;
        self.startup_time(now)?;
        if self
            .startup_context()?
            .flight
            .as_ref()
            .is_some_and(|f| now >= f.deadline)
        {
            self.startup_failure(now)?;
        }
        let result = self.advance_startup_inner(token, private, now);
        if result.is_err() && self.startup_context().is_ok_and(|a| a.attempt.is_some()) {
            // Errors must never strand an in-memory unlock with no callback.
            self.startup_refresh_generations()?;
            self.startup_failure(now)?;
        }
        result
    }
    fn advance_startup_inner(
        &mut self,
        token: MountToken,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Work, Error> {
        let a = self.startup_context()?;
        let handle = a.handle.clone();
        let operation = a.registration;
        let domain = a.domain_operation;
        match a.step {
            Step::Status => match self.issue_startup_status(token, operation, private)? {
                Some(inner) => Ok(Work::Status(self.wrap_startup_effect(inner, now)?)),
                // An imported enrollment whose device ID the host's key does
                // not have: the record must join again (ruling R2).
                None => {
                    self.startup_refresh_generations()?;
                    self.startup_outcome(policy::Outcome::NeedsJoin, now)?;
                    Ok(Work::Wait(self.sync_startup_update(token, &handle)?))
                }
            },
            Step::Envelope => {
                let inner = self.issue_device_envelope(token, operation)?;
                Ok(Work::Envelope(self.wrap_startup_effect(inner, now)?))
            }
            Step::DomainRead => {
                let proof = a.proof.clone().ok_or(Error::StaleSession)?;
                let op = self.stage_key_operation(
                    token,
                    domain,
                    &proof,
                    &key_effects::Intent::PhiDomain,
                    private,
                )?;
                if op.cancelled {
                    return Err(Error::RecoveryRequired);
                }
                let inner = self.issue_key_read(token, domain, &proof)?;
                Ok(Work::DomainRead(self.wrap_startup_effect(inner, now)?))
            }
            Step::DomainWrite => {
                let proof = a.proof.clone().ok_or(Error::StaleSession)?;
                let inner = self.issue_key_write(token, domain, &proof)?;
                self.startup_context_mut()?.writes_in_pass += 1;
                Ok(Work::DomainWrite(self.wrap_startup_effect(inner, now)?))
            }
            Step::Resolve => {
                let proof = a.proof.clone().ok_or(Error::StaleSession)?;
                let inventory =
                    self.begin_profile_maintenance(token, domain, &proof, private, now)?;
                let a = self.startup_context_mut()?;
                a.maintenance = Some(inventory.handle().clone());
                a.step = Step::Repair;
                Ok(Work::ObserveProfiles(inventory))
            }
            Step::Repair => {
                let maintenance = a.maintenance.clone().ok_or(Error::StaleSession)?;
                if self.profile_maintenance_progress(&maintenance)? > 0 {
                    let a = self.startup_context_mut()?;
                    let resolution = a.resolution.take().ok_or(Error::StaleSession)?;
                    let effects = a
                        .model
                        .resolved(resolution, now)
                        .map_err(Error::SyncUnlock)?;
                    a.status = Status::Ready;
                    a.step = Step::Ready;
                    self.startup_effects(effects)?;
                    self.startup_after_pass(now)?;
                    return self.advance_startup_inner(token, private, now);
                }
                let work = self.advance_profile_maintenance(token, &maintenance, private, now)?;
                let update = self.profile_maintenance_update(token, &maintenance, now)?;
                Ok(Work::Repair {
                    work: Box::new(work),
                    update: Box::new(update),
                })
            }
            Step::Ready => Ok(Work::Ready(Ready {
                authorization: a.proof.clone().ok_or(Error::StaleSession)?,
                maintenance: a.maintenance.clone().ok_or(Error::StaleSession)?,
            })),
            Step::Idle => Ok(Work::Wait(self.sync_startup_update(token, &handle)?)),
        }
    }
    /// The device authorization that the pass in progress holds, once the
    /// device and its envelope are checked: the proof for the work of a
    /// repair pass that the startup does not carry itself, the Profile key
    /// operation of a registration. It is the proof that `Ready` hands out,
    /// earlier in the same pass; every use validates it afresh, and it ends
    /// with the pass. `None` before the device is checked.
    pub fn sync_startup_authorization(
        &self,
        handle: &Handle,
    ) -> Result<Option<registration::DeviceAuthorization>, Error> {
        self.check_sync_startup(handle)?;
        Ok(self.startup_context()?.proof.clone())
    }
    pub fn finish_sync_startup_status(
        &mut self,
        attempt: Attempt<registration::StatusAttempt>,
        result: registration::StatusResult<'_>,
        now: u64,
    ) -> Result<Update, Error> {
        self.check_startup_effect(&attempt, now)?;
        let unauthorized = matches!(result, registration::StatusResult::Unauthorized);
        let result = self.finish_device_status(*attempt.inner, result);
        self.startup_refresh_generations()?;
        match result {
            Ok(r) if r.stage == registration::Stage::NeedsEnvelope => {
                let a = self.startup_context_mut()?;
                a.flight = None;
                a.step = Step::Envelope;
            }
            Ok(r) => self.startup_outcome(
                if unauthorized {
                    policy::Outcome::NotSignedIn
                } else if matches!(
                    r.stage,
                    registration::Stage::JoinRequired | registration::Stage::Revoked
                ) {
                    policy::Outcome::NeedsJoin
                } else {
                    policy::Outcome::Failure
                },
                now,
            )?,
            Err(e) => {
                self.startup_failure(now)?;
                return Err(e);
            }
        }
        self.sync_startup_update(attempt.handle.mount, &attempt.handle)
    }
    pub fn finish_sync_startup_envelope(
        &mut self,
        attempt: Attempt<registration::EnvelopeAttempt>,
        result: registration::EnvelopeResult<'_>,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Update, Error> {
        self.check_startup_effect(&attempt, now)?;
        let outcome = match result {
            registration::EnvelopeResult::Unauthorized => policy::Outcome::NotSignedIn,
            registration::EnvelopeResult::Missing => policy::Outcome::NeedsJoin,
            _ => policy::Outcome::Failure,
        };
        let result = self.finish_device_envelope(*attempt.inner, result, private);
        self.startup_refresh_generations()?;
        match result {
            Ok(Some((proof, key))) => {
                drop(key);
                let a = self.startup_context_mut()?;
                a.proof = Some(proof);
                a.flight = None;
                a.step = Step::DomainRead;
            }
            Ok(None) => self.startup_outcome(outcome, now)?,
            Err(e) => {
                self.startup_failure(now)?;
                return Err(e);
            }
        }
        self.sync_startup_update(attempt.handle.mount, &attempt.handle)
    }
    pub fn finish_sync_startup_domain_read(
        &mut self,
        attempt: Attempt<key_effects::ReadAttempt>,
        result: key_effects::ReadResult<'_>,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Update, Error> {
        self.check_startup_effect(&attempt, now)?;
        let unauthorized = matches!(result, key_effects::ReadResult::Unauthorized);
        let result = self.finish_key_read(*attempt.inner, result, private);
        self.startup_refresh_generations()?;
        match result {
            Ok(r) if r.phase == key_effects::Phase::Ready => {
                let a = self.startup_context()?;
                let permit = self.capture_domain_read(
                    a.handle.mount,
                    a.domain_operation,
                    a.proof.as_ref().ok_or(Error::StaleSession)?,
                )?;
                self.startup_context_mut()?.domain = Some(permit);
                self.startup_outcome(policy::Outcome::Unlocked, now)?;
            }
            Ok(r)
                if r.phase == key_effects::Phase::NeedsWrite
                    && self.startup_context()?.writes_in_pass == 0 =>
            {
                let a = self.startup_context_mut()?;
                a.flight = None;
                a.step = Step::DomainWrite;
            }
            Ok(_) => self.startup_outcome(
                if unauthorized {
                    policy::Outcome::NotSignedIn
                } else {
                    policy::Outcome::Failure
                },
                now,
            )?,
            Err(e) => {
                self.startup_failure(now)?;
                return Err(e);
            }
        }
        self.sync_startup_update(attempt.handle.mount, &attempt.handle)
    }
    pub fn finish_sync_startup_domain_write(
        &mut self,
        attempt: Attempt<key_effects::WriteAttempt>,
        result: key_effects::WriteResult,
        now: u64,
    ) -> Result<Update, Error> {
        self.check_startup_effect(&attempt, now)?;
        let completed = self.finish_key_write(*attempt.inner, result);
        self.startup_refresh_generations()?;
        if let Err(e) = completed {
            self.startup_failure(now)?;
            return Err(e);
        }
        match result {
            key_effects::WriteResult::Applied | key_effects::WriteResult::Conflict => {
                let a = self.startup_context_mut()?;
                a.flight = None;
                a.step = Step::DomainRead;
            }
            key_effects::WriteResult::Unauthorized => {
                self.startup_outcome(policy::Outcome::NotSignedIn, now)?
            }
            key_effects::WriteResult::Unavailable => {
                self.startup_outcome(policy::Outcome::Failure, now)?
            }
        }
        self.sync_startup_update(attempt.handle.mount, &attempt.handle)
    }
}
