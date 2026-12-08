//! Single-flight maintenance sequencing. Hosts drive the issued typed child
//! operations; only their current Store-owned termination evidence advances a pass.
use super::*;
use phi_core::sync::profile_evidence::{Failure, Failures};

enum Phase {
    Start,
    Discovery(profiles::Handle),
    BeginRegistration,
    Registration(profiles::Handle),
}
pub(super) struct Active {
    attempt: policy::Attempt,
    episode: Option<policy::Episode>,
    phase: Phase,
    failures: Failures,
    registered: BTreeSet<LocalProfileId>,
    remaining: usize,
}
impl Active {
    pub(super) fn child(&self) -> Option<&profiles::Handle> {
        match &self.phase {
            Phase::Discovery(h) | Phase::Registration(h) => Some(h),
            _ => None,
        }
    }
    pub(super) fn new(attempt: policy::Attempt, episode: Option<policy::Episode>) -> Self {
        Self {
            attempt,
            episode,
            phase: Phase::Start,
            failures: Failures::default(),
            registered: BTreeSet::new(),
            remaining: 0,
        }
    }
}
#[derive(Debug)]
pub enum Work {
    Idle,
    Wait {
        deadline_ms: Option<u64>,
    },
    Discover(profiles::InventoryAttempt),
    Register(profiles::register::InventoryAttempt),
    Complete {
        update: Box<Update>,
        backfill: Option<profile_backfill::InventoryAttempt>,
    },
}

impl Store<'_, '_> {
    fn expire_profile_repair_child(
        &mut self,
        child: &profiles::Handle,
        now: u64,
    ) -> Result<(), Error> {
        if self
            .sync_session
            .profiles
            .deadline(child)
            .is_none_or(|deadline| now < deadline)
        {
            return Ok(());
        }
        let key = self
            .sync_session
            .profiles
            .child_key(child, self.token.store);
        // Volatile capabilities retire before fallible work. Persistent intent,
        // uncertain dispatch and native receipt evidence retain their exact IDs.
        self.sync_session.profiles.retire();
        if let Some(key) = key
            && let Err(error) = self.retire_runtime_claim_reads(key)
        {
            self.retire_device_authorization()?;
            return Err(error);
        }
        Ok(())
    }
    pub(in crate::data::sync) fn can_run_profile_repair(&self) -> bool {
        self.sync_session.active.is_none()
            && !self.sync_session.profiles.busy()
            && self
                .sync_session
                .profile_maintenance
                .active
                .as_ref()
                .is_some_and(|a| a.enumerated && a.repair.is_none())
    }
    /// A native list change or explicit retry is demand, never a success result.
    pub fn kick_profile_maintenance(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now: u64,
    ) -> Result<Update, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        self.check_profile_maintenance(handle)?;
        self.refresh_profile_maintenance(now)?;
        let can_run = self.can_run_profile_repair();
        let m = &mut self.sync_session.profile_maintenance.model;
        let effects = if m.episode().is_some() {
            m.kick(now, can_run)
        } else {
            m.hint(now, can_run)
        }
        .map_err(Error::SyncProfilePause)?;
        self.maintenance_effects(effects, now)?;
        self.profile_maintenance_update(token, handle, now)
    }
    pub(in crate::data::sync) fn profile_repair_failure(
        &mut self,
        handle: &profiles::Handle,
        failure: Failure,
    ) {
        if let Some(r) = self
            .sync_session
            .profile_maintenance
            .active
            .as_mut()
            .and_then(|a| a.repair.as_mut())
            && matches!(&r.phase, Phase::Discovery(h) | Phase::Registration(h) if Arc::ptr_eq(h.nonce(), handle.nonce()))
        {
            r.failures.note(failure);
        }
    }
    fn finish_profile_repair(&mut self, r: Active, now: u64) -> Result<(), Error> {
        self.sync_session
            .mapping_evidence
            .merged_result(&r.failures);
        let can_run = self.can_run_profile_repair();
        let model = &mut self.sync_session.profile_maintenance.model;
        let changed = model.episode().map(|e| e.id) != r.episode.map(|e| e.id);
        let effects = match model.finish(r.attempt, now, can_run, r.failures.category()) {
            Ok(effects) => effects,
            // The same valid controller may have ended this pause while the
            // pass was running. Its old policy attempt grants no new authority.
            Err(policy::Error::Stale) => Vec::new(),
            Err(error) => return Err(Error::SyncProfilePause(error)),
        };
        self.maintenance_effects(effects, now)?;
        if changed
            && self
                .sync_session
                .profile_maintenance
                .model
                .episode()
                .is_some()
        {
            let can_run = self.can_run_profile_repair();
            let effects = self
                .sync_session
                .profile_maintenance
                .model
                .kick(now, can_run)
                .map_err(Error::SyncProfilePause)?;
            self.maintenance_effects(effects, now)?;
        }
        self.refresh_profile_maintenance(now)?;
        let a = self
            .sync_session
            .profile_maintenance
            .active
            .as_mut()
            .ok_or(Error::StaleSession)?;
        a.completed_passes = a.completed_passes.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(())
    }
    pub fn advance_profile_maintenance(
        &mut self,
        token: MountToken,
        handle: &Handle,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        self.check_profile_maintenance(handle)?;
        self.refresh_profile_maintenance(now)?;
        let permit = self
            .sync_session
            .profile_maintenance
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?
            .permit
            .clone();
        let child = self
            .sync_session
            .profile_maintenance
            .active
            .as_ref()
            .and_then(|a| a.repair.as_ref())
            .and_then(Active::child)
            .cloned();
        if let Some(child) = &child {
            self.expire_profile_repair_child(child, now)?;
        }
        // This is a fresh read of actual state, never a host-supplied Done flag.
        if self.sync_session.active.is_some() || self.sync_session.profiles.busy() {
            return Ok(Work::Wait {
                deadline_ms: child
                    .as_ref()
                    .and_then(|h| self.sync_session.profiles.deadline(h)),
            });
        }
        let initial = if self
            .sync_session
            .profile_maintenance
            .active
            .as_ref()
            .and_then(|a| a.repair.as_ref())
            .is_some_and(|r| matches!(r.phase, Phase::Start))
        {
            let count = self.db.query_row(
                "SELECT COUNT(*) FROM profiles WHERE availability=0 AND scope=0",
                [],
                |row| row.get::<_, i64>(0),
            )?;
            let count = usize::try_from(count).map_err(|_| Error::InvalidData)?;
            if count > phi_core::pairing::registry::MAX_PROFILES {
                return Err(Error::InvalidData);
            }
            Some((count, read_state(&self.db)?.ok_or(Error::RecoveryRequired)?))
        } else {
            None
        };
        let Some(mut r) = self
            .sync_session
            .profile_maintenance
            .active
            .as_mut()
            .ok_or(Error::StaleSession)?
            .repair
            .take()
        else {
            return Ok(Work::Idle);
        };
        let mut completed = false;
        match &r.phase {
            Phase::Start => {
                let (count, state) = initial.ok_or(Error::InvalidData)?;
                r.remaining = count;
                if state.full_replay_complete && !state.replay_in_progress {
                    match self.begin_profile_discovery(
                        token,
                        permit.operation(),
                        permit.authorization(),
                        private,
                        now,
                    ) {
                        Ok(inventory) => {
                            r.phase = Phase::Discovery(inventory.handle().clone());
                            self.sync_session
                                .profile_maintenance
                                .active
                                .as_mut()
                                .ok_or(Error::StaleSession)?
                                .repair = Some(r);
                            return Ok(Work::Discover(inventory));
                        }
                        Err(error) => {
                            r.failures.note(Failure::Unavailable);
                            self.finish_profile_repair(r, now)?;
                            return Err(error);
                        }
                    }
                }
                // Initial mapping repair must not depend on the replay it gates.
                r.phase = Phase::BeginRegistration;
            }
            Phase::Discovery(child) => {
                if !self.sync_session.profiles.finished(child) {
                    r.failures.note(Failure::Unavailable);
                }
                r.phase = Phase::BeginRegistration;
            }
            Phase::Registration(child) => {
                match self.sync_session.mapping_evidence.summary(child.nonce()) {
                    Some((done, mapped, failures)) => {
                        r.failures.merge(&failures);
                        if !done {
                            r.failures.note(Failure::Unavailable);
                        }
                        if let Some(local) = mapped {
                            if r.remaining > 0 && r.registered.insert(local) {
                                r.remaining -= 1;
                                r.phase = Phase::BeginRegistration;
                            } else {
                                r.failures.note(Failure::MappingChanged);
                                completed = true;
                            }
                        } else {
                            completed = true;
                        }
                    }
                    None => {
                        r.failures.note(Failure::Unavailable);
                        completed = true;
                    }
                }
            }
            Phase::BeginRegistration => {}
        }
        if completed {
            self.finish_profile_repair(r, now)?;
            // Announce current state before starting optional work. This separate
            // owner cannot block a repaired data round or delay key availability.
            let update = self.profile_maintenance_update(token, handle, now)?;
            let backfill = match self.begin_profile_default_backfill(
                token,
                permit.operation(),
                permit.authorization(),
                private,
            ) {
                Ok(a) => Some(a),
                Err(Error::Busy) => None,
                Err(error) => return Err(error),
            };
            return Ok(Work::Complete {
                update: Box::new(update),
                backfill,
            });
        }
        match self.begin_profile_registration_review(
            token,
            permit.operation(),
            permit.authorization(),
            private,
            now,
        ) {
            Ok(inventory) => {
                r.phase = Phase::Registration(inventory.handle().clone());
                self.sync_session
                    .profile_maintenance
                    .active
                    .as_mut()
                    .ok_or(Error::StaleSession)?
                    .repair = Some(r);
                Ok(Work::Register(inventory))
            }
            Err(error) => {
                r.failures.note(Failure::Unavailable);
                self.finish_profile_repair(r, now)?;
                Err(error)
            }
        }
    }
}
