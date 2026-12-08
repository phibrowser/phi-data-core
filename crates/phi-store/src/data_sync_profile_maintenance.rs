//! Account-owned native-list readiness, pause timers and Chromium key exposure.
//! Hosts execute enumerations and deliver timers; they cannot set readiness or
//! restore a key from persisted journal state.
use super::*;
use phi_core::{ids::ProfileUuid, keys::SecretText, sync::profile_pause as policy};
use std::collections::BTreeMap;
#[path = "data_sync_profile_repair.rs"]
pub mod repair;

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
pub struct InventoryAttempt {
    handle: Handle,
    nonce: Arc<()>,
    rows: [(i64, i64); 2],
}
impl InventoryAttempt {
    pub fn handle(&self) -> &Handle {
        &self.handle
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
#[derive(Debug)]
pub struct Update {
    pub status: policy::Status,
    pub list_wait_since_ms: Option<u64>,
    pub keys_withdrawn: bool,
    pub timers: Vec<Timer>,
    pub inventory: Option<InventoryAttempt>,
    pub keys_changed: bool,
    pub repair_pending: bool,
    pub repair_deadline_ms: Option<u64>,
}
#[derive(Debug)]
pub struct ProfileSyncInfo {
    pub profile: ProfileUuid,
    pub passphrase: SecretText,
}
#[derive(Clone, Eq, PartialEq)]
struct Binding {
    guid: String,
    remote: ProfileUuid,
    revision: i64,
    provenance: i64,
}
fn binding(db: &Connection, id: &LocalProfileId) -> Result<Option<Binding>, Error> {
    let value=db.query_row("SELECT p.guid,m.global_uuid,m.mapping_revision,m.provenance FROM profiles p JOIN profile_mappings m ON m.local_id=p.local_id WHERE p.local_id=? AND p.availability=0",[id.as_str()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,i64>(2)?,r.get::<_,i64>(3)?))).optional()?;
    value
        .map(|(guid, b, revision, provenance)| {
            Ok(Binding {
                guid,
                remote: ProfileUuid::from_utf8(&b).map_err(|_| Error::InvalidData)?,
                revision,
                provenance,
            })
        })
        .transpose()
}
struct Resolved {
    binding: Binding,
    envelope: Vec<u8>,
}
struct Context {
    handle: Handle,
    permit: key_effects::DomainReadPermit,
    enumerated: bool,
    inventory: Option<InventoryAttempt>,
    resolved: BTreeMap<LocalProfileId, Resolved>,
    keys_changed: bool,
    pause: Option<((i64, i64), Arc<()>, policy::Pause)>,
    repair: Option<repair::Active>,
    initial_pass_pending: bool,
    completed_passes: u64,
}
#[derive(Default)]
pub(super) struct Session {
    active: Option<Context>,
    model: policy::Reconciler,
}
impl Session {
    pub(super) fn retire(&mut self) {
        self.active = None;
        self.model.retire();
    }
    pub(super) fn owns(&self, operation: OperationId) -> bool {
        self.active
            .as_ref()
            .is_some_and(|a| a.permit.operation() == operation)
    }
    pub(super) fn gate(&self) -> Option<round::Gate> {
        self.active.as_ref().and_then(|a| {
            self.model.outputs().gate_engine.map(|_| {
                if a.enumerated {
                    round::Gate::MappingPaused
                } else {
                    round::Gate::AwaitingProfiles
                }
            })
        })
    }
}
impl Store<'_, '_> {
    /// Retire volatile reads before a deletion reservation can become durable.
    /// A rollback may require a new read but must not revive an old callback.
    pub(in crate::data) fn withdraw_deleting_profile(
        &mut self,
        local: &LocalProfileId,
    ) -> Result<(), Error> {
        self.sync_session.profiles.retire();
        self.sync_session.profile_backfill.retire();
        if let Some(a) = self.sync_session.profile_maintenance.active.as_mut() {
            if a.resolved.remove(local).is_some() {
                a.keys_changed = true;
            }
            a.inventory = None;
        }
        if let Some(b) = binding(&self.db, local)? {
            self.withdraw_profile_key_attempts(&b.remote)?;
        }
        Ok(())
    }
    pub(in crate::data::sync) fn profile_maintenance_progress(
        &self,
        handle: &Handle,
    ) -> Result<u64, Error> {
        self.check_profile_maintenance(handle)?;
        Ok(self
            .sync_session
            .profile_maintenance
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?
            .completed_passes)
    }
    pub(in crate::data::sync) fn profile_observation_time(
        &mut self,
        now: u64,
    ) -> Result<(), Error> {
        let Some(a) = self.sync_session.profile_maintenance.active.as_ref() else {
            return Ok(());
        };
        self.check_profile_maintenance(&a.handle)?;
        self.profile_maintenance_time(now)
    }
    fn profile_maintenance_time(&mut self, now: u64) -> Result<(), Error> {
        if self
            .sync_session
            .scheduler
            .last_observed_ms()
            .is_some_and(|old| now < old)
        {
            return Err(Error::SyncProfilePause(policy::Error::TimeRegressed));
        }
        self.sync_session
            .scheduler
            .wake(now)
            .map_err(Error::SyncSchedule)?;
        Ok(())
    }
    pub fn begin_profile_maintenance(
        &mut self,
        token: MountToken,
        domain: OperationId,
        proof: &registration::DeviceAuthorization,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<InventoryAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        self.require_sync_available()?;
        if self.sync_session.profile_maintenance.active.is_some() {
            return Err(Error::Busy);
        }
        let permit = self.capture_domain_read(token, domain, proof)?;
        self.profile_maintenance_context(&permit)?;
        drop(self.preview_ark(&permit, private)?);
        let handle = Handle {
            mount: token,
            nonce: Arc::new(()),
        };
        let inventory = InventoryAttempt {
            handle: handle.clone(),
            nonce: Arc::new(()),
            rows: profiles::claims::local_rows(&self.db)?,
        };
        self.sync_session.profile_maintenance.active = Some(Context {
            handle,
            permit,
            enumerated: false,
            inventory: Some(inventory.clone()),
            resolved: BTreeMap::new(),
            keys_changed: false,
            pause: None,
            repair: None,
            initial_pass_pending: true,
            completed_passes: 0,
        });
        if let Err(error) = self.refresh_profile_maintenance(now) {
            self.sync_session.profile_maintenance.retire();
            return Err(error);
        }
        Ok(inventory)
    }
    fn profile_maintenance_context(
        &self,
        permit: &key_effects::DomainReadPermit,
    ) -> Result<(), Error> {
        self.require_sync_available()?;
        self.validate_domain_read(permit)?;
        let state = read_state(&self.db)?.ok_or(Error::RecoveryRequired)?;
        if self.sync_session.pending_reset
            || state.reconfiguration_required
            || state.enrollment_token.is_none()
            || state.enrollment_epoch != permit.epoch()
        {
            return Err(Error::RecoveryRequired);
        }
        Ok(())
    }
    fn check_profile_maintenance(&self, handle: &Handle) -> Result<(), Error> {
        let a = self
            .sync_session
            .profile_maintenance
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if handle.mount != self.token || !Arc::ptr_eq(&a.handle.nonce, &handle.nonce) {
            return Err(Error::StaleSession);
        }
        self.ready(handle.mount)?;
        self.profile_maintenance_context(&a.permit)
    }
    fn maintenance_effects(&mut self, effects: Vec<policy::Effect>, now: u64) -> Result<(), Error> {
        for effect in effects {
            match effect {
                policy::Effect::NotifyKeys { .. } => {
                    self.sync_session
                        .profile_maintenance
                        .active
                        .as_mut()
                        .ok_or(Error::StaleSession)?
                        .keys_changed = true;
                }
                policy::Effect::RefreshList => {
                    let rows = profiles::claims::local_rows(&self.db)?;
                    let a = self
                        .sync_session
                        .profile_maintenance
                        .active
                        .as_mut()
                        .ok_or(Error::StaleSession)?;
                    if a.inventory.is_none() {
                        a.inventory = Some(InventoryAttempt {
                            handle: a.handle.clone(),
                            nonce: Arc::new(()),
                            rows,
                        });
                    }
                }
                policy::Effect::RunRepair(attempt) => {
                    let a = self
                        .sync_session
                        .profile_maintenance
                        .active
                        .as_mut()
                        .ok_or(Error::StaleSession)?;
                    if a.repair.is_some() {
                        return Err(Error::Busy);
                    }
                    a.repair = Some(repair::Active::new(
                        attempt,
                        self.sync_session.profile_maintenance.model.episode(),
                    ));
                    a.initial_pass_pending = false;
                }
                policy::Effect::Resume { .. } => {
                    self.request_sync(self.token, now, schedule::Demand::User)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
    pub(super) fn refresh_profile_maintenance(&mut self, now: u64) -> Result<(), Error> {
        let Some(a) = self.sync_session.profile_maintenance.active.as_ref() else {
            return Ok(());
        };
        self.check_profile_maintenance(&a.handle)?;
        // Validate the shared scheduler clock before committing controller effects.
        self.profile_maintenance_time(now)?;
        let a = self
            .sync_session
            .profile_maintenance
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        let stamp = header(&self.db)?;
        let change = self.sync_session.mapping_evidence.change();
        let pause = match &a.pause {
            Some((old_stamp, old_change, pause))
                if *old_stamp == stamp && Arc::ptr_eq(old_change, &change) =>
            {
                pause.clone()
            }
            _ => self.profile_mapping_pause(self.token)?,
        };
        let input = policy::Inputs {
            engine: Some(1),
            controller: Some(1),
            prerequisites: true,
            enumerated: a.enumerated,
            pause: pause.clone(),
            category: self.sync_session.mapping_evidence.category(),
            unlocked: true,
            retiring_controller: false,
        };
        self.sync_session
            .profile_maintenance
            .active
            .as_mut()
            .ok_or(Error::StaleSession)?
            .pause = Some((stamp, change, pause));
        let can_run = self.can_run_profile_repair();
        let mut effects = self
            .sync_session
            .profile_maintenance
            .model
            .reconcile(&input, now, can_run)
            .map_err(Error::SyncProfilePause)?;
        if effects
            .iter()
            .all(|e| !matches!(e, policy::Effect::RunRepair(_)))
            && can_run
            && self
                .sync_session
                .profile_maintenance
                .active
                .as_ref()
                .is_some_and(|a| a.initial_pass_pending)
        {
            let model = &mut self.sync_session.profile_maintenance.model;
            effects.extend(
                if model.episode().is_some() {
                    model.kick(now, true)
                } else {
                    model.hint(now, true)
                }
                .map_err(Error::SyncProfilePause)?,
            );
        }
        self.maintenance_effects(effects, now)
    }
    pub fn profile_maintenance_update(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now: u64,
    ) -> Result<Update, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        self.check_profile_maintenance(handle)?;
        self.refresh_profile_maintenance(now)?;
        let repair_deadline_ms = self
            .sync_session
            .profile_maintenance
            .active
            .as_ref()
            .and_then(|a| a.repair.as_ref())
            .and_then(repair::Active::child)
            .and_then(|h| self.sync_session.profiles.deadline(h));
        let s = &mut self.sync_session.profile_maintenance;
        let a = s.active.as_mut().ok_or(Error::StaleSession)?;
        let output = s.model.outputs();
        Ok(Update {
            status: output.status.clone(),
            list_wait_since_ms: output.list_wait.map(|w| w.since_ms),
            keys_withdrawn: output.keys_withdrawn_controller.is_some(),
            timers: s
                .model
                .timers()
                .into_iter()
                .map(|inner| Timer {
                    handle: handle.clone(),
                    inner,
                })
                .collect(),
            inventory: a.inventory.clone(),
            keys_changed: std::mem::take(&mut a.keys_changed),
            repair_pending: a.repair.is_some(),
            repair_deadline_ms,
        })
    }
    pub fn finish_profile_maintenance_inventory(
        &mut self,
        attempt: InventoryAttempt,
        result: pairing_review::InventoryResult,
        now: u64,
    ) -> Result<Update, Error> {
        self.a23_dispatch_guard()?;
        self.check_profile_maintenance(&attempt.handle)?;
        let a = self
            .sync_session
            .profile_maintenance
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if !a
            .inventory
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(&p.nonce, &attempt.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.refresh_profile_maintenance(now)?;
        self.sync_session
            .profile_maintenance
            .active
            .as_mut()
            .ok_or(Error::StaleSession)?
            .inventory = None;
        if let pairing_review::InventoryResult::Observed(native) = result {
            if profiles::claims::local_rows(&self.db)? != attempt.rows {
                return Err(Error::StaleSession);
            }
            // The store follows the native list at the start of a pass (open
            // point 21). A round or a pass in progress holds it; the list is
            // then checked as it was.
            self.reconcile_profiles(&native)?;
            self.profile_locals(&self.account_natives(&native)?)?
                .validate()
                .map_err(Error::SyncProfiles)?;
            self.sync_session
                .profile_maintenance
                .active
                .as_mut()
                .ok_or(Error::StaleSession)?
                .enumerated = true;
        }
        self.profile_maintenance_update(attempt.handle.mount, &attempt.handle, now)
    }
    pub fn fire_profile_maintenance_timer(
        &mut self,
        timer: Timer,
        now: u64,
    ) -> Result<Update, Error> {
        self.a23_dispatch_guard()?;
        self.check_profile_maintenance(&timer.handle)?;
        self.sync_session
            .profile_maintenance
            .model
            .check_timer(&timer.inner, now)
            .map_err(Error::SyncProfilePause)?;
        self.profile_maintenance_time(now)?;
        self.refresh_profile_maintenance(now)?;
        let can_run = self.can_run_profile_repair();
        let effects = self
            .sync_session
            .profile_maintenance
            .model
            .fire(timer.inner, now, can_run)
            .map_err(Error::SyncProfilePause)?;
        self.maintenance_effects(effects, now)?;
        self.profile_maintenance_update(timer.handle.mount, &timer.handle, now)
    }
    /// Accept only current decrypted observations from a bound key owner. The
    /// cached bytes stay encrypted; no plaintext key spans an asynchronous wait.
    pub(in crate::data::sync) fn remember_profile_key(
        &mut self,
        permit: &key_effects::DomainReadPermit,
        remote: &ProfileUuid,
        envelope: Option<&[u8]>,
    ) -> Result<(), Error> {
        let Some(a) = self.sync_session.profile_maintenance.active.as_ref() else {
            return Ok(());
        };
        if &a.permit != permit {
            return Ok(());
        }
        self.profile_maintenance_context(permit)?;
        let id:Option<String>=self.db.query_row("SELECT p.local_id FROM profiles p JOIN profile_mappings m ON m.local_id=p.local_id WHERE m.global_uuid=? AND p.availability=0",[remote.as_bytes()],|r|r.get(0)).optional()?;
        let Some(id) = id else { return Ok(()) };
        let id = LocalProfileId::new(id).map_err(|_| Error::InvalidData)?;
        let binding = binding(&self.db, &id)?.ok_or(Error::StaleSession)?;
        let a = self
            .sync_session
            .profile_maintenance
            .active
            .as_mut()
            .ok_or(Error::StaleSession)?;
        if let Some(envelope) = envelope {
            if a.resolved
                .get(&id)
                .is_none_or(|r| r.binding != binding || r.envelope != envelope)
            {
                a.resolved.insert(
                    id,
                    Resolved {
                        binding,
                        envelope: envelope.to_vec(),
                    },
                );
                a.keys_changed = true;
            }
        } else if a.resolved.remove(&id).is_some() {
            a.keys_changed = true;
        }
        Ok(())
    }
    pub fn profile_sync_info(
        &mut self,
        token: MountToken,
        local: &LocalProfileId,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<Option<ProfileSyncInfo>, Error> {
        self.ready(token)?;
        self.refresh_profile_maintenance(now)?;
        let s = &self.sync_session.profile_maintenance;
        let Some(a) = s.active.as_ref() else {
            return Ok(None);
        };
        if s.model.outputs().keys_withdrawn_controller.is_some() {
            return Ok(None);
        }
        self.check_profile_maintenance(&a.handle)?;
        let Some(record) = a.resolved.get(local) else {
            return Ok(None);
        };
        if binding(&self.db, local)?.as_ref() != Some(&record.binding) {
            return Ok(None);
        }
        let ark = self.preview_ark(&a.permit, private)?;
        let payload =
            phi_core::keys::profiles::Payload::open(&record.envelope, &ark).map_err(Error::Key)?;
        Ok(Some(ProfileSyncInfo {
            profile: record.binding.remote.clone(),
            passphrase: payload.key().chromium_passphrase(),
        }))
    }
    /// Why [`Self::profile_sync_info`] hands out nothing for `local` (M5,
    /// ABI 1.39). It reads the state that call reads, opens no key and
    /// writes nothing; it adds no rule. A host asks it only after that call
    /// answered `None`.
    pub fn profile_sync_refusal(
        &self,
        token: MountToken,
        local: &LocalProfileId,
    ) -> Result<SyncInfoRefusal, Error> {
        self.ready(token)?;
        let s = &self.sync_session.profile_maintenance;
        if s.active.is_none() {
            return Ok(SyncInfoRefusal::NotRunning);
        }
        if s.model.outputs().keys_withdrawn_controller.is_some() {
            return Ok(SyncInfoRefusal::Withdrawn);
        }
        let mapped: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE local_id=?)",
            [local.as_str()],
            |r| r.get(0),
        )?;
        Ok(if mapped {
            SyncInfoRefusal::NotEligible
        } else {
            SyncInfoRefusal::Unmapped
        })
    }
}

/// Why no Chromium passphrase is handed out for a Profile (M5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncInfoRefusal {
    /// No maintenance of a `Ready` unlock runs in this mount.
    NotRunning,
    /// The maintenance withdrew every key: a mapping pause past its grace.
    Withdrawn,
    /// The Profile has no Profile of the account on this device.
    Unmapped,
    /// The Profile is mapped, but it is absent or being deleted, its mapping
    /// changed, or its key was not read and opened in this unlock.
    NotEligible,
}
