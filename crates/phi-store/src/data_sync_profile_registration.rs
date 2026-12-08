//! Fresh registration admission. Hosts transport an inventory, registry and
//! key responses; only this owner selects a local Profile eligible for minting.
use super::*;
use phi_core::sync::profile_registration::{self as admission, KeyState};
use std::collections::VecDeque;
#[path = "data_sync_profile_registration_journal.rs"]
mod journal;
pub use journal::{CompletionAttempt, CompletionWork};
pub use journal::{Operation, Phase};
pub(in crate::data) use journal::{completed_mappings, history_registration, key_owner, validate};

pub(super) struct Active {
    pub(super) context: super::Active,
    locals: Option<policy::Locals>,
    registry: Option<BTreeSet<ProfileUuid>>,
    live: BTreeSet<ProfileUuid>,
    queue: VecDeque<ProfileUuid>,
    pending: BTreeMap<ProfileUuid, Arc<()>>,
    observed: BTreeMap<ProfileUuid, KeyState>,
    unreadable: BTreeSet<ProfileUuid>,
    selection: Option<Arc<()>>,
    reserved: Option<OperationId>,
    rows: Option<[(i64, i64); 2]>,
    completion: Option<Arc<()>>,
}
impl Active {
    pub(super) fn child_key(&self, store: StoreId) -> Option<OperationId> {
        self.reserved
            .map(|parent| phi_core::ids::generate_runtime_registration_key_operation(store, parent))
    }
    pub(super) fn key_handle(&self, store: StoreId, operation: OperationId) -> Option<&Handle> {
        self.reserved
            .filter(|parent| {
                phi_core::ids::generate_runtime_registration_key_operation(store, *parent)
                    == operation
            })
            .map(|_| &self.context.handle)
    }
}
#[derive(Debug)]
pub struct InventoryAttempt {
    handle: Handle,
}
#[cfg(test)]
impl InventoryAttempt {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            handle: Handle::a23_probe(mount),
        }
    }
}
impl InventoryAttempt {
    pub fn handle(&self) -> &Handle {
        &self.handle
    }
}
#[derive(Debug)]
pub struct ListAttempt {
    handle: Handle,
}
impl ListAttempt {
    pub fn path(&self) -> &'static str {
        "/keys/v1/profiles"
    }
}
#[derive(Clone, Debug)]
pub struct KeyAttempt {
    handle: Handle,
    profile: ProfileUuid,
    nonce: Arc<()>,
}
impl KeyAttempt {
    pub fn profile(&self) -> &ProfileUuid {
        &self.profile
    }
    pub fn path(&self) -> String {
        registry::profile_path(&self.profile)
    }
}
#[derive(Debug)]
pub struct Selection {
    handle: Handle,
    nonce: Arc<()>,
    local: Local,
}
impl Selection {
    pub fn local(&self) -> &LocalProfileId {
        &self.local.id
    }
    pub fn name(&self) -> &str {
        &self.local.name
    }
}
pub enum Work {
    Read(KeyAttempt),
    Wait,
    Eligible(Selection),
    Blocked,
    Done,
}

impl Store<'_, '_> {
    pub fn begin_profile_registration_review(
        &mut self,
        token: MountToken,
        domain: OperationId,
        proof: &super::super::registration::DeviceAuthorization,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<InventoryAttempt, Error> {
        self.a23_dispatch_guard()?;
        let a = self.begin_profile_context(token, domain, proof, private, now, true)?;
        let context = self
            .sync_session
            .profiles
            .active
            .take()
            .ok_or(Error::StaleSession)?;
        self.sync_session
            .mapping_evidence
            .begin(context.permit.clone(), context.handle.nonce.clone());
        self.sync_session.profiles.registration = Some(Active {
            context,
            locals: None,
            registry: None,
            live: BTreeSet::new(),
            queue: VecDeque::new(),
            pending: BTreeMap::new(),
            observed: BTreeMap::new(),
            unreadable: BTreeSet::new(),
            selection: None,
            reserved: None,
            rows: None,
            completion: None,
        });
        Ok(InventoryAttempt { handle: a.handle })
    }
    fn take_registration_review(&mut self, handle: &Handle, now: u64) -> Result<Active, Error> {
        let active = self
            .sync_session
            .profiles
            .registration
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if handle.mount != self.token || !Arc::ptr_eq(&handle.nonce, &active.context.handle.nonce) {
            return Err(Error::StaleSession);
        }
        let mut active = self
            .sync_session
            .profiles
            .registration
            .take()
            .ok_or(Error::StaleSession)?;
        self.validate_profile_context(&mut active.context, handle, now, active.reserved.is_none())?;
        Ok(active)
    }
    pub fn finish_profile_registration_inventory(
        &mut self,
        attempt: InventoryAttempt,
        result: pairing_review::InventoryResult,
        now: u64,
    ) -> Result<ListAttempt, Error> {
        self.a23_dispatch_guard()?;
        let mut active = self.take_registration_review(&attempt.handle, now)?;
        let pairing_review::InventoryResult::Observed(rows) = result else {
            return Err(Error::SyncGate(round::Gate::AwaitingProfiles));
        };
        let rows = self.account_natives(&rows)?;
        active.locals = Some(self.profile_locals(&rows)?);
        self.sync_session
            .mapping_evidence
            .observe(&self.db, &active.context.handle.nonce, None)?;
        active.context.inventory = Some(rows);
        let attempt = ListAttempt {
            handle: active.context.handle.clone(),
        };
        self.sync_session.profiles.registration = Some(active);
        Ok(attempt)
    }
    pub fn finish_profile_registration_list(
        &mut self,
        attempt: ListAttempt,
        status: u16,
        body: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        let mut active = self.take_registration_review(&attempt.handle, now)?;
        if matches!(status, 401 | 403) {
            self.retire_device_authorization()?;
            return Err(Error::RecoveryRequired);
        }
        if status != 200 {
            self.sync_session.mapping_evidence.failure(
                &active.context.handle.nonce,
                phi_core::sync::profile_evidence::Failure::Http(status),
            );
            return Err(Error::SyncHttp(status));
        }
        active.context.add_bytes(body.len())?;
        let registry: BTreeSet<_> = registry::decode_list(body)
            .map_err(|e| {
                self.sync_session.mapping_evidence.failure(
                    &active.context.handle.nonce,
                    phi_core::sync::profile_evidence::Failure::Malformed,
                );
                Error::ProfileRegistry(e)
            })?
            .into_iter()
            .collect();
        let locals = active.locals.as_ref().ok_or(Error::StaleSession)?;
        // An incomplete initial replay cannot offer remote entities for native
        // discovery. Let local registration remove its own replay pause, exactly
        // as the pinned controller does when profileEntityView is not ready.
        active.live = if active.context.state.full_replay_complete
            && !active.context.state.replay_in_progress
        {
            live_names(&self.db)?.into_keys().collect()
        } else {
            BTreeSet::new()
        };
        let mapped: BTreeSet<_> = locals.mappings.values().cloned().collect();
        // Every available mapped local is resolved, even if absent from the
        // listing. Registry absence alone is not a key-404 observation.
        let mut reads: BTreeSet<_> = locals
            .assignable
            .iter()
            .filter_map(|l| locals.mappings.get(&l.id).cloned())
            .collect();
        reads.extend(
            registry
                .intersection(&active.live)
                .filter(|id| !mapped.contains(*id))
                .cloned(),
        );
        // Validate all identities/bounds before emitting a transport request.
        let states = locals
            .assignable
            .iter()
            .filter(|l| locals.mappings.contains_key(&l.id))
            .map(|l| (l.id.clone(), KeyState::Unknown))
            .collect();
        admission::select(
            locals,
            &registry,
            &active.live,
            &BTreeSet::new(),
            &states,
            &BTreeSet::new(),
        )
        .map_err(Error::SyncProfiles)?;
        active.queue = reads.into_iter().collect();
        active.registry = Some(registry);
        self.sync_session.profiles.registration = Some(active);
        Ok(())
    }
    pub fn next_profile_registration_review(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now: u64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_registration_review(handle, now)?;
        let work = if active.selection.is_some()
            || active.reserved.is_some()
            || active.pending.len() >= policy::READ_WIDTH
        {
            Work::Wait
        } else if let Some(profile) = active.queue.pop_front() {
            let nonce = Arc::new(());
            active.pending.insert(profile.clone(), nonce.clone());
            Work::Read(KeyAttempt {
                handle: handle.clone(),
                profile,
                nonce,
            })
        } else if !active.pending.is_empty() {
            Work::Wait
        } else {
            let locals = active.locals.as_ref().ok_or(Error::StaleSession)?;
            let registry = active.registry.as_ref().ok_or(Error::StaleSession)?;
            let states = locals
                .assignable
                .iter()
                .filter_map(|l| {
                    locals.mappings.get(&l.id).map(|r| {
                        (
                            l.id.clone(),
                            active.observed.get(r).copied().unwrap_or(KeyState::Unknown),
                        )
                    })
                })
                .collect();
            let eligible = admission::select(
                locals,
                registry,
                &active.live,
                &active.unreadable,
                &states,
                &BTreeSet::new(),
            )
            .map_err(Error::SyncProfiles)?;
            if let Some(local) = eligible.into_iter().next() {
                let nonce = Arc::new(());
                active.selection = Some(nonce.clone());
                Work::Eligible(Selection {
                    handle: handle.clone(),
                    nonce,
                    local,
                })
            } else {
                self.sync_session
                    .mapping_evidence
                    .finish(&active.context.handle.nonce);
                return Ok(
                    if locals
                        .assignable
                        .iter()
                        .any(|l| states.get(&l.id) != Some(&KeyState::Ready))
                    {
                        Work::Blocked
                    } else {
                        Work::Done
                    },
                );
            }
        };
        self.sync_session.profiles.registration = Some(active);
        Ok(work)
    }
    pub fn finish_profile_registration_key(
        &mut self,
        attempt: KeyAttempt,
        status: u16,
        body: &[u8],
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<(), Error> {
        // An old read cannot consume the active owner or advance its clock.
        let current = self
            .sync_session
            .profiles
            .registration
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if attempt.handle.mount != self.token
            || !Arc::ptr_eq(&attempt.handle.nonce, &current.context.handle.nonce)
            || !current
                .pending
                .get(&attempt.profile)
                .is_some_and(|n| Arc::ptr_eq(n, &attempt.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.profile_observation_time(now)?;
        let old_count = self.sync_session.mapping_evidence.known_count();
        let old_change = self.sync_session.mapping_evidence.change();
        let mut active = self.take_registration_review(&attempt.handle, now)?;
        active.pending.remove(&attempt.profile);
        if matches!(status, 401 | 403) {
            self.retire_device_authorization()?;
            return Err(Error::RecoveryRequired);
        }
        active.context.add_bytes(body.len())?;
        let mut resolved_envelope = None;
        let state = if status == 404 {
            KeyState::Missing
        } else if status == 200 {
            let envelope = registry::decode_envelope(&attempt.profile, body).map_err(|e| {
                self.sync_session.mapping_evidence.failure(
                    &active.context.handle.nonce,
                    phi_core::sync::profile_evidence::Failure::Malformed,
                );
                Error::ProfileRegistry(e)
            })?;
            let ark = self.preview_ark(&active.context.permit, private)?;
            if phi_core::keys::profiles::Payload::open(&envelope, &ark).is_ok() {
                resolved_envelope = Some(envelope);
                KeyState::Ready
            } else {
                KeyState::Unknown
            }
        } else {
            KeyState::Unknown
        };
        if matches!(status, 200 | 404)
            && state != KeyState::Ready
            && active
                .registry
                .as_ref()
                .is_some_and(|r| r.contains(&attempt.profile))
        {
            active.unreadable.insert(attempt.profile.clone());
        }
        if state == KeyState::Unknown {
            self.sync_session.mapping_evidence.failure(
                &active.context.handle.nonce,
                if status == 200 {
                    phi_core::sync::profile_evidence::Failure::Malformed
                } else {
                    phi_core::sync::profile_evidence::Failure::Http(status)
                },
            );
        } else {
            self.sync_session.mapping_evidence.observe(
                &self.db,
                &active.context.handle.nonce,
                Some((&attempt.profile, state == KeyState::Ready)),
            )?;
            self.remember_profile_key(
                &active.context.permit,
                &attempt.profile,
                resolved_envelope.as_deref(),
            )?;
        }
        active.observed.insert(attempt.profile, state);
        self.sync_session.profiles.registration = Some(active);
        let count = self.sync_session.mapping_evidence.known_count();
        // Establish/end absence immediately; intermediate members are read on
        // the next status/key/gate query, avoiding a whole-map scan per response.
        if (old_count == 0) != (count == 0)
            || (old_count == count
                && !Arc::ptr_eq(&old_change, &self.sync_session.mapping_evidence.change()))
        {
            self.refresh_profile_maintenance(now)?;
        }
        Ok(())
    }
}
