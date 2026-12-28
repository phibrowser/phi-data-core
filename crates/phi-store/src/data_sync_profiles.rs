//! Account-bound runtime Profile discovery. These read/comparison capabilities
//! cannot create a native Profile, install a mapping or authorize publication.
use super::*;
use phi_core::sync::profile_evidence::Failure as RepairFailure;
use phi_core::{
    ids::ProfileUuid,
    pairing::{profiles::Local, registry},
    projection,
    sync::profiles as policy,
    wire::EntityKind,
};
use std::collections::BTreeMap;

const DEADLINE: u64 = 120_000;
#[path = "data_sync_profile_claims.rs"]
pub mod claims;
#[path = "data_sync_profile_registration.rs"]
pub mod register;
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
impl Handle {
    pub(in crate::data::sync) fn nonce(&self) -> &Arc<()> {
        &self.nonce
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
#[derive(Debug)]
pub struct KeyAttempt {
    handle: Handle,
    read: policy::Read,
}
impl KeyAttempt {
    pub fn profile(&self) -> &ProfileUuid {
        self.read.profile()
    }
    pub fn path(&self) -> String {
        registry::profile_path(self.read.profile())
    }
}
#[derive(Debug)]
pub struct NamesAttempt {
    handle: Handle,
    nonce: Arc<()>,
    comparison: policy::Comparison,
}
impl NamesAttempt {
    pub fn locals(&self) -> &[Local] {
        self.comparison.locals()
    }
    pub fn name(&self) -> &str {
        self.comparison.name()
    }
}
#[derive(Debug)]
pub struct Claim {
    handle: Handle,
    nonce: Arc<()>,
    profile: ProfileUuid,
    name: String,
    target: policy::Target,
}
impl Claim {
    pub fn profile(&self) -> &ProfileUuid {
        &self.profile
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn target(&self) -> &policy::Target {
        &self.target
    }
}
pub enum Work {
    Read(KeyAttempt),
    Compare(NamesAttempt),
    Wait(Option<u64>),
    Done,
}
struct Active {
    handle: Handle,
    permit: key_effects::DomainReadPermit,
    state: State,
    revision: i64,
    start: u64,
    now: u64,
    bytes: usize,
    inventory: Option<Vec<pairing_review::NativeProfile>>,
    listed: bool,
    scan: Option<policy::Discovery>,
    candidate: Option<policy::Candidate>,
    comparison: Option<Arc<()>>,
    claim: Option<Arc<()>>,
    reserved: Option<OperationId>,
    claim_locals: Option<policy::Locals>,
    claim_rows: Option<[(i64, i64); 2]>,
    claim_cursor: Option<CursorProof>,
    completion: Option<Arc<()>>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct CursorProof {
    server_id: String,
    server_version: i64,
    projection: Vec<u8>,
}
#[derive(Default)]
pub(super) struct Session {
    active: Option<Active>,
    registration: Option<register::Active>,
    native_handles: BTreeMap<phi_core::ids::EffectId, Arc<()>>,
    native_names: BTreeSet<phi_core::ids::EffectId>,
    native_receipts: BTreeSet<phi_core::ids::EffectId>,
    retentions: BTreeMap<OperationId, Arc<()>>,
    finished: Option<Arc<()>>,
}
impl Session {
    pub(super) fn retire(&mut self) {
        self.active = None;
        self.registration = None;
        self.native_handles.clear();
        self.native_names.clear();
        self.native_receipts.clear();
        self.retentions.clear();
        self.finished = None;
    }
    pub(super) fn owns(&self, operation: OperationId) -> bool {
        self.active
            .as_ref()
            .is_some_and(|a| a.permit.operation() == operation)
            || self
                .registration
                .as_ref()
                .is_some_and(|a| a.context.permit.operation() == operation)
    }
    pub(super) fn busy(&self) -> bool {
        self.active.is_some() || self.registration.is_some()
    }
    pub(super) fn finished(&self, handle: &Handle) -> bool {
        self.finished
            .as_ref()
            .is_some_and(|n| Arc::ptr_eq(n, &handle.nonce))
    }
    pub(super) fn deadline(&self, handle: &Handle) -> Option<u64> {
        self.active
            .as_ref()
            .or_else(|| self.registration.as_ref().map(|a| &a.context))
            .filter(|a| Arc::ptr_eq(&a.handle.nonce, &handle.nonce))
            .map(|a| a.start.saturating_add(DEADLINE))
    }
    pub(super) fn child_key(&self, handle: &Handle, store: StoreId) -> Option<OperationId> {
        if let Some(a) = self
            .active
            .as_ref()
            .filter(|a| Arc::ptr_eq(&a.handle.nonce, &handle.nonce))
        {
            return a.reserved.map(|parent| {
                phi_core::ids::generate_runtime_profile_key_operation(store, parent)
            });
        }
        self.registration
            .as_ref()
            .filter(|a| Arc::ptr_eq(&a.context.handle.nonce, &handle.nonce))
            .and_then(|a| a.child_key(store))
    }
}
impl Active {
    fn add_bytes(&mut self, count: usize) -> Result<(), Error> {
        self.bytes = self
            .bytes
            .checked_add(count)
            .filter(|n| *n <= wire::MAX_MESSAGE_BYTES)
            .ok_or(Error::ProfileRegistry(registry::Error::TooLarge))?;
        Ok(())
    }
}
pub(in crate::data) fn locals(
    db: &Connection,
    native: &[pairing_review::NativeProfile],
    pending: BTreeMap<ProfileUuid, LocalProfileId>,
) -> Result<policy::Locals, Error> {
    if native.len() > registry::MAX_PROFILES {
        return Err(Error::InvalidData);
    }
    let mut expected = BTreeSet::new();
    // A device-only row is expected only where the list names it: the steps
    // of sync and pairing pass the account's view without it, and a local step
    // (a rename, a creation) passes the host's whole list.
    let listed: BTreeSet<&str> = native.iter().map(|p| p.id.as_str()).collect();
    let mut q = db.prepare("SELECT local_id,scope FROM profiles WHERE availability=0")?;
    let mut rows = q.query([])?;
    let mut bytes = 0usize;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        if row.get::<_, i64>(1)? == 1 && !listed.contains(id.as_str()) {
            continue;
        }
        bytes = bytes.saturating_add(id.len()).saturating_add(8);
        if expected.len() == registry::MAX_PROFILES || bytes > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        expected.insert(id);
    }
    for local in pending.values() {
        if !expected.insert(local.as_str().to_owned()) {
            return Err(Error::InvalidData);
        }
    }
    if expected.len() != native.len() {
        return Err(Error::SyncGate(round::Gate::MappingPaused));
    }
    let mut seen = BTreeSet::new();
    let mut assignable = Vec::new();
    for row in native {
        bytes = bytes
            .saturating_add(row.id.as_str().len())
            .saturating_add(row.name.len())
            .saturating_add(16);
        if bytes > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        // Stored display_name is an optional override. A native localized or
        // fallback name is valid when the database value is NULL; capture the
        // actual enumeration and compare it again at the name-query boundary.
        if !seen.insert(row.id.clone()) || !expected.contains(row.id.as_str()) {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        }
        assignable.push(Local {
            id: row.id.clone(),
            name: row.name.clone(),
            is_default: row.id.as_str() == "Default",
        });
    }
    let mut mappings = BTreeMap::new();
    let mut q =
        db.prepare("SELECT local_id,global_uuid FROM profile_mappings ORDER BY local_id")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        if mappings.len() == registry::MAX_PROFILES {
            return Err(Error::InvalidData);
        }
        let local: String = row.get(0)?;
        let remote: Vec<u8> = row.get(1)?;
        bytes = bytes
            .saturating_add(local.len())
            .saturating_add(remote.len())
            .saturating_add(16);
        if bytes > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        mappings.insert(
            LocalProfileId::new(local).map_err(|_| Error::InvalidData)?,
            ProfileUuid::from_utf8(&remote).map_err(|_| Error::InvalidData)?,
        );
    }
    Ok(policy::Locals {
        assignable,
        mappings,
        pending,
    })
}
fn live_names(db: &Connection) -> Result<BTreeMap<ProfileUuid, String>, Error> {
    let mut names = BTreeMap::new();
    let mut bytes = 0usize;
    let mut q=db.prepare("SELECT identity,server_payload FROM entity_cursors WHERE kind=6 AND server_id IS NOT NULL AND server_version>0 AND server_payload IS NOT NULL AND pending_tombstone=0 AND pending_delete=0 AND deleted_at_ms IS NULL AND hidden=0 AND refused=0 AND purged=0 ORDER BY identity")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = phi_core::sync::prepared::EntityKey {
            kind: projection::Kind::Profile,
            identity: row.get(0)?,
        };
        if metadata::publication::held(db, &key)? {
            continue;
        }
        let payload: Vec<u8> = row.get(1)?;
        bytes = bytes.saturating_add(payload.len());
        if names.len() == registry::MAX_PROFILES || bytes > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let decoded = wire::PhiEntity::decode(&payload).map_err(|_| Error::InvalidData)?;
        if phi_core::sync::prepared::EntityKey::from_payload(&payload)
            .map_err(|_| Error::InvalidData)?
            != key
        {
            return Err(Error::InvalidData);
        }
        let Some(EntityKind::Profile(profile)) = decoded.kind else {
            return Err(Error::InvalidData);
        };
        let name = profile
            .name
            .and_then(|s| match s.value {
                Some(wire::Scalar::String(s)) => Some(s),
                _ => None,
            })
            .unwrap_or_default();
        names.insert(
            ProfileUuid::new(profile.profile_uuid).map_err(|_| Error::InvalidData)?,
            name,
        );
    }
    Ok(names)
}
impl Store<'_, '_> {
    pub(in crate::data) fn profile_repair_key_failure(
        &mut self,
        operation: OperationId,
        failure: RepairFailure,
    ) {
        let s = &self.sync_session.profiles;
        let handle = s
            .active
            .as_ref()
            .filter(|a| {
                a.reserved.is_some_and(|parent| {
                    phi_core::ids::generate_runtime_profile_key_operation(self.token.store, parent)
                        == operation
                })
            })
            .map(|a| &a.handle)
            .or_else(|| {
                s.registration
                    .as_ref()
                    .and_then(|a| a.key_handle(self.token.store, operation))
            })
            .cloned();
        if let Some(handle) = handle {
            self.profile_repair_failure(&handle, failure);
        }
    }
    /// The native Profiles of a host's list that take part in the account
    /// (`profile_reconcile::account_view`). A list whose marks the rows do
    /// not follow yet pauses, as a list that names another Profile set does:
    /// the next reconciliation follows it.
    pub(in crate::data::sync) fn account_natives(
        &self,
        native: &[pairing_review::NativeProfile],
    ) -> Result<Vec<pairing_review::NativeProfile>, Error> {
        crate::data::profile_reconcile::account_view(&self.db, native)?
            .ok_or(Error::SyncGate(round::Gate::MappingPaused))
    }
    pub(in crate::data::sync) fn profile_locals(
        &self,
        native: &[pairing_review::NativeProfile],
    ) -> Result<policy::Locals, Error> {
        locals(
            &self.db,
            native,
            claims::native::pending(&self.db, &self.sync_session.profiles.native_receipts)?,
        )
    }
    pub fn begin_profile_discovery(
        &mut self,
        token: MountToken,
        domain: OperationId,
        proof: &registration::DeviceAuthorization,
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<InventoryAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.begin_profile_context(token, domain, proof, private, now, false)
    }
    fn begin_profile_context(
        &mut self,
        token: MountToken,
        domain: OperationId,
        proof: &registration::DeviceAuthorization,
        private: &DevicePrivateKey,
        now: u64,
        initial_registration: bool,
    ) -> Result<InventoryAttempt, Error> {
        self.review_owner(token)?;
        if self.sync_session.active.is_some() {
            return Err(Error::Busy);
        }
        self.sync_session.profiles.retire();
        self.ready(token)?;
        self.require_sync_available()?;
        self.sync_session
            .scheduler
            .wake(now)
            .map_err(Error::SyncSchedule)?;
        let state = read_state(&self.db)?.ok_or(Error::RecoveryRequired)?;
        let initial_replay = initial_registration
            && state.replay_in_progress
            && !state.full_replay_complete
            && state.replay_generation == 1;
        if self.sync_session.pending_reset
            || state.reconfiguration_required
            || state.enrollment_token.is_none()
            || ((state.replay_in_progress || !state.full_replay_complete) && !initial_replay)
            || state.cursor_loss
        {
            return Err(Error::RecoveryRequired);
        }
        let permit = self.capture_domain_read(token, domain, proof)?;
        if permit.epoch() != state.enrollment_epoch {
            return Err(Error::StaleSession);
        }
        // Test the current device's ARK without retaining plaintext across waits.
        drop(self.preview_ark(&permit, private)?);
        let handle = Handle {
            mount: token,
            nonce: Arc::new(()),
        };
        self.sync_session.profiles.active = Some(Active {
            handle: handle.clone(),
            permit,
            state,
            revision: header(&self.db)?.0,
            start: now,
            now,
            bytes: 0,
            inventory: None,
            listed: false,
            scan: None,
            candidate: None,
            comparison: None,
            claim: None,
            reserved: None,
            claim_locals: None,
            claim_rows: None,
            claim_cursor: None,
            completion: None,
        });
        Ok(InventoryAttempt { handle })
    }
    fn take_profile_discovery(&mut self, handle: &Handle, now: u64) -> Result<Active, Error> {
        self.take_profile_discovery_inner(handle, now, true)
    }
    fn take_profile_discovery_inner(
        &mut self,
        handle: &Handle,
        now: u64,
        exact_revision: bool,
    ) -> Result<Active, Error> {
        let active = self
            .sync_session
            .profiles
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if handle.mount != self.token || !Arc::ptr_eq(&handle.nonce, &active.handle.nonce) {
            return Err(Error::StaleSession);
        }
        let mut active = self
            .sync_session
            .profiles
            .active
            .take()
            .ok_or(Error::StaleSession)?;
        self.validate_profile_context(&mut active, handle, now, exact_revision)?;
        Ok(active)
    }
    fn validate_profile_context(
        &self,
        active: &mut Active,
        handle: &Handle,
        now: u64,
        exact_revision: bool,
    ) -> Result<(), Error> {
        self.ready(handle.mount)?;
        self.require_sync_available()?;
        self.validate_domain_read(&active.permit)?;
        if self.sync_session.pending_reset
            || read_state(&self.db)?.as_ref() != Some(&active.state)
            || (exact_revision && header(&self.db)?.0 != active.revision)
        {
            return Err(Error::StaleSession);
        }
        if now < active.now
            || now
                .checked_sub(active.start)
                .is_none_or(|elapsed| elapsed >= DEADLINE)
        {
            return Err(Error::StaleSession);
        }
        active.now = now;
        Ok(())
    }
    pub fn cancel_profile_discovery(
        &mut self,
        token: MountToken,
        handle: &Handle,
    ) -> Result<(), Error> {
        self.review_owner(token)?;
        if handle.mount != token
            || self
                .sync_session
                .profiles
                .registration
                .as_ref()
                .is_some_and(|a| !Arc::ptr_eq(&a.context.handle.nonce, &handle.nonce))
            || self
                .sync_session
                .profiles
                .active
                .as_ref()
                .is_some_and(|a| !Arc::ptr_eq(&a.handle.nonce, &handle.nonce))
        {
            return Err(Error::StaleSession);
        }
        self.sync_session.profiles.retire();
        Ok(())
    }
    pub fn finish_profile_discovery_inventory(
        &mut self,
        attempt: InventoryAttempt,
        result: pairing_review::InventoryResult,
        now: u64,
    ) -> Result<ListAttempt, Error> {
        self.a23_dispatch_guard()?;
        let mut active = self.take_profile_discovery(&attempt.handle, now)?;
        let pairing_review::InventoryResult::Observed(rows) = result else {
            self.profile_repair_failure(&attempt.handle, RepairFailure::Unavailable);
            return Err(Error::SyncGate(round::Gate::AwaitingProfiles));
        };
        let rows = self.account_natives(&rows)?;
        self.profile_locals(&rows)?;
        if active.inventory.is_some() || active.listed {
            return Err(Error::StaleSession);
        }
        active.inventory = Some(rows);
        active.listed = true;
        let request = ListAttempt {
            handle: active.handle.clone(),
        };
        self.sync_session.profiles.active = Some(active);
        Ok(request)
    }
    pub fn finish_profile_discovery_list(
        &mut self,
        attempt: ListAttempt,
        status: u16,
        body: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        let mut active = self.take_profile_discovery(&attempt.handle, now)?;
        if !active.listed || active.scan.is_some() {
            return Err(Error::StaleSession);
        }
        if matches!(status, 401 | 403) {
            self.retire_device_authorization()?;
            return Err(Error::RecoveryRequired);
        }
        if status != 200 {
            self.profile_repair_failure(&attempt.handle, RepairFailure::Http(status));
            return Err(Error::SyncHttp(status));
        }
        active.add_bytes(body.len())?;
        let registry = registry::decode_list(body).map_err(|e| {
            self.profile_repair_failure(&attempt.handle, RepairFailure::Malformed);
            Error::ProfileRegistry(e)
        })?;
        let local = self.profile_locals(active.inventory.as_ref().ok_or(Error::StaleSession)?)?;
        active.scan = Some(
            policy::Discovery::new(registry, live_names(&self.db)?, &local, now)
                .map_err(Error::SyncProfiles)?,
        );
        self.sync_session.profiles.active = Some(active);
        Ok(())
    }
    pub fn next_profile_discovery(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now: u64,
    ) -> Result<Work, Error> {
        self.a23_dispatch_guard()?;
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_profile_discovery(handle, now)?;
        let local = self.profile_locals(active.inventory.as_ref().ok_or(Error::StaleSession)?)?;
        let scan = active.scan.as_mut().ok_or(Error::StaleSession)?;
        let work = match scan.next(now).map_err(Error::SyncProfiles)? {
            policy::Work::Read(read) => Work::Read(KeyAttempt {
                handle: handle.clone(),
                read,
            }),
            policy::Work::Compare(candidate) => {
                let comparison = scan
                    .comparisons(&candidate, local)
                    .map_err(Error::SyncProfiles)?;
                let nonce = Arc::new(());
                active.comparison = Some(nonce.clone());
                active.candidate = Some(candidate);
                Work::Compare(NamesAttempt {
                    handle: handle.clone(),
                    nonce,
                    comparison,
                })
            }
            policy::Work::Wait(deadline) => Work::Wait(deadline),
            policy::Work::Done => {
                if scan.incomplete() {
                    self.profile_repair_failure(handle, RepairFailure::Unavailable);
                }
                self.sync_session.profiles.finished = Some(handle.nonce.clone());
                return Ok(Work::Done);
            }
        };
        self.sync_session.profiles.active = Some(active);
        Ok(work)
    }
    pub fn finish_profile_discovery_key(
        &mut self,
        attempt: KeyAttempt,
        status: u16,
        body: &[u8],
        private: &DevicePrivateKey,
        now: u64,
    ) -> Result<(), Error> {
        let mut active = self.take_profile_discovery(&attempt.handle, now)?;
        let result = active
            .scan
            .as_mut()
            .ok_or(Error::StaleSession)?
            .check_read(&attempt.read, now)
            .map_err(Error::SyncProfiles);
        if let Err(error) = result {
            if error == Error::SyncProfiles(policy::Error::Stale) {
                self.sync_session.profiles.active = Some(active);
            }
            return Err(error);
        }
        if matches!(status, 401 | 403) {
            self.retire_device_authorization()?;
            return Err(Error::RecoveryRequired);
        }
        active.add_bytes(body.len())?;
        let remote = if status == 200 {
            let envelope =
                registry::decode_envelope(attempt.read.profile(), body).map_err(|e| {
                    self.profile_repair_failure(&attempt.handle, RepairFailure::Malformed);
                    Error::ProfileRegistry(e)
                })?;
            let ark = self.preview_ark(&active.permit, private)?;
            let remote = registry::describe(attempt.read.profile(), Some(&envelope), &ark);
            if remote.name.is_none() {
                self.profile_repair_failure(&attempt.handle, RepairFailure::Malformed);
            }
            Some(remote)
        } else {
            self.profile_repair_failure(&attempt.handle, RepairFailure::Http(status));
            None
        };
        let scan = active.scan.as_mut().ok_or(Error::StaleSession)?;
        let result = scan
            .finish_read(attempt.read, now, remote)
            .map_err(Error::SyncProfiles);
        // Expired reads carry no authority. Preserve the scan's completed
        // candidates; malformed current evidence retires the entire owner.
        if result.is_ok() || result == Err(Error::SyncProfiles(policy::Error::Stale)) {
            self.sync_session.profiles.active = Some(active)
        }
        result
    }
    /// Whether the account holds a live Profile that no Profile of this
    /// device is mapped to, by the replay that this device has: a ground to
    /// ask the maintenance for a pass, and nothing more. It reads durable
    /// state and grants nothing; the discovery of a pass reads the account
    /// anew and decides what is adopted.
    pub fn account_profile_unmapped(&self, token: MountToken) -> Result<bool, Error> {
        self.ready(token)?;
        let mut mapped = BTreeSet::new();
        let mut query = self
            .db
            .prepare("SELECT global_uuid FROM profile_mappings")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            mapped.insert(row.get::<_, Vec<u8>>(0)?);
        }
        Ok(live_names(&self.db)?
            .keys()
            .any(|profile| !mapped.contains(profile.as_bytes())))
    }
    pub fn finish_profile_discovery_names(
        &mut self,
        attempt: NamesAttempt,
        same_name: &[bool],
        inventory: pairing_review::InventoryResult,
        now: u64,
    ) -> Result<Claim, Error> {
        let mut active = self.take_profile_discovery(&attempt.handle, now)?;
        if !active
            .comparison
            .take()
            .is_some_and(|n| Arc::ptr_eq(&n, &attempt.nonce))
        {
            return Err(Error::StaleSession);
        }
        let pairing_review::InventoryResult::Observed(rows) = inventory else {
            return Err(Error::SyncGate(round::Gate::AwaitingProfiles));
        };
        // The comparison was made from the account's view of the inventory
        // step, so the host's list is read the same way: a device-only
        // Profile is never a candidate and does not make the comparison stale.
        let rows = self.account_natives(&rows)?;
        let local = self.profile_locals(&rows)?;
        attempt
            .comparison
            .revalidate(&local)
            .map_err(Error::SyncProfiles)?;
        let candidate = active.candidate.as_ref().ok_or(Error::StaleSession)?;
        let target = active
            .scan
            .as_ref()
            .ok_or(Error::StaleSession)?
            .select(candidate, &attempt.comparison, same_name)
            .map_err(Error::SyncProfiles)?;
        let nonce = Arc::new(());
        active.claim = Some(nonce.clone());
        let claim = Claim {
            handle: active.handle.clone(),
            nonce,
            profile: candidate.remote().id.clone(),
            name: candidate.name().into(),
            target,
        };
        self.sync_session.profiles.active = Some(active);
        Ok(claim)
    }
    /// A read-only proposal may be deferred when the following effect cannot
    /// start. This never records a successful claim or a native/mapping receipt.
    pub fn defer_profile_discovery_claim(&mut self, claim: Claim, now: u64) -> Result<(), Error> {
        let mut active = self.take_profile_discovery(&claim.handle, now)?;
        if !active
            .claim
            .take()
            .is_some_and(|n| Arc::ptr_eq(&n, &claim.nonce))
        {
            return Err(Error::StaleSession);
        }
        let candidate = active.candidate.take().ok_or(Error::StaleSession)?;
        self.profile_repair_failure(&claim.handle, RepairFailure::Unavailable);
        active
            .scan
            .as_mut()
            .ok_or(Error::StaleSession)?
            .finish_claim(candidate)
            .map_err(Error::SyncProfiles)?;
        self.sync_session.profiles.active = Some(active);
        Ok(())
    }
}
