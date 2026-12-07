//! Fresh, account-owned pairing evidence. No mappings, cursors or enrollment are
//! written, and no plaintext key is retained across asynchronous host effects.
use super::{
    Error, MountToken, Store, key_effects::DomainReadPermit, registration::DeviceAuthorization,
};
use phi_core::{
    ids::{OperationId, ProfileUuid},
    keys::DevicePrivateKey,
    pairing::{preview, preview_counts::ItemCounts, profiles::Remote, registry},
};
use rusqlite::{Connection, OptionalExtension};
use std::{collections::BTreeSet, sync::Arc};

const MAX_INFLIGHT: usize = 16;
const MAX_REGISTRY_BYTES: usize = 64 * 1024 * 1024;
#[derive(Clone, Debug)]
pub struct Handle {
    mount: MountToken,
    id: Arc<()>,
}
impl Handle {
    pub(super) fn same_scan(&self, other: &Self) -> bool {
        self.mount == other.mount && Arc::ptr_eq(&self.id, &other.id)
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
pub struct ProfileAttempt {
    handle: Handle,
    index: usize,
    profile: ProfileUuid,
}
impl ProfileAttempt {
    pub fn profile(&self) -> &ProfileUuid {
        &self.profile
    }
    pub fn path(&self) -> String {
        registry::profile_path(&self.profile)
    }
}
#[derive(Debug)]
pub struct PageAttempt {
    handle: Handle,
    request: preview::Request,
    device: String,
}
impl PageAttempt {
    pub fn body(&self) -> &[u8] {
        self.request.body()
    }
    pub fn path(&self) -> &'static str {
        phi_core::wire::updates::COMMAND_PATH
    }
    pub fn device_id(&self) -> &str {
        &self.device
    }
}
pub struct HttpResponse<'a> {
    pub status: u16,
    pub body: &'a [u8],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountPreview {
    registry: Vec<Remote>,
    profiles: Vec<Remote>,
    spaces: preview::Preview,
}
impl AccountPreview {
    pub fn profiles(&self) -> &[Remote] {
        &self.profiles
    }
    /// Complete listing order, including unreadable and tombstoned entries.
    pub fn registry(&self) -> &[Remote] {
        &self.registry
    }
    pub fn spaces(&self) -> &preview::Preview {
        &self.spaces
    }
    pub fn unreadable_profiles(&self) -> usize {
        self.registry.iter().filter(|r| r.name.is_none()).count()
    }
    /// The account column of the replace comparison card; the local column is
    /// `Store::local_replace_inventory`. Display evidence only.
    pub fn counts(&self) -> AccountCounts {
        AccountCounts {
            profiles: self.profiles.len(),
            spaces: self.spaces.spaces().len() + 1,
            items: self.spaces.item_counts(),
        }
    }
    /// Equal pairing evidence. The item counts are display evidence, not
    /// authority, so an item edit elsewhere never refuses a review.
    pub fn same_evidence(&self, other: &Self) -> bool {
        self.registry == other.registry
            && self.profiles == other.profiles
            && self.spaces.same_choices(&other.spaces)
    }
}
/// What "Use your account's data" would download, per kind. Field names
/// parallel the local `Inventory`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountCounts {
    /// Live account Profiles, unreadable ones included.
    pub profiles: usize,
    /// Account Spaces offered as pairing choices, plus the default Space.
    pub spaces: usize,
    /// Bookmarks, pinned tabs and URL rules; None when any latest account
    /// entity is unreadable, so the host names each kind instead.
    pub items: Option<ItemCounts>,
}
struct Registry {
    ids: Vec<ProfileUuid>,
    rows: Vec<Option<Remote>>,
    remaining: usize,
    inflight: BTreeSet<usize>,
}
#[derive(Debug, Eq, PartialEq)]
struct Context {
    birthday: Option<String>,
    reconfiguration: bool,
    epoch: i64,
}
struct Active {
    handle: Handle,
    permit: DomainReadPermit,
    context: Option<Context>,
    device: String,
    started: u64,
    listed: bool,
    registry: Option<Registry>,
    registry_bytes: usize,
    scan: preview::Scan,
    result: Option<AccountPreview>,
}
#[derive(Default)]
pub(super) struct Session {
    active: Option<Active>,
    pending_reset: Option<i64>,
}
fn context(db: &Connection) -> Result<Option<Context>, Error> {
    Ok(db.query_row("SELECT birthday,reconfiguration_required,enrollment_epoch FROM sync_state WHERE singleton=1",[],|r|Ok(Context{birthday:r.get(0)?,reconfiguration:r.get(1)?,epoch:r.get(2)?})).optional()?)
}
impl Active {
    fn add_bytes(&mut self, count: usize) -> Result<(), Error> {
        self.registry_bytes = self
            .registry_bytes
            .checked_add(count)
            .filter(|n| *n <= MAX_REGISTRY_BYTES)
            .ok_or(Error::ProfileRegistry(registry::Error::TooLarge))?;
        Ok(())
    }
}
impl Store<'_, '_> {
    pub(super) fn capture_pairing_evidence(
        &self,
        token: MountToken,
        handle: &Handle,
        now_ms: u64,
    ) -> Result<(DomainReadPermit, AccountPreview, u64), Error> {
        let active = self.preview_active(token, handle)?;
        if now_ms
            .checked_sub(active.started)
            .is_none_or(|n| n >= preview::DEADLINE_MS)
        {
            return Err(Error::PairingPreview(preview::Error::TimedOut));
        }
        Ok((
            active.permit.clone(),
            active.result.as_ref().ok_or(Error::Busy)?.clone(),
            active.started,
        ))
    }
    pub fn start_pairing_preview(
        &mut self,
        token: MountToken,
        domain: OperationId,
        proof: &DeviceAuthorization,
        now_ms: u64,
    ) -> Result<Handle, Error> {
        // An attempted refresh retires the old UI evidence before any check can
        // fail. It can never silently fall back to a previous successful scan.
        self.retire_pairing_confirmation(token)?;
        self.pairing_preview_session.active = None;
        self.ready(token)?;
        if self.pairing_preview_session.pending_reset.is_some() {
            return Err(Error::RecoveryRequired);
        }
        let permit = self.capture_domain_read(token, domain, proof)?;
        let context = context(&self.db)?;
        if context.as_ref().is_some_and(|c| c.reconfiguration) {
            return Err(Error::RecoveryRequired);
        }
        let stored = context
            .as_ref()
            .and_then(|c| c.birthday.clone())
            .unwrap_or_default();
        let scan = preview::Scan::new(stored, now_ms, preview::Limits::default())
            .map_err(Error::PairingPreview)?;
        let handle = Handle {
            mount: token,
            id: Arc::new(()),
        };
        let device = self.authorized_device_id(token, proof)?;
        self.pairing_preview_session.active = Some(Active {
            handle: handle.clone(),
            permit,
            context,
            device,
            started: now_ms,
            listed: false,
            registry: None,
            registry_bytes: 0,
            scan,
            result: None,
        });
        Ok(handle)
    }
    fn preview_active(&self, token: MountToken, handle: &Handle) -> Result<&Active, Error> {
        self.ready(token)?;
        let active = self
            .pairing_preview_session
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if handle.mount != token || !Arc::ptr_eq(&active.handle.id, &handle.id) {
            return Err(Error::StaleSession);
        }
        self.validate_domain_read(&active.permit)?;
        if context(&self.db)? != active.context {
            return Err(Error::StaleSession);
        }
        Ok(active)
    }
    fn take_preview(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now_ms: u64,
    ) -> Result<Active, Error> {
        // A stale/foreign handle must not consume a newer scan's pending work.
        self.ready(token)?;
        let active = self
            .pairing_preview_session
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if handle.mount != token || !Arc::ptr_eq(&active.handle.id, &handle.id) {
            return Err(Error::StaleSession);
        }
        let active = self
            .pairing_preview_session
            .active
            .take()
            .ok_or(Error::StaleSession)?;
        self.validate_domain_read(&active.permit)?;
        if context(&self.db)? != active.context {
            return Err(Error::StaleSession);
        }
        if now_ms
            .checked_sub(active.started)
            .is_none_or(|elapsed| elapsed >= preview::DEADLINE_MS)
        {
            return Err(Error::PairingPreview(preview::Error::TimedOut));
        }
        Ok(active)
    }
    fn issue_preview<T>(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now_ms: u64,
        issue: impl FnOnce(&mut Active) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut active = self.take_preview(token, handle, now_ms)?;
        let result = issue(&mut active);
        self.pairing_preview_session.active = Some(active);
        result
    }
    fn preview_http(&mut self, status: u16) -> Result<(), Error> {
        match status {
            200 => Ok(()),
            401 | 403 => {
                self.retire_device_authorization()?;
                Err(Error::RecoveryRequired)
            }
            _ => Err(Error::PreviewUnavailable),
        }
    }
    pub fn cancel_pairing_preview(
        &mut self,
        token: MountToken,
        handle: &Handle,
    ) -> Result<(), Error> {
        self.review_owner(token)?;
        if handle.mount != token {
            return Err(Error::StaleSession);
        }
        // Cancellation remains possible after an authorization/domain refresh.
        if let Some(active) = &self.pairing_preview_session.active {
            if handle.mount != token || !Arc::ptr_eq(&active.handle.id, &handle.id) {
                return Err(Error::StaleSession);
            }
            self.pairing_preview_session.active = None;
        }
        self.retire_pairing_confirmation(token)?;
        Ok(())
    }
    pub fn issue_pairing_profile_list(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now_ms: u64,
    ) -> Result<ListAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_preview(token, handle, now_ms, |active| {
            if active.listed {
                return Err(Error::Busy);
            }
            active.listed = true;
            Ok(ListAttempt {
                handle: handle.clone(),
            })
        })
    }
    pub fn finish_pairing_profile_list(
        &mut self,
        attempt: ListAttempt,
        response: HttpResponse<'_>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let mut active = self.take_preview(attempt.handle.mount, &attempt.handle, now_ms)?;
        if !active.listed || active.registry.is_some() {
            return Err(Error::StaleSession);
        }
        self.preview_http(response.status)?;
        active.add_bytes(response.body.len())?;
        let ids = registry::decode_list(response.body).map_err(Error::ProfileRegistry)?;
        let remaining = ids.len();
        let rows = vec![None; remaining];
        active.registry = Some(Registry {
            ids,
            rows,
            remaining,
            inflight: BTreeSet::new(),
        });
        self.pairing_preview_session.active = Some(active);
        Ok(())
    }
    pub fn pairing_profile_ids(
        &self,
        token: MountToken,
        handle: &Handle,
    ) -> Result<&[ProfileUuid], Error> {
        Ok(&self
            .preview_active(token, handle)?
            .registry
            .as_ref()
            .ok_or(Error::Busy)?
            .ids)
    }
    pub fn issue_pairing_profile_key(
        &mut self,
        token: MountToken,
        handle: &Handle,
        index: usize,
        now_ms: u64,
    ) -> Result<ProfileAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_preview(token, handle, now_ms, |active| {
            let registry = active.registry.as_mut().ok_or(Error::Busy)?;
            let profile = registry.ids.get(index).ok_or(Error::InvalidData)?.clone();
            if active.result.is_some()
                || registry.inflight.len() >= MAX_INFLIGHT
                || registry.rows[index].is_some()
                || registry.inflight.contains(&index)
            {
                return Err(Error::Busy);
            }
            registry.inflight.insert(index);
            Ok(ProfileAttempt {
                handle: handle.clone(),
                index,
                profile,
            })
        })
    }
    pub fn finish_pairing_profile_key(
        &mut self,
        attempt: ProfileAttempt,
        response: HttpResponse<'_>,
        private: &DevicePrivateKey,
        now_ms: u64,
    ) -> Result<(), Error> {
        let mut active = self.take_preview(attempt.handle.mount, &attempt.handle, now_ms)?;
        let pending = active.registry.as_ref().is_some_and(|r| {
            r.inflight.contains(&attempt.index)
                && r.ids.get(attempt.index) == Some(&attempt.profile)
        });
        if !pending {
            return Err(Error::StaleSession);
        }
        let envelope = if response.status == 404 {
            None
        } else {
            self.preview_http(response.status)?;
            active.add_bytes(response.body.len())?;
            Some(
                registry::decode_envelope(&attempt.profile, response.body)
                    .map_err(Error::ProfileRegistry)?,
            )
        };
        let ark = self.preview_ark(&active.permit, private)?;
        let remote = registry::describe(&attempt.profile, envelope.as_deref(), &ark);
        let registry = active.registry.as_mut().ok_or(Error::StaleSession)?;
        registry.inflight.remove(&attempt.index);
        registry.rows[attempt.index] = Some(remote);
        registry.remaining -= 1;
        self.pairing_preview_session.active = Some(active);
        Ok(())
    }
    pub fn issue_pairing_page(
        &mut self,
        token: MountToken,
        handle: &Handle,
        now_ms: u64,
    ) -> Result<PageAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.issue_preview(token, handle, now_ms, |active| {
            if active.result.is_some() || active.registry.as_ref().is_none_or(|r| r.remaining != 0)
            {
                return Err(Error::Busy);
            }
            let request = active.scan.request(now_ms).map_err(Error::PairingPreview)?;
            Ok(PageAttempt {
                handle: handle.clone(),
                request,
                device: active.device.clone(),
            })
        })
    }
    /// True means this complete result is available through pairing_preview.
    /// It does not mark the device paired or allow mappings/publication.
    pub fn finish_pairing_page(
        &mut self,
        attempt: PageAttempt,
        response: HttpResponse<'_>,
        private: &DevicePrivateKey,
        now_ms: u64,
    ) -> Result<bool, Error> {
        let mut active = self.take_preview(attempt.handle.mount, &attempt.handle, now_ms)?;
        self.preview_http(response.status)?;
        let key = self.preview_domain_payload(&active.permit, private)?;
        let result = match active
            .scan
            .accept(attempt.request, response.body, now_ms, key.key())
        {
            Err(preview::Error::ReconfigurationRequired) => {
                self.pairing_preview_session.pending_reset = Some(active.permit.epoch());
                self.persist_pairing_reconfiguration(attempt.handle.mount)?;
                return Err(Error::PairingPreview(
                    preview::Error::ReconfigurationRequired,
                ));
            }
            result => result.map_err(Error::PairingPreview)?,
        };
        if let Some(spaces) = result {
            let registry = active
                .registry
                .as_ref()
                .ok_or(Error::StaleSession)?
                .rows
                .iter()
                .cloned()
                .collect::<Option<Vec<_>>>()
                .ok_or(Error::Busy)?;
            let profiles =
                registry::visible(&registry, spaces.profile_names(), spaces.tombstones())
                    .map_err(Error::ProfileRegistry)?;
            registry::validate_owners(&registry, spaces.spaces())
                .map_err(Error::ProfileRegistry)?;
            active.result = Some(AccountPreview {
                registry,
                profiles,
                spaces,
            });
        }
        let complete = active.result.is_some();
        self.pairing_preview_session.active = Some(active);
        Ok(complete)
    }
    pub fn pairing_preview(
        &self,
        token: MountToken,
        handle: &Handle,
    ) -> Result<&AccountPreview, Error> {
        self.preview_active(token, handle)?
            .result
            .as_ref()
            .ok_or(Error::Busy)
    }
    /// Retry a failed safety-latch write. This only records the requirement for
    /// explicit cleanup; it never clears history, enrolls, or performs cleanup.
    pub fn persist_pairing_reconfiguration(&mut self, token: MountToken) -> Result<(), Error> {
        self.ready(token)?;
        let Some(epoch) = self.pairing_preview_session.pending_reset else {
            return Ok(());
        };
        match context(&self.db)? {
            Some(c) if c.reconfiguration=>{},
            Some(_)=>self.commit_lifecycle(|db| {
                db.execute("UPDATE sync_state SET reconfiguration_required=1 WHERE singleton=1",[])?;
                Ok(())
            })?,
            None=>self.commit_lifecycle(|db| {
                // The unpaired latch row is fresh: it passed no entity, so it starts
                // at this build's inbound acceptance version.
                db.execute("INSERT INTO sync_state(singleton,marker,birthday,reconfiguration_required,enrollment_epoch,enrollment_token,replay_in_progress,full_replay_complete,replay_generation,settings_heal_rounds,cursor_loss,imported_format_versions,inbound_acceptance_version) VALUES(1,NULL,NULL,1,?,NULL,0,0,0,0,0,NULL,?)",rusqlite::params![epoch,phi_core::sync::INBOUND_ACCEPTANCE_VERSION])?;
                Ok(())
            })?,
        }
        self.pairing_preview_session.pending_reset = None;
        Ok(())
    }
}

/// Initial completion/replay and the unpaired reset latch have one validator.
pub(super) fn validate(db: &Connection) -> Result<(), Error> {
    super::pairing::validate_sync_state(db)
}
