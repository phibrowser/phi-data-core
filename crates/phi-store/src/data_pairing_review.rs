//! Owner-bound setup review and fresh confirmation. Neither returns a writable
//! mapping, persisted enrollment record or native key-exposure capability.
use super::pairing::native_profiles::{self, Effect};
use super::{
    Error, MountToken, Store,
    key_effects::DomainReadPermit,
    pairing_preview::{self, AccountPreview},
};
use phi_core::{
    commands::SpaceRef,
    ids::{LocalProfileId, ProfileUuid},
    pairing::{preview, profiles, spaces},
};
use std::{collections::BTreeMap, sync::Arc};
#[path = "data_pairing_local.rs"]
mod local;
pub(super) fn validate_preferences(db: &rusqlite::Connection) -> Result<(), Error> {
    local::validate_preferences(db)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    TooLarge,
    InventoryMismatch,
    InvalidPreferences,
    Changed,
    FreshPreviewRequired,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeProfile {
    pub id: LocalProfileId,
    pub name: String,
    /// The host keeps this Profile on this device only (see
    /// [`phi_core::commands::NativeProfileName::device_only`]).
    pub device_only: bool,
}
/// Observed means a successful, complete enumeration of user-assignable native
/// Profiles for the attempt's original account. A failed read is never empty.
pub enum InventoryResult {
    Observed(Vec<NativeProfile>),
    Unavailable,
}
#[derive(Clone, Debug)]
pub struct Handle {
    mount: MountToken,
    id: Arc<()>,
}
#[derive(Debug)]
pub struct InventoryAttempt {
    handle: Handle,
}
impl InventoryAttempt {
    pub fn handle(&self) -> &Handle {
        &self.handle
    }
}
#[derive(Clone, Debug)]
pub struct ChoiceHandle {
    review: Handle,
    id: Arc<()>,
}
#[cfg(test)]
impl ChoiceHandle {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            review: Handle {
                mount,
                id: Arc::new(()),
            },
            id: Arc::new(()),
        }
    }
}
#[derive(Debug)]
pub struct ConfirmationAttempt {
    choice: ChoiceHandle,
    id: Arc<()>,
}
#[derive(Debug)]
pub struct Confirmation {
    choice: ChoiceHandle,
    id: Arc<()>,
}
#[derive(Default)]
pub struct Choices {
    pub profiles: BTreeMap<LocalProfileId, profiles::Choice>,
    pub remotes: BTreeMap<ProfileUuid, profiles::RemoteChoice>,
    pub spaces: BTreeMap<SpaceRef, spaces::Assignment>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct View {
    profiles: profiles::Snapshot,
    spaces: spaces::Snapshot,
}
impl View {
    pub fn profiles(&self) -> &profiles::Snapshot {
        &self.profiles
    }
    pub fn spaces(&self) -> &spaces::Snapshot {
        &self.spaces
    }
}
pub struct Decisions {
    profiles: profiles::Plan,
    spaces: spaces::Plan,
    overwrites: Vec<spaces::Overwrite>,
}
impl Decisions {
    pub fn profiles(&self) -> &[profiles::Decision] {
        self.profiles.decisions()
    }
    pub fn spaces(&self) -> &[spaces::Decision] {
        self.spaces.decisions()
    }
    pub fn overwrites(&self) -> &[spaces::Overwrite] {
        &self.overwrites
    }
}
struct Pending {
    handle: Handle,
    preview: pairing_preview::Handle,
    permit: DomainReadPermit,
    state: local::State,
    creations: Vec<Effect>,
    remote: AccountPreview,
    started: u64,
}
struct Active {
    pending: Pending,
    native: Vec<NativeProfile>,
    view: View,
    choice: Option<Chosen>,
}
struct Chosen {
    id: Arc<()>,
    decisions: Decisions,
    chosen_at: u64,
    pending: Option<Fresh>,
    confirmed: Option<Fresh>,
}
struct Fresh {
    id: Arc<()>,
    preview: pairing_preview::Handle,
    started: u64,
}
#[derive(Clone)]
pub(super) struct Guard {
    state: local::State,
    native: Vec<NativeProfile>,
    permit: DomainReadPermit,
    pub(super) creations: Vec<Effect>,
}
impl Guard {
    pub(super) fn view(&self, remote: &AccountPreview) -> Result<View, Error> {
        self.state.view(&self.native, remote, &self.creations)
    }
    pub(super) fn validate_in(&self, db: &rusqlite::Connection) -> Result<(), Error> {
        if local::State::capture_in(db)? != self.state
            || native_profiles::unmaterialized(db)? != self.creations
        {
            return Err(refusal(Refusal::Changed));
        }
        Ok(())
    }

    pub(super) fn native(&self) -> &[NativeProfile] {
        &self.native
    }
    pub(super) fn authorization(&self) -> &super::registration::DeviceAuthorization {
        self.permit.authorization()
    }
    pub(super) fn fingerprint(
        &self,
        remote: &AccountPreview,
        excluded: &std::collections::BTreeSet<&str>,
        native_excluded: &std::collections::BTreeSet<LocalProfileId>,
    ) -> [u8; 32] {
        let native: Vec<_> = self
            .native
            .iter()
            .filter(|p| !native_excluded.contains(&p.id))
            .cloned()
            .collect();
        fingerprint_filtered(&self.state, &native, remote, excluded, &self.creations)
    }
}
pub(super) struct Confirmed {
    pub guard: Guard,
    pub remote: AccountPreview,
    pub registration: phi_core::ids::OperationId,
    pub domain: phi_core::ids::OperationId,
    pub epoch: i64,
    pub review_digest: [u8; 32],
    pub profiles: Vec<profiles::Decision>,
    pub spaces: Vec<spaces::Decision>,
}
#[derive(Default)]
pub(super) struct Session {
    pending: Option<Pending>,
    active: Option<Active>,
}
fn refusal(reason: Refusal) -> Error {
    Error::PairingReview(reason)
}
fn elapsed(start: u64, now: u64) -> Result<(), Error> {
    if now
        .checked_sub(start)
        .is_none_or(|n| n >= preview::DEADLINE_MS)
    {
        Err(Error::PairingPreview(preview::Error::TimedOut))
    } else {
        Ok(())
    }
}
fn observed(result: InventoryResult) -> Result<Vec<NativeProfile>, Error> {
    match result {
        InventoryResult::Observed(p) => Ok(p),
        InventoryResult::Unavailable => Err(Error::PreviewUnavailable),
    }
}
impl Store<'_, '_> {
    /// The native Profiles of a pairing: the host's list without the
    /// device-only ones (`profile_reconcile::account_view`), which take no
    /// part in it. A list whose marks the rows do not follow yet is followed
    /// now and refused: the review's captured state is no longer current, so
    /// the host starts a fresh review.
    fn pairing_natives(&mut self, result: InventoryResult) -> Result<Vec<NativeProfile>, Error> {
        let native = observed(result)?;
        if let Some(view) = super::profile_reconcile::account_view(&self.db, &native)? {
            return Ok(view);
        }
        let _ = self.reconcile_profiles(&native)?;
        Err(refusal(Refusal::InventoryMismatch))
    }
}
fn same_handle(a: &Handle, b: &Handle) -> bool {
    a.mount == b.mount && Arc::ptr_eq(&a.id, &b.id)
}
fn fingerprint(
    state: &local::State,
    native: &[NativeProfile],
    remote: &AccountPreview,
    creations: &[Effect],
) -> [u8; 32] {
    fingerprint_filtered(
        state,
        native,
        remote,
        &std::collections::BTreeSet::new(),
        creations,
    )
}
fn fingerprint_filtered(
    state: &local::State,
    native: &[NativeProfile],
    remote: &AccountPreview,
    excluded: &std::collections::BTreeSet<&str>,
    creations: &[Effect],
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    fn bytes(h: &mut Sha256, b: &[u8]) {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    }
    fn profiles(
        h: &mut Sha256,
        rows: &[profiles::Remote],
        excluded: &std::collections::BTreeSet<&str>,
    ) {
        let rows: Vec<_> = rows
            .iter()
            .filter(|r| !excluded.contains(r.id.as_str()))
            .collect();
        h.update((rows.len() as u64).to_be_bytes());
        for r in rows {
            bytes(h, r.id.as_bytes());
            h.update([u8::from(r.name.is_some())]);
            if let Some(name) = &r.name {
                bytes(h, name.as_bytes());
            }
            h.update([match r.is_default {
                None => 0,
                Some(false) => 1,
                Some(true) => 2,
            }]);
        }
    }
    let mut h = Sha256::new();
    h.update(b"phi-pairing-reviewed-evidence-v1\0");
    h.update(state.fingerprint());
    h.update((native.len() as u64).to_be_bytes());
    for p in native {
        bytes(&mut h, p.id.as_str().as_bytes());
        bytes(&mut h, p.name.as_bytes());
    }
    profiles(&mut h, remote.registry(), excluded);
    profiles(&mut h, remote.profiles(), excluded);
    let view = remote.spaces();
    bytes(&mut h, view.birthday().as_bytes());
    h.update(view.skipped_entities().to_be_bytes());
    h.update((view.spaces().len() as u64).to_be_bytes());
    for s in view.spaces() {
        for v in [
            s.id.as_str(),
            s.profile.as_str(),
            &s.name,
            &s.color,
            &s.icon,
            &s.theme,
        ] {
            bytes(&mut h, v.as_bytes());
        }
        h.update([u8::from(s.is_default)]);
        h.update(s.light.to_be_bytes());
        h.update(s.dark.to_be_bytes());
    }
    let names: Vec<_> = view
        .profile_names()
        .iter()
        .filter(|(id, _)| !excluded.contains(id.as_str()))
        .collect();
    h.update((names.len() as u64).to_be_bytes());
    for (id, name) in names {
        bytes(&mut h, id.as_bytes());
        bytes(&mut h, name.as_bytes());
    }
    h.update((view.tombstones().len() as u64).to_be_bytes());
    for id in view.tombstones() {
        bytes(&mut h, id.as_bytes());
    }
    // No extension preserves existing v1 commitments when all native Profiles
    // already have stored rows. Extra Profiles bind their exact creation origin;
    // omitting a proven own creation also omits only that origin from the hash.
    let ids: std::collections::BTreeSet<_> = native.iter().map(|p| &p.id).collect();
    let used: Vec<_> = creations
        .iter()
        .filter(|c| c.local.as_ref().is_some_and(|id| ids.contains(id)))
        .collect();
    if !used.is_empty() {
        h.update(b"phi-pairing-reviewed-native-origins-v1\0");
        h.update((used.len() as u64).to_be_bytes());
        for creation in &used {
            h.update(creation.store.as_bytes());
            h.update(creation.effect.as_bytes());
            h.update(creation.parent.as_bytes());
            h.update((creation.ordinal as u64).to_be_bytes());
            bytes(&mut h, creation.remote.as_bytes());
            bytes(&mut h, creation.display_name.as_bytes());
            if let Some(id) = &creation.local {
                bytes(&mut h, id.as_str().as_bytes());
            }
        }
        let identities: Vec<_> = used
            .iter()
            .filter_map(|c| c.incarnation.map(|identity| (c.effect, identity)))
            .collect();
        if !identities.is_empty() {
            h.update(b"phi-pairing-reviewed-native-identities-v1\0");
            h.update((identities.len() as u64).to_be_bytes());
            for (effect, identity) in identities {
                h.update(effect.as_bytes());
                h.update(identity);
            }
        }
    }
    h.finalize().into()
}
impl Store<'_, '_> {
    /// `made` are the native Profiles that the guard's own lease made since
    /// the confirmation. Any other creation is a change.
    pub(super) fn validate_pairing_guard(
        &self,
        token: MountToken,
        guard: &Guard,
        made: &[Effect],
    ) -> Result<(), Error> {
        self.ready(token)?;
        self.validate_domain_read(&guard.permit)?;
        let mut creations = guard.creations.clone();
        creations.extend_from_slice(made);
        // The order in which the Store reads its creations.
        creations.sort_by_key(|creation| creation.effect);
        if local::State::capture(&self.db)? != guard.state
            || native_profiles::unmaterialized(&self.db)? != creations
        {
            return Err(refusal(Refusal::Changed));
        }
        Ok(())
    }
    /// Consume current consent even when later admission/persistence fails.
    /// The retained digest never substitutes for a fresh confirmation.
    pub(super) fn consume_pairing_confirmation(
        &mut self,
        token: MountToken,
        confirmation: &Confirmation,
        now_ms: u64,
    ) -> Result<Confirmed, Error> {
        self.choice_handle(token, &confirmation.choice)?;
        let chosen = self
            .pairing_review_session
            .active
            .as_mut()
            .and_then(|a| a.choice.as_mut())
            .ok_or(Error::StaleSession)?;
        if !chosen
            .confirmed
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(&p.id, &confirmation.id))
        {
            return Err(Error::StaleSession);
        }
        let fresh = chosen.confirmed.take().ok_or(Error::StaleSession)?;
        chosen.pending = None;
        self.pairing_session.lease = None;
        // All identity-only retirement precedes any fallible persistent read.
        elapsed(fresh.started, now_ms)?;
        let (_, remote, _) = self.capture_pairing_evidence(token, &fresh.preview, now_ms)?;
        let (active, chosen) = self.chosen_review(token, &confirmation.choice)?;
        if !remote.same_evidence(&active.pending.remote) {
            return Err(refusal(Refusal::Changed));
        }
        Ok(Confirmed {
            guard: Guard {
                state: active.pending.state.clone(),
                native: active.native.clone(),
                permit: active.pending.permit.clone(),
                creations: active.pending.creations.clone(),
            },
            remote: remote.clone(),
            registration: active.pending.permit.registration(),
            domain: active.pending.permit.operation(),
            epoch: active.pending.permit.epoch(),
            review_digest: fingerprint(
                &active.pending.state,
                &active.native,
                &remote,
                &active.pending.creations,
            ),
            profiles: chosen.decisions.profiles().to_vec(),
            spaces: chosen.decisions.spaces().to_vec(),
        })
    }
    /// Capture SQLite evidence before asking the host for native enumeration.
    /// Issuing another review retires prior choices/confirmations, even on error.
    pub fn issue_pairing_review(
        &mut self,
        token: MountToken,
        preview: &pairing_preview::Handle,
        now_ms: u64,
    ) -> Result<InventoryAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.retire_pairing_confirmation(token)?;
        self.pairing_review_session = Session::default();
        let (permit, remote, _) = self.capture_pairing_evidence(token, preview, now_ms)?;
        let state = local::State::capture(&self.db)?;
        let creations = native_profiles::unmaterialized(&self.db)?;
        let handle = Handle {
            mount: token,
            id: Arc::new(()),
        };
        self.pairing_review_session.pending = Some(Pending {
            handle: handle.clone(),
            preview: preview.clone(),
            permit,
            state,
            creations,
            remote,
            started: now_ms,
        });
        Ok(InventoryAttempt { handle })
    }
    pub fn finish_pairing_review(
        &mut self,
        attempt: InventoryAttempt,
        result: InventoryResult,
        now_ms: u64,
    ) -> Result<Handle, Error> {
        self.ready(attempt.handle.mount)?;
        let p = self
            .pairing_review_session
            .pending
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if !same_handle(&p.handle, &attempt.handle) {
            return Err(Error::StaleSession);
        }
        let p = self
            .pairing_review_session
            .pending
            .take()
            .ok_or(Error::StaleSession)?;
        elapsed(p.started, now_ms)?;
        self.validate_domain_read(&p.permit)?;
        self.capture_pairing_evidence(p.handle.mount, &p.preview, now_ms)?;
        if local::State::capture(&self.db)? != p.state
            || native_profiles::unmaterialized(&self.db)? != p.creations
        {
            return Err(refusal(Refusal::Changed));
        }
        let native = self.pairing_natives(result)?;
        let view = p.state.view(&native, &p.remote, &p.creations)?;
        self.pairing_review_session.active = Some(Active {
            pending: p,
            native,
            view,
            choice: None,
        });
        Ok(attempt.handle)
    }
    // Identity-only checks precede volatile retirement. Even control-DB reads
    // may fail; they must not keep old consent alive after an explicit refresh.
    pub(super) fn review_owner(&self, token: MountToken) -> Result<(), Error> {
        if self.fenced {
            return Err(Error::Fenced);
        }
        if token != self.token {
            return Err(Error::StaleSession);
        }
        Ok(())
    }
    pub(super) fn retire_pairing_confirmation(&mut self, token: MountToken) -> Result<(), Error> {
        self.review_owner(token)?;
        self.pairing_session.lease = None;
        if let Some(choice) = self
            .pairing_review_session
            .active
            .as_mut()
            .and_then(|a| a.choice.as_mut())
        {
            choice.pending = None;
            choice.confirmed = None;
        }
        self.retire_pairing_key_handles()?;
        Ok(())
    }
    fn review_handle(&self, token: MountToken, handle: &Handle) -> Result<&Active, Error> {
        self.review_owner(token)?;
        let active = self
            .pairing_review_session
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if token != handle.mount || !same_handle(&active.pending.handle, handle) {
            return Err(Error::StaleSession);
        }
        Ok(active)
    }
    fn active_review(&self, token: MountToken, handle: &Handle) -> Result<&Active, Error> {
        let active = self.review_handle(token, handle)?;
        self.validate_domain_read(&active.pending.permit)?;
        if local::State::capture(&self.db)? != active.pending.state
            || native_profiles::unmaterialized(&self.db)? != active.pending.creations
        {
            return Err(refusal(Refusal::Changed));
        }
        Ok(active)
    }
    fn chosen_review(
        &self,
        token: MountToken,
        choice: &ChoiceHandle,
    ) -> Result<(&Active, &Chosen), Error> {
        let active = self.active_review(token, &choice.review)?;
        let chosen = active.choice.as_ref().ok_or(Error::StaleSession)?;
        if !Arc::ptr_eq(&chosen.id, &choice.id) {
            return Err(Error::StaleSession);
        }
        Ok((active, chosen))
    }
    fn choice_handle(&self, token: MountToken, choice: &ChoiceHandle) -> Result<(), Error> {
        let active = self.review_handle(token, &choice.review)?;
        if !active
            .choice
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(&c.id, &choice.id))
        {
            return Err(Error::StaleSession);
        }
        Ok(())
    }
    pub fn pairing_review(&self, token: MountToken, handle: &Handle) -> Result<&View, Error> {
        Ok(&self.active_review(token, handle)?.view)
    }
    /// Freeze explicit UI decisions and six-field overwrite evidence. The host
    /// still needs a new complete preview and another native enumeration.
    pub fn choose_pairing(
        &mut self,
        token: MountToken,
        handle: &Handle,
        choices: Choices,
        now_ms: u64,
    ) -> Result<ChoiceHandle, Error> {
        self.review_handle(token, handle)?;
        self.retire_pairing_confirmation(token)?;
        self.pairing_review_session
            .active
            .as_mut()
            .ok_or(Error::StaleSession)?
            .choice = None;
        let active = self.active_review(token, handle)?;
        if now_ms < active.pending.started {
            return Err(refusal(Refusal::Changed));
        }
        // A user can spend longer than the scan deadline reviewing. Choosing
        // only requires the original completed scan to remain current; fresh
        // confirmation has its own bounded scan after this choice timestamp.
        let original_preview = active.pending.preview.clone();
        let profile = active.view.profiles.clone();
        let space = active.view.spaces.clone();
        self.pairing_preview(token, &original_preview)?;
        let profiles = profiles::Model::new(profile, choices.profiles, choices.remotes)
            .map_err(Error::ProfileChoice)?
            .plan()
            .map_err(Error::ProfileChoice)?;
        let spaces = spaces::Model::new(space, choices.spaces)
            .map_err(Error::SpaceChoice)?
            .plan()
            .map_err(Error::SpaceChoice)?;
        let overwrites = spaces
            .overwrite_diffs(|_| None)
            .map_err(Error::SpaceChoice)?;
        let id = Arc::new(());
        self.pairing_review_session
            .active
            .as_mut()
            .ok_or(Error::StaleSession)?
            .choice = Some(Chosen {
            id: id.clone(),
            decisions: Decisions {
                profiles,
                spaces,
                overwrites,
            },
            chosen_at: now_ms,
            pending: None,
            confirmed: None,
        });
        Ok(ChoiceHandle {
            review: handle.clone(),
            id,
        })
    }
    pub fn pairing_choices(
        &self,
        token: MountToken,
        handle: &ChoiceHandle,
    ) -> Result<&Decisions, Error> {
        Ok(&self.chosen_review(token, handle)?.1.decisions)
    }
    pub fn issue_pairing_confirmation(
        &mut self,
        token: MountToken,
        choice: &ChoiceHandle,
        preview: &pairing_preview::Handle,
        now_ms: u64,
    ) -> Result<ConfirmationAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.choice_handle(token, choice)?;
        self.retire_pairing_confirmation(token)?;
        // Retire the previous confirmation before a failed refresh can leave an
        // apparent earlier success. A foreign/stale choice cannot reach here.
        let chosen = self
            .pairing_review_session
            .active
            .as_mut()
            .and_then(|a| a.choice.as_mut())
            .ok_or(Error::StaleSession)?;
        chosen.pending = None;
        chosen.confirmed = None;
        let (_, remote, started) = self.capture_pairing_evidence(token, preview, now_ms)?;
        let (active, chosen) = self.chosen_review(token, choice)?;
        if active.pending.preview.same_scan(preview) || started < chosen.chosen_at {
            return Err(refusal(Refusal::FreshPreviewRequired));
        }
        if !remote.same_evidence(&active.pending.remote) {
            return Err(refusal(Refusal::Changed));
        }
        let id = Arc::new(());
        self.pairing_review_session
            .active
            .as_mut()
            .and_then(|a| a.choice.as_mut())
            .ok_or(Error::StaleSession)?
            .pending = Some(Fresh {
            id: id.clone(),
            preview: preview.clone(),
            started: now_ms,
        });
        Ok(ConfirmationAttempt {
            choice: choice.clone(),
            id,
        })
    }
    pub fn finish_pairing_confirmation(
        &mut self,
        attempt: ConfirmationAttempt,
        result: InventoryResult,
        now_ms: u64,
    ) -> Result<Confirmation, Error> {
        let token = attempt.choice.review.mount;
        let (_, chosen) = self.chosen_review(token, &attempt.choice)?;
        if !chosen
            .pending
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(&p.id, &attempt.id))
        {
            return Err(Error::StaleSession);
        }
        let fresh = self
            .pairing_review_session
            .active
            .as_mut()
            .and_then(|a| a.choice.as_mut())
            .and_then(|c| c.pending.take())
            .ok_or(Error::StaleSession)?;
        elapsed(fresh.started, now_ms)?;
        let (_, remote, _) = self.capture_pairing_evidence(token, &fresh.preview, now_ms)?;
        let native = self.pairing_natives(result)?;
        let (active, chosen) = self.chosen_review(token, &attempt.choice)?;
        if !remote.same_evidence(&active.pending.remote) || native != active.native {
            return Err(refusal(Refusal::Changed));
        }
        let view = active
            .pending
            .state
            .view(&native, &remote, &active.pending.creations)?;
        chosen
            .decisions
            .profiles
            .revalidate(&view.profiles)
            .map_err(Error::ProfileChoice)?;
        chosen
            .decisions
            .spaces
            .revalidate(&view.spaces)
            .map_err(Error::SpaceChoice)?;
        self.pairing_review_session
            .active
            .as_mut()
            .and_then(|a| a.choice.as_mut())
            .ok_or(Error::StaleSession)?
            .confirmed = Some(fresh);
        Ok(Confirmation {
            choice: attempt.choice,
            id: attempt.id,
        })
    }
    /// Rechecks the current opaque confirmation. Future durable staging must
    /// perform this check and its row/receipt writes in the same owner turn.
    pub fn validate_pairing_confirmation(
        &self,
        token: MountToken,
        confirmation: &Confirmation,
        now_ms: u64,
    ) -> Result<(), Error> {
        let (active, chosen) = self.chosen_review(token, &confirmation.choice)?;
        let fresh = chosen
            .confirmed
            .as_ref()
            .filter(|p| Arc::ptr_eq(&p.id, &confirmation.id))
            .ok_or(Error::StaleSession)?;
        elapsed(fresh.started, now_ms)?;
        let (_, remote, _) = self.capture_pairing_evidence(token, &fresh.preview, now_ms)?;
        if !remote.same_evidence(&active.pending.remote) {
            return Err(refusal(Refusal::Changed));
        }
        Ok(())
    }
    /// Explicit close cancels both pending inventory and submitted UI decisions.
    /// It remains available after an authorization or local-data change.
    pub fn cancel_pairing_review(
        &mut self,
        token: MountToken,
        handle: &Handle,
    ) -> Result<(), Error> {
        self.review_owner(token)?;
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let matching = self
            .pairing_review_session
            .pending
            .as_ref()
            .is_some_and(|p| same_handle(&p.handle, handle))
            || self
                .pairing_review_session
                .active
                .as_ref()
                .is_some_and(|a| same_handle(&a.pending.handle, handle));
        if !matching {
            return Err(Error::StaleSession);
        }
        self.retire_pairing_confirmation(token)?;
        self.pairing_review_session = Session::default();
        Ok(())
    }
}
