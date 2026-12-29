//! Account-owned sync transport and durable page evidence. Only this owner may
//! acknowledge the core round's storage boundary. Native hosts transport bytes.
use super::*;
use phi_core::{
    keys::{DevicePrivateKey, SymmetricKey},
    sync::{round, schedule},
    wire::updates,
};
use std::{collections::BTreeSet, sync::Arc};

#[path = "data_sync_pin_cursor_expiry.rs"]
mod pin_cursor_expiry;
pub use pin_cursor_expiry::Progress as PinCursorRetentionProgress;
#[path = "data_sync_arrivals.rs"]
pub(super) mod arrivals;
#[path = "data_sync_bookmarks.rs"]
pub(super) mod bookmarks;
pub use bookmarks::expiry::Progress as BookmarkCursorRetentionProgress;
pub use bookmarks::tombstones::{
    BookmarkDeletionWarning, BookmarkDeletionWarningCursor, BookmarkDeletionWarnings,
};
#[path = "data_sync_capacity.rs"]
pub(super) mod capacity;
#[path = "data_sync_journal.rs"]
pub(super) mod journal;
#[path = "data_sync_legacy_baseline.rs"]
pub(in crate::data) mod legacy_baseline;
#[path = "data_sync_mapping_evidence.rs"]
mod mapping_evidence;
#[path = "data_sync_metadata.rs"]
pub mod metadata;
#[path = "data_sync_owned_rules.rs"]
pub(super) mod owned_rules;
pub use owned_rules::expiry::Progress as RuleCursorRetentionProgress;
pub use owned_rules::retention::Progress as RuleRetentionProgress;
#[path = "data_sync_schedule.rs"]
mod pacing;
#[path = "data_sync_profile_backfill.rs"]
pub mod profile_backfill;
#[path = "data_sync_profile_maintenance.rs"]
pub mod profile_maintenance;
#[path = "data_sync_profiles.rs"]
pub mod profiles;
#[path = "data_sync_publish.rs"]
pub mod publish;
#[path = "data_sync_rebatch.rs"]
pub(super) mod rebatch;
#[path = "data_sync_reconcile.rs"]
pub(super) mod reconcile;
#[path = "data_sync_startup.rs"]
pub mod startup;
#[path = "data_sync_stream.rs"]
mod stream;
pub use stream::{StreamHandle, StreamWake};
#[path = "data_sync_http.rs"]
mod transport;
pub use phi_core::sync::http::{ReceivedAt, Response as HttpResponse};
#[path = "data_sync_rejections.rs"]
mod rejections;
pub(in crate::data) use rejections::{
    capture_retained as capture_rejection, validate_retained as validate_rejection_image,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub marker: Option<Vec<u8>>,
    pub birthday: Option<String>,
    pub reconfiguration_required: bool,
    pub enrollment_epoch: i64,
    pub enrollment_token: Option<Vec<u8>>,
    pub replay_in_progress: bool,
    pub full_replay_complete: bool,
    pub replay_generation: i64,
    pub cursor_loss: bool,
    pub settings_heal_rounds: i64,
    /// The inbound acceptance version that this store last latched
    /// ([`phi_core::sync::INBOUND_ACCEPTANCE_VERSION`]).
    pub inbound_acceptance_version: i64,
}
pub(super) fn read_state(db: &Connection) -> Result<Option<State>, Error> {
    db.query_row("SELECT marker,birthday,reconfiguration_required,enrollment_epoch,enrollment_token,replay_in_progress,full_replay_complete,replay_generation,cursor_loss,settings_heal_rounds,inbound_acceptance_version FROM sync_state WHERE singleton=1", [], |r| Ok(State {
        marker:r.get(0)?,birthday:r.get(1)?,reconfiguration_required:r.get(2)?,enrollment_epoch:r.get(3)?,enrollment_token:r.get(4)?,replay_in_progress:r.get(5)?,full_replay_complete:r.get(6)?,replay_generation:r.get(7)?,cursor_loss:r.get(8)?,settings_heal_rounds:r.get(9)?,inbound_acceptance_version:r.get(10)?,
    })).optional().map_err(Into::into)
}

/// Whether this store's latched inbound acceptance version is below this
/// build's. Only a lower value arms: a store latched by a build with a higher
/// constant is never armed and never lowered by this one.
fn inbound_acceptance_stale(state: &State) -> bool {
    state.inbound_acceptance_version < i64::from(phi_core::sync::INBOUND_ACCEPTANCE_VERSION)
}
/// The round-entry replay of data type 2000 (sync design, "Inbound acceptance
/// version"), inside the caller's one transaction: the existing arming (nil
/// marker, `replay_in_progress`, the replay generation and the per-kind replay
/// flags) for a key/build retry or an outdated acceptance version, then the
/// latch of this build's acceptance version. `between` runs after the arming
/// and before the latch, the point that a failure or an interruption witness
/// uses. A replay that is already in progress started from a nil marker in
/// this core, which keeps every refused entity raw, so an outdated version
/// then only latches: re-arming would restart that drain, and the initial
/// replay of a fresh enrollment must stay generation 1.
pub(super) fn arm_entry_replay(
    db: &Connection,
    state: &State,
    retry: bool,
    between: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let acceptance = inbound_acceptance_stale(state);
    if retry || (acceptance && !state.replay_in_progress) {
        publish::arm_replay(db, false)?;
    }
    between()?;
    if acceptance
        && db.execute(
            "UPDATE sync_state SET inbound_acceptance_version=? WHERE singleton=1",
            [phi_core::sync::INBOUND_ACCEPTANCE_VERSION],
        )? != 1
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Handle {
    mount: MountToken,
    id: Arc<()>,
}
#[cfg(test)]
impl Handle {
    pub(in crate::data) fn a23_probe(mount: MountToken) -> Self {
        Self {
            mount,
            id: Arc::new(()),
        }
    }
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
#[derive(Debug)]
pub struct PullAttempt {
    handle: Handle,
    request: round::PullRequest,
    device: String,
}
impl PullAttempt {
    pub fn body(&self) -> &[u8] {
        self.request.body()
    }
    pub fn path(&self) -> &'static str {
        updates::COMMAND_PATH
    }
    pub fn device_id(&self) -> &str {
        &self.device
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    More,
    PageBudget,
    /// The marker is durable. Held arrivals still need their domain landing
    /// handlers; this result alone grants no publication authority.
    Drained {
        held_arrivals: usize,
    },
}
struct Active {
    handle: Handle,
    permit: key_effects::DomainReadPermit,
    state: State,
    device: String,
    round: Option<round::Round>,
    inventory: BTreeSet<String>,
    publication: publish::RoundState,
    pin_scope: Option<pins::publication::ScopeContext>,
    /// The operation of the Pin scope choice that was pending when the round
    /// began, if any (`take_sync_pin_scope_landing`).
    pending_scope_choice: Option<OperationId>,
    key_fingerprint: [u8; 32],
    settings_counted: bool,
    profile_names_attempted: BTreeSet<Vec<u8>>,
    profile_reclaims_checked: BTreeSet<Vec<u8>>,
    profile_inventory_nonce: Option<Arc<()>>,
    profile_inventory_cache: Option<metadata::initial_profiles::Cache>,
    recovery_only: bool,
    space_after: Option<phi_core::ids::SpaceUuid>,
    space_done: bool,
    profile_retention_after: Option<phi_core::ids::ProfileUuid>,
    profile_retention_done: bool,
    space_retention_after: Option<phi_core::ids::SpaceUuid>,
    space_retention_done: bool,
    rule_retention_after: Option<String>,
    rule_retention_done: bool,
    rule_cursor_retention_after: Option<phi_core::ids::RuleUuid>,
    rule_cursor_retention_done: bool,
    bookmark_cursor_retention_after: Option<phi_core::ids::BookmarkUuid>,
    bookmark_cursor_retention_done: bool,
    pin_cursor_retention_after: Option<Vec<u8>>,
    pin_cursor_retention_done: bool,
}
#[derive(Default)]
pub(super) struct Session {
    default_role_initialized: bool,
    active: Option<Active>,
    pending_reset: bool,
    profile_names: metadata::names::Session,
    profiles: profiles::Session,
    profile_backfill: profile_backfill::Session,
    mapping_evidence: mapping_evidence::Session,
    profile_maintenance: profile_maintenance::Session,
    scheduler: schedule::Scheduler,
    completion: Option<schedule::Completion>,
    /// The last round drained and left an edit of this device that only the
    /// next round can publish (`take_sync_follow_up`).
    follow_up: bool,
    /// The last round drained, and its pull landed a choice of the Pin scope
    /// of another device that is pending now (`take_sync_pin_scope_landing`).
    pin_scope_landed: bool,
    stream: Option<stream::Active>,
    reconnect: phi_core::sync::invalidation::Reconnect,
    invalidations: phi_core::sync::invalidation::Pending,
    invalidations_at: Option<u64>,
    /// The stream told an account event, or reached `ready` (the service
    /// keeps no log of account events, so a new connection may have missed
    /// one): `take_sync_account_notice`.
    account_notice: bool,
}
impl Session {
    #[cfg(test)]
    pub(super) fn observed_time(&self) -> u64 {
        self.scheduler.last_observed_ms().unwrap_or(0)
    }
    pub(super) fn retire(&mut self) {
        self.active = None;
        self.profile_names.retire();
        self.profiles.retire();
        self.profile_backfill.retire();
        self.mapping_evidence.retire();
        self.profile_maintenance.retire();
        self.completion = None;
        self.stream = None;
        self.invalidations = Default::default();
        self.invalidations_at = None;
    }
    /// Whether a round or a Profile pass of sync holds the store's Profile
    /// set: a reconciliation waits for its boundary
    /// (`data_profile_reconcile.rs`).
    pub(super) fn profile_set_held(&self) -> bool {
        self.active.is_some() || self.profiles.busy() || self.profile_backfill.busy()
    }
    pub(super) fn retire_domain(&mut self, operation: OperationId) {
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.permit.operation() == operation)
            || self.profiles.owns(operation)
            || self.profile_backfill.owns(operation)
            || self.mapping_evidence.owns(operation)
            || self.profile_maintenance.owns(operation)
        {
            self.retire();
        }
    }
}

impl Store<'_, '_> {
    pub fn sync_state(&self, token: MountToken) -> Result<Option<State>, Error> {
        self.ready(token)?;
        read_state(&self.db)
    }
    /// Start with fresh current-mount device/domain evidence. Successful native
    /// Profile enumeration is a separate mandatory effect, never inferred from
    /// an empty or persisted list. No key survives this call.
    pub fn begin_sync_round(
        &mut self,
        token: MountToken,
        domain: OperationId,
        proof: &registration::DeviceAuthorization,
        private: &DevicePrivateKey,
        monotonic_ms: u64,
    ) -> Result<InventoryAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| {
            store.begin_sync_round_step(token, domain, proof, private, monotonic_ms)
        })
    }
    fn begin_sync_round_step(
        &mut self,
        token: MountToken,
        domain: OperationId,
        proof: &registration::DeviceAuthorization,
        private: &DevicePrivateKey,
        monotonic_ms: u64,
    ) -> Result<InventoryAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.ready(token)?;
        self.refresh_profile_maintenance(monotonic_ms)?;
        if self.sync_session.profiles.busy() {
            return Err(Error::Busy);
        }
        let recovery_only = self.known_missing_mapping()?;
        if let Some(gate) = self.sync_session.profile_maintenance.gate()
            && (gate == round::Gate::AwaitingProfiles || !recovery_only)
        {
            return Err(Error::SyncGate(gate));
        }
        if recovery_only
            && !self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE status=1)",
                [],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        }
        self.sync_session.settle(monotonic_ms)?;
        if let Some(active) = &self.sync_session.active {
            if active
                .round
                .as_ref()
                .is_none_or(|r| r.phase() != round::Phase::PublicationAllowed)
                || active.publication.in_flight()
            {
                return Err(Error::Busy);
            }
            // Explicitly starting another round abandons an idle drained round,
            // withdrawing its publication permission before fresh admission.
            self.sync_session.active = None;
            self.sync_session
                .scheduler
                .complete(monotonic_ms, schedule::Completion::Drained)
                .map_err(Error::SyncSchedule)?;
        }
        self.sync_session
            .scheduler
            .start(monotonic_ms)
            .map_err(Error::SyncSchedule)?;
        self.require_sync_available()?;
        if self.sync_session.pending_reset {
            return Err(Error::RecoveryRequired);
        }
        let state = read_state(&self.db)?.ok_or(Error::RecoveryRequired)?;
        if state.reconfiguration_required || state.enrollment_token.is_none() {
            return Err(Error::RecoveryRequired);
        }
        let permit = self.capture_domain_read(token, domain, proof)?;
        if permit.epoch() != state.enrollment_epoch {
            return Err(Error::StaleSession);
        }
        let key_fingerprint = Sha256::digest(
            self.preview_domain_payload(&permit, private)?
                .key()
                .expose(),
        )
        .into();
        let device = self.authorized_device_id(token, proof)?;
        let handle = Handle {
            mount: token,
            id: Arc::new(()),
        };
        self.sync_session.active = Some(Active {
            handle: handle.clone(),
            permit,
            state,
            device,
            round: None,
            inventory: BTreeSet::new(),
            publication: publish::RoundState::default(),
            pin_scope: pins::publication::context(&self.db)?,
            // A read that fails counts as no choice: at worst one wake.
            pending_scope_choice: pin_scope::remote::pending_operation(&self.db).unwrap_or(None),
            key_fingerprint,
            settings_counted: false,
            profile_names_attempted: BTreeSet::new(),
            profile_reclaims_checked: BTreeSet::new(),
            profile_inventory_nonce: None,
            profile_inventory_cache: None,
            recovery_only,
            space_after: None,
            space_done: false,
            profile_retention_after: None,
            profile_retention_done: false,
            space_retention_after: None,
            space_retention_done: false,
            rule_retention_after: None,
            rule_retention_done: false,
            rule_cursor_retention_after: None,
            rule_cursor_retention_done: false,
            bookmark_cursor_retention_after: None,
            bookmark_cursor_retention_done: false,
            pin_cursor_retention_after: None,
            pin_cursor_retention_done: false,
        });
        Ok(InventoryAttempt { handle })
    }
    fn take_sync(&mut self, handle: &Handle) -> Result<Active, Error> {
        // Compare only the volatile owner before consuming it. A failed control
        // read retires this round, while a foreign handle cannot retire another.
        let active = self
            .sync_session
            .active
            .as_ref()
            .ok_or(Error::StaleSession)?;
        if handle.mount != self.token || !Arc::ptr_eq(&handle.id, &active.handle.id) {
            return Err(Error::StaleSession);
        }
        let active = self.sync_session.active.take().ok_or(Error::StaleSession)?;
        self.ready(handle.mount)?;
        self.require_sync_available()?;
        self.validate_domain_read(&active.permit)?;
        if read_state(&self.db)?.as_ref() != Some(&active.state) {
            return Err(Error::StaleSession);
        }
        Ok(active)
    }
    pub fn finish_sync_inventory(
        &mut self,
        attempt: InventoryAttempt,
        result: pairing_review::InventoryResult,
    ) -> Result<(), Error> {
        self.round_step(|store| store.finish_sync_inventory_step(attempt, result))
    }
    fn finish_sync_inventory_step(
        &mut self,
        attempt: InventoryAttempt,
        result: pairing_review::InventoryResult,
    ) -> Result<(), Error> {
        let mut active = self.take_sync(&attempt.handle)?;
        let pairing_review::InventoryResult::Observed(rows) = result else {
            return Err(Error::SyncGate(round::Gate::AwaitingProfiles));
        };
        if rows.len() > 200_000 {
            return Err(Error::InvalidData);
        }
        let mut ids = BTreeSet::new();
        for row in &rows {
            if !ids.insert(row.id.as_str().to_owned()) {
                return Err(Error::InvalidData);
            }
        }
        // A device-only Profile takes no part in a round: the round's set is
        // the list without them, against the rows in the account's scope.
        let view = crate::data::profile_reconcile::account_view(&self.db, &rows)?;
        let ids: BTreeSet<String> = view
            .iter()
            .flatten()
            .map(|row| row.id.as_str().to_owned())
            .collect();
        let expected: BTreeSet<String> = self
            .db
            .prepare("SELECT local_id FROM profiles WHERE availability=0 AND scope=0")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        if view.is_none()
            || ids != expected
            || crate::data::profile_reconcile::moves_device_only(&self.db, &rows)?
        {
            // The store follows the native list at the round's boundary (open
            // point 21): the attempt is not put back, so no round holds the
            // Profile set, and the round is not admitted. A host that sees the
            // view move asks for one new round; a second difference pauses as
            // before.
            let _ = self.reconcile_profiles(&rows)?;
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        }
        if self.db.query_row("SELECT EXISTS(SELECT 1 FROM profiles p WHERE availability=0 AND scope=0 AND NOT EXISTS(SELECT 1 FROM profile_mappings m WHERE m.local_id=p.local_id))", [], |r| r.get::<_,bool>(0))? {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        }
        active.inventory = ids;
        // Fresh admission precedes mount-time role projection/initialization.
        // Repeating a data round must not reapply an old account mirror over a
        // local unmapped choice. Cleanup absence still seeds a new enrollment.
        if !active.recovery_only {
            let role = settings::default_space::initialization(
                &self.db,
                !self.sync_session.default_role_initialized,
            )?;
            let scope = settings::pin_scope::initialization(&self.db)?;
            if role.is_some() || scope.is_some() {
                // The default Space role is part of the Spaces, the Pin
                // scope part of the Pins.
                self.commit_lifecycle_as(
                    read::Families::of(&[read::Family::Spaces, read::Family::Pins]),
                    |db| {
                        let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
                        if let Some(initial) = &role {
                            settings::default_space::initialize(db, initial, revision)?;
                        }
                        if let Some(initial) = &scope {
                            settings::pin_scope::initialize(db, initial, revision)?;
                        }
                        Ok(())
                    },
                    |db| {
                        validate_local_subset(db)?;
                        Ok(())
                    },
                )?;
            }
            self.sync_session.default_role_initialized = true;
        }
        // Round entry: a key/build retry of held input, or an inbound
        // acceptance version below this build's, arms the replay of data type
        // 2000 in one transaction with the latch (`arm_entry_replay`).
        let retry = !active.state.replay_in_progress
            && arrivals::retry_needed(&self.db, &active.key_fingerprint)?;
        if retry || inbound_acceptance_stale(&active.state) {
            #[cfg(test)]
            let failure = self.failure;
            let state = active.state.clone();
            // The latch and the replay's cursors change no family.
            self.commit_lifecycle_as(
                read::Families::NONE,
                |db| {
                    arm_entry_replay(db, &state, retry, || {
                        #[cfg(test)]
                        tests::fail(failure, tests::Failure::SyncAcceptanceLatch)?;
                        Ok(())
                    })
                },
                |_| Ok(()),
            )?;
            active.state = read_state(&self.db)?.ok_or(Error::InvalidData)?;
        }
        active.round = Some(
            round::Round::new(
                round::Gate::Open,
                active.state.marker.clone().unwrap_or_default(),
                active.state.birthday.clone().unwrap_or_default(),
            )
            .map_err(Error::SyncRound)?,
        );
        self.sync_session.active = Some(active);
        Ok(())
    }
    /// Invoke on the serialized dispatch worker immediately before handing the
    /// bytes to transport. A queued hint or an inspected journal is not admission.
    pub fn issue_sync_pull(
        &mut self,
        token: MountToken,
        handle: &Handle,
    ) -> Result<PullAttempt, Error> {
        self.a23_dispatch_guard()?;
        self.round_step(|store| store.issue_sync_pull_step(token, handle))
    }
    fn issue_sync_pull_step(
        &mut self,
        token: MountToken,
        handle: &Handle,
    ) -> Result<PullAttempt, Error> {
        self.a23_dispatch_guard()?;
        if token != handle.mount {
            return Err(Error::StaleSession);
        }
        let mut active = self.take_sync(handle)?;
        let request = active
            .round
            .as_mut()
            .ok_or(Error::SyncGate(round::Gate::AwaitingProfiles))?
            .request_pull()
            .map_err(Error::SyncRound)?;
        let attempt = PullAttempt {
            handle: handle.clone(),
            request,
            device: active.device.clone(),
        };
        self.sync_session.active = Some(active);
        debug_assert!(
            self.db.is_autocommit(),
            "A23: transaction held at pull dispatch"
        );
        Ok(attempt)
    }
    pub fn fail_sync_pull(&mut self, attempt: PullAttempt) -> Result<(), Error> {
        self.round_step(|store| store.fail_sync_pull_step(attempt))
    }
    fn fail_sync_pull_step(&mut self, attempt: PullAttempt) -> Result<(), Error> {
        let mut active = self.take_sync(&attempt.handle)?;
        active
            .round
            .as_mut()
            .ok_or(Error::StaleSession)?
            .transport_failed(&attempt.request)
            .map_err(Error::SyncRound)
    }
    pub fn finish_sync_pull(
        &mut self,
        attempt: PullAttempt,
        response: HttpResponse<'_>,
        private: &DevicePrivateKey,
    ) -> Result<Progress, Error> {
        self.round_step(|store| store.finish_sync_pull_step(attempt, response, private))
    }
    fn finish_sync_pull_step(
        &mut self,
        attempt: PullAttempt,
        response: HttpResponse<'_>,
        private: &DevicePrivateKey,
    ) -> Result<Progress, Error> {
        let mut active = self.take_sync(&attempt.handle)?;
        let headers = self.receive_sync_http(&response)?;
        let observed_at_ms = response.received.wall_ms;
        if response.status != 200 {
            return Err(Error::SyncHttp(response.status));
        }
        let received = active
            .round
            .as_mut()
            .ok_or(Error::StaleSession)?
            .receive(&attempt.request, response.body);
        if matches!(
            &received,
            Err(round::Error::Protocol(
                updates::Error::ReconfigurationRequired
            ))
        ) {
            // A failed clock write must not erase an already observed reset.
            self.sync_session.pending_reset = true;
        }
        self.observe_sync_date(
            &response,
            headers,
            received.is_ok()
                || matches!(
                    &received,
                    Err(round::Error::Protocol(
                        updates::Error::ReconfigurationRequired | updates::Error::Server(_)
                    ))
                ),
        )?;
        let page = match received {
            Ok(page) => page,
            Err(round::Error::Protocol(updates::Error::ReconfigurationRequired)) => {
                self.persist_sync_reconfiguration(attempt.handle.mount)?;
                return Err(Error::SyncGate(round::Gate::ReconfigurationRequired));
            }
            Err(e) => return Err(Error::SyncRound(e)),
        };
        let payload = self.preview_domain_payload(&active.permit, private)?;
        let key_fingerprint: [u8; 32] = Sha256::digest(payload.key().expose()).into();
        let plan = arrivals::plan(
            &self.db,
            page.page(),
            payload.key(),
            key_fingerprint,
            observed_at_ms,
        )?;
        #[cfg(test)]
        let plan = {
            let mut plan = plan;
            plan.failure = self.failure;
            plan
        };
        drop(payload);
        if let Some(stamp) = plan.high_water {
            self.control.observe(stamp)?;
        }
        let rule_maintenance = owned_rules::maintenance(
            &self.db,
            self.control,
            !active.recovery_only,
            observed_at_ms,
        )?;
        #[cfg(test)]
        let failure = self.failure;
        let space_work = metadata::spaces::Work {
            after: None,
            now: observed_at_ms,
            #[cfg(test)]
            failure,
        };
        let mut space_progress = metadata::spaces::Progress::default();
        let clock = self.control.state()?;
        let bookmark_clock = bookmarks::RepairClock {
            wall: observed_at_ms,
            offset: clock.wall_offset,
            high: clock.high_water,
        };
        let observed_deaths = arrivals::tombstone_work(&plan);
        let bookmark_deferred =
            arrivals::bookmark_deferred(&plan, &active.publication.bookmark_deferred)?;
        let matched_pins = std::cell::RefCell::new(Vec::new());
        // Each owner of the page names the families that it changed; the
        // bookkeeping of the page (cursors, journals, the sync state) changes
        // none (precise announcements, M5 W5).
        let declared = std::cell::Cell::new(read::Families::NONE);
        self.commit_lifecycle_declared(|db| {
            if read_state(db)?.as_ref() != Some(&active.state) { return Err(Error::StaleSession); }
            arrivals::apply(db, &active.state, &plan, &declared)?;
            space_progress = metadata::spaces::apply(db, &space_work)?;
            // A Space that stays held or refused rewrites only its cursor.
            if space_progress.landed > 0 { read::declare(&declared, read::SPACE_MATERIALIZATION); }
            let bookmark_work = arrivals::bookmark_work(db, &plan)?;
            let bookmark_high = read::touched(db, &declared, read::BOOKMARK_LANDING, || bookmarks::apply(db, &bookmark_work, &observed_deaths, bookmark_clock, |_i| {
                #[cfg(test)] tests::fail(failure, tests::Failure::SyncBookmark(_i))?;
                Ok(())
            }))?;
            let rule_work = arrivals::rule_work(db, &plan)?;
            read::touched(db, &declared, read::RULE_LANDING, || owned_rules::apply(db, &rule_work, active.state.enrollment_epoch, observed_at_ms, rule_maintenance, |_i| {
                #[cfg(test)] tests::fail(failure, tests::Failure::SyncRule(_i))?;
                Ok(())
            }))?;
            arrivals::reconcile_metadata_cursors(db)?;
            let pin_work=arrivals::pin_work(db,&plan)?;
            // Review R-g3-7: entries preceding a peer's scope decision adopted
            // by this page land under the still-actual scope first.
            read::touched(db, &declared, read::PIN_LANDING, || pins::land_preceding(db, &pin_work, observed_at_ms, |_i| {
                #[cfg(test)] tests::fail(failure, tests::Failure::SyncPin(_i))?;
                Ok(())
            }))?;
            read::touched(db, &declared, read::PIN_LANDING, || {
                pin_scope::input::capture(db,&pin_work,&crate::pin_matches::Account {birthday:page.page().birthday.clone(),epoch:active.state.enrollment_epoch},|_i| {
                    #[cfg(test)] tests::fail(failure,tests::Failure::SyncScopeInput(_i))?;
                    Ok(())
                })?;
                pin_scope::input::supersede_contradictions(db,&pin_work,&crate::pin_matches::Account {birthday:page.page().birthday.clone(),epoch:active.state.enrollment_epoch})
            })?;
            let pin_repairs=pins::plan_page_repairs(db,&pin_work,crate::pin_matches::Account {birthday:page.page().birthday.clone(),epoch:active.state.enrollment_epoch})?;
            *matched_pins.borrow_mut() = read::touched(db, &declared, read::PIN_LANDING, || pins::land_page(db, &pin_work, &pin_repairs.records, &pin_repairs.matches, observed_at_ms, |_i| {
                #[cfg(test)] tests::fail(failure, tests::Failure::SyncPin(_i))?;
                Ok(())
            }))?;
            arrivals::reconcile_metadata_cursors(db)?;
            // A commit whose outcome a pull settles can change any family.
            read::touched(db, &declared, read::Families::ALL, || reconcile::apply(db, |_i| {
                #[cfg(test)] tests::fail(failure, tests::Failure::SyncReconciliation(_i))?;
                Ok(())
            }))?;
            if !page.page().more && !active.settings_counted {read::touched(db, &declared, read::SETTINGS_ROUND, || arrivals::finish_settings_round(db))?;}
            #[cfg(test)] tests::fail(failure, tests::Failure::SyncPage(0))?;
            if active.state.replay_in_progress && !page.page().more { metadata::publication::replay_drained(db)?; owned_rules::publication::replay_drained(db)?; bookmarks::publication::replay_drained(db)?; pins::publication::replay_drained(db)?; }
            if active.state.cursor_loss && !page.page().more { publish::replay_drained(db)?; }
            read::touched(db, &declared, read::METADATA_DELETION, || metadata::deletion::after_pull(db,observed_at_ms,!page.page().more || active.state.full_replay_complete))?;
            db.execute("UPDATE sync_state SET marker=?,birthday=?,replay_in_progress=?,full_replay_complete=?,cursor_loss=? WHERE singleton=1",params![page.page().marker,page.page().birthday,active.state.replay_in_progress && page.page().more,!page.page().more || active.state.full_replay_complete,active.state.cursor_loss && page.page().more])?;
            if !pin_repairs.records.is_empty() {
                read::touched(db, &declared, read::PIN_LANDING, || crate::pin_repairs::stage_in_page(db,&pin_repairs.records,|_,_i| {
                    #[cfg(test)] tests::fail(failure,tests::Failure::SyncPinRepair(_i)).map_err(|_|crate::pin_repairs::Error::Storage(rusqlite::Error::InvalidQuery))?;
                    Ok(())
                }).map_err(super::repairs::error))?;
            }
            read::touched(db, &declared, read::PIN_LANDING, || crate::pin_repairs::supersede_in_page(db, &pin_repairs.replacements, |_i| {
                #[cfg(test)] tests::fail(failure, tests::Failure::SyncPinRepairRefresh(_i)).map_err(|_|crate::pin_repairs::Error::Storage(rusqlite::Error::InvalidQuery))?;
                Ok(())
            }).map_err(super::repairs::error))?;
            #[cfg(test)] tests::fail(failure, tests::Failure::SyncPage(1))?;
            Ok(bookmark_high)
        }, |db| {
            read::touched(db, &declared, read::PIN_LANDING, || pins::finish_page_matches(db,&matched_pins.borrow(),observed_at_ms,|_i| {
                #[cfg(test)] tests::fail(failure,tests::Failure::SyncPinMatch(_i))?;
                Ok(())
            }))?;
            validate_local_subset(db)?;Ok(())
        }, &declared)?;
        active
            .round
            .as_mut()
            .ok_or(Error::StaleSession)?
            .page_committed(&page)
            .map_err(Error::SyncRound)?;
        // Review R-g2-8: a late death that a page landed on a converted source
        // backup propagates to the converted copy in its own commit. It runs
        // after every pull of a round, also one that brought no new page, so a
        // candidate that was not ready (or a restart after the page commit) is
        // retried with the domain key, which the edit-wins reference needs to
        // open the source's latest received version (review R-g2-12).
        let domain = self.preview_domain_payload(&active.permit, private)?;
        self.propagate_late_deaths(
            LocalTimestamp::from_unix_milliseconds(observed_at_ms),
            domain.key(),
        )?;
        drop(domain);
        // The cases that this page staged (or that earlier pages left open)
        // settle before the round goes on, so before it publishes.
        self.settle_pin_repairs()?;
        active.state = read_state(&self.db)?.ok_or(Error::InvalidData)?;
        active.publication.bookmark_deferred = bookmark_deferred;
        active.space_after = space_progress.after;
        active.space_done = !space_progress.more;
        active.settings_counted |= !page.page().more;
        let result = match active.round.as_ref().ok_or(Error::StaleSession)?.phase() {
            round::Phase::PublicationAllowed => Progress::Drained {
                held_arrivals: arrivals::held(&self.db)?,
            },
            round::Phase::BudgetExhausted => Progress::PageBudget,
            _ => Progress::More,
        };
        if result != Progress::PageBudget {
            self.sync_session.active = Some(active);
        } else {
            self.sync_session.completion = Some(schedule::Completion::PageBudget);
        }
        Ok(result)
    }
    pub fn end_sync_round(
        &mut self,
        token: MountToken,
        handle: &Handle,
        monotonic_ms: u64,
    ) -> Result<(), Error> {
        self.round_step(|store| store.end_sync_round_step(token, handle, monotonic_ms))
    }
    fn end_sync_round_step(
        &mut self,
        token: MountToken,
        handle: &Handle,
        monotonic_ms: u64,
    ) -> Result<(), Error> {
        if token != self.token || token != handle.mount {
            return Err(Error::StaleSession);
        }
        if let Some(active) = self.sync_session.active.as_ref()
            && !Arc::ptr_eq(&active.handle.id, &handle.id)
        {
            return Err(Error::StaleSession);
        }
        self.sync_session
            .scheduler
            .wake(monotonic_ms)
            .map_err(Error::SyncSchedule)?;
        self.sync_session.follow_up = false;
        self.sync_session.pin_scope_landed = false;
        if let Some(active) = self.sync_session.active.as_ref() {
            let drained = active
                .round
                .as_ref()
                .is_some_and(|r| r.phase() == round::Phase::PublicationAllowed)
                && !active.publication.in_flight();
            self.sync_session.completion = Some(if drained {
                schedule::Completion::Drained
            } else {
                schedule::Completion::Failed
            });
            // A failed round keeps its demand by the scheduler's own rule. A
            // drained one asks for a further round when it held back a ready
            // bookmark, or when Pins became publishable under a Pin context
            // other than the one that it captured (a scope change: the round
            // that publishes its setting cannot publish the converted Pins).
            // A read that fails asks for nothing.
            self.sync_session.follow_up = drained
                && (active.publication.bookmark_deferred_ready
                    || matches!(
                        pins::publication::owed_after(&self.db, active.pin_scope),
                        Ok(true)
                    ));
            // A drained round whose pull landed another device's choice of
            // the Pin scope has the follower woken. A failed round, a read
            // that fails and a choice that was pending already ask for
            // nothing.
            self.sync_session.pin_scope_landed = drained
                && matches!(
                    pin_scope::remote::landed_since(&self.db, active.pending_scope_choice),
                    Ok(true)
                );
        }
        self.sync_session.active = None;
        self.sync_session.settle(monotonic_ms)?;
        Ok(())
    }
    /// Whether the round that ended last drained and left an edit of this
    /// device that is ready to publish and that only the next round can
    /// publish: a new bookmark that the round's pull deferred because it
    /// brought bookmarks of the same Space (finding 4 of the replica
    /// witnesses, fixed 2026-11-23), or Pins that became publishable under a
    /// Pin context other than the one that the round captured at its start,
    /// as the converted Pins of a scope change once its setting was accepted
    /// (`pins::publication::owed_after`, 2026-11-30). The driver then asks for
    /// one more round as a local edit does. An edit that cannot publish
    /// (held, blocked, rejected, waiting for a dependency) is never counted;
    /// a round whose pull brought no bookmark defers nothing, and a round that
    /// captured the Pin context of its end owes no Pins, so a follow-up round
    /// raises no further one by itself. Reading it clears it.
    pub fn take_sync_follow_up(&mut self, token: MountToken) -> Result<bool, Error> {
        self.ready(token)?;
        Ok(std::mem::take(&mut self.sync_session.follow_up))
    }
    /// Whether the round that ended last drained and its pull landed another
    /// device's choice of the Pin scope that is pending now and was not
    /// pending when the round began (2026-11-30). The driver then wakes the
    /// Pin scope follower at once, as after a command that made a choice,
    /// instead of leaving the choice to the start of the next round. A choice
    /// of this device's own command never counts (its command woke the
    /// follower), nor a choice that was pending at the round's start, so the
    /// same choice is told once; a choice that the follower cannot apply
    /// keeps the Store's retry time. Reading it clears it.
    pub fn take_sync_pin_scope_landing(&mut self, token: MountToken) -> Result<bool, Error> {
        self.ready(token)?;
        Ok(std::mem::take(&mut self.sync_session.pin_scope_landed))
    }
    /// Whether the invalidation stream told an account event, or reached
    /// `ready`, since the last call: the account may hold a request to start
    /// over that is new or that ended. It schedules no round. Reading it
    /// clears it.
    pub fn take_sync_account_notice(&mut self, token: MountToken) -> Result<bool, Error> {
        self.ready(token)?;
        Ok(std::mem::take(&mut self.sync_session.account_notice))
    }
    /// Retry a failed durable reset latch. An observed birthday reset blocks new
    /// rounds in memory before this write; failure never restores publication.
    pub fn persist_sync_reconfiguration(&mut self, token: MountToken) -> Result<(), Error> {
        self.ready(token)?;
        if !self.sync_session.pending_reset {
            return Err(Error::RecoveryRequired);
        }
        // The latch changes no family.
        self.commit_lifecycle_as(
            read::Families::NONE,
            |db| {
                if db.execute(
                    "UPDATE sync_state SET reconfiguration_required=1 WHERE singleton=1",
                    [],
                )? != 1
                {
                    return Err(Error::RecoveryRequired);
                }
                Ok(())
            },
            |_| Ok(()),
        )?;
        self.sync_session.pending_reset = false;
        Ok(())
    }
}

pub(super) fn validate_state(db: &Connection) -> Result<(), Error> {
    let Some(state) = read_state(db)? else {
        return Ok(());
    };
    if state.enrollment_token.is_none() {
        return Ok(());
    } // Pairing owns the unpaired reset shape.
    if state.enrollment_epoch < 1
        || state.replay_generation < 1
        || (state.replay_generation > 1 && state.birthday.is_none())
        || !(0..=2).contains(&state.settings_heal_rounds)
        || state.birthday.as_ref().is_some_and(String::is_empty)
        || (state.marker.is_some() && state.birthday.is_none())
        || state.replay_in_progress == state.full_replay_complete
        || (!state.replay_in_progress && state.birthday.is_none())
        || (state.cursor_loss
            && (!state.replay_in_progress
                || state.replay_generation < 2
                || state.birthday.is_none()))
    {
        return Err(Error::InvalidData);
    }
    updates::request(
        state.marker.as_deref().unwrap_or_default(),
        state.birthday.as_deref().unwrap_or_default(),
    )
    .map_err(|_| Error::InvalidData)?;
    if db.query_row(
        "SELECT imported_format_versions IS NOT NULL FROM sync_state",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::UnsupportedState);
    }
    Ok(())
}
pub(super) fn validate(db: &Connection) -> Result<i64, Error> {
    validate_state(db)?;
    // A store imported from a legacy client's synced store holds its
    // Settings, Space and Profile cursors before its first pull, which learns
    // the birthday (the coordinator's ruling of 2026-12-02, for that shape
    // only).
    if db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind IN (1,2,6)) AND NOT EXISTS(SELECT 1 FROM sync_state WHERE birthday IS NOT NULL AND enrollment_token IS NOT NULL)",[],|r|r.get::<_,bool>(0))?
        && !super::registration::imported::before_first_pull(db)?
    {
        metadata::deletion::validate_before_first_pull(db)?;
    }
    arrivals::validate(db)?;
    rejections::validate(db)?;
    owned_rules::validate(db)?;
    bookmarks::validate(db)?;
    pins::publication::tombstones::validate(db)?;
    profiles::claims::validate(db)?;
    profiles::register::validate(db)?;
    Ok(journal::validate(db)?
        .max(metadata::validate(db)?)
        .max(metadata::names::validate(db)?))
}
pub(super) fn retire(db: &Connection) -> Result<(), Error> {
    profiles::claims::retire(db)?;
    metadata::names::retire(db)?;
    journal::retire(db)?;
    rejections::retire(db)?;
    for table in [
        "unreadable_arrivals",
        "unmatched_tombstones",
        "kind_sync_state",
    ] {
        db.execute(&format!("DELETE FROM {table}"), [])?;
    }
    Ok(())
}

impl Store<'_, '_> {
    /// Fresh round authority for a remote native-deletion observation. Persisted
    /// source evidence alone can never recreate this admission after reopening.
    pub(in crate::data) fn admit_remote_native_deletion(
        &mut self,
        handle: &Handle,
    ) -> Result<(), Error> {
        let active = self.take_sync(handle)?;
        publish::gate(&self.db, &active)?;
        if active.recovery_only {
            return Err(Error::SyncGate(round::Gate::MappingPaused));
        }
        self.sync_session.active = Some(active);
        Ok(())
    }
}
